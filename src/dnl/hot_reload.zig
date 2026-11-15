const std = @import("std");
const tag_mod = @import("../tag.zig");
pub const Tag = tag_mod.Tag;
pub const matcher_mod = @import("matcher.zig");
pub const DnlMatcher = matcher_mod.DnlMatcher;
pub const rule_engine_mod = @import("rule_engine.zig");
pub const RuleEngine = rule_engine_mod.RuleEngine;

const build_info = @import("build_info");

pub const enable_hot_reload: bool = build_info.enable_hot_reload;


pub const RoutingRuleFile = struct {
    path: []const u8,
    tag: Tag,
};

pub const WatchKind = enum {
    adblock,
    routing,
};

const WatchEntry = struct {
    wd: i32,
    path: []const u8,
    kind: WatchKind,
    tag: Tag,
};

pub const HotReloadWatcher = struct {
    allocator: std.mem.Allocator,
    engine: *RuleEngine,
    inotify_fd: i32,
    stop_fd: i32,
    thread: ?std.Thread = null,
    running: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    watches: std.ArrayList(WatchEntry),
    adblock_files: std.ArrayList([]const u8),
    routing_files: std.ArrayList(RoutingRuleFile),

    const WATCH_MASK: u32 = std.os.linux.IN.CLOSE_WRITE | std.os.linux.IN.MOVED_TO | std.os.linux.IN.ATTRIB;

    pub fn init(
        allocator: std.mem.Allocator,
        engine: *RuleEngine,
        adblock_paths: []const []const u8,
        routing_paths: []const RoutingRuleFile,
    ) !*HotReloadWatcher {
        if (!enable_hot_reload) {
            const self = try allocator.create(HotReloadWatcher);
            self.* = .{
                .allocator = allocator,
                .engine = engine,
                .inotify_fd = -1,
                .stop_fd = -1,
                .thread = null,
                .running = std.atomic.Value(bool).init(false),
                .watches = std.ArrayList(WatchEntry).empty,
                .adblock_files = std.ArrayList([]const u8).empty,
                .routing_files = std.ArrayList(RoutingRuleFile).empty,
            };
            return self;
        }

        const ifd_res = std.os.linux.inotify_init1(std.os.linux.IN.CLOEXEC | std.os.linux.IN.NONBLOCK);
        const signed_ifd: isize = @bitCast(ifd_res);
        if (signed_ifd < 0) return error.InotifyInitFailed;
        const inotify_fd: i32 = @intCast(signed_ifd);
        errdefer _ = std.os.linux.close(inotify_fd);

        const sfd_res = std.os.linux.eventfd(0, std.os.linux.EFD.CLOEXEC | std.os.linux.EFD.NONBLOCK);
        const stop_fd: i32 = @intCast(sfd_res);
        if (stop_fd < 0) return error.EventfdInitFailed;
        errdefer _ = std.os.linux.close(stop_fd);

        const self = try allocator.create(HotReloadWatcher);
        self.* = .{
            .allocator = allocator,
            .engine = engine,
            .inotify_fd = inotify_fd,
            .stop_fd = stop_fd,
            .thread = null,
            .running = std.atomic.Value(bool).init(false),
            .watches = std.ArrayList(WatchEntry).empty,
            .adblock_files = std.ArrayList([]const u8).empty,
            .routing_files = std.ArrayList(RoutingRuleFile).empty,
        };

        for (adblock_paths) |p| {
            if (std.mem.startsWith(u8, p, "inline:base64:") or std.mem.eql(u8, p, "-")) continue;
            const owned = try allocator.dupe(u8, p);
            try self.adblock_files.append(allocator, owned);
            self.addWatch(owned, .adblock, Tag.Adblock);
        }

        for (routing_paths) |rf| {
            if (std.mem.startsWith(u8, rf.path, "inline:base64:") or std.mem.eql(u8, rf.path, "-")) continue;
            const owned = try allocator.dupe(u8, rf.path);
            try self.routing_files.append(allocator, .{ .path = owned, .tag = rf.tag });
            self.addWatch(owned, .routing, rf.tag);
        }

        return self;
    }

    pub fn start(self: *HotReloadWatcher) !void {
        if (!enable_hot_reload) return;
        self.running.store(true, .release);
        self.thread = try std.Thread.spawn(.{}, workerLoop, .{self});
    }

    pub fn stop(self: *HotReloadWatcher) void {
        if (!enable_hot_reload) return;
        if (!self.running.swap(false, .acq_rel)) return;

        const val: u64 = 1;
        _ = std.os.linux.write(self.stop_fd, std.mem.asBytes(&val), 8);

        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
    }

    pub fn deinit(self: *HotReloadWatcher) void {
        self.stop();

        if (self.inotify_fd >= 0) _ = std.os.linux.close(self.inotify_fd);
        if (self.stop_fd >= 0) _ = std.os.linux.close(self.stop_fd);

        for (self.adblock_files.items) |p| {
            self.allocator.free(p);
        }
        self.adblock_files.deinit(self.allocator);

        for (self.routing_files.items) |rf| {
            self.allocator.free(rf.path);
        }
        self.routing_files.deinit(self.allocator);

        self.watches.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    fn addWatch(self: *HotReloadWatcher, path: []const u8, kind: WatchKind, tag: Tag) void {
        var path_z: [512:0]u8 = undefined;
        if (path.len >= path_z.len) return;
        @memcpy(path_z[0..path.len], path);
        path_z[path.len] = 0;

        const wd_res = std.os.linux.inotify_add_watch(self.inotify_fd, &path_z, WATCH_MASK);
        const signed_wd: isize = @bitCast(wd_res);
        if (signed_wd >= 0) {
            const wd: i32 = @intCast(signed_wd);
            // Update existing or append
            for (self.watches.items) |*w| {
                if (std.mem.eql(u8, w.path, path)) {
                    w.wd = wd;
                    return;
                }
            }
            self.watches.append(self.allocator, .{
                .wd = wd,
                .path = path,
                .kind = kind,
                .tag = tag,
            }) catch {};
        }
    }

    fn workerLoop(self: *HotReloadWatcher) void {
        var poll_fds = [_]std.os.linux.pollfd{
            .{ .fd = self.inotify_fd, .events = std.os.linux.POLL.IN, .revents = 0 },
            .{ .fd = self.stop_fd, .events = std.os.linux.POLL.IN, .revents = 0 },
        };

        var ev_buf: [4096]u8 align(@alignOf(std.os.linux.inotify_event)) = undefined;

        while (self.running.load(.acquire)) {
            poll_fds[0].revents = 0;
            poll_fds[1].revents = 0;

            const rc = std.os.linux.poll(&poll_fds, 2, 500); // 500ms timeout
            if (rc <= 0) continue;

            if (poll_fds[1].revents & std.os.linux.POLL.IN != 0) {
                // Stop signaled
                break;
            }

            if (poll_fds[0].revents & std.os.linux.POLL.IN != 0) {
                var reload_adblock = false;
                var reload_routing = false;

                while (true) {
                    const n = std.os.linux.read(self.inotify_fd, &ev_buf, ev_buf.len);
                    const signed_n: isize = @bitCast(n);
                    if (signed_n <= 0) break;

                    var offset: usize = 0;
                    const total_bytes: usize = @intCast(signed_n);

                    while (offset + @sizeOf(std.os.linux.inotify_event) <= total_bytes) {
                        const ev: *const std.os.linux.inotify_event = @ptrCast(@alignCast(&ev_buf[offset]));
                        offset += @sizeOf(std.os.linux.inotify_event) + ev.len;

                        for (self.watches.items) |*w| {
                            if (w.wd == ev.wd) {
                                switch (w.kind) {
                                    .adblock => reload_adblock = true,
                                    .routing => reload_routing = true,
                                }
                                // Re-arm watch in case of file inode swap (IN_MOVED_TO / rename)
                                self.addWatch(w.path, w.kind, w.tag);
                                break;
                            }
                        }
                    }
                }

                if (reload_adblock) {
                    self.reloadAdblock() catch |err| {
                        std.log.err("DNL Adblock hot-reload failed: {any}", .{err});
                    };
                }

                if (reload_routing) {
                    self.reloadRouting() catch |err| {
                        std.log.err("DNL Routing hot-reload failed: {any}", .{err});
                    };
                }
            }
        }
    }

    pub fn reloadAdblock(self: *HotReloadWatcher) !void {
        var new_adblock = try DnlMatcher.init(self.allocator);
        errdefer new_adblock.deinit();

        for (self.adblock_files.items) |p| {
            try self.engine.loadFileIntoMatcher(&new_adblock, p, Tag.Adblock, true);
        }

        self.engine.lock.lock();
        var old_adblock = self.engine.adblock;
        self.engine.adblock = new_adblock;
        self.engine.lock.unlock();

        old_adblock.deinit();
    }

    pub fn reloadRouting(self: *HotReloadWatcher) !void {
        var new_routing = try DnlMatcher.init(self.allocator);
        errdefer new_routing.deinit();

        for (self.routing_files.items) |rf| {
            try self.engine.loadFileIntoMatcher(&new_routing, rf.path, rf.tag, false);
        }

        self.engine.lock.lock();
        var old_routing = self.engine.routing;
        self.engine.routing = new_routing;
        self.engine.lock.unlock();

        old_routing.deinit();
    }
};

pub fn startHotReloadWatcher(
    allocator: std.mem.Allocator,
    engine: *RuleEngine,
    adblock_paths: []const []const u8,
    routing_paths: []const RoutingRuleFile,
) !*HotReloadWatcher {
    const watcher = try HotReloadWatcher.init(allocator, engine, adblock_paths, routing_paths);
    try watcher.start();
    return watcher;
}

test "hot reload watcher detects file modification and updates rule engine" {
    if (!enable_hot_reload) return;
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    const tmp_path = "/tmp/test_hotreload_rule.txt";
    const path_z = "/tmp/test_hotreload_rule.txt\x00";
    defer _ = std.os.linux.unlink(path_z.ptr);

    // Write initial rule: "baidu.com @direct\n"
    {
        const fd_res = std.os.linux.open(path_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
        const fd: i32 = @intCast(fd_res);
        try std.testing.expect(fd >= 0);
        _ = std.os.linux.write(fd, "baidu.com @direct\n", 18);
        _ = std.os.linux.close(fd);
    }

    try engine.loadRoutingFile(tmp_path, Tag.Direct);
    try std.testing.expect(engine.getTag("baidu.com", Tag.Proxy).eql(Tag.Direct));

    const routing_files = [_]RoutingRuleFile{
        .{ .path = tmp_path, .tag = Tag.Direct },
    };

    var watcher = try startHotReloadWatcher(allocator, &engine, &.{}, &routing_files);
    defer watcher.deinit();

    // Now modify the rule file: change "baidu.com @proxy\n"
    {
        const fd_res = std.os.linux.open(path_z.ptr, .{ .ACCMODE = .WRONLY, .TRUNC = true }, 0);
        const fd: i32 = @intCast(fd_res);
        try std.testing.expect(fd >= 0);
        _ = std.os.linux.write(fd, "baidu.com @proxy\n", 17);
        _ = std.os.linux.close(fd);
    }

    // Wait briefly for inotify background thread to detect change and reload
    var attempts: usize = 0;
    while (attempts < 50) : (attempts += 1) {
        if (engine.getTag("baidu.com", Tag.Direct).eql(Tag.Proxy)) {
            break;
        }
        var req = std.os.linux.timespec{ .sec = 0, .nsec = 20_000_000 };
        var rem: std.os.linux.timespec = undefined;
        _ = std.os.linux.nanosleep(&req, &rem);
    }

    try std.testing.expect(engine.getTag("baidu.com", Tag.Direct).eql(Tag.Proxy));
}
