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

pub const InlineRule = struct {
    domains: []const []const u8,
    tag: Tag,
};

pub const OwnedInlineRule = struct {
    domains: [][]const u8,
    tag: Tag,

    pub fn deinit(self: *OwnedInlineRule, allocator: std.mem.Allocator) void {
        for (self.domains) |d| {
            allocator.free(d);
        }
        allocator.free(self.domains);
    }
};

pub const WatchKind = enum {
    adblock,
    routing,
};

const WatchedFile = struct {
    path: []const u8,
    dir_path: []const u8,
    basename: []const u8,
    file_wd: i32 = -1,
    kind: WatchKind,
    tag: Tag,
};

const WatchedDir = struct {
    dir_path: []const u8,
    dir_wd: i32,
};

const AdblockSource = union(enum) {
    file: []const u8,
    inline_domain: []const u8,
};

const RoutingSource = union(enum) {
    file: RoutingRuleFile,
    inline_rule: OwnedInlineRule,
};

fn isVirtualRuleSpec(spec: []const u8) bool {
    // Strip optional @tag suffix before checking "-" or "inline:base64:"
    var clean = spec;
    if (std.mem.lastIndexOfScalar(u8, spec, '@')) |at_idx| {
        if (Tag.fromName(spec[at_idx + 1 ..]) != null) {
            clean = spec[0..at_idx];
        }
    }
    return std.mem.startsWith(u8, clean, "inline:base64:") or std.mem.eql(u8, clean, "-");
}

fn watchFilePath(spec: []const u8) []const u8 {
    if (std.mem.lastIndexOfScalar(u8, spec, '@')) |at_idx| {
        if (Tag.fromName(spec[at_idx + 1 ..]) != null) {
            return spec[0..at_idx];
        }
    }
    return spec;
}

fn nowMillis() i64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * 1000 + @divFloor(@as(i64, ts.nsec), 1_000_000);
}

pub const HotReloadWatcher = struct {
    allocator: std.mem.Allocator,
    engine: *RuleEngine,
    inotify_fd: i32,
    stop_fd: i32,
    thread: ?std.Thread = null,
    running: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    file_watches: std.ArrayList(WatchedFile),
    dir_watches: std.ArrayList(WatchedDir),
    adblock_files: std.ArrayList([]const u8),
    routing_files: std.ArrayList(RoutingRuleFile),
    inline_routing_rules: std.ArrayList(OwnedInlineRule),
    inline_adblock_domains: std.ArrayList([]const u8),
    adblock_order: std.ArrayList(AdblockSource),
    routing_order: std.ArrayList(RoutingSource),

    pub const REWATCH_INTERVAL_MS: i64 = 10_000;
    const DIR_WATCH_MASK: u32 = std.os.linux.IN.CLOSE_WRITE | std.os.linux.IN.MOVED_TO | std.os.linux.IN.ATTRIB | std.os.linux.IN.CREATE;
    const FILE_WATCH_MASK: u32 = std.os.linux.IN.CLOSE_WRITE | std.os.linux.IN.MOVED_TO | std.os.linux.IN.ATTRIB | std.os.linux.IN.DELETE_SELF | std.os.linux.IN.MOVE_SELF;

    pub fn init(
        allocator: std.mem.Allocator,
        engine: *RuleEngine,
        adblock_paths: []const []const u8,
        routing_paths: []const RoutingRuleFile,
    ) !*HotReloadWatcher {
        const self = try initEmpty(allocator, engine);
        errdefer self.deinit();

        for (adblock_paths) |p| {
            try self.addAdblockFile(p);
        }

        for (routing_paths) |rf| {
            try self.addRoutingFile(rf.path, rf.tag);
        }

        return self;
    }

    pub fn initEmpty(allocator: std.mem.Allocator, engine: *RuleEngine) !*HotReloadWatcher {
        if (!enable_hot_reload) {
            const self = try allocator.create(HotReloadWatcher);
            self.* = .{
                .allocator = allocator,
                .engine = engine,
                .inotify_fd = -1,
                .stop_fd = -1,
                .thread = null,
                .running = std.atomic.Value(bool).init(false),
                .file_watches = std.ArrayList(WatchedFile).empty,
                .dir_watches = std.ArrayList(WatchedDir).empty,
                .adblock_files = std.ArrayList([]const u8).empty,
                .routing_files = std.ArrayList(RoutingRuleFile).empty,
                .inline_routing_rules = std.ArrayList(OwnedInlineRule).empty,
                .inline_adblock_domains = std.ArrayList([]const u8).empty,
                .adblock_order = std.ArrayList(AdblockSource).empty,
                .routing_order = std.ArrayList(RoutingSource).empty,
            };
            return self;
        }

        const ifd_res = std.os.linux.inotify_init1(std.os.linux.IN.CLOEXEC | std.os.linux.IN.NONBLOCK);
        const signed_ifd: isize = @bitCast(ifd_res);
        if (signed_ifd < 0) return error.InotifyInitFailed;
        const inotify_fd: i32 = @intCast(signed_ifd);
        errdefer _ = std.os.linux.close(inotify_fd);

        const sfd_res = std.os.linux.eventfd(0, std.os.linux.EFD.CLOEXEC | std.os.linux.EFD.NONBLOCK);
        const signed_sfd: isize = @bitCast(sfd_res);
        if (signed_sfd < 0) return error.EventfdInitFailed;
        const stop_fd: i32 = @intCast(signed_sfd);
        errdefer _ = std.os.linux.close(stop_fd);

        const self = try allocator.create(HotReloadWatcher);
        self.* = .{
            .allocator = allocator,
            .engine = engine,
            .inotify_fd = inotify_fd,
            .stop_fd = stop_fd,
            .thread = null,
            .running = std.atomic.Value(bool).init(false),
            .file_watches = std.ArrayList(WatchedFile).empty,
            .dir_watches = std.ArrayList(WatchedDir).empty,
            .adblock_files = std.ArrayList([]const u8).empty,
            .routing_files = std.ArrayList(RoutingRuleFile).empty,
            .inline_routing_rules = std.ArrayList(OwnedInlineRule).empty,
            .inline_adblock_domains = std.ArrayList([]const u8).empty,
            .adblock_order = std.ArrayList(AdblockSource).empty,
            .routing_order = std.ArrayList(RoutingSource).empty,
        };
        return self;
    }

    pub fn addAdblockFile(self: *HotReloadWatcher, path_or_spec: []const u8) !void {
        const owned = try self.allocator.dupe(u8, path_or_spec);
        errdefer self.allocator.free(owned);
        try self.adblock_files.append(self.allocator, owned);
        try self.adblock_order.append(self.allocator, .{ .file = owned });
        if (enable_hot_reload and !isVirtualRuleSpec(owned)) {
            self.addWatch(watchFilePath(owned), .adblock, Tag.Adblock);
        }
    }

    pub fn addRoutingFile(self: *HotReloadWatcher, path_or_spec: []const u8, tag: Tag) !void {
        const owned = try self.allocator.dupe(u8, path_or_spec);
        errdefer self.allocator.free(owned);
        try self.routing_files.append(self.allocator, .{ .path = owned, .tag = tag });
        try self.routing_order.append(self.allocator, .{ .file = .{ .path = owned, .tag = tag } });
        if (enable_hot_reload and !isVirtualRuleSpec(owned)) {
            self.addWatch(watchFilePath(owned), .routing, tag);
        }
    }

    pub fn addInlineAdblockDomains(self: *HotReloadWatcher, domains: []const []const u8) !void {
        for (domains) |d| {
            const owned = try self.allocator.dupe(u8, d);
            errdefer self.allocator.free(owned);
            try self.inline_adblock_domains.append(self.allocator, owned);
            try self.adblock_order.append(self.allocator, .{ .inline_domain = owned });
        }
    }

    pub fn addInlineRoutingRule(self: *HotReloadWatcher, rule: InlineRule) !void {
        const owned_domains = try self.allocator.alloc([]const u8, rule.domains.len);
        var success_count: usize = 0;
        errdefer {
            for (owned_domains[0..success_count]) |d| self.allocator.free(d);
            self.allocator.free(owned_domains);
        }
        for (rule.domains, 0..) |d, i| {
            owned_domains[i] = try self.allocator.dupe(u8, d);
            success_count += 1;
        }
        const owned_rule: OwnedInlineRule = .{
            .domains = owned_domains,
            .tag = rule.tag,
        };
        try self.inline_routing_rules.append(self.allocator, owned_rule);
        try self.routing_order.append(self.allocator, .{ .inline_rule = owned_rule });
    }

    pub fn setInlineRoutingRules(self: *HotReloadWatcher, rules: []const InlineRule) !void {
        // Remove prior inline entries from routing_order
        var i: usize = self.routing_order.items.len;
        while (i > 0) {
            i -= 1;
            if (self.routing_order.items[i] == .inline_rule) {
                _ = self.routing_order.orderedRemove(i);
            }
        }
        for (self.inline_routing_rules.items) |*r| {
            r.deinit(self.allocator);
        }
        self.inline_routing_rules.clearRetainingCapacity();

        for (rules) |r| {
            try self.addInlineRoutingRule(r);
        }
    }

    pub fn setInlineAdblockDomains(self: *HotReloadWatcher, domains: []const []const u8) !void {
        var i: usize = self.adblock_order.items.len;
        while (i > 0) {
            i -= 1;
            if (self.adblock_order.items[i] == .inline_domain) {
                _ = self.adblock_order.orderedRemove(i);
            }
        }
        for (self.inline_adblock_domains.items) |d| {
            self.allocator.free(d);
        }
        self.inline_adblock_domains.clearRetainingCapacity();

        try self.addInlineAdblockDomains(domains);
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

        for (self.file_watches.items) |w| {
            self.allocator.free(w.basename);
            self.allocator.free(w.dir_path);
        }
        self.file_watches.deinit(self.allocator);

        for (self.dir_watches.items) |dw| {
            self.allocator.free(dw.dir_path);
        }
        self.dir_watches.deinit(self.allocator);

        for (self.inline_routing_rules.items) |*r| {
            r.deinit(self.allocator);
        }
        self.inline_routing_rules.deinit(self.allocator);

        for (self.inline_adblock_domains.items) |d| {
            self.allocator.free(d);
        }
        self.inline_adblock_domains.deinit(self.allocator);
        self.adblock_order.deinit(self.allocator);
        self.routing_order.deinit(self.allocator);

        self.allocator.destroy(self);
    }

    fn addWatch(self: *HotReloadWatcher, path: []const u8, kind: WatchKind, tag: Tag) void {
        if (self.inotify_fd < 0) return;
        const split = splitDirAndBase(path);
        const dir_path = split.dir;
        const basename = split.base;

        // Ensure parent directory is watched
        var dir_found = false;
        for (self.dir_watches.items) |dw| {
            if (std.mem.eql(u8, dw.dir_path, dir_path)) {
                dir_found = true;
                break;
            }
        }
        if (!dir_found) {
            var dir_z: [std.fs.max_path_bytes:0]u8 = undefined;
            if (dir_path.len < dir_z.len) {
                @memcpy(dir_z[0..dir_path.len], dir_path);
                dir_z[dir_path.len] = 0;
                const dwd_res = std.os.linux.inotify_add_watch(self.inotify_fd, &dir_z, DIR_WATCH_MASK);
                const signed_dwd: isize = @bitCast(dwd_res);
                if (signed_dwd >= 0) {
                    const owned_dir = self.allocator.dupe(u8, dir_path) catch return;
                    self.dir_watches.append(self.allocator, .{
                        .dir_path = owned_dir,
                        .dir_wd = @intCast(signed_dwd),
                    }) catch {};
                }
            }
        }

        // Add direct file watch if possible
        var path_z: [std.fs.max_path_bytes:0]u8 = undefined;
        var file_wd: i32 = -1;
        if (path.len < path_z.len) {
            @memcpy(path_z[0..path.len], path);
            path_z[path.len] = 0;
            const fwd_res = std.os.linux.inotify_add_watch(self.inotify_fd, &path_z, FILE_WATCH_MASK);
            const signed_fwd: isize = @bitCast(fwd_res);
            if (signed_fwd >= 0) {
                file_wd = @intCast(signed_fwd);
            }
        }

        // Update existing or append new
        for (self.file_watches.items) |*w| {
            if (std.mem.eql(u8, w.path, path)) {
                if (file_wd >= 0) w.file_wd = file_wd;
                return;
            }
        }

        const owned_base = self.allocator.dupe(u8, basename) catch return;
        const owned_dir_for_file = self.allocator.dupe(u8, dir_path) catch return;
        self.file_watches.append(self.allocator, .{
            .path = path,
            .dir_path = owned_dir_for_file,
            .basename = owned_base,
            .file_wd = file_wd,
            .kind = kind,
            .tag = tag,
        }) catch {};
    }

    fn readdFileWatch(self: *HotReloadWatcher, w: *WatchedFile) void {
        if (self.inotify_fd < 0) return;
        var path_z: [std.fs.max_path_bytes:0]u8 = undefined;
        if (w.path.len >= path_z.len) return;
        @memcpy(path_z[0..w.path.len], w.path);
        path_z[w.path.len] = 0;

        const fwd_res = std.os.linux.inotify_add_watch(self.inotify_fd, &path_z, FILE_WATCH_MASK);
        const signed_fwd: isize = @bitCast(fwd_res);
        if (signed_fwd >= 0) {
            w.file_wd = @intCast(signed_fwd);
        }
    }

    pub fn refreshWatches(self: *HotReloadWatcher) void {
        if (!enable_hot_reload or self.inotify_fd < 0) return;
        for (self.adblock_files.items) |p| {
            if (!isVirtualRuleSpec(p)) {
                self.addWatch(watchFilePath(p), .adblock, Tag.Adblock);
            }
        }
        for (self.routing_files.items) |rf| {
            if (!isVirtualRuleSpec(rf.path)) {
                self.addWatch(watchFilePath(rf.path), .routing, rf.tag);
            }
        }
    }

    pub fn pollAndReload(self: *HotReloadWatcher, timeout_ms: i32) !bool {
        var poll_fds = [_]std.os.linux.pollfd{
            .{ .fd = self.inotify_fd, .events = std.os.linux.POLL.IN, .revents = 0 },
            .{ .fd = self.stop_fd, .events = std.os.linux.POLL.IN, .revents = 0 },
        };

        var ev_buf: [4096]u8 align(@alignOf(std.os.linux.inotify_event)) = undefined;

        const rc = std.os.linux.poll(&poll_fds, 2, timeout_ms);
        const signed_rc: isize = @bitCast(rc);
        if (signed_rc <= 0) return false;

        if (poll_fds[1].revents & std.os.linux.POLL.IN != 0) {
            return true;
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
                    const name_start = offset + @sizeOf(std.os.linux.inotify_event);
                    offset += @sizeOf(std.os.linux.inotify_event) + ev.len;

                    // 1. Check parent directory events
                    var is_dir_event = false;
                    for (self.dir_watches.items) |dw| {
                        if (dw.dir_wd == ev.wd) {
                            is_dir_event = true;
                            if (ev.len > 0) {
                                const name_slice = ev_buf[name_start .. name_start + ev.len];
                                const event_name = std.mem.sliceTo(name_slice, 0);

                                for (self.file_watches.items) |*w| {
                                    if (std.mem.eql(u8, w.dir_path, dw.dir_path) and std.mem.eql(u8, w.basename, event_name)) {
                                        switch (w.kind) {
                                            .adblock => reload_adblock = true,
                                            .routing => reload_routing = true,
                                        }
                                        self.readdFileWatch(w);
                                    }
                                }
                            }
                            break;
                        }
                    }

                    // 2. Check direct file events
                    if (!is_dir_event) {
                        for (self.file_watches.items) |*w| {
                            if (w.file_wd == ev.wd) {
                                switch (w.kind) {
                                    .adblock => reload_adblock = true,
                                    .routing => reload_routing = true,
                                }
                                if ((ev.mask & (std.os.linux.IN.DELETE_SELF | std.os.linux.IN.MOVE_SELF | std.os.linux.IN.IGNORED)) != 0) {
                                    self.readdFileWatch(w);
                                }
                                break;
                            }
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

            if (reload_adblock or reload_routing) {
                self.refreshWatches();
            }
        }

        return false;
    }

    fn workerLoop(self: *HotReloadWatcher) void {
        var last_rewatch_ms = nowMillis();
        while (self.running.load(.acquire)) {
            const should_stop = self.pollAndReload(500) catch false;
            if (should_stop) break;

            const now_ms = nowMillis();
            if (now_ms - last_rewatch_ms >= REWATCH_INTERVAL_MS) {
                last_rewatch_ms = now_ms;
                self.refreshWatches();
            }
        }
    }

    pub fn reloadAdblock(self: *HotReloadWatcher) !void {
        self.engine.lock.lockShared();
        const store_patterns = (self.engine.logger != null) or self.engine.adblock.store_patterns;
        self.engine.lock.unlockShared();

        var new_adblock = try DnlMatcher.init(self.allocator);
        errdefer new_adblock.deinit();
        new_adblock.setStorePatterns(store_patterns);

        for (self.adblock_order.items) |src| {
            switch (src) {
                .file => |p| try self.engine.loadFileIntoMatcher(&new_adblock, p, Tag.Adblock, true),
                .inline_domain => |d| try self.engine.parseContent(&new_adblock, d, Tag.Adblock, false, true),
            }
        }

        self.engine.lock.lock();
        var old_adblock = self.engine.adblock;
        self.engine.adblock = new_adblock;
        self.engine.lock.unlock();

        old_adblock.deinit();
    }

    pub fn reloadRouting(self: *HotReloadWatcher) !void {
        self.engine.lock.lockShared();
        const store_patterns = (self.engine.logger != null) or self.engine.routing.store_patterns;
        self.engine.lock.unlockShared();

        var new_routing = try DnlMatcher.init(self.allocator);
        errdefer new_routing.deinit();
        new_routing.setStorePatterns(store_patterns);

        for (self.routing_order.items) |src| {
            switch (src) {
                .file => |rf| try self.engine.loadFileIntoMatcher(&new_routing, rf.path, rf.tag, false),
                .inline_rule => |rule| {
                    for (rule.domains) |d| {
                        try self.engine.parseContent(&new_routing, d, rule.tag, false, false);
                    }
                },
            }
        }

        self.engine.lock.lock();
        var old_routing = self.engine.routing;
        self.engine.routing = new_routing;
        self.engine.lock.unlock();

        old_routing.deinit();
    }
};

fn splitDirAndBase(path: []const u8) struct { dir: []const u8, base: []const u8 } {
    if (std.mem.lastIndexOfScalar(u8, path, '/')) |slash_idx| {
        const dir = if (slash_idx == 0) "/" else path[0..slash_idx];
        const base = path[slash_idx + 1 ..];
        return .{ .dir = dir, .base = base };
    }
    return .{ .dir = ".", .base = path };
}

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

test "hot reload watcher detects atomic file rename" {
    if (!enable_hot_reload) return;
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    const target_path = "/tmp/test_hotreload_atomic_target.txt";
    const target_z = "/tmp/test_hotreload_atomic_target.txt\x00";
    const tmp_z = "/tmp/test_hotreload_atomic_tmp.txt\x00";
    defer {
        _ = std.os.linux.unlink(target_z.ptr);
        _ = std.os.linux.unlink(tmp_z.ptr);
    }

    // Write initial rule to target: "baidu.com @direct\n"
    {
        const fd_res = std.os.linux.open(target_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
        const fd: i32 = @intCast(fd_res);
        try std.testing.expect(fd >= 0);
        _ = std.os.linux.write(fd, "baidu.com @direct\n", 18);
        _ = std.os.linux.close(fd);
    }

    try engine.loadRoutingFile(target_path, Tag.Direct);
    try std.testing.expect(engine.getTag("baidu.com", Tag.Proxy).eql(Tag.Direct));

    const routing_files = [_]RoutingRuleFile{
        .{ .path = target_path, .tag = Tag.Direct },
    };

    var watcher = try startHotReloadWatcher(allocator, &engine, &.{}, &routing_files);
    defer watcher.deinit();

    // Now write to tmp file: "baidu.com @proxy\n"
    {
        const fd_res = std.os.linux.open(tmp_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
        const fd: i32 = @intCast(fd_res);
        try std.testing.expect(fd >= 0);
        _ = std.os.linux.write(fd, "baidu.com @proxy\n", 17);
        _ = std.os.linux.close(fd);
    }

    // Atomically rename tmp to target
    const rc = std.os.linux.rename(tmp_z.ptr, target_z.ptr);
    try std.testing.expect(rc == 0);

    // Wait briefly for inotify background thread to detect atomic rename and reload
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

test "hot reload watcher retains inline rules across reload" {
    if (!enable_hot_reload) return;
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    const tmp_path = "/tmp/test_hotreload_inline.txt";
    const path_z = "/tmp/test_hotreload_inline.txt\x00";
    defer _ = std.os.linux.unlink(path_z.ptr);

    {
        const fd_res = std.os.linux.open(path_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
        const fd: i32 = @intCast(fd_res);
        try std.testing.expect(fd >= 0);
        _ = std.os.linux.write(fd, "file-domain.com @direct\n", 24);
        _ = std.os.linux.close(fd);
    }

    try engine.loadRoutingFile(tmp_path, Tag.Direct);

    const routing_files = [_]RoutingRuleFile{
        .{ .path = tmp_path, .tag = Tag.Direct },
    };

    var watcher = try startHotReloadWatcher(allocator, &engine, &.{}, &routing_files);
    defer watcher.deinit();

    // Set inline routing rules
    const inline_domains = [_][]const u8{ "inline-domain.com", "+.inline-suffix.com" };
    const inline_rules = [_]InlineRule{
        .{ .domains = &inline_domains, .tag = Tag.Proxy },
    };
    try watcher.setInlineRoutingRules(&inline_rules);

    // Set inline adblock domains
    const inline_adblock = [_][]const u8{"bad-inline.com"};
    try watcher.setInlineAdblockDomains(&inline_adblock);

    // Trigger reload
    try watcher.reloadRouting();
    try watcher.reloadAdblock();

    // Verify inline routing rules are retained
    try std.testing.expect(engine.getTag("inline-domain.com", Tag.Direct).eql(Tag.Proxy));
    try std.testing.expect(engine.getTag("sub.inline-suffix.com", Tag.Direct).eql(Tag.Proxy));
    try std.testing.expect(engine.getTag("file-domain.com", Tag.Proxy).eql(Tag.Direct));

    // Verify inline adblock rules are retained
    try std.testing.expect(engine.checkAdblock("bad-inline.com") != null);
}

test "hot reload retains inline:base64, preserves store_patterns=false, and preserves ordered precedence" {
    if (!enable_hot_reload) return;
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    engine.routing.setStorePatterns(false);
    engine.adblock.setStorePatterns(false);

    const late_file = "/tmp/test_hotreload_late.txt";
    const late_z = "/tmp/test_hotreload_late.txt\x00";
    _ = std.os.linux.unlink(late_z.ptr);
    defer _ = std.os.linux.unlink(late_z.ptr);

    // "late.example\nshared.example\n"
    {
        const fd_res = std.os.linux.open(late_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
        const fd: i32 = @intCast(fd_res);
        try std.testing.expect(fd >= 0);
        _ = std.os.linux.write(fd, "late.example\nshared.example\n", 28);
        _ = std.os.linux.close(fd);
    }

    // "b64.example\n" -> base64 "YjY0LmV4YW1wbGUK"
    const b64_routing = "inline:base64:YjY0LmV4YW1wbGUK";
    // "ad-b64.example\n" -> base64 "YWQtYjY0LmV4YW1wbGUK"
    const b64_adblock = "inline:base64:YWQtYjY0LmV4YW1wbGUK";

    var watcher = try HotReloadWatcher.initEmpty(allocator, &engine);
    defer watcher.deinit();

    // Order: b64_routing (proxy) -> inline rule shared.example (direct) -> late_file (proxy)
    try watcher.addRoutingFile(b64_routing, Tag.Proxy);
    const inline_domains = [_][]const u8{"shared.example"};
    try watcher.addInlineRoutingRule(.{ .domains = &inline_domains, .tag = Tag.Direct });
    try watcher.addRoutingFile(late_file, Tag.Proxy);
    try watcher.addAdblockFile(b64_adblock);

    try watcher.reloadRouting();
    try watcher.reloadAdblock();

    // 1. inline:base64 retained
    try std.testing.expect(engine.getTag("b64.example", Tag.Direct).eql(Tag.Proxy));
    try std.testing.expect(engine.checkAdblock("ad-b64.example") != null);

    // 2. inline rule added BEFORE late_file wins over late_file for shared.example
    try std.testing.expect(engine.getTag("shared.example", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("late.example", Tag.Direct).eql(Tag.Proxy));

    // 3. store_patterns=false preserved
    try std.testing.expect(!engine.routing.store_patterns);
    try std.testing.expect(!engine.adblock.store_patterns);

    // 4. refreshWatches re-watches cleanly
    watcher.refreshWatches();
    try std.testing.expect(watcher.file_watches.items.len == 1);
}
