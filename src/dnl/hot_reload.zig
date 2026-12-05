const std = @import("std");
const builtin = @import("builtin");
const os_compat = @import("../os_compat.zig");
const tag_mod = @import("../tag.zig");
pub const Tag = tag_mod.Tag;
pub const matcher_mod = @import("matcher.zig");
pub const DnlMatcher = matcher_mod.DnlMatcher;
pub const rule_engine_mod = @import("rule_engine.zig");
pub const RuleEngine = rule_engine_mod.RuleEngine;

const build_info = @import("build_info");

pub const enable_hot_reload: bool = build_info.enable_hot_reload and os_compat.is_linux;
const STACK_PATH_CAP: usize = @min(std.fs.max_path_bytes, 4096);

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
    if (comptime builtin.os.tag == .linux and builtin.link_libc) {
        var ts: std.c.timespec = undefined;
        _ = std.c.clock_gettime(.MONOTONIC, &ts);
        return @as(i64, ts.sec) * 1000 + @divFloor(@as(i64, ts.nsec), 1_000_000);
    }
    var ts: os_compat.linux.timespec = undefined;
    _ = os_compat.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * 1000 + @divFloor(@as(i64, ts.nsec), 1_000_000);
}

pub const HotReloadWatcher = struct {
    pub const ReloadCallback = *const fn (ctx: ?*anyopaque, reloaded_adblock: bool, reloaded_routing: bool) void;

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
    pending_adblock: bool = false,
    pending_routing: bool = false,
    pending_first_ms: i64 = 0,
    pending_last_ms: i64 = 0,
    reload_lock: std.Io.Mutex = .init,
    state_lock: std.Io.Mutex = .init,
    callback_lock: std.Io.Mutex = .init,
    on_reload_ctx: ?*anyopaque = null,
    on_reload_fn: ?ReloadCallback = null,

    pub const REWATCH_INTERVAL_MS: i64 = 10_000;
    pub const DEBOUNCE_MS: i64 = 100;
    pub const MAX_DEBOUNCE_MS: i64 = 500;
    const DIR_WATCH_MASK: u32 = os_compat.linux.IN.CLOSE_WRITE | os_compat.linux.IN.MOVED_TO | os_compat.linux.IN.ATTRIB | os_compat.linux.IN.CREATE;
    const FILE_WATCH_MASK: u32 = os_compat.linux.IN.CLOSE_WRITE | os_compat.linux.IN.MOVED_TO | os_compat.linux.IN.ATTRIB | os_compat.linux.IN.DELETE_SELF | os_compat.linux.IN.MOVE_SELF;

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

        const ifd_res = os_compat.linux.inotify_init1(os_compat.linux.IN.CLOEXEC | os_compat.linux.IN.NONBLOCK);
        const signed_ifd: isize = @bitCast(ifd_res);
        if (signed_ifd < 0) return error.InotifyInitFailed;
        const inotify_fd: i32 = @intCast(signed_ifd);
        errdefer _ = os_compat.linux.close(inotify_fd);

        const sfd_res = os_compat.linux.eventfd(0, os_compat.linux.EFD.CLOEXEC | os_compat.linux.EFD.NONBLOCK);
        const signed_sfd: isize = @bitCast(sfd_res);
        if (signed_sfd < 0) return error.EventfdInitFailed;
        const stop_fd: i32 = @intCast(signed_sfd);
        errdefer _ = os_compat.linux.close(stop_fd);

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
        const io = std.Io.Threaded.global_single_threaded.io();
        self.state_lock.lockUncancelable(io);
        defer self.state_lock.unlock(io);

        try self.adblock_files.ensureUnusedCapacity(self.allocator, 1);
        try self.adblock_order.ensureUnusedCapacity(self.allocator, 1);
        const owned = try self.allocator.dupe(u8, path_or_spec);
        self.adblock_files.appendAssumeCapacity(owned);
        self.adblock_order.appendAssumeCapacity(.{ .file = owned });
        if (enable_hot_reload and !isVirtualRuleSpec(owned)) {
            self.addWatch(watchFilePath(owned), .adblock, Tag.Adblock);
        }
    }

    pub fn addRoutingFile(self: *HotReloadWatcher, path_or_spec: []const u8, tag: Tag) !void {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.state_lock.lockUncancelable(io);
        defer self.state_lock.unlock(io);

        try self.routing_files.ensureUnusedCapacity(self.allocator, 1);
        try self.routing_order.ensureUnusedCapacity(self.allocator, 1);
        const owned = try self.allocator.dupe(u8, path_or_spec);
        self.routing_files.appendAssumeCapacity(.{ .path = owned, .tag = tag });
        self.routing_order.appendAssumeCapacity(.{ .file = .{ .path = owned, .tag = tag } });
        if (enable_hot_reload and !isVirtualRuleSpec(owned)) {
            self.addWatch(watchFilePath(owned), .routing, tag);
        }
    }

    fn addInlineAdblockDomainsLocked(self: *HotReloadWatcher, domains: []const []const u8) !void {
        for (domains) |d| {
            try self.inline_adblock_domains.ensureUnusedCapacity(self.allocator, 1);
            try self.adblock_order.ensureUnusedCapacity(self.allocator, 1);
            const owned = try self.allocator.dupe(u8, d);
            self.inline_adblock_domains.appendAssumeCapacity(owned);
            self.adblock_order.appendAssumeCapacity(.{ .inline_domain = owned });
        }
    }

    pub fn addInlineAdblockDomains(self: *HotReloadWatcher, domains: []const []const u8) !void {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.state_lock.lockUncancelable(io);
        defer self.state_lock.unlock(io);
        try self.addInlineAdblockDomainsLocked(domains);
    }

    fn addInlineRoutingRuleLocked(self: *HotReloadWatcher, rule: InlineRule) !void {
        try self.inline_routing_rules.ensureUnusedCapacity(self.allocator, 1);
        try self.routing_order.ensureUnusedCapacity(self.allocator, 1);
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
        self.inline_routing_rules.appendAssumeCapacity(owned_rule);
        self.routing_order.appendAssumeCapacity(.{ .inline_rule = owned_rule });
    }

    pub fn addInlineRoutingRule(self: *HotReloadWatcher, rule: InlineRule) !void {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.state_lock.lockUncancelable(io);
        defer self.state_lock.unlock(io);
        try self.addInlineRoutingRuleLocked(rule);
    }

    pub fn setInlineRoutingRules(self: *HotReloadWatcher, rules: []const InlineRule) !void {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.state_lock.lockUncancelable(io);
        defer self.state_lock.unlock(io);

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
            try self.addInlineRoutingRuleLocked(r);
        }
    }

    pub fn setInlineAdblockDomains(self: *HotReloadWatcher, domains: []const []const u8) !void {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.state_lock.lockUncancelable(io);
        defer self.state_lock.unlock(io);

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

        try self.addInlineAdblockDomainsLocked(domains);
    }

    pub fn setOnReload(self: *HotReloadWatcher, ctx: ?*anyopaque, cb: ?ReloadCallback) void {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.callback_lock.lockUncancelable(io);
        defer self.callback_lock.unlock(io);
        self.on_reload_ctx = ctx;
        self.on_reload_fn = cb;
    }

    fn invokeOnReload(self: *HotReloadWatcher, reloaded_adblock: bool, reloaded_routing: bool) void {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.callback_lock.lockUncancelable(io);
        const cb = self.on_reload_fn;
        const ctx = self.on_reload_ctx;
        self.callback_lock.unlock(io);
        if (cb) |f| {
            f(ctx, reloaded_adblock, reloaded_routing);
        }
    }

    fn drainStopFd(self: *HotReloadWatcher) void {
        if (self.stop_fd < 0) return;
        var stop_val: u64 = 0;
        while (true) {
            const r = os_compat.linux.read(self.stop_fd, std.mem.asBytes(&stop_val), 8);
            const signed_r: isize = @bitCast(r);
            if (signed_r <= 0) {
                if (signed_r < 0 and os_compat.linux.errno(r) == .INTR) continue;
                break;
            }
        }
    }

    pub fn start(self: *HotReloadWatcher) !void {
        if (!enable_hot_reload) return;
        if (self.running.cmpxchgStrong(false, true, .acq_rel, .acquire) != null) return;
        errdefer self.running.store(false, .release);
        self.drainStopFd();
        self.thread = try std.Thread.spawn(.{ .stack_size = 512 * 1024 }, workerLoop, .{self});
    }

    pub fn stop(self: *HotReloadWatcher) void {
        if (!enable_hot_reload) return;
        if (!self.running.swap(false, .acq_rel)) return;

        const val: u64 = 1;
        _ = os_compat.linux.write(self.stop_fd, std.mem.asBytes(&val), 8);

        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        self.drainStopFd();
    }

    pub fn deinit(self: *HotReloadWatcher) void {
        self.stop();

        if (self.inotify_fd >= 0) _ = os_compat.linux.close(self.inotify_fd);
        if (self.stop_fd >= 0) _ = os_compat.linux.close(self.stop_fd);

        for (self.adblock_files.items) |p| {
            self.allocator.free(p);
        }
        self.adblock_files.deinit(self.allocator);

        for (self.routing_files.items) |rf| {
            self.allocator.free(rf.path);
        }
        self.routing_files.deinit(self.allocator);

        for (self.file_watches.items) |w| {
            self.allocator.free(w.path);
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

    fn ensureDirWatch(self: *HotReloadWatcher, dir_path: []const u8) void {
        var existing_dw: ?*WatchedDir = null;
        for (self.dir_watches.items) |*dw| {
            if (std.mem.eql(u8, dw.dir_path, dir_path)) {
                if (dw.dir_wd >= 0) return;
                existing_dw = dw;
                break;
            }
        }
        var dir_z: [STACK_PATH_CAP:0]u8 = undefined;
        if (dir_path.len >= dir_z.len) return;
        @memcpy(dir_z[0..dir_path.len], dir_path);
        dir_z[dir_path.len] = 0;
        const dwd_res = os_compat.linux.inotify_add_watch(self.inotify_fd, &dir_z, DIR_WATCH_MASK);
        const signed_dwd: isize = @bitCast(dwd_res);
        if (signed_dwd >= 0) {
            const new_dwd: i32 = @intCast(signed_dwd);
            if (existing_dw) |dw| {
                dw.dir_wd = new_dwd;
                return;
            }
            const owned_dir = self.allocator.dupe(u8, dir_path) catch {
                if (comptime @hasDecl(os_compat.linux, "inotify_rm_watch")) {
                    _ = os_compat.linux.inotify_rm_watch(self.inotify_fd, new_dwd);
                }
                return;
            };
            self.dir_watches.append(self.allocator, .{
                .dir_path = owned_dir,
                .dir_wd = new_dwd,
            }) catch {
                if (comptime @hasDecl(os_compat.linux, "inotify_rm_watch")) {
                    _ = os_compat.linux.inotify_rm_watch(self.inotify_fd, new_dwd);
                }
                self.allocator.free(owned_dir);
                return;
            };
        }
    }

    fn addWatch(self: *HotReloadWatcher, path: []const u8, kind: WatchKind, tag: Tag) void {
        if (self.inotify_fd < 0) return;
        const split = splitDirAndBase(path);
        const dir_path = split.dir;
        const basename = split.base;

        // Ensure parent directory is watched
        self.ensureDirWatch(dir_path);

        // Skip inotify_add_watch if (path, kind) is already actively watched (file_wd >= 0)
        for (self.file_watches.items) |*w| {
            if (w.kind == kind and std.mem.eql(u8, w.path, path)) {
                if (w.file_wd < 0) {
                    self.readdFileWatch(w);
                }
                return;
            }
        }

        // Add direct file watch if possible
        var path_z: [STACK_PATH_CAP:0]u8 = undefined;
        var file_wd: i32 = -1;
        if (path.len < path_z.len) {
            @memcpy(path_z[0..path.len], path);
            path_z[path.len] = 0;
            const fwd_res = os_compat.linux.inotify_add_watch(self.inotify_fd, &path_z, FILE_WATCH_MASK);
            const signed_fwd: isize = @bitCast(fwd_res);
            if (signed_fwd >= 0) {
                file_wd = @intCast(signed_fwd);
            }
        }

        const owned_path = self.allocator.dupe(u8, path) catch {
            if (file_wd >= 0) {
                if (comptime @hasDecl(os_compat.linux, "inotify_rm_watch")) {
                    _ = os_compat.linux.inotify_rm_watch(self.inotify_fd, file_wd);
                }
            }
            return;
        };
        const owned_base = self.allocator.dupe(u8, basename) catch {
            if (file_wd >= 0) {
                if (comptime @hasDecl(os_compat.linux, "inotify_rm_watch")) {
                    _ = os_compat.linux.inotify_rm_watch(self.inotify_fd, file_wd);
                }
            }
            self.allocator.free(owned_path);
            return;
        };
        const owned_dir_for_file = self.allocator.dupe(u8, dir_path) catch {
            if (file_wd >= 0) {
                if (comptime @hasDecl(os_compat.linux, "inotify_rm_watch")) {
                    _ = os_compat.linux.inotify_rm_watch(self.inotify_fd, file_wd);
                }
            }
            self.allocator.free(owned_base);
            self.allocator.free(owned_path);
            return;
        };
        self.file_watches.append(self.allocator, .{
            .path = owned_path,
            .dir_path = owned_dir_for_file,
            .basename = owned_base,
            .file_wd = file_wd,
            .kind = kind,
            .tag = tag,
        }) catch {
            if (file_wd >= 0) {
                if (comptime @hasDecl(os_compat.linux, "inotify_rm_watch")) {
                    _ = os_compat.linux.inotify_rm_watch(self.inotify_fd, file_wd);
                }
            }
            self.allocator.free(owned_dir_for_file);
            self.allocator.free(owned_base);
            self.allocator.free(owned_path);
            return;
        };
    }

    fn readdFileWatch(self: *HotReloadWatcher, w: *WatchedFile) void {
        const old_wd = w.file_wd;
        w.file_wd = -1;
        if (self.inotify_fd < 0) return;
        var path_z: [STACK_PATH_CAP:0]u8 = undefined;
        if (w.path.len >= path_z.len) {
            if (old_wd >= 0) {
                if (comptime @hasDecl(os_compat.linux, "inotify_rm_watch")) {
                    _ = os_compat.linux.inotify_rm_watch(self.inotify_fd, old_wd);
                }
            }
            return;
        }
        @memcpy(path_z[0..w.path.len], w.path);
        path_z[w.path.len] = 0;

        const fwd_res = os_compat.linux.inotify_add_watch(self.inotify_fd, &path_z, FILE_WATCH_MASK);
        const signed_fwd: isize = @bitCast(fwd_res);
        if (signed_fwd >= 0) {
            const new_wd: i32 = @intCast(signed_fwd);
            if (old_wd >= 0 and new_wd != old_wd) {
                if (comptime @hasDecl(os_compat.linux, "inotify_rm_watch")) {
                    _ = os_compat.linux.inotify_rm_watch(self.inotify_fd, old_wd);
                }
            }
            w.file_wd = new_wd;
        } else if (old_wd >= 0) {
            if (comptime @hasDecl(os_compat.linux, "inotify_rm_watch")) {
                _ = os_compat.linux.inotify_rm_watch(self.inotify_fd, old_wd);
            }
        }
    }

    pub fn isActivelyWatching(self: *HotReloadWatcher, path: []const u8) bool {
        if (!enable_hot_reload or self.inotify_fd < 0) return false;
        const watch_path = watchFilePath(path);
        const io = std.Io.Threaded.global_single_threaded.io();
        self.state_lock.lockUncancelable(io);
        defer self.state_lock.unlock(io);

        for (self.file_watches.items) |*w| {
            if (!std.mem.eql(u8, w.path, watch_path)) continue;
            if (w.file_wd >= 0) return true;
            for (self.dir_watches.items) |*dw| {
                if (dw.dir_wd >= 0 and std.mem.eql(u8, dw.dir_path, w.dir_path)) {
                    return true;
                }
            }
        }
        return false;
    }

    fn safeRemoveDirWatch(self: *HotReloadWatcher, dir_idx: usize) void {
        if (dir_idx >= self.dir_watches.items.len) return;
        const target_dir = self.dir_watches.items[dir_idx].dir_path;
        for (self.file_watches.items) |*w| {
            if (std.mem.eql(u8, w.dir_path, target_dir)) return;
        }
        const dw = self.dir_watches.swapRemove(dir_idx);
        if (dw.dir_wd >= 0 and self.inotify_fd >= 0) {
            if (comptime @hasDecl(os_compat.linux, "inotify_rm_watch")) {
                _ = os_compat.linux.inotify_rm_watch(self.inotify_fd, dw.dir_wd);
            }
        }
        self.allocator.free(dw.dir_path);
    }

    pub fn refreshWatches(self: *HotReloadWatcher) void {
        if (!enable_hot_reload or self.inotify_fd < 0) return;
        const io = std.Io.Threaded.global_single_threaded.io();
        self.state_lock.lockUncancelable(io);
        defer self.state_lock.unlock(io);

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
        var poll_fds = [_]os_compat.linux.pollfd{
            .{ .fd = self.inotify_fd, .events = os_compat.linux.POLL.IN, .revents = 0 },
            .{ .fd = self.stop_fd, .events = os_compat.linux.POLL.IN, .revents = 0 },
        };

        var eff_timeout = timeout_ms;
        if (self.pending_adblock or self.pending_routing) {
            const now_before = nowMillis();
            const deadline_ms = @min(self.pending_last_ms + DEBOUNCE_MS, self.pending_first_ms + MAX_DEBOUNCE_MS);
            const rem_ms = deadline_ms - now_before;
            if (rem_ms <= 0) {
                eff_timeout = 0;
            } else {
                const rem_i32: i32 = @intCast(@min(rem_ms, @as(i64, std.math.maxInt(i32))));
                eff_timeout = if (timeout_ms < 0) rem_i32 else @min(timeout_ms, rem_i32);
            }
        }

        var ev_buf: [4096]u8 align(@alignOf(os_compat.linux.inotify_event)) = undefined;

        const rc = os_compat.linux.poll(&poll_fds, 2, eff_timeout);
        const signed_rc: isize = @bitCast(rc);
        if (signed_rc < 0) {
            if (os_compat.linux.errno(rc) == .INTR) return false;
            return true;
        }
        if (signed_rc > 0) {
            const err_mask = os_compat.linux.POLL.NVAL | os_compat.linux.POLL.ERR;
            if (poll_fds[1].revents & os_compat.linux.POLL.IN != 0) {
                var stop_val: u64 = 0;
                while (true) {
                    const r = os_compat.linux.read(self.stop_fd, std.mem.asBytes(&stop_val), 8);
                    const signed_r: isize = @bitCast(r);
                    if (signed_r <= 0) {
                        if (signed_r < 0 and os_compat.linux.errno(r) == .INTR) continue;
                        break;
                    }
                }
                return true;
            }
            if (((poll_fds[1].revents & err_mask) != 0 and (poll_fds[1].revents & os_compat.linux.POLL.IN) == 0) or
                ((poll_fds[0].revents & err_mask) != 0 and (poll_fds[0].revents & os_compat.linux.POLL.IN) == 0))
            {
                return true;
            }

            if (poll_fds[0].revents & os_compat.linux.POLL.IN != 0) {
                var reload_adblock = false;
                var reload_routing = false;

                const io = std.Io.Threaded.global_single_threaded.io();
                while (true) {
                    const n = os_compat.linux.read(self.inotify_fd, &ev_buf, ev_buf.len);
                    const signed_n: isize = @bitCast(n);
                    if (signed_n < 0) {
                        if (os_compat.linux.errno(n) == .INTR) continue;
                        break;
                    }
                    if (signed_n == 0) break;

                    var offset: usize = 0;
                    const total_bytes: usize = @intCast(signed_n);

                    self.state_lock.lockUncancelable(io);
                    defer self.state_lock.unlock(io);

                    while (offset + @sizeOf(os_compat.linux.inotify_event) <= total_bytes) {
                        const ev: *const os_compat.linux.inotify_event = @ptrCast(@alignCast(&ev_buf[offset]));
                        const name_start = offset + @sizeOf(os_compat.linux.inotify_event);
                        if (ev.len > total_bytes - name_start) break;
                        offset = name_start + @as(usize, ev.len);

                        if ((ev.mask & os_compat.linux.IN.Q_OVERFLOW) != 0 or ev.wd < 0) {
                            reload_adblock = true;
                            reload_routing = true;
                            for (self.file_watches.items) |*w| {
                                self.readdFileWatch(w);
                            }
                            continue;
                        }

                        // 1. Check parent directory events
                        var is_dir_event = false;
                        for (self.dir_watches.items) |*dw| {
                            if (dw.dir_wd == ev.wd) {
                                is_dir_event = true;
                                if ((ev.mask & os_compat.linux.IN.IGNORED) != 0) {
                                    dw.dir_wd = -1;
                                }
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
                                    if ((ev.mask & (os_compat.linux.IN.DELETE_SELF | os_compat.linux.IN.MOVE_SELF | os_compat.linux.IN.IGNORED)) != 0 or
                                        ((ev.mask & os_compat.linux.IN.CLOSE_WRITE) != 0 and w.file_wd < 0))
                                    {
                                        self.readdFileWatch(w);
                                    }
                                }
                            }
                        }
                    }
                }

                if (reload_adblock or reload_routing) {
                    const now_ev = nowMillis();
                    if (!self.pending_adblock and !self.pending_routing) {
                        self.pending_first_ms = now_ev;
                    }
                    self.pending_last_ms = now_ev;
                    if (reload_adblock) self.pending_adblock = true;
                    if (reload_routing) self.pending_routing = true;
                }
            }
        }

        if (self.pending_adblock or self.pending_routing) {
            const now_after = nowMillis();
            if ((now_after - self.pending_last_ms >= DEBOUNCE_MS) or
                (now_after - self.pending_first_ms >= MAX_DEBOUNCE_MS))
            {
                const do_adblock = self.pending_adblock;
                const do_routing = self.pending_routing;
                self.pending_adblock = false;
                self.pending_routing = false;

                var did_adblock = false;
                var did_routing = false;
                if (do_adblock) {
                    if (self.reloadAdblockInner()) {
                        did_adblock = true;
                    } else |err| {
                        std.log.err("DNL Adblock hot-reload failed: {any}", .{err});
                    }
                }
                if (do_routing) {
                    if (self.reloadRoutingInner()) {
                        did_routing = true;
                    } else |err| {
                        std.log.err("DNL Routing hot-reload failed: {any}", .{err});
                    }
                }

                self.refreshWatches();
                if (did_adblock or did_routing) {
                    self.invokeOnReload(did_adblock, did_routing);
                }
            }
        }

        return false;
    }

    fn hasUnwatched(self: *HotReloadWatcher) bool {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.state_lock.lockUncancelable(io);
        defer self.state_lock.unlock(io);

        for (self.file_watches.items) |w| {
            if (w.file_wd < 0) return true;
        }
        for (self.dir_watches.items) |dw| {
            if (dw.dir_wd < 0) return true;
        }
        for (self.adblock_files.items) |p| {
            if (isVirtualRuleSpec(p)) continue;
            const wp = watchFilePath(p);
            var found = false;
            for (self.file_watches.items) |w| {
                if (w.kind == .adblock and std.mem.eql(u8, w.path, wp)) {
                    found = true;
                    break;
                }
            }
            if (!found) return true;
        }
        for (self.routing_files.items) |rf| {
            if (isVirtualRuleSpec(rf.path)) continue;
            const wp = watchFilePath(rf.path);
            var found = false;
            for (self.file_watches.items) |w| {
                if (w.kind == .routing and std.mem.eql(u8, w.path, wp)) {
                    found = true;
                    break;
                }
            }
            if (!found) return true;
        }
        return false;
    }

    fn workerLoop(self: *HotReloadWatcher) void {
        var last_rewatch_ms = nowMillis();
        while (self.running.load(.acquire)) {
            const need_rewatch = self.hasUnwatched();
            const now_before = nowMillis();
            const wait_ms: i32 = if (!need_rewatch)
                -1
            else blk: {
                const elapsed = now_before - last_rewatch_ms;
                break :blk if (elapsed >= REWATCH_INTERVAL_MS)
                    0
                else
                    @intCast(@min(REWATCH_INTERVAL_MS - elapsed, @as(i64, std.math.maxInt(i32))));
            };

            const should_stop = self.pollAndReload(wait_ms) catch false;
            if (should_stop) break;

            if (need_rewatch) {
                const now_ms = nowMillis();
                if (now_ms - last_rewatch_ms >= REWATCH_INTERVAL_MS) {
                    last_rewatch_ms = now_ms;
                    self.refreshWatches();
                }
            } else {
                last_rewatch_ms = nowMillis();
            }
        }
    }

    fn reloadAdblockInner(self: *HotReloadWatcher) !void {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.reload_lock.lockUncancelable(io);
        defer self.reload_lock.unlock(io);

        self.engine.lock.lockShared();
        const store_patterns = self.engine.hasLogger() or self.engine.adblock.store_patterns;
        const adblock_seed = self.engine.adblock.hash_seed;
        self.engine.lock.unlockShared();

        var new_adblock = try DnlMatcher.initWithSeed(self.allocator, adblock_seed);
        errdefer new_adblock.deinit();
        new_adblock.setStorePatterns(store_patterns);

        var snap_arena = std.heap.ArenaAllocator.init(self.allocator);
        defer snap_arena.deinit();
        const snap_alloc = snap_arena.allocator();

        var adblock_snap: []AdblockSource = &.{};
        {
            self.state_lock.lockUncancelable(io);
            defer self.state_lock.unlock(io);

            adblock_snap = try snap_alloc.alloc(AdblockSource, self.adblock_order.items.len);
            for (self.adblock_order.items, 0..) |src, i| {
                adblock_snap[i] = switch (src) {
                    .file => |p| .{ .file = try snap_alloc.dupe(u8, p) },
                    .inline_domain => |d| .{ .inline_domain = try snap_alloc.dupe(u8, d) },
                };
            }
        }

        for (adblock_snap) |src| {
            switch (src) {
                .file => |p| try self.engine.loadFileIntoMatcher(&new_adblock, p, Tag.Adblock, true),
                .inline_domain => |d| try self.engine.parseContent(&new_adblock, d, Tag.Adblock, false, true),
            }
        }
        new_adblock.compact();

        self.engine.lock.lock();
        var old_adblock = self.engine.adblock;
        self.engine.adblock = new_adblock;
        self.engine.lock.unlock();

        old_adblock.deinit();
    }

    pub fn reloadAdblock(self: *HotReloadWatcher) !void {
        try self.reloadAdblockInner();
        self.invokeOnReload(true, false);
    }

    fn reloadRoutingInner(self: *HotReloadWatcher) !void {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.reload_lock.lockUncancelable(io);
        defer self.reload_lock.unlock(io);

        self.engine.lock.lockShared();
        const store_patterns = self.engine.hasLogger() or self.engine.routing.store_patterns;
        const routing_seed = self.engine.routing.hash_seed;
        self.engine.lock.unlockShared();

        var new_routing = try DnlMatcher.initWithSeed(self.allocator, routing_seed);
        errdefer new_routing.deinit();
        new_routing.setStorePatterns(store_patterns);

        var snap_arena = std.heap.ArenaAllocator.init(self.allocator);
        defer snap_arena.deinit();
        const snap_alloc = snap_arena.allocator();

        var routing_snap: []RoutingSource = &.{};
        {
            self.state_lock.lockUncancelable(io);
            defer self.state_lock.unlock(io);

            routing_snap = try snap_alloc.alloc(RoutingSource, self.routing_order.items.len);
            for (self.routing_order.items, 0..) |src, i| {
                routing_snap[i] = switch (src) {
                    .file => |rf| .{ .file = .{
                        .path = try snap_alloc.dupe(u8, rf.path),
                        .tag = rf.tag,
                    } },
                    .inline_rule => |rule| blk: {
                        const domains_copy = try snap_alloc.alloc([]const u8, rule.domains.len);
                        for (rule.domains, 0..) |d, j| {
                            domains_copy[j] = try snap_alloc.dupe(u8, d);
                        }
                        break :blk .{ .inline_rule = .{
                            .domains = domains_copy,
                            .tag = rule.tag,
                        } };
                    },
                };
            }
        }

        for (routing_snap) |src| {
            switch (src) {
                .file => |rf| try self.engine.loadFileIntoMatcher(&new_routing, rf.path, rf.tag, false),
                .inline_rule => |rule| {
                    for (rule.domains) |d| {
                        try self.engine.parseContent(&new_routing, d, rule.tag, false, false);
                    }
                },
            }
        }
        new_routing.compact();

        self.engine.lock.lock();
        var old_routing = self.engine.routing;
        self.engine.routing = new_routing;
        self.engine.lock.unlock();

        old_routing.deinit();
    }

    pub fn reloadRouting(self: *HotReloadWatcher) !void {
        try self.reloadRoutingInner();
        self.invokeOnReload(false, true);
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
    errdefer watcher.deinit();
    try watcher.start();
    return watcher;
}

test "hot reload watcher detects file modification and updates rule engine" {
    if (!enable_hot_reload or !os_compat.is_linux) return;
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    var path_buf: [256]u8 = undefined;
    const path_z = os_compat.testTempPath(&path_buf, "test_hotreload_rule.txt");
    const tmp_path: []const u8 = path_z;
    defer _ = os_compat.linux.unlink(path_z.ptr);

    // Write initial rule: "baidu.com @direct\n"
    {
        const fd_res = os_compat.linux.open(path_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
        const fd: i32 = @intCast(fd_res);
        try std.testing.expect(fd >= 0);
        _ = os_compat.linux.write(fd, "baidu.com @direct\n", 18);
        _ = os_compat.linux.close(fd);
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
        const fd_res = os_compat.linux.open(path_z.ptr, .{ .ACCMODE = .WRONLY, .TRUNC = true }, 0);
        const fd: i32 = @intCast(fd_res);
        try std.testing.expect(fd >= 0);
        _ = os_compat.linux.write(fd, "baidu.com @proxy\n", 17);
        _ = os_compat.linux.close(fd);
    }

    // Wait briefly for inotify background thread to detect change and reload
    var attempts: usize = 0;
    while (attempts < 50) : (attempts += 1) {
        if (engine.getTag("baidu.com", Tag.Direct).eql(Tag.Proxy)) {
            break;
        }
        var req = os_compat.linux.timespec{ .sec = 0, .nsec = 20_000_000 };
        var rem: os_compat.linux.timespec = undefined;
        _ = os_compat.linux.nanosleep(&req, &rem);
    }

    try std.testing.expect(engine.getTag("baidu.com", Tag.Direct).eql(Tag.Proxy));
}

test "hot reload watcher detects atomic file rename" {
    if (!enable_hot_reload or !os_compat.is_linux) return;
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    var target_buf: [256]u8 = undefined;
    var tmp_buf: [256]u8 = undefined;
    const target_z = os_compat.testTempPath(&target_buf, "test_hotreload_atomic_target.txt");
    const target_path: []const u8 = target_z;
    const tmp_z = os_compat.testTempPath(&tmp_buf, "test_hotreload_atomic_tmp.txt");
    defer {
        _ = os_compat.linux.unlink(target_z.ptr);
        _ = os_compat.linux.unlink(tmp_z.ptr);
    }

    // Write initial rule to target: "baidu.com @direct\n"
    {
        const fd_res = os_compat.linux.open(target_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
        const fd: i32 = @intCast(fd_res);
        try std.testing.expect(fd >= 0);
        _ = os_compat.linux.write(fd, "baidu.com @direct\n", 18);
        _ = os_compat.linux.close(fd);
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
        const fd_res = os_compat.linux.open(tmp_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
        const fd: i32 = @intCast(fd_res);
        try std.testing.expect(fd >= 0);
        _ = os_compat.linux.write(fd, "baidu.com @proxy\n", 17);
        _ = os_compat.linux.close(fd);
    }

    // Atomically rename tmp to target
    const rc = os_compat.linux.rename(tmp_z.ptr, target_z.ptr);
    try std.testing.expect(rc == 0);

    // Wait briefly for inotify background thread to detect atomic rename and reload
    var attempts: usize = 0;
    while (attempts < 50) : (attempts += 1) {
        if (engine.getTag("baidu.com", Tag.Direct).eql(Tag.Proxy)) {
            break;
        }
        var req = os_compat.linux.timespec{ .sec = 0, .nsec = 20_000_000 };
        var rem: os_compat.linux.timespec = undefined;
        _ = os_compat.linux.nanosleep(&req, &rem);
    }

    try std.testing.expect(engine.getTag("baidu.com", Tag.Direct).eql(Tag.Proxy));
}

test "hot reload watcher retains inline rules across reload" {
    if (!enable_hot_reload) return;
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    var path_buf: [256]u8 = undefined;
    const path_z = os_compat.testTempPath(&path_buf, "test_hotreload_inline.txt");
    const tmp_path: []const u8 = path_z;
    defer _ = os_compat.linux.unlink(path_z.ptr);

    {
        const fd_res = os_compat.linux.open(path_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
        const fd: i32 = @intCast(fd_res);
        try std.testing.expect(fd >= 0);
        _ = os_compat.linux.write(fd, "file-domain.com @direct\n", 24);
        _ = os_compat.linux.close(fd);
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

    var late_buf: [256]u8 = undefined;
    const late_z = os_compat.testTempPath(&late_buf, "test_hotreload_late.txt");
    const late_file: []const u8 = late_z;
    _ = os_compat.linux.unlink(late_z.ptr);
    defer _ = os_compat.linux.unlink(late_z.ptr);

    // "late.example\nshared.example\n"
    {
        const fd_res = os_compat.linux.open(late_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
        const fd: i32 = @intCast(fd_res);
        try std.testing.expect(fd >= 0);
        _ = os_compat.linux.write(fd, "late.example\nshared.example\n", 28);
        _ = os_compat.linux.close(fd);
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

test "hot reload watcher debounces rapid writes, preserves file_wd in refreshWatches, and fires on_reload" {
    if (!enable_hot_reload or !os_compat.is_linux) return;
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    var path_buf: [256]u8 = undefined;
    const path_z = os_compat.testTempPath(&path_buf, "test_hotreload_debounce.txt");
    const tmp_path: []const u8 = path_z;
    defer _ = os_compat.linux.unlink(path_z.ptr);

    {
        const fd_res = os_compat.linux.open(path_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
        const fd: i32 = @intCast(fd_res);
        try std.testing.expect(fd >= 0);
        _ = os_compat.linux.write(fd, "first.com @direct\n", 18);
        _ = os_compat.linux.close(fd);
    }

    const State = struct {
        count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        saw_routing: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        fn onReload(ctx: ?*anyopaque, _: bool, routing: bool) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            if (routing) s.saw_routing.store(true, .release);
            _ = s.count.fetchAdd(1, .acq_rel);
        }
    };
    var cb_state: State = .{};

    const routing_files = [_]RoutingRuleFile{
        .{ .path = tmp_path, .tag = Tag.Direct },
    };
    var watcher = try HotReloadWatcher.init(allocator, &engine, &.{}, &routing_files);
    defer watcher.deinit();

    const initial_wd = watcher.file_watches.items[0].file_wd;
    try std.testing.expect(initial_wd >= 0);
    watcher.refreshWatches();
    try std.testing.expectEqual(initial_wd, watcher.file_watches.items[0].file_wd);

    watcher.setOnReload(&cb_state, State.onReload);
    try watcher.start();

    // Perform 3 rapid writes in < 10ms; debounce should coalesce them into 1 reload callback.
    for ([_][]const u8{
        "second.com @proxy\n",
        "third.com @proxy\n",
        "debounced.com @proxy\n",
    }) |content| {
        const fd_res = os_compat.linux.open(path_z.ptr, .{ .ACCMODE = .WRONLY, .TRUNC = true }, 0);
        const fd: i32 = @intCast(fd_res);
        try std.testing.expect(fd >= 0);
        _ = os_compat.linux.write(fd, content.ptr, content.len);
        _ = os_compat.linux.close(fd);
    }

    var attempts: usize = 0;
    while (attempts < 60) : (attempts += 1) {
        if (cb_state.count.load(.acquire) >= 1 and engine.getTag("debounced.com", Tag.Direct).eql(Tag.Proxy)) {
            break;
        }
        var req = os_compat.linux.timespec{ .sec = 0, .nsec = 20_000_000 };
        var rem: os_compat.linux.timespec = undefined;
        _ = os_compat.linux.nanosleep(&req, &rem);
    }

    try std.testing.expect(cb_state.saw_routing.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), cb_state.count.load(.acquire));
    try std.testing.expect(engine.getTag("debounced.com", Tag.Direct).eql(Tag.Proxy));
}

test "hot_reload owns WatchedFile.path and hasUnwatched tracks missing vs active files" {
    if (!enable_hot_reload) return;
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    var active_buf: [256]u8 = undefined;
    var missing_buf: [256]u8 = undefined;
    const active_z = os_compat.testTempPath(&active_buf, "test_hotreload_owned_active.txt");
    const active_path: []const u8 = active_z;
    const missing_z = os_compat.testTempPath(&missing_buf, "test_hotreload_owned_missing.txt");
    const missing_path: []const u8 = missing_z;
    defer {
        _ = os_compat.linux.unlink(active_z.ptr);
        _ = os_compat.linux.unlink(missing_z.ptr);
    }

    {
        const fd: i32 = @intCast(os_compat.linux.open(active_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644));
        try std.testing.expect(fd >= 0);
        _ = os_compat.linux.close(fd);
    }

    const r1 = [_]RoutingRuleFile{.{ .path = active_path, .tag = Tag.Direct }};
    var watcher = try HotReloadWatcher.init(allocator, &engine, &.{}, &r1);
    defer watcher.deinit();

    // All active files watched -> no 10s rewatch timer needed
    try std.testing.expect(!watcher.hasUnwatched());

    // Dynamically add missing file using heap string freed after registration
    const dyn_path = try allocator.dupe(u8, missing_path);
    try watcher.addRoutingFile(dyn_path, Tag.Proxy);
    allocator.free(dyn_path);

    // Missing file has file_wd == -1 -> hasUnwatched() triggers rewatch timer
    try std.testing.expect(watcher.hasUnwatched());

    // Create missing file and refresh watches -> now all watches active again
    {
        const fd: i32 = @intCast(os_compat.linux.open(missing_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644));
        try std.testing.expect(fd >= 0);
        _ = os_compat.linux.close(fd);
    }
    watcher.refreshWatches();
    try std.testing.expect(!watcher.hasUnwatched());
}
