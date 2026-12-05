const std = @import("std");
const builtin = @import("builtin");
const os_compat = @import("../os_compat.zig");
const tag_mod = @import("../tag.zig");
pub const Tag = tag_mod.Tag;
pub const matcher_mod = @import("matcher.zig");
pub const DnlMatcher = matcher_mod.DnlMatcher;
pub const MatchResult = matcher_mod.MatchResult;

const build_info = @import("build_info");

pub const enable_yaml: bool = build_info.enable_yaml;
pub const enable_file_log: bool = build_info.enable_file_log;
const STACK_PATH_CAP: usize = @min(std.fs.max_path_bytes, 4096);

pub const RwLock = struct {
    inner: std.Io.RwLock = .init,

    pub fn lockShared(self: *RwLock) void {
        self.inner.lockSharedUncancelable(std.Io.Threaded.global_single_threaded.io());
    }

    pub fn unlockShared(self: *RwLock) void {
        self.inner.unlockShared(std.Io.Threaded.global_single_threaded.io());
    }

    pub fn lock(self: *RwLock) void {
        self.inner.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
    }

    pub fn unlock(self: *RwLock) void {
        self.inner.unlock(std.Io.Threaded.global_single_threaded.io());
    }
};

fn fdFileSizeNonDestructive(fd: i32) u64 {
    if (fd < 0) return 0;
    if (comptime builtin.os.tag == .linux) {
        var stx: os_compat.linux.Statx = undefined;
        const rc = os_compat.linux.statx(fd, "", os_compat.linux.AT.EMPTY_PATH, .{ .SIZE = true }, &stx);
        if (os_compat.linux.errno(rc) == .SUCCESS) {
            return stx.size;
        }
    }
    if (comptime builtin.os.tag == .linux and @sizeOf(usize) == 4) {
        var end_off: os_compat.linux.off_t = 0;
        const rc = os_compat.linux.llseek(fd, 0, &end_off, 2); // SEEK_END
        var zero_off: os_compat.linux.off_t = 0;
        _ = os_compat.linux.llseek(fd, 0, &zero_off, 0); // rewind SEEK_SET
        if (rc == 0 and end_off > 0) return @intCast(end_off);
        return 0;
    }
    const end_rc = os_compat.linux.lseek(fd, 0, 2); // SEEK_END
    const end_signed: isize = @bitCast(end_rc);
    _ = os_compat.linux.lseek(fd, 0, 0); // rewind SEEK_SET
    if (end_signed > 0) return @intCast(end_signed);
    return 0;
}

const StubMatchLogger = struct {
    pub fn init(_: std.mem.Allocator, _: []const u8) !*StubMatchLogger {
        return error.FileLogDisabled;
    }
    pub fn flush(_: *StubMatchLogger) void {}
    pub fn stop(_: *StubMatchLogger) void {}
    pub fn deinit(_: *StubMatchLogger) void {}
    pub fn reopen(_: *StubMatchLogger) !void {
        return error.FileLogDisabled;
    }
    pub fn checkAndRotate(_: *StubMatchLogger, _: u64, _: bool, _: usize) void {}
    pub fn log(_: *StubMatchLogger, _: []const u8, _: Tag, _: []const u8) void {}
};

pub const MatchLogger = if (enable_file_log) RealMatchLogger else StubMatchLogger;

const RealMatchLogger = struct {
    const RING_CAP: usize = 128 * 1024;

    path: []const u8,
    fd: std.atomic.Value(i32) = std.atomic.Value(i32).init(-1),
    file_lock: RwLock = .{},
    queue_lock: RwLock = .{},
    buf: []u8,
    head: usize = 0,
    len: usize = 0,
    wake_fd: i32 = -1,
    stop_fd: i32 = -1,
    thread: ?std.Thread = null,
    running: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator, path: []const u8) !*RealMatchLogger {
        const owned_path = try allocator.dupe(u8, path);
        errdefer allocator.free(owned_path);

        const buf = try allocator.alloc(u8, RING_CAP);
        errdefer allocator.free(buf);

        const wfd_res = os_compat.linux.eventfd(0, os_compat.linux.EFD.CLOEXEC | os_compat.linux.EFD.NONBLOCK);
        const signed_wfd: isize = @bitCast(wfd_res);
        if (signed_wfd < 0) return error.EventfdInitFailed;
        const wake_fd: i32 = @intCast(signed_wfd);
        errdefer _ = os_compat.linux.close(wake_fd);

        const sfd_res = os_compat.linux.eventfd(0, os_compat.linux.EFD.CLOEXEC | os_compat.linux.EFD.NONBLOCK);
        const signed_sfd: isize = @bitCast(sfd_res);
        if (signed_sfd < 0) return error.EventfdInitFailed;
        const stop_fd: i32 = @intCast(signed_sfd);
        errdefer _ = os_compat.linux.close(stop_fd);

        const self = try allocator.create(RealMatchLogger);
        errdefer allocator.destroy(self);
        self.* = .{
            .path = owned_path,
            .fd = std.atomic.Value(i32).init(-1),
            .file_lock = .{},
            .queue_lock = .{},
            .buf = buf,
            .head = 0,
            .len = 0,
            .wake_fd = wake_fd,
            .stop_fd = stop_fd,
            .thread = null,
            .running = std.atomic.Value(bool).init(false),
            .allocator = allocator,
        };

        try self.openFile();
        errdefer self.closeFile();

        self.running.store(true, .release);
        self.thread = try std.Thread.spawn(.{ .stack_size = 512 * 1024 }, workerLoop, .{self});

        return self;
    }

    fn workerLoop(self: *RealMatchLogger) void {
        var poll_fds = [_]os_compat.linux.pollfd{
            .{ .fd = self.wake_fd, .events = os_compat.linux.POLL.IN, .revents = 0 },
            .{ .fd = self.stop_fd, .events = os_compat.linux.POLL.IN, .revents = 0 },
        };

        while (self.running.load(.acquire)) {
            poll_fds[0].revents = 0;
            poll_fds[1].revents = 0;

            const rc = os_compat.linux.poll(&poll_fds, 2, -1);
            const signed_rc: isize = @bitCast(rc);
            if (signed_rc < 0) {
                if (os_compat.linux.errno(rc) == .INTR) {
                    self.queue_lock.lock();
                    const has_pending = self.len > 0;
                    self.queue_lock.unlock();
                    if (has_pending) {
                        self.flushPending();
                    }
                    continue;
                }
                break;
            }
            if (signed_rc == 0) {
                self.queue_lock.lock();
                const has_pending = self.len > 0;
                self.queue_lock.unlock();
                if (has_pending) {
                    self.flushPending();
                }
                continue;
            }

            const err_mask = os_compat.linux.POLL.NVAL | os_compat.linux.POLL.ERR;
            if ((poll_fds[1].revents & os_compat.linux.POLL.IN != 0) or
                ((poll_fds[1].revents & err_mask != 0) and (poll_fds[1].revents & os_compat.linux.POLL.IN == 0)) or
                ((poll_fds[0].revents & err_mask != 0) and (poll_fds[0].revents & os_compat.linux.POLL.IN == 0)))
            {
                break;
            }

            if (poll_fds[0].revents & os_compat.linux.POLL.IN != 0) {
                var val: u64 = 0;
                while (true) {
                    const r = os_compat.linux.read(self.wake_fd, std.mem.asBytes(&val), 8);
                    const signed_r: isize = @bitCast(r);
                    if (signed_r <= 0) {
                        if (signed_r < 0 and os_compat.linux.errno(r) == .INTR) continue;
                        break;
                    }
                }
            }

            self.flushPending();
        }
    }

    fn writeAll(fd: i32, data: []const u8) void {
        var written: usize = 0;
        while (written < data.len) {
            const rc = os_compat.linux.write(fd, data[written..].ptr, data.len - written);
            const signed: isize = @bitCast(rc);
            if (signed < 0) {
                if (os_compat.linux.errno(rc) == .INTR) continue;
                break;
            }
            if (signed == 0) break;
            written += @intCast(signed);
        }
    }

    fn drainPendingLocked(self: *RealMatchLogger) void {
        var local_buf: [16 * 1024]u8 = undefined;
        while (true) {
            var chunk_len: usize = 0;
            {
                self.queue_lock.lock();
                defer self.queue_lock.unlock();

                if (self.len == 0) break;
                chunk_len = @min(self.len, local_buf.len);
                const first = @min(chunk_len, RING_CAP - self.head);
                @memcpy(local_buf[0..first], self.buf[self.head .. self.head + first]);
                if (first < chunk_len) {
                    @memcpy(local_buf[first..chunk_len], self.buf[0 .. chunk_len - first]);
                }
                self.head = (self.head + chunk_len) % RING_CAP;
                self.len -= chunk_len;
                if (self.len == 0) self.head = 0;
            }

            const fd = self.fd.load(.acquire);
            if (fd >= 0) {
                writeAll(fd, local_buf[0..chunk_len]);
            }
        }
    }

    fn flushPending(self: *RealMatchLogger) void {
        self.file_lock.lock();
        defer self.file_lock.unlock();
        self.drainPendingLocked();
    }

    pub fn flush(self: *RealMatchLogger) void {
        self.flushPending();
    }

    pub fn stop(self: *RealMatchLogger) void {
        if (!self.running.swap(false, .acq_rel)) return;
        if (self.stop_fd >= 0) {
            const val: u64 = 1;
            _ = os_compat.linux.write(self.stop_fd, std.mem.asBytes(&val), 8);
        }
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
    }

    pub fn deinit(self: *RealMatchLogger) void {
        self.stop();
        self.flushPending();
        self.closeFile();
        if (self.wake_fd >= 0) _ = os_compat.linux.close(self.wake_fd);
        if (self.stop_fd >= 0) _ = os_compat.linux.close(self.stop_fd);
        self.allocator.free(self.buf);
        self.allocator.free(self.path);
        self.allocator.destroy(self);
    }

    fn openFile(self: *RealMatchLogger) !void {
        var path_z: [STACK_PATH_CAP:0]u8 = undefined;
        if (self.path.len >= path_z.len) return error.NameTooLong;
        @memcpy(path_z[0..self.path.len], self.path);
        path_z[self.path.len] = 0;

        const res = os_compat.linux.open(&path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true, .CLOEXEC = true }, 0o644);
        const signed_res: isize = @bitCast(res);
        if (signed_res < 0) return error.OpenFileFailed;
        const fd: i32 = @intCast(signed_res);

        self.fd.store(fd, .release);
    }

    fn closeFile(self: *RealMatchLogger) void {
        const fd = self.fd.swap(-1, .acq_rel);
        if (fd >= 0) {
            _ = os_compat.linux.close(fd);
        }
    }

    pub fn reopen(self: *RealMatchLogger) !void {
        self.file_lock.lock();
        defer self.file_lock.unlock();

        // Drain pending entries to the old file before rotating
        self.drainPendingLocked();

        var path_z: [STACK_PATH_CAP:0]u8 = undefined;
        if (self.path.len >= path_z.len) return error.NameTooLong;
        @memcpy(path_z[0..self.path.len], self.path);
        path_z[self.path.len] = 0;

        const res = os_compat.linux.open(&path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true, .CLOEXEC = true }, 0o644);
        const signed_res: isize = @bitCast(res);
        if (signed_res < 0) return error.OpenFileFailed;
        const new_fd: i32 = @intCast(signed_res);

        const old_fd = self.fd.swap(new_fd, .acq_rel);
        if (old_fd >= 0) {
            _ = os_compat.linux.close(old_fd);
        }
    }

    fn fdSizeBytes(fd: i32) u64 {
        if (fd < 0) return 0;
        if (comptime builtin.os.tag == .linux and @sizeOf(usize) == 4) {
            var new_off: os_compat.linux.off_t = 0;
            const rc = os_compat.linux.llseek(fd, 0, &new_off, 2); // SEEK_END = 2
            if (rc == 0 and new_off > 0) return @intCast(new_off);
            return 0;
        }
        const rc = os_compat.linux.lseek(fd, 0, 2); // SEEK_END = 2
        const signed: isize = @bitCast(rc);
        if (signed > 0) return @intCast(signed);
        return 0;
    }

    /// Check whether log rotation is due (by size or time) and rotate up to `max_files` backups.
    /// Closes the active fd before renaming so Windows file locks never fail rotation.
    pub fn checkAndRotate(self: *RealMatchLogger, max_size: u64, period_due: bool, max_files: usize) void {
        self.file_lock.lock();
        defer self.file_lock.unlock();

        self.drainPendingLocked();

        const fd = self.fd.load(.acquire);
        const size_due = (max_size > 0 and fd >= 0 and fdSizeBytes(fd) >= max_size);
        if (!period_due and !size_due) return;

        // Keep active file intact when backups are disabled (max_files <= 1).
        if (max_files <= 1) return;

        self.closeFile();

        var old_buf: [STACK_PATH_CAP:0]u8 = undefined;
        var new_buf: [STACK_PATH_CAP:0]u8 = undefined;
        var k: usize = max_files - 1;
        while (k >= 2) : (k -= 1) {
            const old_s = std.fmt.bufPrint(old_buf[0..STACK_PATH_CAP], "{s}.{d}", .{ self.path, k - 1 }) catch continue;
            old_buf[old_s.len] = 0;
            const new_s = std.fmt.bufPrint(new_buf[0..STACK_PATH_CAP], "{s}.{d}", .{ self.path, k }) catch continue;
            new_buf[new_s.len] = 0;
            _ = os_compat.linux.rename(@ptrCast(old_buf[0..old_s.len :0]), @ptrCast(new_buf[0..new_s.len :0]));
        }

        if (self.path.len < STACK_PATH_CAP) {
            @memcpy(old_buf[0..self.path.len], self.path);
            old_buf[self.path.len] = 0;
            if (std.fmt.bufPrint(new_buf[0..STACK_PATH_CAP], "{s}.1", .{self.path})) |dst_s| {
                new_buf[dst_s.len] = 0;
                _ = os_compat.linux.rename(@ptrCast(old_buf[0..self.path.len :0]), @ptrCast(new_buf[0..dst_s.len :0]));
            } else |_| {}
        }

        self.openFile() catch {};
    }

    fn writeSliceToRingLocked(self: *RealMatchLogger, data: []const u8) void {
        const tail = (self.head + self.len) % RING_CAP;
        const first = @min(data.len, RING_CAP - tail);
        @memcpy(self.buf[tail .. tail + first], data[0..first]);
        if (first < data.len) {
            @memcpy(self.buf[0 .. data.len - first], data[first..]);
        }
        self.len += data.len;
    }

    fn writeSanitizedSliceToRingLocked(self: *RealMatchLogger, data: []const u8, strip_commas: bool) void {
        var i: usize = 0;
        while (i < data.len) : (i += 1) {
            const c = data[i];
            const clean: u8 = if (c < 0x20 or c == 0x7F or c == '"' or c == '\r' or c == '\n' or (strip_commas and c == ',')) '_' else c;
            const tail = (self.head + self.len) % RING_CAP;
            self.buf[tail] = clean;
            self.len += 1;
        }
    }

    pub fn log(self: *RealMatchLogger, domain: []const u8, tag: Tag, rule: []const u8) void {
        const tag_name = tag.name();
        const total_len = domain.len + 1 + tag_name.len + 1 + rule.len + 1;
        if (total_len > RING_CAP) return;

        var should_wake = false;
        self.queue_lock.lock();
        if (RING_CAP - self.len >= total_len) {
            should_wake = (self.len == 0);
            self.writeSanitizedSliceToRingLocked(domain, true);
            self.writeSliceToRingLocked(",");
            self.writeSliceToRingLocked(tag_name);
            self.writeSliceToRingLocked(",");
            self.writeSanitizedSliceToRingLocked(rule, false);
            self.writeSliceToRingLocked("\n");
        }
        self.queue_lock.unlock();

        if (should_wake and self.wake_fd >= 0) {
            const val: u64 = 1;
            _ = os_compat.linux.write(self.wake_fd, std.mem.asBytes(&val), 8);
        }
    }
};

pub const RuleEngine = struct {
    allocator: std.mem.Allocator,
    lock: RwLock = .{},
    stdin_lock: RwLock = .{},
    cached_stdin: ?[]u8 = null,
    adblock: DnlMatcher,
    routing: DnlMatcher,
    logger: if (enable_file_log) ?*MatchLogger else void = if (enable_file_log) null else {},

    pub fn init(allocator: std.mem.Allocator) !RuleEngine {
        var adblock = try DnlMatcher.init(allocator);
        errdefer adblock.deinit();
        const routing = try DnlMatcher.initWithSeed(allocator, adblock.hash_seed);
        return .{
            .allocator = allocator,
            .adblock = adblock,
            .routing = routing,
            .logger = if (enable_file_log) null else {},
        };
    }

    pub fn resolveNormalized(self: *const RuleEngine, norm: []const u8, default_tag: Tag) struct { is_adblock: bool, tag: Tag, rule: ?[]const u8 } {
        var non_const = @constCast(self);
        non_const.lock.lockShared();
        defer non_const.lock.unlockShared();

        if (self.adblock.count() > 0) {
            if (self.adblock.matchNormalized(norm)) |res| {
                if (res.tag.eql(Tag.Adblock)) {
                    if (comptime enable_file_log) {
                        if (self.logger) |lg| {
                            lg.log(norm, Tag.Adblock, res.pattern);
                        }
                    }
                    return .{ .is_adblock = true, .tag = Tag.Adblock, .rule = "adblock" };
                }
            }
        }

        var result_tag = default_tag;
        var matched_rule: ?[]const u8 = null;
        var pat_slice: []const u8 = "none";
        if (self.routing.count() > 0) {
            if (self.routing.matchNormalized(norm)) |res| {
                result_tag = res.tag;
                matched_rule = "matched";
                pat_slice = res.pattern;
            }
        }

        if (comptime enable_file_log) {
            if (self.logger) |lg| {
                lg.log(norm, result_tag, pat_slice);
            }
        }
        return .{ .is_adblock = false, .tag = result_tag, .rule = matched_rule };
    }

    pub inline fn hasLogger(self: *const RuleEngine) bool {
        return if (comptime enable_file_log) self.logger != null else false;
    }

    pub fn deinit(self: *RuleEngine) void {
        self.lock.lock();
        defer self.lock.unlock();

        self.adblock.deinit();
        self.routing.deinit();
        if (self.cached_stdin) |cs| {
            self.allocator.free(cs);
            self.cached_stdin = null;
        }
        if (comptime enable_file_log) {
            if (self.logger) |lg| {
                lg.deinit();
                self.logger = null;
            }
        }
    }

    /// Attach a MatchLogger (freeing any prior logger if overwritten).
    /// Passing `null` detaches the logger without freeing it so callers managing
    /// logger lifetime externally (e.g. shutdown sequence) can deinit it themselves.
    pub fn setLogger(self: *RuleEngine, logger: ?*MatchLogger) void {
        if (comptime !enable_file_log) return;
        self.lock.lock();
        const old = self.logger;
        self.logger = logger;
        self.lock.unlock();

        if (logger != null) {
            if (old) |prev| {
                if (prev != logger.?) {
                    prev.deinit();
                }
            }
        }
    }

    /// Zero-alloc lookup using a caller-supplied pre-normalized lowercase domain (without trailing dot).
    pub fn checkAdblockNormalized(self: *const RuleEngine, norm: []const u8) ?[]const u8 {
        var non_const = @constCast(self);
        non_const.lock.lockShared();
        defer non_const.lock.unlockShared();

        if (self.adblock.count() == 0) return null;

        if (self.adblock.matchNormalized(norm)) |res| {
            if (res.tag.eql(Tag.Adblock)) {
                if (comptime enable_file_log) {
                    if (self.logger) |lg| {
                        lg.log(norm, Tag.Adblock, res.pattern);
                    }
                }
                return "adblock";
            }
        }
        return null;
    }

    pub fn checkAdblock(self: *const RuleEngine, domain: []const u8) ?[]const u8 {
        var lower_buf: [256]u8 = undefined;
        const norm = matcher_mod.normalizeDomain(domain, &lower_buf) orelse return null;
        return self.checkAdblockNormalized(norm);
    }

    /// Zero-alloc lookup using a caller-supplied pre-normalized lowercase domain (without trailing dot).
    pub fn getTagNormalized(self: *const RuleEngine, norm: []const u8, default_tag: Tag) Tag {
        var non_const = @constCast(self);
        non_const.lock.lockShared();
        defer non_const.lock.unlockShared();

        var result_tag = default_tag;
        var pat_slice: []const u8 = "none";
        if (self.routing.count() > 0) {
            if (self.routing.matchNormalized(norm)) |res| {
                result_tag = res.tag;
                pat_slice = res.pattern;
            }
        }

        if (comptime enable_file_log) {
            if (self.logger) |lg| {
                lg.log(norm, result_tag, pat_slice);
            }
        }
        return result_tag;
    }

    pub fn getTag(self: *const RuleEngine, domain: []const u8, default_tag: Tag) Tag {
        var lower_buf: [256]u8 = undefined;
        if (matcher_mod.normalizeDomain(domain, &lower_buf)) |norm| {
            return self.getTagNormalized(norm, default_tag);
        }
        if (comptime enable_file_log) {
            var non_const = @constCast(self);
            non_const.lock.lockShared();
            defer non_const.lock.unlockShared();
            if (self.logger) |lg| {
                lg.log(domain, default_tag, "none");
            }
        }
        return default_tag;
    }

    /// Zero-alloc lookup using a caller-supplied pre-normalized lowercase domain (without trailing dot).
    pub fn getTagWithRuleNormalized(self: *const RuleEngine, norm: []const u8, default_tag: Tag) struct { tag: Tag, rule: ?[]const u8 } {
        var non_const = @constCast(self);
        non_const.lock.lockShared();
        defer non_const.lock.unlockShared();

        var result_tag = default_tag;
        var matched_rule: ?[]const u8 = null;
        var pat_slice: []const u8 = "none";
        if (self.routing.count() > 0) {
            if (self.routing.matchNormalized(norm)) |res| {
                result_tag = res.tag;
                matched_rule = "matched";
                pat_slice = res.pattern;
            }
        }

        if (comptime enable_file_log) {
            if (self.logger) |lg| {
                lg.log(norm, result_tag, pat_slice);
            }
        }
        return .{ .tag = result_tag, .rule = matched_rule };
    }

    pub fn getTagWithRule(self: *const RuleEngine, domain: []const u8, default_tag: Tag) struct { tag: Tag, rule: ?[]const u8 } {
        var lower_buf: [256]u8 = undefined;
        if (matcher_mod.normalizeDomain(domain, &lower_buf)) |norm| {
            return self.getTagWithRuleNormalized(norm, default_tag);
        }
        if (comptime enable_file_log) {
            var non_const = @constCast(self);
            non_const.lock.lockShared();
            defer non_const.lock.unlockShared();
            if (self.logger) |lg| {
                lg.log(domain, default_tag, "none");
            }
        }
        return .{ .tag = default_tag, .rule = null };
    }

    pub fn loadAdblockFile(self: *RuleEngine, path_or_spec: []const u8) !void {
        try self.loadFileIntoMatcher(&self.adblock, path_or_spec, Tag.Adblock, true);
    }

    pub fn loadRoutingFile(self: *RuleEngine, path_or_spec: []const u8, default_tag: Tag) !void {
        try self.loadFileIntoMatcher(&self.routing, path_or_spec, default_tag, false);
    }

    pub fn loadFileIntoMatcher(self: *RuleEngine, matcher: *DnlMatcher, path_or_spec: []const u8, default_tag: Tag, is_adblock: bool) !void {
        var target_tag = default_tag;
        var clean_path = path_or_spec;

        // Check @tag suffix: e.g. "path/to/file.txt@proxy"
        if (std.mem.lastIndexOfScalar(u8, path_or_spec, '@')) |at_idx| {
            const tag_str = path_or_spec[at_idx + 1 ..];
            if (Tag.fromName(tag_str)) |t| {
                target_tag = t;
                clean_path = path_or_spec[0..at_idx];
            }
        }

        // Check inline base64: "inline:base64:<data>"
        const b64_prefix = "inline:base64:";
        if (std.mem.startsWith(u8, clean_path, b64_prefix)) {
            const b64_data = clean_path[b64_prefix.len..];
            const max_decoded_len = std.base64.standard.Decoder.calcSizeForSlice(b64_data) catch return error.InvalidBase64;
            const decoded_buf = try self.allocator.alloc(u8, max_decoded_len);
            defer self.allocator.free(decoded_buf);

            try std.base64.standard.Decoder.decode(decoded_buf, b64_data);
            try self.parseContent(matcher, decoded_buf, target_tag, false, is_adblock);
            return;
        }

        const is_yaml = if (comptime enable_yaml)
            (std.mem.endsWith(u8, clean_path, ".yaml") or std.mem.endsWith(u8, clean_path, ".yml"))
        else
            false;

        if (std.mem.eql(u8, clean_path, "-")) {
            self.stdin_lock.lock();
            var stdin_locked = true;
            defer if (stdin_locked) self.stdin_lock.unlock();

            if (self.cached_stdin) |cached| {
                stdin_locked = false;
                self.stdin_lock.unlock();
                try self.parseContent(matcher, cached, target_tag, is_yaml, is_adblock);
                return;
            }
            var stdin_content = std.ArrayListUnmanaged(u8).empty;
            defer stdin_content.deinit(self.allocator);
            var owned_stdin: ?[]const u8 = null;
            const max_stdin_bytes: usize = 128 * 1024 * 1024;
            var stdin_chunk: [4096]u8 = undefined;
            while (true) {
                const rc = os_compat.linux.read(0, &stdin_chunk, stdin_chunk.len);
                const n_signed: isize = @bitCast(rc);
                if (n_signed < 0) {
                    if (os_compat.linux.errno(rc) == .INTR) continue;
                    return error.ReadFailed;
                }
                if (n_signed == 0) break;
                const n: usize = @intCast(n_signed);
                if (stdin_content.items.len + n > max_stdin_bytes) return error.FileTooBig;
                try stdin_content.appendSlice(self.allocator, stdin_chunk[0..n]);
            }
            if (stdin_content.toOwnedSlice(self.allocator)) |owned| {
                self.cached_stdin = owned;
                owned_stdin = owned;
            } else |_| {}
            stdin_locked = false;
            self.stdin_lock.unlock();
            const content_slice = owned_stdin orelse stdin_content.items;
            try self.parseContent(matcher, content_slice, target_tag, is_yaml, is_adblock);
            return;
        }

        var path_z: [STACK_PATH_CAP:0]u8 = undefined;
        if (clean_path.len >= path_z.len) return error.NameTooLong;
        @memcpy(path_z[0..clean_path.len], clean_path);
        path_z[clean_path.len] = 0;

        const res = os_compat.linux.open(&path_z, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        const signed_res: isize = @bitCast(res);
        if (signed_res < 0) return error.FileNotFound;
        const fd: i32 = @intCast(signed_res);
        defer _ = os_compat.linux.close(fd);

        const fsize = fdFileSizeNonDestructive(fd);
        if (fsize > 0) {
            matcher.ensureCapacityForBytes(fsize) catch {};
        }

        const max_line_bytes: usize = 256 * 1024;
        var leftover = std.ArrayListUnmanaged(u8).empty;
        defer leftover.deinit(self.allocator);

        var in_rule_array = false;
        const effective_yaml = if (comptime enable_yaml) is_yaml else false;

        const chunk = try self.allocator.alloc(u8, 64 * 1024);
        defer self.allocator.free(chunk);
        while (true) {
            const rc = os_compat.linux.read(fd, chunk.ptr, chunk.len);
            const n_signed: isize = @bitCast(rc);
            if (n_signed < 0) {
                if (os_compat.linux.errno(rc) == .INTR) continue;
                return error.ReadFailed;
            }
            if (n_signed == 0) break;
            const n: usize = @intCast(n_signed);
            var data: []const u8 = chunk[0..n];

            if (leftover.items.len > 0) {
                if (std.mem.indexOfScalar(u8, data, '\n')) |nl| {
                    if (leftover.items.len + nl > max_line_bytes) return error.LineTooLong;
                    try leftover.appendSlice(self.allocator, data[0..nl]);
                    try self.parseLine(matcher, leftover.items, target_tag, effective_yaml, is_adblock, &in_rule_array);
                    leftover.clearRetainingCapacity();
                    data = data[nl + 1 ..];
                } else {
                    if (leftover.items.len + data.len > max_line_bytes) return error.LineTooLong;
                    try leftover.appendSlice(self.allocator, data);
                    continue;
                }
            }

            while (std.mem.indexOfScalar(u8, data, '\n')) |nl| {
                try self.parseLine(matcher, data[0..nl], target_tag, effective_yaml, is_adblock, &in_rule_array);
                data = data[nl + 1 ..];
            }
            if (data.len > 0) {
                if (data.len > max_line_bytes) return error.LineTooLong;
                try leftover.appendSlice(self.allocator, data);
            }
        }

        if (leftover.items.len > 0) {
            try self.parseLine(matcher, leftover.items, target_tag, effective_yaml, is_adblock, &in_rule_array);
        }
    }

    fn parseLine(
        self: *RuleEngine,
        matcher: *DnlMatcher,
        line_raw: []const u8,
        default_tag: Tag,
        is_yaml: bool,
        is_adblock: bool,
        in_rule_array: *bool,
    ) !void {
        _ = is_adblock;
        var line_no_bom = line_raw;
        if (std.mem.startsWith(u8, line_no_bom, "\xEF\xBB\xBF")) {
            line_no_bom = line_no_bom[3..];
        }
        var line = stripComment(line_no_bom);
        line = std.mem.trim(u8, line, " \t\r\n");
        if (line.len == 0 or std.mem.startsWith(u8, line, "//")) return;

        if ((comptime enable_yaml) and is_yaml) {
            if (std.mem.eql(u8, line, "payload:") or std.mem.eql(u8, line, "rules:")) {
                in_rule_array.* = true;
                return;
            }
            const is_indented = line_no_bom.len > 0 and (line_no_bom[0] == ' ' or line_no_bom[0] == '\t');
            if (!is_indented and line[0] != '-') {
                in_rule_array.* = false;
                return;
            }
            if (in_rule_array.* and line[0] == '-') {
                var item = std.mem.trim(u8, line[1..], " \t\r\n");
                item = stripQuotes(item);
                try self.parseRuleItem(matcher, item, default_tag);
            }
        } else {
            try self.parseRuleItem(matcher, line, default_tag);
        }
    }

    pub fn parseContent(self: *RuleEngine, matcher: *DnlMatcher, content: []const u8, default_tag: Tag, is_yaml_hint: bool, is_adblock: bool) !void {
        var in_rule_array = false;
        const is_yaml = if (comptime enable_yaml) is_yaml_hint else false;

        var line_it = std.mem.splitScalar(u8, content, '\n');
        while (line_it.next()) |line_raw| {
            try self.parseLine(matcher, line_raw, default_tag, is_yaml, is_adblock, &in_rule_array);
        }
    }

    fn parseRuleItem(self: *RuleEngine, matcher: *DnlMatcher, raw_item: []const u8, default_tag: Tag) !void {
        _ = self;
        var item = stripQuotes(std.mem.trim(u8, raw_item, " \t\r\n"));
        if (item.len == 0 or item[0] == '#' or std.mem.startsWith(u8, item, "//")) return;

        var tag = default_tag;

        // Check for classical inline @tag syntax: "domain.com @direct"
        if (std.mem.lastIndexOfScalar(u8, item, '@')) |at_pos| {
            const tag_str = std.mem.trim(u8, item[at_pos + 1 ..], " \t\r\n");
            if (Tag.fromName(tag_str)) |t| {
                tag = t;
                item = std.mem.trim(u8, item[0..at_pos], " \t\r\n");
            }
        }

        // Clash / Mihomo comma separated rule: e.g. "DOMAIN,example.com" or "DOMAIN-SUFFIX,google.com"
        if (std.mem.indexOfScalar(u8, item, ',')) |comma_pos| {
            const rule_type = std.mem.trim(u8, item[0..comma_pos], " \t\r\n");
            const rest = std.mem.trim(u8, item[comma_pos + 1 ..], " \t\r\n");

            var type_upper_buf: [32]u8 = undefined;
            if (rule_type.len <= type_upper_buf.len) {
                for (rule_type, 0..) |c, i| type_upper_buf[i] = std.ascii.toUpper(c);
                const type_upper = type_upper_buf[0..rule_type.len];

                if (std.mem.eql(u8, type_upper, "DOMAIN")) {
                    const domain = firstField(rest);
                    try matcher.addExact(domain, tag, item);
                    return;
                } else if (std.mem.eql(u8, type_upper, "DOMAIN-SUFFIX")) {
                    const domain = firstField(rest);
                    try matcher.addSuffix(domain, tag, item);
                    return;
                } else if (std.mem.eql(u8, type_upper, "DOMAIN-KEYWORD")) {
                    const kw = firstField(rest);
                    try matcher.addKeyword(kw, tag, item);
                    return;
                } else if (std.mem.eql(u8, type_upper, "DOMAIN-WILDCARD")) {
                    const pat = firstField(rest);
                    try matcher.addClassicalWildcard(pat, tag);
                    return;
                } else if (std.mem.eql(u8, type_upper, "DOMAIN-REGEX")) {
                    const regex_pat = stripTrailingTarget(rest);
                    matcher.addRegex(regex_pat, tag, item) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => {
                            std.debug.print("Warning: skipping invalid/unsupported DOMAIN-REGEX '{s}': {}\n", .{ regex_pat, err });
                        },
                    };
                    return;
                } else if (isNonDomainRuleType(type_upper)) {
                    // Non-domain Clash types (IP-CIDR, GEOIP, PROCESS-NAME, etc.): ignore
                    return;
                }
            }
        }

        // Classical bare comma-separated rule (e.g. "bare.com,PROXY" or "+.example.com,DIRECT"):
        // extract the first comma field before tokenizing.
        const field = firstField(item);
        var tok_it = std.mem.tokenizeAny(u8, field, " \t");
        const first_tok = tok_it.next() orelse return;

        // Skip standalone IP CIDR blocks (e.g. 10.0.0.0/8)
        if (std.mem.indexOfScalar(u8, first_tok, '/') != null) return;

        // If first token is an IP (like hosts line): parse subsequent tokens
        if (isIpAddr(first_tok)) {
            while (tok_it.next()) |domain_tok| {
                try parseSingleToken(matcher, domain_tok, tag);
            }
            return;
        }

        try parseSingleToken(matcher, first_tok, tag);
    }
};

fn parseSingleToken(matcher: *DnlMatcher, token: []const u8, tag: Tag) !void {
    if (token.len == 0) return;

    if (std.mem.startsWith(u8, token, "+.")) {
        try matcher.addSuffix(token[2..], tag, token);
    } else if (std.mem.startsWith(u8, token, ".")) {
        try matcher.addSubdomainOnly(token[1..], tag, token);
    } else if (matcher_mod.containsWildcard(token)) {
        try matcher.addProviderWildcard(token, tag);
    } else {
        try matcher.addExact(token, tag, token);
    }
}

fn firstField(value: []const u8) []const u8 {
    if (std.mem.indexOfScalar(u8, value, ',')) |idx| {
        return std.mem.trim(u8, value[0..idx], " \t\r\n");
    }
    return std.mem.trim(u8, value, " \t\r\n");
}

fn stripQuotes(value: []const u8) []const u8 {
    if (value.len >= 2 and ((value[0] == '\'' and value[value.len - 1] == '\'') or
        (value[0] == '"' and value[value.len - 1] == '"')))
    {
        return value[1 .. value.len - 1];
    }
    return value;
}

fn isTargetToken(value: []const u8) bool {
    const val = std.mem.trim(u8, value, " \t\r\n");
    if (val.len == 0) return false;
    for (val) |b| {
        if (!std.ascii.isAlphanumeric(b) and b != '-' and b != '_') return false;
    }
    return true;
}

fn stripTrailingTarget(value: []const u8) []const u8 {
    var cur = std.mem.trim(u8, value, " \t\r\n");
    if (std.mem.lastIndexOfScalar(u8, cur, ',')) |last_comma| {
        const last_tok = std.mem.trim(u8, cur[last_comma + 1 ..], " \t\r\n");
        if (std.ascii.eqlIgnoreCase(last_tok, "no-resolve")) {
            cur = std.mem.trim(u8, cur[0..last_comma], " \t\r\n");
        }
    }
    if (std.mem.lastIndexOfScalar(u8, cur, ',')) |last_comma| {
        const target = std.mem.trim(u8, cur[last_comma + 1 ..], " \t\r\n");
        if (target.len > 0 and isTargetToken(target)) {
            return std.mem.trim(u8, cur[0..last_comma], " \t\r\n");
        }
    }
    return cur;
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (haystack.len < needle.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

fn stripComment(line: []const u8) []const u8 {
    const trimmed = std.mem.trimStart(u8, line, " \t");
    if (trimmed.len > 0 and trimmed[0] == '#') return "";
    if (containsIgnoreCase(line, "DOMAIN-REGEX,")) {
        var scan = trimmed;
        if (std.mem.startsWith(u8, scan, "- ") or std.mem.startsWith(u8, scan, "-\t")) {
            scan = std.mem.trimStart(u8, scan[2..], " \t");
        }
        if (scan.len >= 2 and (scan[0] == '\'' or scan[0] == '"')) {
            const q = scan[0];
            const start_offset = @intFromPtr(scan.ptr) - @intFromPtr(line.ptr);
            var i: usize = start_offset + 1;
            while (i < line.len) : (i += 1) {
                if (q == '"' and line[i] == '\\' and i + 1 < line.len) {
                    i += 1;
                    continue;
                }
                if (q == '\'' and line[i] == '\'' and i + 1 < line.len and line[i + 1] == '\'') {
                    i += 1;
                    continue;
                }
                if (line[i] == q) {
                    if (std.mem.indexOfScalarPos(u8, line, i + 1, '#')) |hash_idx| {
                        return line[0..hash_idx];
                    }
                    break;
                }
            }
            return line;
        }
        // Unquoted DOMAIN-REGEX: strip trailing whitespace-preceded `# comment` while
        // preserving `#` inside regex patterns (e.g. `^abc#123`).
        for (line, 0..) |c, i| {
            if (c == '#' and i > 0 and (line[i - 1] == ' ' or line[i - 1] == '\t')) {
                return line[0..i];
            }
        }
        return line;
    }
    if (std.mem.indexOfScalar(u8, line, '#')) |idx| {
        return line[0..idx];
    }
    return line;
}

fn isNonDomainRuleType(rule_type: []const u8) bool {
    const non_domain = [_][]const u8{
        "IP-CIDR",      "IP-CIDR6",     "SRC-IP-CIDR", "GEOIP",    "IP-ASN",
        "PROCESS-NAME", "PROCESS-PATH", "DST-PORT",    "SRC-PORT", "IN-PORT",
        "IN-TYPE",      "IN-NAME",      "NETWORK",     "RULE-SET", "AND",
        "OR",           "NOT",          "SUB-RULE",    "MATCH",    "PAYLOAD",
    };
    for (non_domain) |nd| {
        if (std.mem.eql(u8, rule_type, nd)) return true;
    }
    return false;
}

fn isIpAddr(token: []const u8) bool {
    if (std.Io.net.Ip4Address.parse(token, 0)) |_| return true else |_| {}
    if (std.Io.net.Ip6Address.parse(token, 0)) |_| return true else |_| {}
    return false;
}

pub fn buildNxdomain(query: []const u8, out_allocator: std.mem.Allocator) ![]u8 {
    if (query.len < 12) return error.InvalidQuery;
    const qdcount = std.mem.readInt(u16, query[4..6], .big);
    if (qdcount == 0) return error.InvalidQuery;
    var idx: usize = 12;
    var terminated = false;
    while (idx < query.len) {
        const len = query[idx];
        if (len == 0) {
            idx += 1 + 4; // null byte + qtype(2) + qclass(2)
            terminated = true;
            break;
        }
        const tag_bits = len & 0xc0;
        if (tag_bits == 0xc0) {
            idx += 2 + 4;
            terminated = true;
            break;
        }
        if (tag_bits != 0) return error.InvalidQuery;
        idx += 1 + @as(usize, len);
    }
    if (!terminated or idx > query.len) return error.InvalidQuery;

    const total_len = idx;
    const out = try out_allocator.alloc(u8, total_len);
    @memcpy(out[0..total_len], query[0..total_len]);

    const rd_bit: u8 = query[2] & 0x01;
    out[2] = 0x84 | rd_bit; // QR=1, AA=1, RD=query.rd
    out[3] = 0x83; // RA=1 (0x80) | RCODE=3 (NXDOMAIN)

    std.mem.writeInt(u16, out[4..6][0..2], 1, .big); // QDCOUNT = 1
    std.mem.writeInt(u16, out[6..8][0..2], 0, .big); // ANCOUNT = 0
    std.mem.writeInt(u16, out[8..10][0..2], 0, .big); // NSCOUNT = 0
    std.mem.writeInt(u16, out[10..12][0..2], 0, .big); // ARCOUNT = 0

    return out;
}

var global_engine_instance: ?RuleEngine = null;
var global_engine_lock: RwLock = .{};

pub fn getGlobalEngine(allocator: std.mem.Allocator) !*RuleEngine {
    global_engine_lock.lock();
    defer global_engine_lock.unlock();
    if (global_engine_instance == null) {
        global_engine_instance = try RuleEngine.init(allocator);
    }
    return &global_engine_instance.?;
}

pub fn deinitGlobalEngine() void {
    global_engine_lock.lock();
    defer global_engine_lock.unlock();
    if (global_engine_instance) |*ge| {
        ge.deinit();
        global_engine_instance = null;
    }
}

test "rule_engine Clash provider and classical rules" {
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    const rules_content =
        \\# comment line
        \\baidu.com # exact match
        \\+.cn @direct
        \\+.google.com @proxy
        \\*.twitter.com @proxy
        \\.example.com @proxy
        \\* @proxy
    ;
    try engine.parseContent(&engine.routing, rules_content, Tag.Direct, false, false);

    // Exact
    try std.testing.expect(engine.getTag("baidu.com", Tag.Direct).eql(Tag.Direct));
    // Suffix
    try std.testing.expect(engine.getTag("cn", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("news.cn", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("google.com", Tag.Direct).eql(Tag.Proxy));
    try std.testing.expect(engine.getTag("www.google.com", Tag.Direct).eql(Tag.Proxy));

    // Provider wildcard *.twitter.com
    try std.testing.expect(engine.getTag("api.twitter.com", Tag.Direct).eql(Tag.Proxy));

    // Subdomain only
    try std.testing.expect(engine.getTag("example.com", Tag.Direct).eql(Tag.Direct)); // root does not match
    try std.testing.expect(engine.getTag("sub.example.com", Tag.Direct).eql(Tag.Proxy));

    // Single label wildcard *
    try std.testing.expect(engine.getTag("localhost", Tag.Direct).eql(Tag.Proxy));
}

test "rule_engine YAML Clash format" {
    if (!enable_yaml) return;
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    const yaml_content =
        \\payload:
        \\  - '+.000webhost.com' # comment
        \\  - "+.0rz.tw"
        \\  - '1000giri.net'
        \\rules:
        \\  - DOMAIN-SUFFIX,rules-array.test
        \\  - DOMAIN,exact.test
        \\  - DOMAIN-KEYWORD,secretword
        \\  - DOMAIN-WILDCARD,*.wildtest.org
        \\  - IP-CIDR,192.168.0.0/16 # should be ignored
    ;
    try engine.parseContent(&engine.routing, yaml_content, Tag.Direct, true, false);

    try std.testing.expect(engine.getTag("000webhost.com", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("sub.000webhost.com", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("0rz.tw", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("1000giri.net", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("rules-array.test", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("exact.test", Tag.Proxy).eql(Tag.Direct));
    if (matcher_mod.enable_aho_corasick) try std.testing.expect(engine.getTag("has-secretword-here.com", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("api.wildtest.org", Tag.Proxy).eql(Tag.Direct));
}

test "rule_engine adblock check and NXDOMAIN synthesis" {
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    const adblock_rules =
        \\+.adservice.google.com
        \\DOMAIN,analytics.badsite.com
        \\DOMAIN-KEYWORD,trackingserver
    ;
    try engine.parseContent(&engine.adblock, adblock_rules, Tag.Adblock, false, true);

    try std.testing.expect(engine.checkAdblock("adservice.google.com") != null);
    try std.testing.expect(engine.checkAdblock("pagead2.adservice.google.com") != null);
    try std.testing.expect(engine.checkAdblock("analytics.badsite.com") != null);
    if (matcher_mod.enable_aho_corasick) try std.testing.expect(engine.checkAdblock("sub.trackingserver.net") != null);
    try std.testing.expect(engine.checkAdblock("clean-domain.org") == null);

    // Test NXDOMAIN response
    const query = "\x77\x88\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09analytics\x07badsite\x03com\x00\x00\x01\x00\x01";
    const nx_resp = try buildNxdomain(query, allocator);
    defer allocator.free(nx_resp);

    try std.testing.expectEqual([2]u8{ 0x77, 0x88 }, nx_resp[0..2].*);
    try std.testing.expectEqual(@as(u8, 0x85), nx_resp[2]); // QR=1, AA=1, RD=1
    try std.testing.expectEqual(@as(u8, 0x83), nx_resp[3]); // RA=1, RCODE=3 (NXDOMAIN)
}

test "rule_engine match logging and reopen" {
    if (comptime !enable_file_log) return;
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    const log_path: []const u8 = if (os_compat.is_windows) "test_polardns_match.log" else "/tmp/test_polardns_match.log";
    const log_path_z: [:0]const u8 = if (os_compat.is_windows) "test_polardns_match.log" else "/tmp/test_polardns_match.log";
    defer _ = os_compat.linux.unlink(log_path_z.ptr);

    const logger = try MatchLogger.init(allocator, log_path);
    engine.setLogger(logger);

    try engine.parseContent(&engine.routing, "google.com @proxy\n", Tag.Direct, false, false);
    _ = engine.getTag("google.com", Tag.Direct);

    // Reopen log file (log rotation)
    try logger.reopen();
    _ = engine.getTag("google.com", Tag.Direct);

    // Verify log file has content
    const fd_res = os_compat.linux.open(log_path_z.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    const fd_signed: isize = @bitCast(fd_res);
    try std.testing.expect(fd_signed >= 0);
    const fd: i32 = @intCast(fd_signed);
    var buf: [256]u8 = undefined;
    const n = os_compat.linux.read(fd, &buf, buf.len);
    _ = os_compat.linux.close(fd);

    try std.testing.expect(n > 0);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "google.com,proxy,google.com") != null);
}

test "rule_engine DOMAIN-REGEX parsing and matching" {
    if (!matcher_mod.enable_regex) return;
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    const rules =
        \\DOMAIN-REGEX,^abc.*xyz\.com$,PROXY
        \\DOMAIN-REGEX,^abc#123.*\.xyz$,MY_GROUP
        \\DOMAIN-REGEX,^bad-tracker\d+\.com$ @adblock
    ;
    // File-assigned tag (Tag.Direct) is preserved; trailing target token is stripped without overwriting tag.
    try engine.parseContent(&engine.routing, rules, Tag.Direct, false, false);

    try std.testing.expect(engine.getTag("abc123xyz.com", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("abxyz.com", Tag.Proxy).eql(Tag.Proxy));
    try std.testing.expect(engine.getTag("abc#123xyz.xyz", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("bad-tracker99.com", Tag.Proxy).eql(Tag.Adblock));
}

test "rule_engine bare comma classical rules, non-YAML guard, and >512B MatchLogger" {
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    // 1. Bare comma classical rules + non-YAML file ignoring YAML list mode
    const classical_content =
        \\payload:
        \\  - not-parsed-as-yaml.com
        \\bare.com,PROXY
        \\+.subbare.com,DIRECT
        \\10.0.0.0/8,DIRECT
    ;
    try engine.parseContent(&engine.routing, classical_content, Tag.Proxy, false, false);
    try std.testing.expect(engine.getTag("bare.com", Tag.Direct).eql(Tag.Proxy));
    try std.testing.expect(engine.getTag("a.subbare.com", Tag.Direct).eql(Tag.Proxy));
    try std.testing.expect(engine.getTag("not-parsed-as-yaml.com", Tag.Direct).eql(Tag.Direct));

    // 2. MatchLogger >512B entry without truncation or drop
    if (comptime enable_file_log) {
        const log_path: []const u8 = if (os_compat.is_windows) "test_polardns_long_match.log" else "/tmp/test_polardns_long_match.log";
        const log_path_z: [:0]const u8 = if (os_compat.is_windows) "test_polardns_long_match.log" else "/tmp/test_polardns_long_match.log";
        defer _ = os_compat.linux.unlink(log_path_z.ptr);

        const logger = try MatchLogger.init(allocator, log_path);
        engine.setLogger(logger);

        const a100 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const long_rule = "DOMAIN-REGEX," ++ a100 ++ a100 ++ a100 ++ a100 ++ a100 ++ a100;
        logger.log("long.example.com", Tag.Proxy, long_rule);
        logger.flush();

        const fd_res = os_compat.linux.open(log_path_z.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        const fd_signed: isize = @bitCast(fd_res);
        try std.testing.expect(fd_signed >= 0);
        const fd: i32 = @intCast(fd_signed);
        defer _ = os_compat.linux.close(fd);
        var buf: [1024]u8 = undefined;
        const n_raw = os_compat.linux.read(fd, &buf, buf.len);
        const n: usize = @intCast(n_raw);
        try std.testing.expect(n > 600);
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], long_rule) != null);
    }
}

test "rule_engine setLogger overwrite frees prior logger and streaming loadRoutingFile across 4KB" {
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    if (comptime enable_file_log) {
        const p1: []const u8 = if (os_compat.is_windows) "test_polardns_logger_1.log" else "/tmp/test_polardns_logger_1.log";
        const p1_z: [:0]const u8 = if (os_compat.is_windows) "test_polardns_logger_1.log" else "/tmp/test_polardns_logger_1.log";
        const p2: []const u8 = if (os_compat.is_windows) "test_polardns_logger_2.log" else "/tmp/test_polardns_logger_2.log";
        const p2_z: [:0]const u8 = if (os_compat.is_windows) "test_polardns_logger_2.log" else "/tmp/test_polardns_logger_2.log";
        defer {
            _ = os_compat.linux.unlink(p1_z.ptr);
            _ = os_compat.linux.unlink(p2_z.ptr);
        }

        const l1 = try MatchLogger.init(allocator, p1);
        const l2 = try MatchLogger.init(allocator, p2);
        engine.setLogger(l1);
        // Overwriting with l2 must deinit/free l1 (std.testing.allocator verifies zero leak).
        engine.setLogger(l2);
    }

    // Streaming file load > 4KB across chunk boundary
    const rule_path: []const u8 = if (os_compat.is_windows) "test_polardns_stream_rules.txt" else "/tmp/test_polardns_stream_rules.txt";
    const rule_path_z: [:0]const u8 = if (os_compat.is_windows) "test_polardns_stream_rules.txt" else "/tmp/test_polardns_stream_rules.txt";
    defer _ = os_compat.linux.unlink(rule_path_z.ptr);

    const fd_res = os_compat.linux.open(rule_path_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o644);
    const fd_signed: isize = @bitCast(fd_res);
    try std.testing.expect(fd_signed >= 0);
    const fd: i32 = @intCast(fd_signed);

    var buf = std.ArrayListUnmanaged(u8).empty;
    defer buf.deinit(allocator);
    for (0..220) |i| {
        const line = try std.fmt.allocPrint(allocator, "stream-{d}.example.com @proxy\n", .{i});
        defer allocator.free(line);
        try buf.appendSlice(allocator, line);
    }
    try buf.appendSlice(allocator, "+.tail-stream.org @direct");

    var written: usize = 0;
    while (written < buf.items.len) {
        const w = os_compat.linux.write(fd, buf.items[written..].ptr, buf.items.len - written);
        written += @intCast(w);
    }
    _ = os_compat.linux.close(fd);

    try engine.loadRoutingFile(rule_path, Tag.Direct);
    try std.testing.expect(engine.getTag("stream-0.example.com", Tag.Direct).eql(Tag.Proxy));
    try std.testing.expect(engine.getTag("stream-219.example.com", Tag.Direct).eql(Tag.Proxy));
    try std.testing.expect(engine.getTag("sub.tail-stream.org", Tag.Proxy).eql(Tag.Direct));
}

test "rule_engine UTF-8 BOM YAML, DOMAIN-REGEX target+no-resolve+comment, and *Normalized methods" {
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    if (comptime enable_yaml) {
        const yaml_bom = "\xEF\xBB\xBFpayload:\n\xEF\xBB\xBF  - 'bom.example.com'\n  - '+.subbom.org'\n";
        try engine.parseContent(&engine.routing, yaml_bom, Tag.Proxy, true, false);
        try std.testing.expect(engine.getTagNormalized("bom.example.com", Tag.Direct).eql(Tag.Proxy));
        try std.testing.expect(engine.getTagWithRuleNormalized("a.subbom.org", Tag.Direct).tag.eql(Tag.Proxy));
    }

    try engine.parseContent(&engine.adblock, "blocked.example.com\n", Tag.Adblock, false, true);
    try std.testing.expectEqualStrings("adblock", engine.checkAdblockNormalized("blocked.example.com").?);
    try std.testing.expect(engine.checkAdblockNormalized("ok.example.com") == null);

    if (comptime matcher_mod.enable_regex) {
        const rx_rules =
            \\DOMAIN-REGEX,^nr-\d+\.com$,DIRECT,no-resolve # trailing comment
            \\DOMAIN-REGEX,^tag#keep\.org$,PROXY
        ;
        try engine.parseContent(&engine.routing, rx_rules, Tag.Proxy, false, false);
        try std.testing.expect(engine.getTagNormalized("nr-42.com", Tag.Direct).eql(Tag.Proxy));
        try std.testing.expect(engine.getTagNormalized("tag#keep.org", Tag.Direct).eql(Tag.Proxy));
    }
}

test "rule_engine MatchLogger.checkAndRotate respects max_files and rotates backups cleanly" {
    if (comptime !enable_file_log) return;
    const allocator = std.testing.allocator;

    const base: []const u8 = if (os_compat.is_windows) "test_polardns_rotate.log" else "/tmp/test_polardns_rotate.log";
    const base_z: [:0]const u8 = if (os_compat.is_windows) "test_polardns_rotate.log" else "/tmp/test_polardns_rotate.log";
    const b1_z: [:0]const u8 = if (os_compat.is_windows) "test_polardns_rotate.log.1" else "/tmp/test_polardns_rotate.log.1";
    const b2_z: [:0]const u8 = if (os_compat.is_windows) "test_polardns_rotate.log.2" else "/tmp/test_polardns_rotate.log.2";
    defer {
        _ = os_compat.linux.unlink(base_z.ptr);
        _ = os_compat.linux.unlink(b1_z.ptr);
        _ = os_compat.linux.unlink(b2_z.ptr);
    }

    const logger = try MatchLogger.init(allocator, base);
    defer logger.deinit();

    logger.log("first.example.com", Tag.Direct, "first.example.com");
    logger.flush();

    // max_files <= 1 keeps active file intact even when due
    logger.checkAndRotate(1, true, 1);
    const fd0 = os_compat.linux.open(b1_z.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    try std.testing.expect(@as(isize, @bitCast(fd0)) < 0);

    // Rotate 1 -> backup .1, write new active entry
    logger.checkAndRotate(1, true, 2);
    logger.log("second.example.com", Tag.Proxy, "second.example.com");
    logger.flush();

    // Verify .1 contains first entry and active contains second entry
    {
        const r1 = os_compat.linux.open(b1_z.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        const s1: isize = @bitCast(r1);
        try std.testing.expect(s1 >= 0);
        defer _ = os_compat.linux.close(@intCast(s1));
        var buf: [256]u8 = undefined;
        const n: usize = @intCast(os_compat.linux.read(@intCast(s1), &buf, buf.len));
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "first.example.com") != null);
    }
    {
        const r0 = os_compat.linux.open(base_z.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        const s0: isize = @bitCast(r0);
        try std.testing.expect(s0 >= 0);
        defer _ = os_compat.linux.close(@intCast(s0));
        var buf: [256]u8 = undefined;
        const n: usize = @intCast(os_compat.linux.read(@intCast(s0), &buf, buf.len));
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "second.example.com") != null);
    }
}
