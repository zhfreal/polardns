const std = @import("std");
const os_compat = @import("../os_compat.zig");
const tag_mod = @import("../tag.zig");
pub const Tag = tag_mod.Tag;
pub const matcher_mod = @import("matcher.zig");
pub const DnlMatcher = matcher_mod.DnlMatcher;
pub const MatchResult = matcher_mod.MatchResult;

const build_info = @import("build_info");

pub const enable_yaml: bool = build_info.enable_yaml;
pub const enable_file_log: bool = build_info.enable_file_log;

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

pub const MatchLogger = struct {
    const Entry = struct {
        len: usize = 0,
        inline_buf: [512]u8 = undefined,
        heap_buf: ?[]u8 = null,

        fn slice(self: *const Entry) []const u8 {
            if (self.heap_buf) |hb| return hb[0..self.len];
            return self.inline_buf[0..self.len];
        }

        fn freeBuf(self: *Entry, allocator: std.mem.Allocator) void {
            if (self.heap_buf) |hb| {
                allocator.free(hb);
                self.heap_buf = null;
            }
            self.len = 0;
        }
    };
    const QUEUE_CAP: usize = 4096;

    path: []const u8,
    fd: std.atomic.Value(i32) = std.atomic.Value(i32).init(-1),
    file_lock: RwLock = .{},
    queue_lock: RwLock = .{},
    queue: []Entry,
    head: usize = 0,
    tail: usize = 0,
    count: usize = 0,
    wake_fd: i32 = -1,
    stop_fd: i32 = -1,
    thread: ?std.Thread = null,
    running: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator, path: []const u8) !*MatchLogger {
        const owned_path = try allocator.dupe(u8, path);
        errdefer allocator.free(owned_path);

        const queue = try allocator.alloc(Entry, QUEUE_CAP);
        errdefer allocator.free(queue);
        for (queue) |*e| {
            e.* = .{};
        }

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

        const self = try allocator.create(MatchLogger);
        errdefer allocator.destroy(self);
        self.* = .{
            .path = owned_path,
            .fd = std.atomic.Value(i32).init(-1),
            .file_lock = .{},
            .queue_lock = .{},
            .queue = queue,
            .head = 0,
            .tail = 0,
            .count = 0,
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

    fn workerLoop(self: *MatchLogger) void {
        var poll_fds = [_]os_compat.linux.pollfd{
            .{ .fd = self.wake_fd, .events = os_compat.linux.POLL.IN, .revents = 0 },
            .{ .fd = self.stop_fd, .events = os_compat.linux.POLL.IN, .revents = 0 },
        };

        while (self.running.load(.acquire)) {
            poll_fds[0].revents = 0;
            poll_fds[1].revents = 0;

            const rc = os_compat.linux.poll(&poll_fds, 2, 50);
            const signed_rc: isize = @bitCast(rc);
            if (signed_rc <= 0) {
                self.queue_lock.lock();
                const has_pending = self.count > 0;
                self.queue_lock.unlock();
                if (has_pending) {
                    self.flushPending();
                }
                continue;
            }

            if (poll_fds[1].revents & os_compat.linux.POLL.IN != 0) {
                break;
            }

            if (poll_fds[0].revents & os_compat.linux.POLL.IN != 0) {
                var val: u64 = 0;
                _ = os_compat.linux.read(self.wake_fd, std.mem.asBytes(&val), 8);
            }

            self.flushPending();
        }
    }

    fn drainPendingLocked(self: *MatchLogger) void {
        while (true) {
            var local_entries: [32]Entry = undefined;
            var batch_count: usize = 0;
            {
                self.queue_lock.lock();
                defer self.queue_lock.unlock();

                while (self.count > 0 and batch_count < local_entries.len) {
                    local_entries[batch_count] = self.queue[self.head];
                    self.queue[self.head].heap_buf = null;
                    self.queue[self.head].len = 0;
                    self.head = (self.head + 1) % QUEUE_CAP;
                    self.count -= 1;
                    batch_count += 1;
                }
            }

            if (batch_count == 0) break;

            const fd = self.fd.load(.acquire);
            for (local_entries[0..batch_count]) |*entry| {
                defer entry.freeBuf(self.allocator);
                if (fd >= 0) {
                    const s = entry.slice();
                    var written: usize = 0;
                    while (written < s.len) {
                        const rc = os_compat.linux.write(fd, s[written..].ptr, s.len - written);
                        const signed: isize = @bitCast(rc);
                        if (signed < 0) {
                            if (os_compat.linux.errno(rc) == .INTR) continue;
                            break;
                        }
                        if (signed == 0) break;
                        written += @intCast(signed);
                    }
                }
            }
        }
    }

    fn flushPending(self: *MatchLogger) void {
        self.file_lock.lock();
        defer self.file_lock.unlock();
        self.drainPendingLocked();
    }

    pub fn flush(self: *MatchLogger) void {
        self.flushPending();
    }

    pub fn stop(self: *MatchLogger) void {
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

    pub fn deinit(self: *MatchLogger) void {
        self.stop();
        self.flushPending();
        self.closeFile();
        for (self.queue) |*entry| {
            entry.freeBuf(self.allocator);
        }
        if (self.wake_fd >= 0) _ = os_compat.linux.close(self.wake_fd);
        if (self.stop_fd >= 0) _ = os_compat.linux.close(self.stop_fd);
        self.allocator.free(self.queue);
        self.allocator.free(self.path);
        self.allocator.destroy(self);
    }

    fn openFile(self: *MatchLogger) !void {
        var path_z: [std.fs.max_path_bytes:0]u8 = undefined;
        if (self.path.len >= path_z.len) return error.NameTooLong;
        @memcpy(path_z[0..self.path.len], self.path);
        path_z[self.path.len] = 0;

        const res = os_compat.linux.open(&path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true }, 0o644);
        const signed_res: isize = @bitCast(res);
        if (signed_res < 0) return error.OpenFileFailed;
        const fd: i32 = @intCast(signed_res);

        self.fd.store(fd, .release);
    }

    fn closeFile(self: *MatchLogger) void {
        const fd = self.fd.swap(-1, .acq_rel);
        if (fd >= 0) {
            _ = os_compat.linux.close(fd);
        }
    }

    pub fn reopen(self: *MatchLogger) !void {
        self.file_lock.lock();
        defer self.file_lock.unlock();

        // Drain pending entries to the old file before closing
        self.drainPendingLocked();

        self.closeFile();
        try self.openFile();
    }

    pub fn log(self: *MatchLogger, domain: []const u8, tag: Tag, rule: []const u8) void {
        const tag_name = tag.name();
        const total_len = domain.len + 1 + tag_name.len + 1 + rule.len + 1;

        var inline_tmp: [512]u8 = undefined;
        if (total_len <= inline_tmp.len) {
            const formatted = std.fmt.bufPrint(&inline_tmp, "{s},{s},{s}\n", .{ domain, tag_name, rule }) catch return;
            var should_wake = false;

            self.queue_lock.lock();
            if (self.count < QUEUE_CAP) {
                const entry = &self.queue[self.tail];
                entry.freeBuf(self.allocator);
                @memcpy(entry.inline_buf[0..formatted.len], formatted);
                entry.len = formatted.len;
                self.tail = (self.tail + 1) % QUEUE_CAP;
                should_wake = (self.count == 0);
                self.count += 1;
            }
            self.queue_lock.unlock();

            if (should_wake and self.wake_fd >= 0) {
                const val: u64 = 1;
                _ = os_compat.linux.write(self.wake_fd, std.mem.asBytes(&val), 8);
            }
            return;
        }

        // Check capacity before heap-allocating oversized log entries.
        self.queue_lock.lock();
        const has_space = self.count < QUEUE_CAP;
        self.queue_lock.unlock();
        if (!has_space) return;

        const alloc_buf = std.fmt.allocPrint(self.allocator, "{s},{s},{s}\n", .{ domain, tag_name, rule }) catch return;
        var should_wake = false;
        var enqueued = false;

        self.queue_lock.lock();
        if (self.count < QUEUE_CAP) {
            const entry = &self.queue[self.tail];
            entry.freeBuf(self.allocator);
            entry.heap_buf = alloc_buf;
            entry.len = alloc_buf.len;
            self.tail = (self.tail + 1) % QUEUE_CAP;
            should_wake = (self.count == 0);
            self.count += 1;
            enqueued = true;
        }
        self.queue_lock.unlock();

        if (!enqueued) {
            self.allocator.free(alloc_buf);
            return;
        }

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
    logger: ?*MatchLogger = null,

    pub fn init(allocator: std.mem.Allocator) !RuleEngine {
        return .{
            .allocator = allocator,
            .adblock = try DnlMatcher.init(allocator),
            .routing = try DnlMatcher.init(allocator),
            .logger = null,
        };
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
        if (self.logger) |lg| {
            lg.deinit();
            self.logger = null;
        }
    }

    /// Attach a MatchLogger (freeing any prior logger if overwritten).
    /// Passing `null` detaches the logger without freeing it so callers managing
    /// logger lifetime externally (e.g. shutdown sequence) can deinit it themselves.
    pub fn setLogger(self: *RuleEngine, logger: ?*MatchLogger) void {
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

    fn copyPatternForLog(
        self: *const RuleEngine,
        pattern: []const u8,
        stack_buf: *[512]u8,
        heap_out: *?[]u8,
    ) []const u8 {
        if (pattern.len <= stack_buf.len) {
            @memcpy(stack_buf[0..pattern.len], pattern);
            return stack_buf[0..pattern.len];
        }
        if (self.allocator.dupe(u8, pattern)) |dup| {
            heap_out.* = dup;
            return dup;
        } else |_| {
            @memcpy(stack_buf, pattern[0..stack_buf.len]);
            return stack_buf[0..];
        }
    }

    pub fn checkAdblock(self: *const RuleEngine, domain: []const u8) ?[]const u8 {
        var pat_stack: [512]u8 = undefined;
        var pat_heap: ?[]u8 = null;
        var pat_slice: []const u8 = "";
        var matched = false;
        var lg_opt: ?*MatchLogger = null;

        {
            var non_const = @constCast(self);
            non_const.lock.lockShared();
            defer non_const.lock.unlockShared();

            if (self.adblock.count() == 0) return null;

            if (self.adblock.match(domain)) |res| {
                if (res.tag.eql(Tag.Adblock)) {
                    matched = true;
                    lg_opt = self.logger;
                    if (lg_opt != null) {
                        pat_slice = self.copyPatternForLog(res.pattern, &pat_stack, &pat_heap);
                    }
                }
            }
        }

        if (matched) {
            defer if (pat_heap) |ph| self.allocator.free(ph);
            if (lg_opt) |lg| {
                lg.log(domain, Tag.Adblock, pat_slice);
            }
            return "adblock";
        }
        return null;
    }

    pub fn getTag(self: *const RuleEngine, domain: []const u8, default_tag: Tag) Tag {
        var pat_stack: [512]u8 = undefined;
        var pat_heap: ?[]u8 = null;
        var pat_slice: []const u8 = "none";
        var result_tag = default_tag;
        var lg_opt: ?*MatchLogger = null;

        {
            var non_const = @constCast(self);
            non_const.lock.lockShared();
            defer non_const.lock.unlockShared();

            lg_opt = self.logger;
            if (self.routing.count() > 0) {
                if (self.routing.match(domain)) |res| {
                    result_tag = res.tag;
                    if (lg_opt != null) {
                        pat_slice = self.copyPatternForLog(res.pattern, &pat_stack, &pat_heap);
                    }
                }
            }
        }

        defer if (pat_heap) |ph| self.allocator.free(ph);
        if (lg_opt) |lg| {
            lg.log(domain, result_tag, pat_slice);
        }
        return result_tag;
    }

    pub fn getTagWithRule(self: *const RuleEngine, domain: []const u8, default_tag: Tag) struct { tag: Tag, rule: ?[]const u8 } {
        var pat_stack: [512]u8 = undefined;
        var pat_heap: ?[]u8 = null;
        var pat_slice: []const u8 = "none";
        var result_tag = default_tag;
        var matched_rule: ?[]const u8 = null;
        var lg_opt: ?*MatchLogger = null;

        {
            var non_const = @constCast(self);
            non_const.lock.lockShared();
            defer non_const.lock.unlockShared();

            lg_opt = self.logger;
            if (self.routing.count() > 0) {
                if (self.routing.match(domain)) |res| {
                    result_tag = res.tag;
                    matched_rule = "matched";
                    if (lg_opt != null) {
                        pat_slice = self.copyPatternForLog(res.pattern, &pat_stack, &pat_heap);
                    }
                }
            }
        }

        defer if (pat_heap) |ph| self.allocator.free(ph);
        if (lg_opt) |lg| {
            lg.log(domain, result_tag, pat_slice);
        }
        return .{ .tag = result_tag, .rule = matched_rule };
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
            matcher.compact();
            return;
        }

        const is_yaml = if (comptime enable_yaml)
            (std.mem.endsWith(u8, clean_path, ".yaml") or std.mem.endsWith(u8, clean_path, ".yml"))
        else
            false;

        if (std.mem.eql(u8, clean_path, "-")) {
            self.stdin_lock.lock();
            if (self.cached_stdin) |cached| {
                self.stdin_lock.unlock();
                try self.parseContent(matcher, cached, target_tag, is_yaml, is_adblock);
                matcher.compact();
                return;
            }
            var stdin_content = std.ArrayListUnmanaged(u8).empty;
            defer stdin_content.deinit(self.allocator);
            {
                errdefer self.stdin_lock.unlock();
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
                    try stdin_content.appendSlice(self.allocator, stdin_chunk[0..n]);
                }
                self.cached_stdin = self.allocator.dupe(u8, stdin_content.items) catch null;
            }
            self.stdin_lock.unlock();
            try self.parseContent(matcher, stdin_content.items, target_tag, is_yaml, is_adblock);
            matcher.compact();
            return;
        }

        var path_z: [std.fs.max_path_bytes:0]u8 = undefined;
        if (clean_path.len >= path_z.len) return error.NameTooLong;
        @memcpy(path_z[0..clean_path.len], clean_path);
        path_z[clean_path.len] = 0;

        const res = os_compat.linux.open(&path_z, .{ .ACCMODE = .RDONLY }, 0);
        const signed_res: isize = @bitCast(res);
        if (signed_res < 0) return error.FileNotFound;
        const fd: i32 = @intCast(signed_res);
        defer _ = os_compat.linux.close(fd);

        const max_line_bytes: usize = 256 * 1024;
        var leftover = std.ArrayListUnmanaged(u8).empty;
        defer leftover.deinit(self.allocator);

        var in_rule_array = false;
        const effective_yaml = if (comptime enable_yaml) is_yaml else false;

        var chunk: [4096]u8 = undefined;
        while (true) {
            const rc = os_compat.linux.read(fd, &chunk, chunk.len);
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
        matcher.compact();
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
        var line = stripComment(line_raw);
        line = std.mem.trim(u8, line, " \t\r\n");
        if (line.len == 0 or std.mem.startsWith(u8, line, "//")) return;

        if ((comptime enable_yaml) and is_yaml) {
            if (std.mem.eql(u8, line, "payload:") or std.mem.eql(u8, line, "rules:")) {
                in_rule_array.* = true;
                return;
            }
            const is_indented = line_raw.len > 0 and (line_raw[0] == ' ' or line_raw[0] == '\t');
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
                    try matcher.addRegex(regex_pat, tag, item);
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
    const cur = std.mem.trim(u8, value, " \t\r\n");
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
    if (containsIgnoreCase(line, "DOMAIN-REGEX,")) {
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
    try std.testing.expect(engine.getTag("has-secretword-here.com", Tag.Proxy).eql(Tag.Direct));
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
    try std.testing.expect(engine.checkAdblock("sub.trackingserver.net") != null);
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
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    const log_path = "/tmp/test_polardns_match.log";
    const log_path_z = "/tmp/test_polardns_match.log\x00";
    defer _ = os_compat.linux.unlink(log_path_z.ptr);

    const logger = try MatchLogger.init(allocator, log_path);
    engine.setLogger(logger);

    try engine.parseContent(&engine.routing, "google.com @proxy\n", Tag.Direct, false, false);
    _ = engine.getTag("google.com", Tag.Direct);

    // Reopen log file (log rotation)
    try logger.reopen();
    _ = engine.getTag("google.com", Tag.Direct);

    // Verify log file has content
    const fd_res = os_compat.linux.open(log_path_z.ptr, .{ .ACCMODE = .RDONLY }, 0);
    const fd: i32 = @intCast(fd_res);
    try std.testing.expect(fd >= 0);
    var buf: [256]u8 = undefined;
    const n = os_compat.linux.read(fd, &buf, buf.len);
    _ = os_compat.linux.close(fd);

    try std.testing.expect(n > 0);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "google.com,proxy,google.com") != null);
}

test "rule_engine DOMAIN-REGEX parsing and matching" {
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
    const log_path = "/tmp/test_polardns_long_match.log";
    const log_path_z = "/tmp/test_polardns_long_match.log\x00";
    defer _ = os_compat.linux.unlink(log_path_z.ptr);

    const logger = try MatchLogger.init(allocator, log_path);
    engine.setLogger(logger);

    const a100 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const long_rule = "DOMAIN-REGEX," ++ a100 ++ a100 ++ a100 ++ a100 ++ a100 ++ a100;
    logger.log("long.example.com", Tag.Proxy, long_rule);
    logger.flush();

    const fd_res = os_compat.linux.open(log_path_z.ptr, .{ .ACCMODE = .RDONLY }, 0);
    const fd: i32 = @intCast(fd_res);
    try std.testing.expect(fd >= 0);
    defer _ = os_compat.linux.close(fd);
    var buf: [1024]u8 = undefined;
    const n_raw = os_compat.linux.read(fd, &buf, buf.len);
    const n: usize = @intCast(n_raw);
    try std.testing.expect(n > 600);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], long_rule) != null);
}

test "rule_engine setLogger overwrite frees prior logger and streaming loadRoutingFile across 4KB" {
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    const p1 = "/tmp/test_polardns_logger_1.log";
    const p1_z = "/tmp/test_polardns_logger_1.log\x00";
    const p2 = "/tmp/test_polardns_logger_2.log";
    const p2_z = "/tmp/test_polardns_logger_2.log\x00";
    defer {
        _ = os_compat.linux.unlink(p1_z.ptr);
        _ = os_compat.linux.unlink(p2_z.ptr);
    }

    const l1 = try MatchLogger.init(allocator, p1);
    const l2 = try MatchLogger.init(allocator, p2);
    engine.setLogger(l1);
    // Overwriting with l2 must deinit/free l1 (std.testing.allocator verifies zero leak).
    engine.setLogger(l2);

    // Streaming file load > 4KB across chunk boundary
    const rule_path = "/tmp/test_polardns_stream_rules.txt";
    const rule_path_z = "/tmp/test_polardns_stream_rules.txt\x00";
    defer _ = os_compat.linux.unlink(rule_path_z.ptr);

    const fd_res = os_compat.linux.open(rule_path_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    const fd: i32 = @intCast(fd_res);
    try std.testing.expect(fd >= 0);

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
