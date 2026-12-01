const std = @import("std");
const os_compat = @import("../os_compat.zig");
const parser = @import("../dns/parser.zig");

const STACK_PATH_CAP: usize = @min(std.fs.max_path_bytes, 4096);
pub const DNS_NAME_MAXLEN: usize = 253;
pub const DNS_NAME_LABEL_MAXLEN: usize = 63;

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

pub const IpAddr = union(enum) {
    v4: [4]u8,
    v6: [16]u8,
};

pub fn IpList(comptime T: type) type {
    return union(enum) {
        single: T,
        multi: std.ArrayList(T),

        pub fn initSingle(val: T) @This() {
            return .{ .single = val };
        }

        pub fn deinit(self: *@This(), allocator: std.mem.Allocator) void {
            switch (self.*) {
                .single => {},
                .multi => |*list| list.deinit(allocator),
            }
        }

        pub fn slice(self: *const @This()) []const T {
            return switch (self.*) {
                .single => |*val| blk: {
                    const ptr: [*]const T = @ptrCast(val);
                    break :blk ptr[0..1];
                },
                .multi => |*list| list.items,
            };
        }

        pub fn appendUnique(self: *@This(), allocator: std.mem.Allocator, val: T) !void {
            switch (self.*) {
                .single => |existing| {
                    if (std.mem.eql(u8, &existing, &val)) return;
                    var list: std.ArrayList(T) = .empty;
                    errdefer list.deinit(allocator);
                    try list.ensureTotalCapacity(allocator, 2);
                    list.appendAssumeCapacity(existing);
                    list.appendAssumeCapacity(val);
                    self.* = .{ .multi = list };
                },
                .multi => |*list| {
                    for (list.items) |existing| {
                        if (std.mem.eql(u8, &existing, &val)) return;
                    }
                    try list.append(allocator, val);
                },
            }
        }
    };
}

pub const Hosts = struct {
    allocator: std.mem.Allocator,
    string_arena: std.heap.ArenaAllocator,
    lock: RwLock = .{},
    v4: std.StringHashMap(IpList([4]u8)),
    v6: std.StringHashMap(IpList([16]u8)),
    ptr4: std.AutoHashMap([4]u8, []const u8),
    ptr6: std.AutoHashMap([16]u8, []const u8),
    enabled: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    frozen: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    no_ipv6: bool = false,
    ttl: u32 = 3600,

    pub fn init(allocator: std.mem.Allocator) Hosts {
        return .{
            .allocator = allocator,
            .string_arena = std.heap.ArenaAllocator.init(allocator),
            .v4 = std.StringHashMap(IpList([4]u8)).init(allocator),
            .v6 = std.StringHashMap(IpList([16]u8)).init(allocator),
            .ptr4 = std.AutoHashMap([4]u8, []const u8).init(allocator),
            .ptr6 = std.AutoHashMap([16]u8, []const u8).init(allocator),
        };
    }

    pub fn freeze(self: *Hosts) void {
        self.frozen.store(true, .release);
    }

    pub fn deinit(self: *Hosts) void {
        self.lock.lock();
        defer self.lock.unlock();

        var it4 = self.v4.iterator();
        while (it4.next()) |entry| {
            entry.value_ptr.deinit(self.allocator);
        }
        self.v4.deinit();

        var it6 = self.v6.iterator();
        while (it6.next()) |entry| {
            entry.value_ptr.deinit(self.allocator);
        }
        self.v6.deinit();

        self.ptr4.deinit();
        self.ptr6.deinit();
        self.string_arena.deinit();
    }

    pub fn normalizeDomain(domain: []const u8, out_buf: []u8) ?[]const u8 {
        var trimmed = std.mem.trim(u8, domain, " \t\r\n");
        if (trimmed.len > 1 and trimmed[trimmed.len - 1] == '.') {
            trimmed = trimmed[0 .. trimmed.len - 1];
        }
        if (trimmed.len == 0 or trimmed.len > DNS_NAME_MAXLEN or trimmed.len > out_buf.len) return null;

        var it = std.mem.splitScalar(u8, trimmed, '.');
        while (it.next()) |label| {
            if (label.len == 0 or label.len > DNS_NAME_LABEL_MAXLEN) return null;
        }

        for (trimmed, 0..) |c, i| {
            out_buf[i] = std.ascii.toLower(c);
        }
        return out_buf[0..trimmed.len];
    }

    pub fn addRecord(self: *Hosts, domain_raw: []const u8, ip: IpAddr) !void {
        self.lock.lock();
        defer self.lock.unlock();
        try self.addRecordLocked(domain_raw, ip);
    }

    fn addRecordLocked(self: *Hosts, domain_raw: []const u8, ip: IpAddr) !void {
        var buf: [256]u8 = undefined;
        const norm = normalizeDomain(domain_raw, &buf) orelse return;

        const arena_alloc = self.string_arena.allocator();
        switch (ip) {
            .v4 => |ipv4| {
                const gop = try self.v4.getOrPut(norm);
                if (!gop.found_existing) {
                    errdefer _ = self.v4.remove(norm);
                    const owned_key = self.v6.getKey(norm) orelse try arena_alloc.dupe(u8, norm);
                    gop.key_ptr.* = owned_key;
                    gop.value_ptr.* = IpList([4]u8).initSingle(ipv4);
                } else {
                    try gop.value_ptr.appendUnique(self.allocator, ipv4);
                }
                self.enabled.store(true, .release);

                // Reverse PTR
                if (!self.ptr4.contains(ipv4)) {
                    var wire_chk: [255]u8 = undefined;
                    if (encodeWireName(norm, &wire_chk) != null) {
                        const shared_domain = self.v4.getKey(norm) orelse try arena_alloc.dupe(u8, norm);
                        try self.ptr4.put(ipv4, shared_domain);
                    }
                }
            },
            .v6 => |ipv6| {
                const gop = try self.v6.getOrPut(norm);
                if (!gop.found_existing) {
                    errdefer _ = self.v6.remove(norm);
                    const owned_key = self.v4.getKey(norm) orelse try arena_alloc.dupe(u8, norm);
                    gop.key_ptr.* = owned_key;
                    gop.value_ptr.* = IpList([16]u8).initSingle(ipv6);
                } else if (!self.no_ipv6) {
                    try gop.value_ptr.appendUnique(self.allocator, ipv6);
                }
                self.enabled.store(true, .release);

                if (self.no_ipv6) return;

                // Reverse PTR
                if (!self.ptr6.contains(ipv6)) {
                    var wire_chk: [255]u8 = undefined;
                    if (encodeWireName(norm, &wire_chk) != null) {
                        const shared_domain = self.v6.getKey(norm) orelse try arena_alloc.dupe(u8, norm);
                        try self.ptr6.put(ipv6, shared_domain);
                    }
                }
            },
        }
    }

    const ParsedHostRecord = struct {
        domain: []const u8,
        ip: IpAddr,
    };

    fn parseLineToBatch(
        batch_arena: std.mem.Allocator,
        batch: *std.ArrayListUnmanaged(ParsedHostRecord),
        raw_line: []const u8,
    ) !void {
        var line = raw_line;
        if (std.mem.startsWith(u8, line, "\xEF\xBB\xBF")) {
            line = line[3..];
        }
        if (std.mem.indexOfScalar(u8, line, '#')) |idx| {
            line = line[0..idx];
        }
        line = std.mem.trim(u8, line, " \t\r\n");
        if (line.len == 0) return;

        var tok_it = std.mem.tokenizeAny(u8, line, " \t");
        const ip_str = tok_it.next() orelse return;
        const ip = parseIp(ip_str) orelse return;

        while (tok_it.next()) |domain| {
            const duped = try batch_arena.dupe(u8, domain);
            try batch.append(batch_arena, .{ .domain = duped, .ip = ip });
        }
    }

    fn flushBatchLocked(self: *Hosts, batch: []const ParsedHostRecord) !void {
        if (batch.len == 0) return;
        self.lock.lock();
        defer self.lock.unlock();
        for (batch) |rec| {
            try self.addRecordLocked(rec.domain, rec.ip);
        }
    }

    pub fn loadFromFile(self: *Hosts, path: []const u8) !void {
        const max_file_bytes: usize = 64 * 1024 * 1024; // 64 MiB max file size
        const max_line_bytes: usize = 64 * 1024; // 64 KiB max line length
        const BATCH_FLUSH_THRESHOLD: usize = 4096;

        var path_z: [STACK_PATH_CAP:0]u8 = undefined;
        if (path.len >= path_z.len) return error.NameTooLong;
        @memcpy(path_z[0..path.len], path);
        path_z[path.len] = 0;

        const res = os_compat.linux.open(&path_z, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        const signed_res: isize = @bitCast(res);
        if (signed_res < 0) return error.FileNotFound;
        const fd: i32 = @intCast(signed_res);
        defer _ = os_compat.linux.close(fd);

        var line_buf = std.ArrayListUnmanaged(u8).empty;
        defer line_buf.deinit(self.allocator);

        var batch_arena = std.heap.ArenaAllocator.init(self.allocator);
        defer batch_arena.deinit();
        var batch = std.ArrayListUnmanaged(ParsedHostRecord).empty;

        var chunk: [4096]u8 = undefined;
        var total_read: usize = 0;
        var line_overflow = false;
        var saw_eof = false;

        while (total_read < max_file_bytes) {
            const to_read = @min(chunk.len, max_file_bytes - total_read);
            const rc = os_compat.linux.read(fd, &chunk, to_read);
            const n_signed: isize = @bitCast(rc);
            if (n_signed < 0) {
                if (os_compat.linux.errno(rc) == .INTR) continue;
                return error.ReadFailed;
            }
            if (n_signed == 0) {
                saw_eof = true;
                break;
            }

            const n: usize = @intCast(n_signed);
            total_read += n;
            const data = chunk[0..n];

            var start: usize = 0;
            while (start < data.len) {
                if (std.mem.indexOfScalarPos(u8, data, start, '\n')) |nl| {
                    const seg = data[start..nl];
                    if (!line_overflow) {
                        if (line_buf.items.len == 0) {
                            try parseLineToBatch(batch_arena.allocator(), &batch, seg);
                        } else if (line_buf.items.len + seg.len <= max_line_bytes) {
                            try line_buf.appendSlice(self.allocator, seg);
                            try parseLineToBatch(batch_arena.allocator(), &batch, line_buf.items);
                        }
                    }
                    line_buf.clearRetainingCapacity();
                    line_overflow = false;
                    start = nl + 1;
                    if (batch.items.len >= BATCH_FLUSH_THRESHOLD) {
                        try self.flushBatchLocked(batch.items);
                        batch = .empty;
                        _ = batch_arena.reset(.retain_capacity);
                    }
                } else {
                    const rem = data[start..];
                    if (!line_overflow) {
                        if (line_buf.items.len + rem.len <= max_line_bytes) {
                            try line_buf.appendSlice(self.allocator, rem);
                        } else {
                            line_buf.clearRetainingCapacity();
                            line_overflow = true;
                        }
                    }
                    break;
                }
            }
        }

        // Only parse an unterminated trailing line if EOF was actually reached (not truncated at max_file_bytes).
        if (line_buf.items.len > 0 and !line_overflow and saw_eof) {
            try parseLineToBatch(batch_arena.allocator(), &batch, line_buf.items);
        }
        try self.flushBatchLocked(batch.items);
    }

    pub fn parseContent(self: *Hosts, content: []const u8) !void {
        self.lock.lock();
        defer self.lock.unlock();

        var line_it = std.mem.splitScalar(u8, content, '\n');
        while (line_it.next()) |raw_line| {
            try self.parseLineLocked(raw_line);
        }
    }

    fn parseLineLocked(self: *Hosts, raw_line: []const u8) !void {
        var line = raw_line;
        if (std.mem.startsWith(u8, line, "\xEF\xBB\xBF")) {
            line = line[3..];
        }
        if (std.mem.indexOfScalar(u8, line, '#')) |idx| {
            line = line[0..idx];
        }
        line = std.mem.trim(u8, line, " \t\r\n");
        if (line.len == 0) return;

        var tok_it = std.mem.tokenizeAny(u8, line, " \t");
        const ip_str = tok_it.next() orelse return;

        const ip = parseIp(ip_str) orelse return;

        while (tok_it.next()) |domain| {
            try self.addRecordLocked(domain, ip);
        }
    }

    pub fn initFromArgs(self: *Hosts, args: []const []const u8) !void {
        self.lock.lock();
        defer self.lock.unlock();

        for (args) |arg| {
            const eq_idx = std.mem.indexOfScalar(u8, arg, '=') orelse continue;
            const names_part = arg[0..eq_idx];
            const ips_part = arg[eq_idx + 1 ..];

            var stack_ips: [16]IpAddr = undefined;
            var stack_count: usize = 0;
            var extra_ips = std.ArrayListUnmanaged(IpAddr).empty;
            defer extra_ips.deinit(self.allocator);

            var ip_it = std.mem.splitScalar(u8, ips_part, ',');
            while (ip_it.next()) |raw_ip| {
                const ip_trim = std.mem.trim(u8, raw_ip, " \t\r\n");
                if (ip_trim.len == 0) continue;
                if (parseIp(ip_trim)) |parsed_ip| {
                    if (stack_count < stack_ips.len) {
                        stack_ips[stack_count] = parsed_ip;
                        stack_count += 1;
                    } else {
                        try extra_ips.append(self.allocator, parsed_ip);
                    }
                }
            }

            var name_it = std.mem.splitScalar(u8, names_part, ',');
            while (name_it.next()) |raw_name| {
                const name_trim = std.mem.trim(u8, raw_name, " \t\r\n");
                if (name_trim.len == 0) continue;
                for (stack_ips[0..stack_count]) |ip| {
                    try self.addRecordLocked(name_trim, ip);
                }
                for (extra_ips.items) |ip| {
                    try self.addRecordLocked(name_trim, ip);
                }
            }
        }
    }

    /// Zero-alloc lookup path using a caller-supplied pre-normalized lowercase domain (without trailing dot).
    pub fn buildResponseNormalized(self: *Hosts, query: []const u8, norm: []const u8, qtype: u16, out_allocator: std.mem.Allocator) !?[]u8 {
        if (!self.enabled.load(.acquire)) return null;
        if (qtype != 1 and qtype != 28 and qtype != 12) return null;
        if (query.len < 12 or norm.len == 0 or norm.len > DNS_NAME_MAXLEN) return null;

        const is_frozen = self.frozen.load(.acquire);
        if (!is_frozen) self.lock.lockShared();
        defer if (!is_frozen) self.lock.unlockShared();

        if (qtype == 1) { // A
            if (self.v4.getPtr(norm)) |ips| {
                const items = ips.slice();
                if (items.len > 0) {
                    const qctx = getQuestionCtx(query) orelse return null;
                    return try synthesizeResponseA(out_allocator, query[0..12], query[12..qctx.q_end], items, self.ttl, qctx.include_opt);
                }
            }
            if (self.v6.contains(norm)) {
                const qctx = getQuestionCtx(query) orelse return null;
                return try synthesizeEmptyReplyWithOpt(out_allocator, query[0..12], query[12..qctx.q_end], qctx.include_opt);
            }
        } else if (qtype == 28) { // AAAA
            if (self.no_ipv6) {
                // If domain exists in either v4 or v6, return empty NODATA reply
                if (self.v4.contains(norm) or self.v6.contains(norm)) {
                    const qctx = getQuestionCtx(query) orelse return null;
                    return try synthesizeEmptyReplyWithOpt(out_allocator, query[0..12], query[12..qctx.q_end], qctx.include_opt);
                }
                return null;
            }

            if (self.v6.getPtr(norm)) |ips| {
                const items = ips.slice();
                if (items.len > 0) {
                    const qctx = getQuestionCtx(query) orelse return null;
                    return try synthesizeResponseAAAA(out_allocator, query[0..12], query[12..qctx.q_end], items, self.ttl, qctx.include_opt);
                }
            }
            if (self.v4.contains(norm)) {
                const qctx = getQuestionCtx(query) orelse return null;
                return try synthesizeEmptyReplyWithOpt(out_allocator, query[0..12], query[12..qctx.q_end], qctx.include_opt);
            }
        } else if (qtype == 12) { // PTR
            if (parseReverseIpv4(norm)) |ipv4| {
                if (self.ptr4.get(ipv4)) |target_domain| {
                    const qctx = getQuestionCtx(query) orelse return null;
                    return try synthesizeResponsePTR(out_allocator, query[0..12], query[12..qctx.q_end], target_domain, self.ttl, qctx.include_opt);
                }
            } else if (!self.no_ipv6) {
                if (parseReverseIpv6(norm)) |ipv6| {
                    if (self.ptr6.get(ipv6)) |target_domain| {
                        const qctx = getQuestionCtx(query) orelse return null;
                        return try synthesizeResponsePTR(out_allocator, query[0..12], query[12..qctx.q_end], target_domain, self.ttl, qctx.include_opt);
                    }
                }
            }
        }

        return null;
    }

    pub fn buildResponse(self: *Hosts, query: []const u8, domain_raw: []const u8, qtype: u16, out_allocator: std.mem.Allocator) !?[]u8 {
        if (!self.enabled.load(.acquire)) return null;
        if (qtype != 1 and qtype != 28 and qtype != 12) return null;
        if (query.len < 12) return null;

        var buf: [256]u8 = undefined;
        const norm = normalizeDomain(domain_raw, &buf) orelse return null;
        return self.buildResponseNormalized(query, norm, qtype, out_allocator);
    }

    pub fn getIps(self: *Hosts, domain_raw: []const u8, qtype: u16, out: []IpAddr) usize {
        if (!self.enabled.load(.acquire)) return 0;

        var buf: [256]u8 = undefined;
        const norm = normalizeDomain(domain_raw, &buf) orelse return 0;

        const is_frozen = self.frozen.load(.acquire);
        if (!is_frozen) self.lock.lockShared();
        defer if (!is_frozen) self.lock.unlockShared();

        var count: usize = 0;
        if (qtype == 1) {
            if (self.v4.getPtr(norm)) |ips| {
                for (ips.slice()) |ip| {
                    if (count < out.len) {
                        out[count] = .{ .v4 = ip };
                        count += 1;
                    }
                }
            }
        } else if (qtype == 28 and !self.no_ipv6) {
            if (self.v6.getPtr(norm)) |ips| {
                for (ips.slice()) |ip| {
                    if (count < out.len) {
                        out[count] = .{ .v6 = ip };
                        count += 1;
                    }
                }
            }
        }
        return count;
    }
};

var global_hosts_instance: ?Hosts = null;
var global_hosts_lock: RwLock = .{};

pub fn getGlobalHosts(allocator: std.mem.Allocator) *Hosts {
    global_hosts_lock.lock();
    defer global_hosts_lock.unlock();
    if (global_hosts_instance == null) {
        global_hosts_instance = Hosts.init(allocator);
    }
    return &global_hosts_instance.?;
}

pub fn deinitGlobalHosts() void {
    global_hosts_lock.lock();
    defer global_hosts_lock.unlock();
    if (global_hosts_instance) |*gh| {
        gh.deinit();
        global_hosts_instance = null;
    }
}

pub fn parseIp(str: []const u8) ?IpAddr {
    if (std.Io.net.Ip4Address.parse(str, 0)) |ip4| {
        return .{ .v4 = ip4.bytes };
    } else |_| {}

    if (std.Io.net.Ip6Address.parse(str, 0)) |ip6| {
        return .{ .v6 = ip6.bytes };
    } else |_| {}

    return null;
}

inline fn queryHasOpt(query: []const u8, q_end: usize) bool {
    if (comptime @hasDecl(parser, "hasEdnsOptAt")) {
        return parser.hasEdnsOptAt(query, q_end);
    }
    return parser.parseOpt(query) != null;
}

const QuestionCtx = struct {
    q_end: usize,
    include_opt: bool,
};

fn getQuestionCtx(query: []const u8) ?QuestionCtx {
    const q_info = getQuestionInfo(query) orelse return null;
    if (q_info.first_qclass != 1) return null;
    return .{
        .q_end = q_info.q_end,
        .include_opt = queryHasOpt(query, q_info.q_end),
    };
}

pub fn parseReverseIpv4(domain: []const u8) ?[4]u8 {
    const suffix = "in-addr.arpa";
    if (!std.ascii.endsWithIgnoreCase(domain, suffix)) return null;
    const prefix_len = domain.len - suffix.len;
    if (prefix_len == 0 or domain[prefix_len - 1] != '.') return null;
    const ip_part = domain[0 .. prefix_len - 1];

    var octets: [4]u8 = undefined;
    var idx: usize = 0;
    var it = std.mem.splitScalar(u8, ip_part, '.');
    while (it.next()) |part| {
        if (idx >= 4 or part.len == 0 or part.len > 3) return null;
        for (part) |c| {
            if (!std.ascii.isDigit(c)) return null;
        }
        const val = std.fmt.parseInt(u8, part, 10) catch return null;
        octets[idx] = val;
        idx += 1;
    }
    if (idx != 4) return null;
    // octets are reversed: e.g. "4.3.2.1" -> 1.2.3.4
    return [4]u8{ octets[3], octets[2], octets[1], octets[0] };
}

pub fn parseReverseIpv6(domain: []const u8) ?[16]u8 {
    const suffix = "ip6.arpa";
    if (!std.ascii.endsWithIgnoreCase(domain, suffix)) return null;
    const prefix_len = domain.len - suffix.len;
    if (prefix_len == 0 or domain[prefix_len - 1] != '.') return null;
    const nibble_part = domain[0 .. prefix_len - 1];

    var nibbles: [32]u8 = undefined;
    var idx: usize = 0;
    var it = std.mem.splitScalar(u8, nibble_part, '.');
    while (it.next()) |part| {
        if (idx >= 32 or part.len != 1 or !std.ascii.isHex(part[0])) return null;
        const n = std.fmt.parseInt(u8, part, 16) catch return null;
        nibbles[idx] = n;
        idx += 1;
    }
    if (idx != 32) return null;

    // Nibbles in reverse order:
    // Nibble 0 is the least significant nibble of byte 15.
    var bytes: [16]u8 = undefined;
    for (0..16) |i| {
        const low_nibble = nibbles[i * 2];
        const high_nibble = nibbles[i * 2 + 1];
        bytes[15 - i] = (high_nibble << 4) | low_nibble;
    }
    return bytes;
}

fn skipDnsName(packet: []const u8, start: usize) ?usize {
    var idx: usize = start;
    var wire_len: usize = 0;
    var hops: usize = 0;
    const MAX_DNS_COMPRESSION_HOPS: usize = 128;
    while (idx < packet.len and hops < MAX_DNS_COMPRESSION_HOPS) : (hops += 1) {
        const b = packet[idx];
        if (b == 0) {
            wire_len += 1;
            if (wire_len > 255) return null;
            return idx + 1;
        }
        // Reject compression pointers (0xC0) and reserved label bits (0x40/0x80)
        if ((b & 0xC0) != 0) return null;
        wire_len += 1 + @as(usize, b);
        if (wire_len > 254) return null;
        if (idx + 1 + b > packet.len) return null;
        idx += 1 + b;
    }
    return null;
}

fn getQuestionInfo(packet: []const u8) ?struct { q_end: usize, first_qclass: u16 } {
    if (packet.len < 12) return null;
    const qdcount = std.mem.readInt(u16, packet[4..6], .big);
    if (qdcount == 0) return null;
    var idx: usize = 12;
    var first_qclass: u16 = 0;
    var q: u16 = 0;
    while (q < qdcount) : (q += 1) {
        const name_end = skipDnsName(packet, idx) orelse return null;
        if (name_end + 4 > packet.len) return null;
        if (q == 0) {
            first_qclass = std.mem.readInt(u16, packet[name_end + 2 ..][0..2], .big);
        }
        idx = name_end + 4;
    }
    return .{ .q_end = idx, .first_qclass = first_qclass };
}

fn getQuestionEnd(packet: []const u8) ?usize {
    const info = getQuestionInfo(packet) orelse return null;
    return info.q_end;
}

pub fn encodeWireName(domain: []const u8, out: []u8) ?usize {
    const max_len = @min(out.len, 255);
    if (max_len == 0) return null;

    const trimmed = if (domain.len > 0 and domain[domain.len - 1] == '.')
        domain[0 .. domain.len - 1]
    else
        domain;

    var out_idx: usize = 0;
    if (trimmed.len > 0) {
        var it = std.mem.splitScalar(u8, trimmed, '.');
        while (it.next()) |label| {
            if (label.len == 0 or label.len > 63) return null;
            if (out_idx + 1 + label.len >= max_len) return null;
            out[out_idx] = @intCast(label.len);
            out_idx += 1;
            @memcpy(out[out_idx .. out_idx + label.len], label);
            out_idx += label.len;
        }
    }
    if (out_idx >= max_len) return null;
    out[out_idx] = 0;
    return out_idx + 1;
}

fn initResponseHeader(out: []u8, query_header: []const u8, q_bytes: []const u8, ancount: u16) void {
    @memcpy(out[0..2], query_header[0..2]); // TXID
    // QR=1, AA=0, TC=0, preserve OPCODE + RD
    out[2] = (query_header[2] & 0x79) | 0x80;
    // RA=1, clear AD/Z, preserve CD, RCODE=0 (NOERROR)
    out[3] = (query_header[3] & 0x10) | 0x80;

    @memcpy(out[4..6], query_header[4..6]); // QDCOUNT
    std.mem.writeInt(u16, out[6..8][0..2], ancount, .big); // ANCOUNT
    std.mem.writeInt(u16, out[8..10][0..2], 0, .big); // NSCOUNT
    std.mem.writeInt(u16, out[10..12][0..2], 0, .big); // ARCOUNT

    @memcpy(out[12 .. 12 + q_bytes.len], q_bytes);
}

const EDNS_OPT_LEN: usize = 11;

fn appendEdnsOptRecord(out: []u8, pos: usize) void {
    if (pos + EDNS_OPT_LEN > out.len) return;
    out[pos] = 0x00; // Root name (.)
    std.mem.writeInt(u16, out[pos + 1 ..][0..2], 41, .big); // TYPE_OPT
    std.mem.writeInt(u16, out[pos + 3 ..][0..2], 1232, .big); // UDP payload size
    std.mem.writeInt(u32, out[pos + 5 ..][0..4], 0, .big); // Extended RCODE / Version / Flags = 0
    std.mem.writeInt(u16, out[pos + 9 ..][0..2], 0, .big); // RDLEN = 0
    std.mem.writeInt(u16, out[10..12], 1, .big); // ARCOUNT = 1
}

fn synthesizeResponseA(allocator: std.mem.Allocator, query_header: []const u8, q_bytes: []const u8, ips: []const [4]u8, ttl: u32, include_opt: bool) ![]u8 {
    // 12 header + q_bytes.len + capped_ips.len * (2 name_ptr + 2 type + 2 class + 4 ttl + 2 rdlen + 4 ip)
    const count = @min(ips.len, std.math.maxInt(u16));
    const capped_ips = ips[0..count];
    const ans_record_len: usize = 16;
    const opt_len: usize = if (include_opt) EDNS_OPT_LEN else 0;
    const total_len = 12 + q_bytes.len + capped_ips.len * ans_record_len + opt_len;
    const out = try allocator.alloc(u8, total_len);

    initResponseHeader(out, query_header, q_bytes, @intCast(capped_ips.len));

    var cur = 12 + q_bytes.len;
    for (capped_ips) |ip| {
        out[cur + 0] = 0xc0; // Name pointer to question qname at offset 12
        out[cur + 1] = 0x0c;
        std.mem.writeInt(u16, out[cur + 2 .. cur + 4][0..2], 1, .big); // TYPE A
        std.mem.writeInt(u16, out[cur + 4 .. cur + 6][0..2], 1, .big); // CLASS IN
        std.mem.writeInt(u32, out[cur + 6 .. cur + 10][0..4], ttl, .big);
        std.mem.writeInt(u16, out[cur + 10 .. cur + 12][0..2], 4, .big); // RDLENGTH
        @memcpy(out[cur + 12 .. cur + 16], &ip);
        cur += ans_record_len;
    }

    if (include_opt) appendEdnsOptRecord(out, cur);
    return out;
}

fn synthesizeResponseAAAA(allocator: std.mem.Allocator, query_header: []const u8, q_bytes: []const u8, ips: []const [16]u8, ttl: u32, include_opt: bool) ![]u8 {
    const count = @min(ips.len, std.math.maxInt(u16));
    const capped_ips = ips[0..count];
    const ans_record_len: usize = 28;
    const opt_len: usize = if (include_opt) EDNS_OPT_LEN else 0;
    const total_len = 12 + q_bytes.len + capped_ips.len * ans_record_len + opt_len;
    const out = try allocator.alloc(u8, total_len);

    initResponseHeader(out, query_header, q_bytes, @intCast(capped_ips.len));

    var cur = 12 + q_bytes.len;
    for (capped_ips) |ip| {
        out[cur + 0] = 0xc0;
        out[cur + 1] = 0x0c;
        std.mem.writeInt(u16, out[cur + 2 .. cur + 4][0..2], 28, .big); // TYPE AAAA
        std.mem.writeInt(u16, out[cur + 4 .. cur + 6][0..2], 1, .big); // CLASS IN
        std.mem.writeInt(u32, out[cur + 6 .. cur + 10][0..4], ttl, .big);
        std.mem.writeInt(u16, out[cur + 10 .. cur + 12][0..2], 16, .big);
        @memcpy(out[cur + 12 .. cur + 28], &ip);
        cur += ans_record_len;
    }

    if (include_opt) appendEdnsOptRecord(out, cur);
    return out;
}

fn synthesizeResponsePTR(allocator: std.mem.Allocator, query_header: []const u8, q_bytes: []const u8, target_domain: []const u8, ttl: u32, include_opt: bool) ![]u8 {
    var wire_domain_buf: [256]u8 = undefined;
    const wire_len = encodeWireName(target_domain, &wire_domain_buf) orelse return error.InvalidTargetDomain;

    const ans_record_len = 12 + wire_len;
    const opt_len: usize = if (include_opt) EDNS_OPT_LEN else 0;
    const total_len = 12 + q_bytes.len + ans_record_len + opt_len;
    const out = try allocator.alloc(u8, total_len);

    initResponseHeader(out, query_header, q_bytes, 1);

    const cur = 12 + q_bytes.len;
    out[cur + 0] = 0xc0;
    out[cur + 1] = 0x0c;
    std.mem.writeInt(u16, out[cur + 2 .. cur + 4][0..2], 12, .big); // TYPE PTR
    std.mem.writeInt(u16, out[cur + 4 .. cur + 6][0..2], 1, .big); // CLASS IN
    std.mem.writeInt(u32, out[cur + 6 .. cur + 10][0..4], ttl, .big);
    std.mem.writeInt(u16, out[cur + 10 .. cur + 12][0..2], @intCast(wire_len), .big);
    @memcpy(out[cur + 12 .. cur + 12 + wire_len], wire_domain_buf[0..wire_len]);

    if (include_opt) appendEdnsOptRecord(out, cur + ans_record_len);
    return out;
}

fn synthesizeEmptyReplyWithOpt(allocator: std.mem.Allocator, query_header: []const u8, q_bytes: []const u8, include_opt: bool) ![]u8 {
    const opt_len: usize = if (include_opt) EDNS_OPT_LEN else 0;
    const total_len = 12 + q_bytes.len + opt_len;
    const out = try allocator.alloc(u8, total_len);

    initResponseHeader(out, query_header, q_bytes, 0);
    if (include_opt) appendEdnsOptRecord(out, 12 + q_bytes.len);
    return out;
}

pub fn synthesizeEmptyReply(allocator: std.mem.Allocator, query_header: []const u8, q_bytes: []const u8) ![]u8 {
    return synthesizeEmptyReplyWithOpt(allocator, query_header, q_bytes, false);
}

test "hosts parse content and synthesize A and AAAA" {
    const allocator = std.testing.allocator;
    var hosts = Hosts.init(allocator);
    defer hosts.deinit();

    const hosts_content =
        \\# comment line
        \\127.0.0.1 localhost myhost.local # inline comment
        \\::1 localhost ipv6host.local
        \\1.2.3.4 example.com
    ;
    try hosts.parseContent(hosts_content);

    // Build dummy DNS query for example.com (TYPE A = 1, CLASS IN = 1)
    // Wire: txid(2) + flags(2) + qd(2) + an(2) + ns(2) + ar(2) + \x07example\x03com\x00 + qtype(2) + qclass(2)
    const dummy_query_a = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";

    const resp_a = (try hosts.buildResponse(dummy_query_a, "example.com", 1, allocator)).?;
    defer allocator.free(resp_a);

    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, resp_a[6..8], .big)); // ANCOUNT = 1
    try std.testing.expectEqual([4]u8{ 1, 2, 3, 4 }, resp_a[resp_a.len - 4 ..][0..4].*);

    // Test AAAA query
    const dummy_query_aaaa = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x08ipv6host\x05local\x00\x00\x1c\x00\x01";
    const resp_aaaa = (try hosts.buildResponse(dummy_query_aaaa, "ipv6host.local", 28, allocator)).?;
    defer allocator.free(resp_aaaa);
    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, resp_aaaa[6..8], .big));
    try std.testing.expectEqual([16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, resp_aaaa[resp_aaaa.len - 16 ..][0..16].*);
}

test "hosts no_ipv6 filtering" {
    const allocator = std.testing.allocator;
    var hosts = Hosts.init(allocator);
    defer hosts.deinit();
    hosts.no_ipv6 = true;

    try hosts.addRecord("test.com", .{ .v4 = .{ 10, 0, 0, 1 } });

    const dummy_query_aaaa = "\x56\x78\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04test\x03com\x00\x00\x1c\x00\x01";
    const resp = (try hosts.buildResponse(dummy_query_aaaa, "test.com", 28, allocator)).?;
    defer allocator.free(resp);

    // Empty reply with ANCOUNT = 0
    try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, resp[6..8], .big));
    try std.testing.expectEqual(@as(u8, 0x00), resp[3] & 0x0f); // NOERROR
}

test "hosts initFromArgs and PTR reverse lookup" {
    const allocator = std.testing.allocator;
    var hosts = Hosts.init(allocator);
    defer hosts.deinit();

    const args = [_][]const u8{
        "server1.lan,srv1=192.168.1.10",
        "srv6=fe80::1",
    };
    try hosts.initFromArgs(&args);

    // Query PTR for 10.1.168.192.in-addr.arpa
    const dummy_ptr_query = "\xaa\xbb\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x0210\x011\x03168\x03192\x07in-addr\x04arpa\x00\x00\x0c\x00\x01";
    const resp_ptr = (try hosts.buildResponse(dummy_ptr_query, "10.1.168.192.in-addr.arpa", 12, allocator)).?;
    defer allocator.free(resp_ptr);

    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, resp_ptr[6..8], .big)); // ANCOUNT = 1
    // Wire name of server1.lan is \x07server1\x03lan\x00
    try std.testing.expect(std.mem.indexOf(u8, resp_ptr, "\x07server1\x03lan\x00") != null);
}

test "hosts file loading and case insensitivity" {
    const allocator = std.testing.allocator;
    var hosts = Hosts.init(allocator);
    defer hosts.deinit();

    const tmp_path = if (os_compat.is_windows) "test_polardns_hosts_file.txt" else "/tmp/test_polardns_hosts_file.txt";
    const path_z = if (os_compat.is_windows) "test_polardns_hosts_file.txt\x00" else "/tmp/test_polardns_hosts_file.txt\x00";
    defer _ = os_compat.linux.unlink(path_z.ptr);

    const fd_res = os_compat.linux.open(path_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    const fd_signed: isize = @bitCast(fd_res);
    try std.testing.expect(fd_signed >= 0);
    const fd: i32 = @intCast(fd_signed);
    {
        defer _ = os_compat.linux.close(fd);
        const content = "192.168.2.1 CaSe-TeSt.OrG.\n";
        const w_res = os_compat.linux.write(fd, content.ptr, content.len);
        const w_signed: isize = @bitCast(w_res);
        try std.testing.expectEqual(@as(isize, @intCast(content.len)), w_signed);
    }

    try hosts.loadFromFile(tmp_path);

    var ips: [4]IpAddr = undefined;
    const n = hosts.getIps("case-test.org", 1, &ips);
    try std.testing.expectEqual(@as(usize, 1), n);
    try std.testing.expectEqual([4]u8{ 192, 168, 2, 1 }, ips[0].v4);

    // Query with mixed case and trailing dot
    const dummy_query = "\x33\x44\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09case-test\x03org\x00\x00\x01\x00\x01";
    const resp = (try hosts.buildResponse(dummy_query, "CASE-TEST.ORG.", 1, allocator)).?;
    defer allocator.free(resp);
    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, resp[6..8], .big));
}

test "hosts default TTL 3600, AA=0 RA=1 preserve AD/CD, and QDCOUNT" {
    const allocator = std.testing.allocator;
    var hosts = Hosts.init(allocator);
    defer hosts.deinit();

    try std.testing.expectEqual(@as(u32, 3600), hosts.ttl);
    try hosts.addRecord("example.com", .{ .v4 = .{ 1, 2, 3, 4 } });

    // RD=1 (0x01) in byte 2, AD=1|CD=1 (0x30) in byte 3
    const q = "\x12\x34\x01\x30\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    const resp = (try hosts.buildResponse(q, "example.com", 1, allocator)).?;
    defer allocator.free(resp);

    // QR=1, AA=0, TC=0, RD=1 -> 0x81
    try std.testing.expectEqual(@as(u8, 0x81), resp[2]);
    // RA=1 (0x80) | preserved CD (0x10), cleared AD (0x20) -> 0x90
    try std.testing.expectEqual(@as(u8, 0x90), resp[3]);
    // Check TTL = 3600 (last 10 bytes: ttl(4) + rdlen(2) + ip(4))
    const ttl_off = resp.len - 10;
    try std.testing.expectEqual(@as(u32, 3600), std.mem.readInt(u32, resp[ttl_off..][0..4], .big));

    // QDCOUNT = 2
    const q2 = "\x12\x34\x01\x00\x00\x02\x00\x00\x00\x00\x00\x00" ++
        "\x07example\x03com\x00\x00\x01\x00\x01" ++
        "\x03foo\x03bar\x00\x00\x01\x00\x01";
    try std.testing.expectEqual(@as(?usize, q2.len), getQuestionEnd(q2));

    // QDCOUNT = 0 -> null
    const q0 = "\x12\x34\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    try std.testing.expect(getQuestionEnd(q0) == null);
}

test "hosts streaming loadFromFile across 4KB chunk boundary" {
    const allocator = std.testing.allocator;
    var hosts = Hosts.init(allocator);
    defer hosts.deinit();

    const tmp_path = if (os_compat.is_windows) "test_polardns_hosts_streaming_4k.txt" else "/tmp/test_polardns_hosts_streaming_4k.txt";
    const path_z = if (os_compat.is_windows) "test_polardns_hosts_streaming_4k.txt\x00" else "/tmp/test_polardns_hosts_streaming_4k.txt\x00";
    defer _ = os_compat.linux.unlink(path_z.ptr);

    const fd_res = os_compat.linux.open(path_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    const fd_signed: isize = @bitCast(fd_res);
    try std.testing.expect(fd_signed >= 0);
    const fd: i32 = @intCast(fd_signed);

    var buf = std.ArrayListUnmanaged(u8).empty;
    defer buf.deinit(allocator);
    {
        defer _ = os_compat.linux.close(fd);
        for (0..220) |i| {
            const line = try std.fmt.allocPrint(allocator, "10.0.{d}.{d} host-{d}.example.com\n", .{ i / 250, (i % 250) + 1, i });
            defer allocator.free(line);
            try buf.appendSlice(allocator, line);
        }
        // Last line without trailing newline
        try buf.appendSlice(allocator, "192.0.2.99 tail.example.org");

        var written: usize = 0;
        while (written < buf.items.len) {
            const w_res = os_compat.linux.write(fd, buf.items[written..].ptr, buf.items.len - written);
            const w_signed: isize = @bitCast(w_res);
            try std.testing.expect(w_signed > 0);
            written += @intCast(w_signed);
        }
    }

    try hosts.loadFromFile(tmp_path);

    var ips: [4]IpAddr = undefined;
    try std.testing.expectEqual(@as(usize, 1), hosts.getIps("host-0.example.com", 1, &ips));
    try std.testing.expectEqual(@as(usize, 1), hosts.getIps("host-219.example.com", 1, &ips));
    try std.testing.expectEqual(@as(usize, 1), hosts.getIps("tail.example.org", 1, &ips));
    try std.testing.expectEqual([4]u8{ 192, 0, 2, 99 }, ips[0].v4);
}

test "hosts buildResponseNormalized and no_ipv6 ptr6 memory optimization" {
    const allocator = std.testing.allocator;
    var hosts = Hosts.init(allocator);
    defer hosts.deinit();
    hosts.no_ipv6 = true;

    try hosts.addRecord("dual.example.com", .{ .v4 = .{ 10, 1, 2, 3 } });
    try hosts.addRecord("v6only.example.com", .{ .v6 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } });
    try hosts.addRecord("v6only.example.com", .{ .v6 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 } });

    // Under no_ipv6, ptr6 is skipped and v6only stores only a single NODATA sentinel entry
    try std.testing.expectEqual(@as(usize, 0), hosts.ptr6.count());
    try std.testing.expectEqual(@as(usize, 1), hosts.v6.getPtr("v6only.example.com").?.slice().len);

    // Pre-normalized A query matches
    const q_a = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04dual\x07example\x03com\x00\x00\x01\x00\x01";
    const resp_a = (try hosts.buildResponseNormalized(q_a, "dual.example.com", 1, allocator)).?;
    defer allocator.free(resp_a);
    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, resp_a[6..8], .big));

    // Pre-normalized A query on IPv6-only entry still synthesizes NODATA (ANCOUNT=0)
    const q_v6_a = "\x12\x35\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06v6only\x07example\x03com\x00\x00\x01\x00\x01";
    const resp_nodata = (try hosts.buildResponseNormalized(q_v6_a, "v6only.example.com", 1, allocator)).?;
    defer allocator.free(resp_nodata);
    try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, resp_nodata[6..8], .big));

    // Pre-normalized PTR query matches
    const q_ptr = "\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x013\x012\x011\x0210\x07in-addr\x04arpa\x00\x00\x0c\x00\x01";
    const resp_ptr = (try hosts.buildResponseNormalized(q_ptr, "3.2.1.10.in-addr.arpa", 12, allocator)).?;
    defer allocator.free(resp_ptr);
    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, resp_ptr[6..8], .big));
}

test "hosts initFromArgs supports more than 16 IPs and strict reverse PTR validation" {
    const allocator = std.testing.allocator;
    var hosts = Hosts.init(allocator);
    defer hosts.deinit();

    const args = [_][]const u8{
        "many.example.com=10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4,10.0.0.5,10.0.0.6,10.0.0.7,10.0.0.8,10.0.0.9,10.0.0.10,10.0.0.11,10.0.0.12,10.0.0.13,10.0.0.14,10.0.0.15,10.0.0.16,10.0.0.17,10.0.0.18",
    };
    try hosts.initFromArgs(&args);

    var out: [20]IpAddr = undefined;
    try std.testing.expectEqual(@as(usize, 18), hosts.getIps("many.example.com", 1, &out));

    // Reject underscore/plus in reverse PTR octets and invalid domain labels
    try std.testing.expect(parseReverseIpv4("+1.0.0.127.in-addr.arpa") == null);
    try std.testing.expect(parseReverseIpv4("1_0.0.0.127.in-addr.arpa") == null);
    try std.testing.expect(parseReverseIpv4("1.0.0.127.in-addr.arpa") != null);

    var norm_buf: [256]u8 = undefined;
    try std.testing.expect(Hosts.normalizeDomain(".", &norm_buf) == null);
    try std.testing.expect(Hosts.normalizeDomain("a..b.com", &norm_buf) == null);
}
