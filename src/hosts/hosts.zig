const std = @import("std");
const os_compat = @import("../os_compat.zig");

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

pub const Hosts = struct {
    allocator: std.mem.Allocator,
    lock: RwLock = .{},
    v4: std.StringHashMap(std.ArrayList([4]u8)),
    v6: std.StringHashMap(std.ArrayList([16]u8)),
    ptr4: std.AutoHashMap([4]u8, []const u8),
    ptr6: std.AutoHashMap([16]u8, []const u8),
    enabled: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    no_ipv6: bool = false,
    ttl: u32 = 3600,

    pub fn init(allocator: std.mem.Allocator) Hosts {
        return .{
            .allocator = allocator,
            .v4 = std.StringHashMap(std.ArrayList([4]u8)).init(allocator),
            .v6 = std.StringHashMap(std.ArrayList([16]u8)).init(allocator),
            .ptr4 = std.AutoHashMap([4]u8, []const u8).init(allocator),
            .ptr6 = std.AutoHashMap([16]u8, []const u8).init(allocator),
        };
    }

    pub fn deinit(self: *Hosts) void {
        self.lock.lock();
        defer self.lock.unlock();

        var it4 = self.v4.iterator();
        while (it4.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            entry.value_ptr.deinit(self.allocator);
        }
        self.v4.deinit();

        var it6 = self.v6.iterator();
        while (it6.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            entry.value_ptr.deinit(self.allocator);
        }
        self.v6.deinit();

        var it_ptr4 = self.ptr4.iterator();
        while (it_ptr4.next()) |entry| {
            self.allocator.free(entry.value_ptr.*);
        }
        self.ptr4.deinit();

        var it_ptr6 = self.ptr6.iterator();
        while (it_ptr6.next()) |entry| {
            self.allocator.free(entry.value_ptr.*);
        }
        self.ptr6.deinit();
    }

    pub fn normalizeDomain(domain: []const u8, out_buf: []u8) ?[]const u8 {
        var trimmed = std.mem.trim(u8, domain, " \t\r\n");
        trimmed = std.mem.trimEnd(u8, trimmed, ".");
        if (trimmed.len == 0 or trimmed.len > out_buf.len) return null;

        for (trimmed, 0..) |c, i| {
            out_buf[i] = std.ascii.toLower(c);
        }
        return out_buf[0..trimmed.len];
    }

    pub fn addRecord(self: *Hosts, domain_raw: []const u8, ip: IpAddr) !void {
        var buf: [256]u8 = undefined;
        const norm = normalizeDomain(domain_raw, &buf) orelse return;

        self.lock.lock();
        defer self.lock.unlock();

        switch (ip) {
            .v4 => |ipv4| {
                const gop = try self.v4.getOrPut(norm);
                if (!gop.found_existing) {
                    errdefer _ = self.v4.remove(norm);
                    const owned_key = try self.allocator.dupe(u8, norm);
                    gop.key_ptr.* = owned_key;
                    gop.value_ptr.* = std.ArrayList([4]u8).empty;
                }

                // Check duplicate
                var exists = false;
                for (gop.value_ptr.items) |existing_ip| {
                    if (std.mem.eql(u8, &existing_ip, &ipv4)) {
                        exists = true;
                        break;
                    }
                }
                if (!exists) {
                    try gop.value_ptr.append(self.allocator, ipv4);
                }

                // Reverse PTR
                if (!self.ptr4.contains(ipv4)) {
                    const owned_domain = try self.allocator.dupe(u8, norm);
                    errdefer self.allocator.free(owned_domain);
                    try self.ptr4.put(ipv4, owned_domain);
                }
            },
            .v6 => |ipv6| {
                const gop = try self.v6.getOrPut(norm);
                if (!gop.found_existing) {
                    errdefer _ = self.v6.remove(norm);
                    const owned_key = try self.allocator.dupe(u8, norm);
                    gop.key_ptr.* = owned_key;
                    gop.value_ptr.* = std.ArrayList([16]u8).empty;
                }

                var exists = false;
                for (gop.value_ptr.items) |existing_ip| {
                    if (std.mem.eql(u8, &existing_ip, &ipv6)) {
                        exists = true;
                        break;
                    }
                }
                if (!exists) {
                    try gop.value_ptr.append(self.allocator, ipv6);
                }

                // Reverse PTR
                if (!self.ptr6.contains(ipv6)) {
                    const owned_domain = try self.allocator.dupe(u8, norm);
                    errdefer self.allocator.free(owned_domain);
                    try self.ptr6.put(ipv6, owned_domain);
                }
            },
        }

        self.enabled.store(true, .release);
    }

    pub fn loadFromFile(self: *Hosts, path: []const u8) !void {
        var path_z: [std.fs.max_path_bytes:0]u8 = undefined;
        if (path.len >= path_z.len) return error.NameTooLong;
        @memcpy(path_z[0..path.len], path);
        path_z[path.len] = 0;

        const res = os_compat.linux.open(&path_z, .{ .ACCMODE = .RDONLY }, 0);
        const signed_res: isize = @bitCast(res);
        if (signed_res < 0) return error.FileNotFound;
        const fd: i32 = @intCast(signed_res);
        defer _ = os_compat.linux.close(fd);

        const max_line_bytes: usize = 256 * 1024;
        var leftover = std.ArrayListUnmanaged(u8).empty;
        defer leftover.deinit(self.allocator);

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
                    try self.parseLine(leftover.items);
                    leftover.clearRetainingCapacity();
                    data = data[nl + 1 ..];
                } else {
                    if (leftover.items.len + data.len > max_line_bytes) return error.LineTooLong;
                    try leftover.appendSlice(self.allocator, data);
                    continue;
                }
            }

            while (std.mem.indexOfScalar(u8, data, '\n')) |nl| {
                try self.parseLine(data[0..nl]);
                data = data[nl + 1 ..];
            }
            if (data.len > 0) {
                if (data.len > max_line_bytes) return error.LineTooLong;
                try leftover.appendSlice(self.allocator, data);
            }
        }

        if (leftover.items.len > 0) {
            try self.parseLine(leftover.items);
        }
    }

    pub fn parseContent(self: *Hosts, content: []const u8) !void {
        var line_it = std.mem.splitScalar(u8, content, '\n');
        while (line_it.next()) |raw_line| {
            try self.parseLine(raw_line);
        }
    }

    fn parseLine(self: *Hosts, raw_line: []const u8) !void {
        var line = raw_line;
        if (std.mem.indexOfScalar(u8, line, '#')) |idx| {
            line = line[0..idx];
        }
        line = std.mem.trim(u8, line, " \t\r\n");
        if (line.len == 0) return;

        var tok_it = std.mem.tokenizeAny(u8, line, " \t");
        const ip_str = tok_it.next() orelse return;

        const ip = parseIp(ip_str) orelse return;

        while (tok_it.next()) |domain| {
            try self.addRecord(domain, ip);
        }
    }


    pub fn initFromArgs(self: *Hosts, args: []const []const u8) !void {
        for (args) |arg| {
            const eq_idx = std.mem.indexOfScalar(u8, arg, '=') orelse continue;
            const names_part = arg[0..eq_idx];
            const ips_part = arg[eq_idx + 1 ..];

            var ip_list: [16]IpAddr = undefined;
            var ip_count: usize = 0;

            var ip_it = std.mem.splitScalar(u8, ips_part, ',');
            while (ip_it.next()) |raw_ip| {
                const ip_trim = std.mem.trim(u8, raw_ip, " \t\r\n");
                if (ip_trim.len == 0) continue;
                if (parseIp(ip_trim)) |parsed_ip| {
                    if (ip_count < ip_list.len) {
                        ip_list[ip_count] = parsed_ip;
                        ip_count += 1;
                    }
                }
            }

            var name_it = std.mem.splitScalar(u8, names_part, ',');
            while (name_it.next()) |raw_name| {
                const name_trim = std.mem.trim(u8, raw_name, " \t\r\n");
                if (name_trim.len == 0) continue;
                for (ip_list[0..ip_count]) |ip| {
                    try self.addRecord(name_trim, ip);
                }
            }
        }
    }

    pub fn buildResponse(self: *Hosts, query: []const u8, domain_raw: []const u8, qtype: u16, out_allocator: std.mem.Allocator) !?[]u8 {
        if (!self.enabled.load(.monotonic)) return null;
        if (query.len < 12) return null;

        var buf: [256]u8 = undefined;
        const norm = normalizeDomain(domain_raw, &buf) orelse return null;

        const q_end = getQuestionEnd(query) orelse return null;
        const q_bytes = query[12..q_end];

        self.lock.lockShared();
        defer self.lock.unlockShared();

        if (qtype == 1) { // A
            if (self.v4.get(norm)) |ips| {
                if (ips.items.len > 0) {
                    return try synthesizeResponseA(out_allocator, query[0..12], q_bytes, ips.items, self.ttl);
                }
            }
        } else if (qtype == 28) { // AAAA
            if (self.no_ipv6) {
                // If domain exists in either v4 or v6, return empty NODATA reply
                if (self.v4.contains(norm) or self.v6.contains(norm)) {
                    return try synthesizeEmptyReply(out_allocator, query[0..12], q_bytes);
                }
                return null;
            }

            if (self.v6.get(norm)) |ips| {
                if (ips.items.len > 0) {
                    return try synthesizeResponseAAAA(out_allocator, query[0..12], q_bytes, ips.items, self.ttl);
                }
            }
        } else if (qtype == 12) { // PTR
            if (parseReverseIpv4(norm)) |ipv4| {
                if (self.ptr4.get(ipv4)) |target_domain| {
                    return try synthesizeResponsePTR(out_allocator, query[0..12], q_bytes, target_domain, self.ttl);
                }
            } else if (!self.no_ipv6 and parseReverseIpv6(norm) != null) {
                const ipv6 = parseReverseIpv6(norm).?;
                if (self.ptr6.get(ipv6)) |target_domain| {
                    return try synthesizeResponsePTR(out_allocator, query[0..12], q_bytes, target_domain, self.ttl);
                }
            }
        }

        return null;
    }

    pub fn getIps(self: *Hosts, domain_raw: []const u8, qtype: u16, out: []IpAddr) usize {
        if (!self.enabled.load(.monotonic)) return 0;

        var buf: [256]u8 = undefined;
        const norm = normalizeDomain(domain_raw, &buf) orelse return 0;

        self.lock.lockShared();
        defer self.lock.unlockShared();

        var count: usize = 0;
        if (qtype == 1) {
            if (self.v4.get(norm)) |ips| {
                for (ips.items) |ip| {
                    if (count < out.len) {
                        out[count] = .{ .v4 = ip };
                        count += 1;
                    }
                }
            }
        } else if (qtype == 28 and !self.no_ipv6) {
            if (self.v6.get(norm)) |ips| {
                for (ips.items) |ip| {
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

pub fn parseReverseIpv4(domain: []const u8) ?[4]u8 {
    const suffix = "in-addr.arpa";
    if (!std.mem.endsWith(u8, domain, suffix)) return null;
    const prefix_len = domain.len - suffix.len;
    if (prefix_len == 0 or domain[prefix_len - 1] != '.') return null;
    const ip_part = domain[0 .. prefix_len - 1];

    var octets: [4]u8 = undefined;
    var idx: usize = 0;
    var it = std.mem.splitScalar(u8, ip_part, '.');
    while (it.next()) |part| {
        if (idx >= 4) return null;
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
    if (!std.mem.endsWith(u8, domain, suffix)) return null;
    const prefix_len = domain.len - suffix.len;
    if (prefix_len == 0 or domain[prefix_len - 1] != '.') return null;
    const nibble_part = domain[0 .. prefix_len - 1];

    var nibbles: [32]u8 = undefined;
    var idx: usize = 0;
    var it = std.mem.splitScalar(u8, nibble_part, '.');
    while (it.next()) |part| {
        if (idx >= 32 or part.len != 1) return null;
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
    var hops: usize = 0;
    while (idx < packet.len and hops < 128) : (hops += 1) {
        const len = packet[idx];
        if (len == 0) {
            return idx + 1;
        }
        if ((len & 0xc0) == 0xc0) {
            if (idx + 2 > packet.len) return null;
            return idx + 2;
        }
        if ((len & 0xc0) != 0) return null; // Reserved label bits
        if (idx + 1 + len > packet.len) return null;
        idx += 1 + len;
    }
    return null;
}

fn getQuestionEnd(packet: []const u8) ?usize {
    if (packet.len < 12) return null;
    const qdcount = std.mem.readInt(u16, packet[4..6], .big);
    if (qdcount == 0) return null;
    var idx: usize = 12;
    var q: u16 = 0;
    while (q < qdcount) : (q += 1) {
        const name_end = skipDnsName(packet, idx) orelse return null;
        if (name_end + 4 > packet.len) return null;
        idx = name_end + 4;
    }
    return idx;
}

pub fn encodeWireName(domain: []const u8, out: []u8) ?usize {
    var out_idx: usize = 0;
    var it = std.mem.splitScalar(u8, domain, '.');
    while (it.next()) |label| {
        if (label.len == 0) continue;
        if (label.len > 63) return null;
        if (out_idx + 1 + label.len >= out.len) return null;
        out[out_idx] = @intCast(label.len);
        out_idx += 1;
        @memcpy(out[out_idx .. out_idx + label.len], label);
        out_idx += label.len;
    }
    if (out_idx >= out.len) return null;
    out[out_idx] = 0;
    return out_idx + 1;
}

fn initResponseHeader(out: []u8, query_header: []const u8, q_bytes: []const u8, ancount: u16) void {
    @memcpy(out[0..2], query_header[0..2]); // TXID
    // QR=1, AA=0, TC=0, preserve OPCODE + RD
    out[2] = (query_header[2] & 0x79) | 0x80;
    // RA=1, clear AD, preserve Z/CD, RCODE=0 (NOERROR)
    out[3] = (query_header[3] & 0x50) | 0x80;

    @memcpy(out[4..6], query_header[4..6]); // QDCOUNT
    std.mem.writeInt(u16, out[6..8][0..2], ancount, .big); // ANCOUNT
    std.mem.writeInt(u16, out[8..10][0..2], 0, .big); // NSCOUNT
    std.mem.writeInt(u16, out[10..12][0..2], 0, .big); // ARCOUNT

    @memcpy(out[12 .. 12 + q_bytes.len], q_bytes);
}

fn synthesizeResponseA(allocator: std.mem.Allocator, query_header: []const u8, q_bytes: []const u8, ips: []const [4]u8, ttl: u32) ![]u8 {
    // 12 header + q_bytes.len + ips.len * (2 name_ptr + 2 type + 2 class + 4 ttl + 2 rdlen + 4 ip)
    const ans_record_len: usize = 16;
    const total_len = 12 + q_bytes.len + ips.len * ans_record_len;
    const out = try allocator.alloc(u8, total_len);

    initResponseHeader(out, query_header, q_bytes, @intCast(ips.len));

    var cur = 12 + q_bytes.len;
    for (ips) |ip| {
        out[cur + 0] = 0xc0; // Name pointer to question qname at offset 12
        out[cur + 1] = 0x0c;
        std.mem.writeInt(u16, out[cur + 2 .. cur + 4][0..2], 1, .big); // TYPE A
        std.mem.writeInt(u16, out[cur + 4 .. cur + 6][0..2], 1, .big); // CLASS IN
        std.mem.writeInt(u32, out[cur + 6 .. cur + 10][0..4], ttl, .big);
        std.mem.writeInt(u16, out[cur + 10 .. cur + 12][0..2], 4, .big); // RDLENGTH
        @memcpy(out[cur + 12 .. cur + 16], &ip);
        cur += ans_record_len;
    }

    return out;
}

fn synthesizeResponseAAAA(allocator: std.mem.Allocator, query_header: []const u8, q_bytes: []const u8, ips: []const [16]u8, ttl: u32) ![]u8 {
    const ans_record_len: usize = 28;
    const total_len = 12 + q_bytes.len + ips.len * ans_record_len;
    const out = try allocator.alloc(u8, total_len);

    initResponseHeader(out, query_header, q_bytes, @intCast(ips.len));

    var cur = 12 + q_bytes.len;
    for (ips) |ip| {
        out[cur + 0] = 0xc0;
        out[cur + 1] = 0x0c;
        std.mem.writeInt(u16, out[cur + 2 .. cur + 4][0..2], 28, .big); // TYPE AAAA
        std.mem.writeInt(u16, out[cur + 4 .. cur + 6][0..2], 1, .big); // CLASS IN
        std.mem.writeInt(u32, out[cur + 6 .. cur + 10][0..4], ttl, .big);
        std.mem.writeInt(u16, out[cur + 10 .. cur + 12][0..2], 16, .big);
        @memcpy(out[cur + 12 .. cur + 28], &ip);
        cur += ans_record_len;
    }

    return out;
}

fn synthesizeResponsePTR(allocator: std.mem.Allocator, query_header: []const u8, q_bytes: []const u8, target_domain: []const u8, ttl: u32) ![]u8 {
    var wire_domain_buf: [256]u8 = undefined;
    const wire_len = encodeWireName(target_domain, &wire_domain_buf) orelse return error.InvalidTargetDomain;

    const ans_record_len = 12 + wire_len;
    const total_len = 12 + q_bytes.len + ans_record_len;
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

    return out;
}

pub fn synthesizeEmptyReply(allocator: std.mem.Allocator, query_header: []const u8, q_bytes: []const u8) ![]u8 {
    const total_len = 12 + q_bytes.len;
    const out = try allocator.alloc(u8, total_len);

    initResponseHeader(out, query_header, q_bytes, 0);
    return out;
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

    const tmp_path = "/tmp/test_hosts_file.txt";
    const path_z = "/tmp/test_hosts_file.txt\x00";
    defer _ = os_compat.linux.unlink(path_z.ptr);

    const fd_res = os_compat.linux.open(path_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    const fd: i32 = @intCast(fd_res);
    try std.testing.expect(fd >= 0);

    const content = "192.168.2.1 CaSe-TeSt.OrG.\n";
    _ = os_compat.linux.write(fd, content.ptr, content.len);
    _ = os_compat.linux.close(fd);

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

    const tmp_path = "/tmp/test_hosts_streaming_4k.txt";
    const path_z = "/tmp/test_hosts_streaming_4k.txt\x00";
    defer _ = os_compat.linux.unlink(path_z.ptr);

    const fd_res = os_compat.linux.open(path_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    const fd: i32 = @intCast(fd_res);
    try std.testing.expect(fd >= 0);

    var buf = std.ArrayListUnmanaged(u8).empty;
    defer buf.deinit(allocator);
    for (0..220) |i| {
        const line = try std.fmt.allocPrint(allocator, "10.0.{d}.{d} host-{d}.example.com\n", .{ i / 250, (i % 250) + 1, i });
        defer allocator.free(line);
        try buf.appendSlice(allocator, line);
    }
    // Last line without trailing newline
    try buf.appendSlice(allocator, "192.0.2.99 tail.example.org");

    var written: usize = 0;
    while (written < buf.items.len) {
        const w = os_compat.linux.write(fd, buf.items[written..].ptr, buf.items.len - written);
        written += @intCast(w);
    }
    _ = os_compat.linux.close(fd);

    try hosts.loadFromFile(tmp_path);

    var ips: [4]IpAddr = undefined;
    try std.testing.expectEqual(@as(usize, 1), hosts.getIps("host-0.example.com", 1, &ips));
    try std.testing.expectEqual(@as(usize, 1), hosts.getIps("host-219.example.com", 1, &ips));
    try std.testing.expectEqual(@as(usize, 1), hosts.getIps("tail.example.org", 1, &ips));
    try std.testing.expectEqual([4]u8{ 192, 0, 2, 99 }, ips[0].v4);
}
