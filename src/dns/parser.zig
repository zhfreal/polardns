const std = @import("std");
const msg = @import("msg.zig");

pub const IpAddr = union(enum) {
    v4: [4]u8,
    v6: [16]u8,

    pub inline fn isV4(self: IpAddr) bool {
        return self == .v4;
    }

    pub inline fn isV6(self: IpAddr) bool {
        return self == .v6;
    }

    pub fn eql(self: IpAddr, other: IpAddr) bool {
        return switch (self) {
            .v4 => |a| switch (other) {
                .v4 => |b| std.mem.eql(u8, &a, &b),
                .v6 => false,
            },
            .v6 => |a| switch (other) {
                .v6 => |b| std.mem.eql(u8, &a, &b),
                .v4 => false,
            },
        };
    }

    pub fn format(self: IpAddr, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self) {
            .v4 => |octets| {
                try std.fmt.format(writer, "{d}.{d}.{d}.{d}", .{ octets[0], octets[1], octets[2], octets[3] });
            },
            .v6 => |octets| {
                var i: usize = 0;
                while (i < 16) : (i += 2) {
                    if (i > 0) try writer.writeByte(':');
                    const part = std.mem.readInt(u16, octets[i..][0..2], .big);
                    try std.fmt.format(writer, "{x}", .{part});
                }
            },
        }
    }
};

pub const Question = struct {
    qname: []const u8,
    qtype: u16,
    qclass: u16,
};

pub const ResourceRecord = struct {
    rtype: u16,
    rclass: u16,
    ttl: u32,
    rdlength: u16,
    rdata: []const u8,
};

pub const EcsOption = struct {
    family: u16, // 1 = IPv4, 2 = IPv6
    source_prefix_len: u8,
    scope_prefix_len: u8,
    address: [16]u8,
    address_len: u8,
};

pub const OptRecord = struct {
    udp_payload_size: u16,
    extended_rcode: u8,
    version: u8,
    do_bit: bool,
    rdata: []const u8,
    ecs: ?EcsOption,
};

/// Skip a DNS domain name in `bytes` starting at `pos`.
/// Handles both raw labels and compression pointers (0xC0).
/// Returns the offset in `bytes` immediately following the name.
pub fn skipName(bytes: []const u8, pos: usize) ?usize {
    var p = pos;
    while (p < bytes.len) {
        const b = bytes[p];
        if ((b & 0xC0) == 0xC0) {
            if (p + 2 > bytes.len) return null;
            return p + 2; // 2-byte compression pointer terminates the name
        }
        if (b == 0) {
            return p + 1; // null root label terminates the name
        }
        if ((b & 0xC0) != 0) {
            return null; // Reject reserved label lengths (64..191)
        }
        p += 1;
        if (p + @as(usize, b) > bytes.len) return null;
        p += @as(usize, b);
    }
    return null;
}

/// Decompress an RFC 1035 QNAME into `out_buf` with a 16-pointer loop guard.
/// Returns the dot-separated domain name and `next_pos` (position immediately after QNAME in the packet stream).
pub fn decompressQname(bytes: []const u8, start_pos: usize, out_buf: []u8) ?struct { name: []const u8, next_pos: usize } {
    var pos = start_pos;
    var out_len: usize = 0;
    var jumped = false;
    var jump_pos: usize = 0;
    var jumps: usize = 0;

    while (pos < bytes.len) {
        const len = bytes[pos];
        if (len == 0) {
            pos += 1;
            const final_pos = if (jumped) jump_pos else pos;
            const final_name = if (out_len > 0 and out_buf[out_len - 1] == '.')
                out_buf[0 .. out_len - 1]
            else
                out_buf[0..out_len];
            return .{ .name = final_name, .next_pos = final_pos };
        }

        if ((len & 0xC0) == 0xC0) {
            if (pos + 2 > bytes.len) return null;
            const offset = (@as(usize, len & 0x3F) << 8) | @as(usize, bytes[pos + 1]);
            if (offset >= bytes.len) return null;
            if (!jumped) {
                jump_pos = pos + 2;
                jumped = true;
            }
            jumps += 1;
            if (jumps > 16) return null; // 16-pointer loop guard
            pos = offset;
            continue;
        }

        // Reject reserved label lengths 64..191 ((len & 0xC0) == 0x40 or 0x80)
        if ((len & 0xC0) != 0) return null;

        // Standard label: 1..63 bytes (RFC 1035 octets are 8-bit opaque bytes, not required to be UTF-8)
        pos += 1;
        if (pos + len > bytes.len) return null;
        if (out_len + len + 1 > out_buf.len) return null;

        @memcpy(out_buf[out_len .. out_len + len], bytes[pos .. pos + len]);
        out_len += len;
        out_buf[out_len] = '.';
        out_len += 1;
        pos += len;
    }

    return null;
}

/// Find the end of the Question section in a raw DNS message buffer.
/// Returns the offset immediately following QDCOUNT questions.
pub fn findQuestionEnd(bytes: []const u8) ?usize {
    if (bytes.len < msg.HEADER_SIZE) return null;
    const qdcount = std.mem.readInt(u16, bytes[4..6], .big);
    if (qdcount == 0) return msg.HEADER_SIZE;

    var pos: usize = msg.HEADER_SIZE;
    var i: usize = 0;
    while (i < qdcount) : (i += 1) {
        const name_end = skipName(bytes, pos) orelse return null;
        pos = name_end + 4; // + QTYPE (2) + QCLASS (2)
        if (pos > bytes.len) return null;
    }
    return pos;
}

/// Parse the first Question from a DNS message buffer.
pub fn parseQuestion(bytes: []const u8, out_qname_buf: []u8) ?Question {
    if (bytes.len < msg.HEADER_SIZE) return null;
    const qdcount = std.mem.readInt(u16, bytes[4..6], .big);
    if (qdcount == 0) return null;

    const res = decompressQname(bytes, msg.HEADER_SIZE, out_qname_buf) orelse return null;
    if (res.next_pos + 4 > bytes.len) return null;

    const qtype = std.mem.readInt(u16, bytes[res.next_pos..][0..2], .big);
    const qclass = std.mem.readInt(u16, bytes[res.next_pos + 2 ..][0..2], .big);

    return Question{
        .qname = res.name,
        .qtype = qtype,
        .qclass = qclass,
    };
}

/// Parse RFC 7871 EDNS0 Client Subnet (ECS) option from OPT record RDATA.
pub fn parseEcs(rdata: []const u8) ?EcsOption {
    var pos: usize = 0;
    while (pos + 4 <= rdata.len) {
        const opt_code = std.mem.readInt(u16, rdata[pos..][0..2], .big);
        const opt_len = std.mem.readInt(u16, rdata[pos + 2 ..][0..2], .big);
        pos += 4;
        if (pos + opt_len > rdata.len) break;

        if (opt_code == 8) { // ECS option code = 8
            const opt_data = rdata[pos .. pos + opt_len];
            if (opt_data.len < 4) return null;

            const family = std.mem.readInt(u16, opt_data[0..2], .big);
            const source_prefix_len = opt_data[2];
            const scope_prefix_len = opt_data[3];
            const addr_slice = opt_data[4..];

            var address: [16]u8 = @splat(0);
            const copy_len = @min(addr_slice.len, address.len);
            @memcpy(address[0..copy_len], addr_slice[0..copy_len]);

            return EcsOption{
                .family = family,
                .source_prefix_len = source_prefix_len,
                .scope_prefix_len = scope_prefix_len,
                .address = address,
                .address_len = @intCast(copy_len),
            };
        }
        pos += opt_len;
    }
    return null;
}

/// Parse RFC 6891 EDNS0 OPT record from the Additional section of a DNS message.
pub fn parseOpt(bytes: []const u8) ?OptRecord {
    if (bytes.len < msg.HEADER_SIZE) return null;
    const an_count = std.mem.readInt(u16, bytes[6..8], .big);
    const ns_count = std.mem.readInt(u16, bytes[8..10], .big);
    const ar_count = std.mem.readInt(u16, bytes[10..12], .big);
    if (ar_count == 0) return null;

    var pos = findQuestionEnd(bytes) orelse return null;

    // Skip Answer and Authority sections
    var i: usize = 0;
    const skip_count = @as(usize, an_count) + @as(usize, ns_count);
    while (i < skip_count) : (i += 1) {
        pos = skipName(bytes, pos) orelse return null;
        if (pos + 10 > bytes.len) return null;
        const rdlen = std.mem.readInt(u16, bytes[pos + 8 ..][0..2], .big);
        pos += 10 + @as(usize, rdlen);
    }

    // Inspect Additional section records for OPT (TYPE=41)
    i = 0;
    while (i < ar_count) : (i += 1) {
        if (pos >= bytes.len) break;
        pos = skipName(bytes, pos) orelse break;
        if (pos + 10 > bytes.len) break;

        const rtype = std.mem.readInt(u16, bytes[pos..][0..2], .big);
        const rclass = std.mem.readInt(u16, bytes[pos + 2 ..][0..2], .big); // UDP payload size in OPT
        const ttl = std.mem.readInt(u32, bytes[pos + 4 ..][0..4], .big);
        const rdlen = std.mem.readInt(u16, bytes[pos + 8 ..][0..2], .big);
        pos += 10;

        if (pos + rdlen > bytes.len) break;
        const rdata = bytes[pos .. pos + rdlen];

        if (rtype == msg.TYPE_OPT) {
            const extended_rcode: u8 = @intCast((ttl >> 24) & 0xFF);
            const version: u8 = @intCast((ttl >> 16) & 0xFF);
            const do_bit = (ttl & 0x8000) != 0;
            const ecs = parseEcs(rdata);

            return OptRecord{
                .udp_payload_size = rclass,
                .extended_rcode = extended_rcode,
                .version = version,
                .do_bit = do_bit,
                .rdata = rdata,
                .ecs = ecs,
            };
        }

        pos += rdlen;
    }

    return null;
}

/// Check if the OPT record in the Additional section has a non-zero extended RCODE.
/// Avoids parsing EDNS0 options (e.g. ECS) when only extended RCODE validation is needed.
pub fn hasOptExtendedRcodeError(bytes: []const u8) bool {
    if (bytes.len < msg.HEADER_SIZE) return false;
    const ar_count = std.mem.readInt(u16, bytes[10..12], .big);
    if (ar_count == 0) return false;

    const an_count = std.mem.readInt(u16, bytes[6..8], .big);
    const ns_count = std.mem.readInt(u16, bytes[8..10], .big);

    var pos = findQuestionEnd(bytes) orelse return false;

    var i: usize = 0;
    const skip_count = @as(usize, an_count) + @as(usize, ns_count);
    while (i < skip_count) : (i += 1) {
        pos = skipName(bytes, pos) orelse return false;
        if (pos + 10 > bytes.len) return false;
        const rdlen = std.mem.readInt(u16, bytes[pos + 8 ..][0..2], .big);
        pos += 10 + @as(usize, rdlen);
    }

    i = 0;
    while (i < ar_count) : (i += 1) {
        if (pos >= bytes.len) break;
        pos = skipName(bytes, pos) orelse break;
        if (pos + 10 > bytes.len) break;

        const rtype = std.mem.readInt(u16, bytes[pos..][0..2], .big);
        const ttl = std.mem.readInt(u32, bytes[pos + 4 ..][0..4], .big);
        const rdlen = std.mem.readInt(u16, bytes[pos + 8 ..][0..2], .big);
        pos += 10;
        if (pos + rdlen > bytes.len) break;

        if (rtype == msg.TYPE_OPT) {
            const extended_rcode: u8 = @intCast((ttl >> 24) & 0xFF);
            return extended_rcode != 0;
        }
        pos += rdlen;
    }
    return false;
}

/// Retrieve the EDNS0 max payload size, defaulting to 512 if no valid OPT record is present.
pub fn getEdnsMaxPayload(bytes: []const u8) u16 {
    if (parseOpt(bytes)) |opt| {
        return @max(opt.udp_payload_size, 512);
    }
    return 512;
}

fn parseSoaMinimum(rdata_bounded: []const u8, rdata_start: usize) ?u32 {
    const mname_end = skipName(rdata_bounded, rdata_start) orelse return null;
    const rname_end = skipName(rdata_bounded, mname_end) orelse return null;
    if (rname_end + 20 > rdata_bounded.len) return null;
    return std.mem.readInt(u32, rdata_bounded[rname_end + 16 ..][0..4], .big);
}

/// Extract minimum TTL across Answer and Authority sections (ignoring OPT type 41 records).
/// For SOA records in the Authority section, computes min(SOA RR TTL, SOA RDATA MINIMUM) per RFC 2308.
pub fn getMinTtl(bytes: []const u8) u32 {
    var pos = findQuestionEnd(bytes) orelse return 0;
    const an_count = std.mem.readInt(u16, bytes[6..8], .big);
    const ns_count = std.mem.readInt(u16, bytes[8..10], .big);

    var min_ttl: u32 = std.math.maxInt(u32);
    var found = false;

    var i: usize = 0;
    const total_rrs = @as(usize, an_count) + @as(usize, ns_count);
    while (i < total_rrs) : (i += 1) {
        pos = skipName(bytes, pos) orelse break;
        if (pos + 10 > bytes.len) break;

        const rtype = std.mem.readInt(u16, bytes[pos..][0..2], .big);
        const ttl = std.mem.readInt(u32, bytes[pos + 4 ..][0..4], .big);
        const rdlen = std.mem.readInt(u16, bytes[pos + 8 ..][0..2], .big);
        const rdata_start = pos + 10;
        const rdata_end = rdata_start + @as(usize, rdlen);
        if (rdata_end > bytes.len) break;

        if (rtype != msg.TYPE_OPT) {
            var effective_ttl = ttl;
            if (rtype == msg.TYPE_SOA and i >= an_count) {
                if (parseSoaMinimum(bytes[0..rdata_end], rdata_start)) |soa_min| {
                    effective_ttl = @min(ttl, soa_min);
                }
            }
            if (effective_ttl < min_ttl) {
                min_ttl = effective_ttl;
            }
            found = true;
        }

        pos = rdata_end;
    }

    return if (found) min_ttl else 0;
}

/// Iterate over all A and AAAA IP addresses in the Answer section.
/// Calls `callback(context, ip)` for each IP. If the callback returns `true`, stops early.
/// Returns `true` if stopped early, `false` if completed traversal, or `null` if malformed header.
pub fn forEachIp(
    bytes: []const u8,
    context: anytype,
    callback: fn (ctx: @TypeOf(context), ip: IpAddr) bool,
) ?bool {
    var pos = findQuestionEnd(bytes) orelse return null;
    const an_count = std.mem.readInt(u16, bytes[6..8], .big);

    var i: usize = 0;
    while (i < an_count) : (i += 1) {
        if (pos >= bytes.len) break;
        pos = skipName(bytes, pos) orelse break;
        if (pos + 10 > bytes.len) break;

        const atype = std.mem.readInt(u16, bytes[pos..][0..2], .big);
        const rdlen = std.mem.readInt(u16, bytes[pos + 8 ..][0..2], .big);
        pos += 10;

        if (pos + rdlen > bytes.len) break;

        if (atype == msg.TYPE_A and rdlen == 4) {
            var octets: [4]u8 = undefined;
            @memcpy(&octets, bytes[pos .. pos + 4]);
            if (callback(context, IpAddr{ .v4 = octets })) {
                return true;
            }
        } else if (atype == msg.TYPE_AAAA and rdlen == 16) {
            var octets: [16]u8 = undefined;
            @memcpy(&octets, bytes[pos .. pos + 16]);
            if (callback(context, IpAddr{ .v6 = octets })) {
                return true;
            }
        }

        pos += rdlen;
    }

    return false;
}

test "decompressQname basic and pointer" {
    // Uncompressed: www.google.com
    const uncompressed = [_]u8{
        3,   'w', 'w', 'w',
        6,   'g', 'o', 'o',
        'g', 'l', 'e', 3,
        'c', 'o', 'm', 0,
        0,   1,   0,   1,
    };
    var name_buf: [256]u8 = undefined;
    const res1 = decompressQname(&uncompressed, 0, &name_buf).?;
    try std.testing.expectEqualStrings("www.google.com", res1.name);
    try std.testing.expectEqual(@as(usize, 16), res1.next_pos);

    // Compressed with pointer
    // At offset 0: 3, 'w', 'w', 'w', 0xC0, 10
    // At offset 10: 6, 'g', 'o', 'o', 'g', 'l', 'e', 3, 'c', 'o', 'm', 0
    const compressed = [_]u8{
        3,   'w', 'w', 'w', 0xC0, 10,  0,   1, 0,   1,
        6,   'g', 'o', 'o', 'g',  'l', 'e', 3, 'c', 'o',
        'm', 0,
    };
    const res2 = decompressQname(&compressed, 0, &name_buf).?;
    try std.testing.expectEqualStrings("www.google.com", res2.name);
    try std.testing.expectEqual(@as(usize, 6), res2.next_pos);
}

test "decompressQname 16-pointer loop guard" {
    // Construct an infinite loop pointer: pointer to offset 0
    const loop_packet = [_]u8{
        0xC0, 0x00,
    };
    var name_buf: [256]u8 = undefined;
    try std.testing.expect(decompressQname(&loop_packet, 0, &name_buf) == null);
}

test "parseQuestion" {
    const query = [_]u8{
        0, 1, // ID
        0x01, 0x00, // RD=1
        0,   1, // QDCOUNT=1
        0,   0,
        0,   0,
        0,   0,
        7,   'e',
        'x', 'a',
        'm', 'p',
        'l', 'e',
        3,   'c',
        'o', 'm',
        0,
        0, 28, // AAAA (28)
        0, 1, // IN (1)
    };
    var qname_buf: [256]u8 = undefined;
    const q = parseQuestion(&query, &qname_buf).?;
    try std.testing.expectEqualStrings("example.com", q.qname);
    try std.testing.expectEqual(@as(u16, msg.TYPE_AAAA), q.qtype);
    try std.testing.expectEqual(@as(u16, msg.CLASS_IN), q.qclass);
}

test "parseOpt and ECS option" {
    // Construct an OPT record with ECS option in Additional section
    // Packet: Header (12 bytes, QD=0, AN=0, NS=0, AR=1)
    // OPT RR: Name=0 (root), TYPE=41, CLASS=4096 (UDP size), TTL=0, RDLEN=12,
    // ECS RDATA: Code=8 (2 bytes), Len=8 (2 bytes), Family=1 (2 bytes), SourcePrefix=24 (1 byte), ScopePrefix=0 (1 byte), Addr=1.2.3 (3 bytes), Pad=1 byte
    const opt_packet = [_]u8{
        0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, // Header AR=1
        0, // Root name
        0, 41, // TYPE=OPT
        0x10, 0x00, // CLASS=4096 (UDP payload size)
        0x00, 0x00, 0x80, 0x00, // TTL: DO bit set
        0, 12, // RDLEN=12
        0, 8, // OPT CODE: 8 (ECS)
        0, 8, // OPT LEN: 8
        0, 1, // Family: IPv4
        24, // Source prefix: 24
        0, // Scope prefix: 0
        192, 168, 1, 0, // Address
    };

    const opt = parseOpt(&opt_packet).?;
    try std.testing.expectEqual(@as(u16, 4096), opt.udp_payload_size);
    try std.testing.expectEqual(true, opt.do_bit);
    try std.testing.expect(opt.ecs != null);

    const ecs = opt.ecs.?;
    try std.testing.expectEqual(@as(u16, 1), ecs.family);
    try std.testing.expectEqual(@as(u8, 24), ecs.source_prefix_len);
    try std.testing.expectEqual(@as(u8, 0), ecs.scope_prefix_len);
    try std.testing.expectEqual(@as(u8, 192), ecs.address[0]);
    try std.testing.expectEqual(@as(u8, 168), ecs.address[1]);
    try std.testing.expectEqual(@as(u8, 1), ecs.address[2]);

    try std.testing.expectEqual(@as(u16, 4096), getEdnsMaxPayload(&opt_packet));
}

test "forEachIp A and AAAA" {
    // Response with 1 question and 2 answers (A and AAAA)
    const resp = [_]u8{
        0, 1,   0x81, 0x80, 0,   1,   0,   2,   0, 0,   0,   0, // Header QD=1, AN=2
        7, 'e', 'x',  'a',  'm', 'p', 'l', 'e', 3, 'c', 'o', 'm',
        0,
        0,    1,    0,    1, // Question A IN
        // Answer 1: pointer to offset 12
        0xC0, 12,   0,    1,
        0,    1,    0,    0,
        0x0E, 0x10, 0,    4,
        1,    2,    3,    4,
        // Answer 2: pointer to offset 12
        0xC0, 12,   0,    28,
        0,    1,    0,    0,
        0x0E, 0x10, 0,    16,
        0x20, 0x01, 0x0d, 0xb8,
        0,    0,    0,    0,
        0,    0,    0,    0,
        0,    0,    0,    1,
    };

    const Ctx = struct {
        ips: [4]IpAddr = undefined,
        count: usize = 0,

        fn handleIp(self: *@This(), ip: IpAddr) bool {
            self.ips[self.count] = ip;
            self.count += 1;
            return false;
        }
    };

    var ctx = Ctx{};
    const res = forEachIp(&resp, &ctx, Ctx.handleIp);
    try std.testing.expectEqual(false, res.?);
    try std.testing.expectEqual(@as(usize, 2), ctx.count);
    try std.testing.expect(ctx.ips[0].isV4());
    try std.testing.expectEqual([4]u8{ 1, 2, 3, 4 }, ctx.ips[0].v4);
    try std.testing.expect(ctx.ips[1].isV6());
    try std.testing.expectEqual(@as(u8, 0x20), ctx.ips[1].v6[0]);
    try std.testing.expectEqual(@as(u8, 0x01), ctx.ips[1].v6[1]);

    try std.testing.expectEqual(@as(u32, 3600), getMinTtl(&resp));
}

test "skipName and decompressQname bounds, reserved label lengths, and UTF-8 validation" {
    // 1. skipName must reject truncated 1-byte compression pointer at end of buffer
    const truncated_ptr = [_]u8{ 3, 'w', 'w', 'w', 0xC0 };
    try std.testing.expect(skipName(&truncated_ptr, 0) == null);

    // 2. skipName must accept valid 2-byte compression pointer
    const valid_ptr = [_]u8{ 3, 'w', 'w', 'w', 0xC0, 0x0C };
    try std.testing.expectEqual(@as(usize, 6), skipName(&valid_ptr, 0).?);

    // 3. skipName must reject reserved label lengths 64..191 (0x40..0xBF)
    var buf_reserved: [80]u8 = @splat('a');
    buf_reserved[0] = 0x41; // 65 (reserved 01xxxxxx)
    buf_reserved[66] = 0;
    try std.testing.expect(skipName(&buf_reserved, 0) == null);

    var name_buf: [256]u8 = undefined;
    try std.testing.expect(decompressQname(&buf_reserved, 0, &name_buf) == null);

    var buf_reserved2: [140]u8 = @splat('a');
    buf_reserved2[0] = 0x80; // 128 (reserved 10xxxxxx)
    buf_reserved2[129] = 0;
    try std.testing.expect(skipName(&buf_reserved2, 0) == null);
    try std.testing.expect(decompressQname(&buf_reserved2, 0, &name_buf) == null);

    // 4. decompressQname must accept valid non-UTF-8 RFC 1035 octets inside labels
    const non_utf8_label = [_]u8{ 2, 0xFF, 0xFE, 3, 'c', 'o', 'm', 0 };
    const non_utf8_res = decompressQname(&non_utf8_label, 0, &name_buf).?;
    try std.testing.expectEqualStrings("\xFF\xFE.com", non_utf8_res.name);

    // 5. decompressQname must accept valid UTF-8 labels
    const valid_utf8 = [_]u8{ 6, 0xE4, 0xB8, 0xAD, 0xE6, 0x96, 0x87, 3, 'c', 'o', 'm', 0 };
    const res = decompressQname(&valid_utf8, 0, &name_buf).?;
    try std.testing.expectEqualStrings("\xE4\xB8\xAD\xE6\x96\x87.com", res.name);
}

test "getMinTtl uses min(SOA RR TTL, SOA RDATA MINIMUM) per RFC 2308" {
    // NXDOMAIN response: QD=1, AN=0, NS=1 (SOA with RR TTL=3600, RDATA MINIMUM=120)
    var resp = [_]u8{
        0,    1,    0x81, 0x83, 0, 1, 0, 0, 0, 1, 0, 0, // Header: NXDOMAIN, QD=1, NS=1
        7,    'e',  'x',  'a',  'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, // QNAME at 12
        0,    1,    0,    1, // QTYPE=A, QCLASS=IN
        // Authority SOA RR: name ptr 0xC00C, TYPE=SOA(6), CLASS=IN(1), TTL=3600 (0x0E10), RDLEN=27
        0xC0, 12,
        0,    6,
        0,    1,
        0,    0,    0x0E, 0x10,
        0,    27,
        // MNAME: 3 'n' 's' '1' 0xC0 12 (6 bytes)
        3,    'n',  's',  '1',  0xC0, 12,
        // RNAME: 0 (1 byte)
        0,
        // SERIAL(4), REFRESH(4), RETRY(4), EXPIRE(4), MINIMUM=120 (0x78) (20 bytes)
        0,    0,    0,    1,
        0,    0,    0x0E, 0x10,
        0,    0,    0x03, 0x84,
        0,    0x09, 0x3A, 0x80,
        0,    0,    0,    120,
    };
    try std.testing.expectEqual(@as(u32, 120), getMinTtl(&resp));

    // When SOA RR TTL (45) < SOA RDATA MINIMUM (120), result is 45
    std.mem.writeInt(u32, resp[35..39], 45, .big);
    try std.testing.expectEqual(@as(u32, 45), getMinTtl(&resp));
}
