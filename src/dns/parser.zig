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
                try writer.print("{d}.{d}.{d}.{d}", .{ octets[0], octets[1], octets[2], octets[3] });
            },
            .v6 => |octets| {
                var i: usize = 0;
                while (i < 16) : (i += 2) {
                    if (i > 0) try writer.writeByte(':');
                    const part = std.mem.readInt(u16, octets[i..][0..2], .big);
                    try writer.print("{x}", .{part});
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
    var wire_len: usize = 0;
    while (p < bytes.len) {
        const b = bytes[p];
        if ((b & 0xC0) == 0xC0) {
            if (p + 2 > bytes.len) return null;
            return p + 2; // 2-byte compression pointer terminates the name
        }
        if (b == 0) {
            wire_len += 1;
            if (wire_len > 255) return null;
            return p + 1; // null root label terminates the name
        }
        if ((b & 0xC0) != 0) {
            return null; // Reject reserved label lengths (64..191)
        }
        wire_len += 1 + @as(usize, b);
        if (wire_len > 254) return null;
        p += 1;
        if (p + @as(usize, b) > bytes.len) return null;
        p += @as(usize, b);
    }
    return null;
}

pub const DecompressResult = struct {
    name: []const u8,
    next_pos: usize,
};

/// Decompress an RFC 1035 QNAME into `out_buf` with a 16-pointer loop guard and 255-byte wire cap.
/// Returns the dot-separated domain name and `next_pos` (position immediately after QNAME in the packet stream).
pub fn decompressQname(bytes: []const u8, start_pos: usize, out_buf: []u8) ?DecompressResult {
    return decompressQnameBounded(bytes, start_pos, out_buf, 0, true);
}

fn decompressQnameBounded(
    bytes: []const u8,
    start_pos: usize,
    out_buf: []u8,
    min_ptr_offset: usize,
    allow_pointers: bool,
) ?DecompressResult {
    var pos = start_pos;
    var out_len: usize = 0;
    var wire_len: usize = 0;
    var jumped = false;
    var jump_pos: usize = 0;
    var jumps: usize = 0;

    while (pos < bytes.len) {
        const len = bytes[pos];
        if (len == 0) {
            wire_len += 1;
            if (wire_len > 255) return null;
            pos += 1;
            const final_pos = if (jumped) jump_pos else pos;
            return .{ .name = out_buf[0..out_len], .next_pos = final_pos };
        }

        if ((len & 0xC0) == 0xC0) {
            if (!allow_pointers) return null;
            if (pos + 2 > bytes.len) return null;
            const offset = (@as(usize, len & 0x3F) << 8) | @as(usize, bytes[pos + 1]);
            if (offset < min_ptr_offset or offset >= bytes.len) return null;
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

        // Standard label: 1..63 bytes (RFC 1035 octets are 8-bit opaque bytes, plus 1 byte trailing root label)
        wire_len += 1 + @as(usize, len);
        if (wire_len > 254) return null;

        pos += 1;
        if (pos + len > bytes.len) return null;
        if (out_len > 0) {
            if (out_len + 1 > out_buf.len) return null;
            out_buf[out_len] = '.';
            out_len += 1;
        }
        for (bytes[pos .. pos + len]) |c| {
            if (c == 0) return null;
            if (c == '.' or c == '\\') {
                if (out_len + 2 > out_buf.len) return null;
                out_buf[out_len] = '\\';
                out_buf[out_len + 1] = c;
                out_len += 2;
            } else {
                if (out_len + 1 > out_buf.len) return null;
                out_buf[out_len] = c;
                out_len += 1;
            }
        }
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

    const res = decompressQnameBounded(bytes, msg.HEADER_SIZE, out_qname_buf, msg.HEADER_SIZE, false) orelse return null;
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
            const limits: struct { max_bits: u8, max_bytes: usize } = switch (family) {
                1 => .{ .max_bits = 32, .max_bytes = 4 },
                2 => .{ .max_bits = 128, .max_bytes = 16 },
                else => return null,
            };
            const source_prefix_len = opt_data[2];
            const scope_prefix_len = opt_data[3];
            if (source_prefix_len > limits.max_bits or scope_prefix_len > limits.max_bits) return null;
            const addr_slice = opt_data[4..];
            const min_addr_bytes = (@as(usize, source_prefix_len) + 7) / 8;
            if (addr_slice.len < min_addr_bytes or addr_slice.len > limits.max_bytes) return null;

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
        if (pos + 10 + @as(usize, rdlen) > bytes.len) return null;
        pos += 10 + @as(usize, rdlen);
    }

    // Inspect Additional section records for OPT (TYPE=41)
    i = 0;
    while (i < ar_count) : (i += 1) {
        if (pos >= bytes.len) break;
        const name_start = pos;
        pos = skipName(bytes, pos) orelse break;
        if (pos + 10 > bytes.len) break;

        const rtype = std.mem.readInt(u16, bytes[pos..][0..2], .big);
        const rclass = std.mem.readInt(u16, bytes[pos + 2 ..][0..2], .big); // UDP payload size in OPT
        const ttl = std.mem.readInt(u32, bytes[pos + 4 ..][0..4], .big);
        const rdlen = std.mem.readInt(u16, bytes[pos + 8 ..][0..2], .big);
        if (pos + 10 + @as(usize, rdlen) > bytes.len) break;
        pos += 10;

        const rdata = bytes[pos .. pos + rdlen];

        if (rtype == msg.TYPE_OPT and name_start < bytes.len and bytes[name_start] == 0) {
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

/// Fast check whether an RFC 6891 EDNS0 OPT record (owner `.`, TYPE=41) exists in the Additional section
/// starting after a known `q_end` offset, without parsing EDNS0 options.
pub fn hasEdnsOptAt(bytes: []const u8, q_end: usize) bool {
    if (bytes.len < msg.HEADER_SIZE or q_end < msg.HEADER_SIZE or q_end > bytes.len) return false;
    const ar_count = std.mem.readInt(u16, bytes[10..12], .big);
    if (ar_count == 0) return false;

    const an_count = std.mem.readInt(u16, bytes[6..8], .big);
    const ns_count = std.mem.readInt(u16, bytes[8..10], .big);
    var pos = q_end;

    var i: usize = 0;
    const skip_count = @as(usize, an_count) + @as(usize, ns_count);
    while (i < skip_count) : (i += 1) {
        pos = skipName(bytes, pos) orelse return false;
        if (pos + 10 > bytes.len) return false;
        const rdlen = std.mem.readInt(u16, bytes[pos + 8 ..][0..2], .big);
        if (pos + 10 + @as(usize, rdlen) > bytes.len) return false;
        pos += 10 + @as(usize, rdlen);
    }

    i = 0;
    while (i < ar_count) : (i += 1) {
        if (pos >= bytes.len) return false;
        const name_start = pos;
        pos = skipName(bytes, pos) orelse return false;
        if (pos + 10 > bytes.len) return false;

        const rtype = std.mem.readInt(u16, bytes[pos..][0..2], .big);
        const rdlen = std.mem.readInt(u16, bytes[pos + 8 ..][0..2], .big);
        if (pos + 10 + @as(usize, rdlen) > bytes.len) return false;
        if (rtype == msg.TYPE_OPT and name_start < bytes.len and bytes[name_start] == 0) {
            return true;
        }
        pos += 10 + @as(usize, rdlen);
    }
    return false;
}

/// Fast check whether `bytes` contains an RFC 6891 EDNS0 OPT record in the Additional section.
pub fn hasEdnsOpt(bytes: []const u8) bool {
    const q_end = findQuestionEnd(bytes) orelse return false;
    return hasEdnsOptAt(bytes, q_end);
}

/// Check if the OPT record in the Additional section has a non-zero extended RCODE.
/// Avoids parsing EDNS0 options (e.g. ECS) when only extended RCODE validation is needed.
pub fn hasOptExtendedRcodeError(bytes: []const u8) bool {
    if (bytes.len < msg.HEADER_SIZE) return false;
    const ar_count = std.mem.readInt(u16, bytes[10..12], .big);
    if (ar_count == 0) return false;

    const is_tc = (bytes[2] & 0x02) != 0;
    const trunc_result = !is_tc;

    const an_count = std.mem.readInt(u16, bytes[6..8], .big);
    const ns_count = std.mem.readInt(u16, bytes[8..10], .big);

    var pos = findQuestionEnd(bytes) orelse return trunc_result;

    var i: usize = 0;
    const skip_count = @as(usize, an_count) + @as(usize, ns_count);
    while (i < skip_count) : (i += 1) {
        pos = skipName(bytes, pos) orelse return trunc_result;
        if (pos + 10 > bytes.len) return trunc_result;
        const rdlen = std.mem.readInt(u16, bytes[pos + 8 ..][0..2], .big);
        if (pos + 10 + @as(usize, rdlen) > bytes.len) return trunc_result;
        pos += 10 + @as(usize, rdlen);
    }

    i = 0;
    while (i < ar_count) : (i += 1) {
        if (pos >= bytes.len) return trunc_result;
        const name_start = pos;
        pos = skipName(bytes, pos) orelse return trunc_result;
        if (pos + 10 > bytes.len) return trunc_result;

        const rtype = std.mem.readInt(u16, bytes[pos..][0..2], .big);
        const ttl = std.mem.readInt(u32, bytes[pos + 4 ..][0..4], .big);
        const rdlen = std.mem.readInt(u16, bytes[pos + 8 ..][0..2], .big);
        if (pos + 10 + @as(usize, rdlen) > bytes.len) return trunc_result;
        pos += 10;

        if (rtype == msg.TYPE_OPT and name_start < bytes.len and bytes[name_start] == 0) {
            const extended_rcode: u8 = @intCast((ttl >> 24) & 0xFF);
            return extended_rcode != 0;
        }
        pos += @as(usize, rdlen);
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
/// For negative responses (`ANCOUNT == 0` or CNAME-only Answer section), computes min(SOA RR TTL, SOA RDATA MINIMUM) per RFC 2308.
pub fn getMinTtl(bytes: []const u8) u32 {
    var pos = findQuestionEnd(bytes) orelse return 0;
    const rcode: u4 = @intCast(bytes[3] & 0x0F);
    const is_nxdomain = (rcode == msg.RCODE_NXDOMAIN);
    const an_count = std.mem.readInt(u16, bytes[6..8], .big);
    const ns_count = std.mem.readInt(u16, bytes[8..10], .big);

    var min_ttl: u32 = std.math.maxInt(u32);
    var found = false;
    var all_answers_cname_chain = true;
    var has_cname_or_dname = false;

    var i: usize = 0;
    const total_rrs = @as(usize, an_count) + @as(usize, ns_count);
    while (i < total_rrs) : (i += 1) {
        pos = skipName(bytes, pos) orelse {
            if (i >= an_count and found) break;
            return 0;
        };
        if (pos + 10 > bytes.len) {
            if (i >= an_count and found) break;
            return 0;
        }

        const rtype = std.mem.readInt(u16, bytes[pos..][0..2], .big);
        const raw_ttl = std.mem.readInt(u32, bytes[pos + 4 ..][0..4], .big);
        const ttl: u32 = if (raw_ttl > 0x7FFF_FFFF) 0 else raw_ttl;
        const rdlen = std.mem.readInt(u16, bytes[pos + 8 ..][0..2], .big);
        const rdata_start = pos + 10;
        const rdata_end = rdata_start + @as(usize, rdlen);
        if (rdata_end > bytes.len) {
            if (i >= an_count and found) break;
            return 0;
        }

        if (i < an_count) {
            if (rtype == msg.TYPE_CNAME or rtype == 39) {
                has_cname_or_dname = true;
            } else if (rtype != 46) {
                all_answers_cname_chain = false;
            }
        }

        if (rtype != msg.TYPE_OPT) {
            var effective_ttl = ttl;
            if (i >= an_count and rtype == msg.TYPE_SOA and (an_count == 0 or is_nxdomain or (all_answers_cname_chain and has_cname_or_dname))) {
                if (parseSoaMinimum(bytes[0..rdata_end], rdata_start)) |raw_soa_min| {
                    const soa_min: u32 = if (raw_soa_min > 0x7FFF_FFFF) 0 else raw_soa_min;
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
        0, 1, 0x81, 0x83, 0, 1, 0, 0, 0, 1, 0, 0, // Header: NXDOMAIN, QD=1, NS=1
        7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, // QNAME at 12
        0,    1,    0,    1, // QTYPE=A, QCLASS=IN
        // Authority SOA RR: name ptr 0xC00C, TYPE=SOA(6), CLASS=IN(1), TTL=3600 (0x0E10), RDLEN=27
        0xC0, 12,   0,    6,
        0,    1,    0,    0,
        0x0E, 0x10, 0,    27,
        // MNAME: 3 'n' 's' '1' 0xC0 12 (6 bytes)
        3,    'n',  's',  '1',
        0xC0, 12,
        // RNAME: 0 (1 byte)
          0,
        // SERIAL(4), REFRESH(4), RETRY(4), EXPIRE(4), MINIMUM=120 (0x78) (20 bytes)
           0,
        0,    0,    1,    0,
        0,    0x0E, 0x10, 0,
        0,    0x03, 0x84, 0,
        0x09, 0x3A, 0x80, 0,
        0,    0,    120,
    };
    try std.testing.expectEqual(@as(u32, 120), getMinTtl(&resp));

    // When SOA RR TTL (45) < SOA RDATA MINIMUM (120), result is 45
    std.mem.writeInt(u32, resp[35..39], 45, .big);
    try std.testing.expectEqual(@as(u32, 45), getMinTtl(&resp));
}

test "parser: hasEdnsOpt, OPT root-owner check, QNAME wire cap, and header ptr guard" {
    // 1. Valid EDNS query with root owner OPT
    var q_edns = [_]u8{
        0x12, 0x34, 0x01, 0x00, 0,   1,   0,   0,   0, 0,   0,   1,
        7,    'e',  'x',  'a',  'm', 'p', 'l', 'e', 3, 'c', 'o', 'm',
        0,    0,    1,    0,    1,
        0, // root owner name
        0,
        41,
        0x04,
        0xD0,
        0,
        0,
        0,
        0,
        0,
        0,
    };
    try std.testing.expect(hasEdnsOpt(&q_edns));
    const qe = findQuestionEnd(&q_edns).?;
    try std.testing.expect(hasEdnsOptAt(&q_edns, qe));

    // Non-root OPT owner name must be rejected by both hasEdnsOpt and parseOpt
    var q_nonroot_opt = [_]u8{
        0x12, 0x34, 0x01, 0x00, 0,   1,   0,   0,   0, 0,   0,   1,
        7,    'e',  'x',  'a',  'm', 'p', 'l', 'e', 3, 'c', 'o', 'm',
        0,    0,    1,    0,    1,
        1,    'x', 0, // non-root owner
        0,    41,  0x04,
        0xD0, 0,   0,
        0,    0,   0,
        0,
    };
    try std.testing.expect(!hasEdnsOpt(&q_nonroot_opt));
    try std.testing.expect(parseOpt(&q_nonroot_opt) == null);

    // 2. parseQuestion rejects compression pointer pointing into 12-byte header (< HEADER_SIZE)
    const hdr_ptr_pkt = [_]u8{
        0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
        0xC0, 0x04, 0,    1,    0, 1,
    };
    var qname_buf: [256]u8 = undefined;
    try std.testing.expect(parseQuestion(&hdr_ptr_pkt, &qname_buf) == null);

    // 3. Exact 253-char domain fits into 253-byte out_buf without spurious trailing dot overflow
    // 3 labels of 63 + 1 label of 61 + 1 root zero = 3*64 + 62 + 1 = 255 wire bytes, 253 text characters.
    var max_wire: [255]u8 = undefined;
    var wpos: usize = 0;
    inline for (0..3) |_| {
        max_wire[wpos] = 63;
        @memset(max_wire[wpos + 1 .. wpos + 64], 'a');
        wpos += 64;
    }
    max_wire[wpos] = 61;
    @memset(max_wire[wpos + 1 .. wpos + 62], 'b');
    wpos += 62;
    max_wire[wpos] = 0;
    wpos += 1;
    try std.testing.expectEqual(@as(usize, 255), wpos);
    var exact_buf: [253]u8 = undefined;
    const max_res = decompressQname(max_wire[0..wpos], 0, &exact_buf).?;
    try std.testing.expectEqual(@as(usize, 253), max_res.name.len);

    // 4. Truncated Authority section must not discard valid Answer TTL
    const ans_plus_bad_ns = [_]u8{
        0, 1,    0x81, 0x80, 0, 1,   0,   1,   0, 1, 0,  0,
        3, 'w',  'w',  'w',  3, 'c', 'o', 'm', 0, 0, 1,  0,
        1, 0xC0, 12,   0,    1, 0,   1,   0,   0, 0, 60, 0,
        4, 1,    2,    3,    4,
        0xC0, 12, 0, 6, 0, 1, // truncated Authority RR
    };
    try std.testing.expectEqual(@as(u32, 60), getMinTtl(&ans_plus_bad_ns));
}

test "parser: label escaping, NUL rejection, no-pointer parseQuestion, and 255B skipName cap" {
    var out_buf: [256]u8 = undefined;

    // 1. Escapes literal '.' and '\' inside a single label
    const esc_wire = [_]u8{ 5, 'a', '.', 'b', '\\', 'c', 3, 'c', 'o', 'm', 0 };
    const esc_res = decompressQname(&esc_wire, 0, &out_buf).?;
    try std.testing.expectEqualStrings("a\\.b\\\\c.com", esc_res.name);

    // 2. Rejects embedded NUL byte in a label
    const nul_wire = [_]u8{ 3, 'a', 0, 'b', 3, 'c', 'o', 'm', 0 };
    try std.testing.expect(decompressQname(&nul_wire, 0, &out_buf) == null);

    // 3. parseQuestion rejects compression pointer in QNAME (offset >= HEADER_SIZE)
    const ptr_q_pkt = [_]u8{
        0x12, 0x34, 0x01, 0x00, 0, 1,    0,  0, 0, 0, 0, 0,
        3,    'c',  'o',  'm',  0, 0xC0, 12, 0, 1, 0, 1,
    };
    // Valid uncompressed question parses; pointer starting at offset 12 pointing forward fails
    const ptr_start_pkt = [_]u8{
        0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0,   0,   0,   0, 0,
        0xC0, 18,   0,    1,    0, 1, 3, 'c', 'o', 'm', 0,
    };
    _ = ptr_q_pkt;
    try std.testing.expect(parseQuestion(&ptr_start_pkt, &out_buf) == null);

    // 4. skipName rejects uncompressed wire name > 255 bytes
    var over_wire: [257]u8 = undefined;
    var wpos: usize = 0;
    inline for (0..4) |_| {
        over_wire[wpos] = 63;
        @memset(over_wire[wpos + 1 .. wpos + 64], 'a');
        wpos += 64;
    }
    over_wire[wpos] = 0; // 256 + 1 = 257 > 255
    try std.testing.expect(skipName(&over_wire, 0) == null);
}
