const std = @import("std");
const msg = @import("msg.zig");
const parser = @import("parser.zig");

// --- In-place Operations ---

/// Overwrite the 16-bit transaction ID (first 2 bytes) of a DNS packet in-place.
pub fn setIdInPlace(bytes: []u8, id: u16) void {
    if (bytes.len >= 2) {
        std.mem.writeInt(u16, bytes[0..2], id, .big);
    }
}

/// Overwrite the first 2 bytes with raw ID bytes in-place.
pub fn setIdInPlaceBytes(bytes: []u8, id: [2]u8) void {
    if (bytes.len >= 2) {
        @memcpy(bytes[0..2], &id);
    }
}

/// Restore the client query's 0x20 QNAME casing in the Question section of `reply_bytes` in-place.
/// Compares label-by-label and rejects compression pointers (>= 0xC0) or reserved label types (>= 0x40).
pub fn restoreQuestionCaseInPlace(reply_bytes: []u8, query_bytes: []const u8) void {
    if (reply_bytes.len < msg.HEADER_SIZE or query_bytes.len < msg.HEADER_SIZE) return;
    if (std.mem.readInt(u16, reply_bytes[4..6], .big) == 0) return;
    if (std.mem.readInt(u16, query_bytes[4..6], .big) == 0) return;

    var pos: usize = msg.HEADER_SIZE;
    var terminated = false;
    while (pos < query_bytes.len and pos < reply_bytes.len) {
        const q_len = query_bytes[pos];
        const r_len = reply_bytes[pos];
        // Reject compression pointers (>= 0xC0) and reserved label types (>= 0x40)
        if (q_len >= 0x40 or r_len >= 0x40) return;
        if (q_len != r_len) return;

        pos += 1;
        if (q_len == 0) {
            terminated = true;
            break;
        }
        if (pos + q_len > query_bytes.len or pos + r_len > reply_bytes.len) return;
        if (!std.ascii.eqlIgnoreCase(query_bytes[pos .. pos + q_len], reply_bytes[pos .. pos + r_len])) {
            return;
        }
        pos += q_len;
    }
    if (!terminated or pos <= msg.HEADER_SIZE) return;
    @memcpy(reply_bytes[msg.HEADER_SIZE..pos], query_bytes[msg.HEADER_SIZE..pos]);
}

const TtlRewriteMode = union(enum) {
    decrement: u32,
    normalize: struct { min_ttl: u32, eff_max: u32 },
    set_one: void,
};

fn rewriteTtlsInPlace(bytes: []u8, mode: TtlRewriteMode) void {
    var pos = parser.findQuestionEnd(bytes) orelse return;
    const an_count = std.mem.readInt(u16, bytes[6..8], .big);
    const ns_count = std.mem.readInt(u16, bytes[8..10], .big);
    const ar_count = std.mem.readInt(u16, bytes[10..12], .big);

    var i: usize = 0;
    const total_rrs = @as(usize, an_count) + @as(usize, ns_count) + @as(usize, ar_count);
    while (i < total_rrs) : (i += 1) {
        pos = parser.skipName(bytes, pos) orelse return;
        if (pos + 10 > bytes.len) break;

        const rtype = std.mem.readInt(u16, bytes[pos..][0..2], .big);
        const rdlen = std.mem.readInt(u16, bytes[pos + 8 ..][0..2], .big);
        if (pos + 10 + @as(usize, rdlen) > bytes.len) break;

        if (rtype != msg.TYPE_OPT) {
            const ttl_ptr = bytes[pos + 4 ..][0..4];
            const new_ttl: u32 = switch (mode) {
                .decrement => |sub| blk: {
                    const raw_ttl = std.mem.readInt(u32, ttl_ptr, .big);
                    const old_ttl: u32 = if (raw_ttl > 0x7FFF_FFFF) 0 else raw_ttl;
                    break :blk old_ttl -| sub;
                },
                .normalize => |cfg| blk: {
                    const raw_ttl = std.mem.readInt(u32, ttl_ptr, .big);
                    var ttl: u32 = if (raw_ttl > 0x7FFF_FFFF) 0 else raw_ttl;
                    if (ttl < cfg.min_ttl) ttl = cfg.min_ttl;
                    if (ttl > cfg.eff_max) ttl = cfg.eff_max;
                    break :blk ttl;
                },
                .set_one => 1,
            };
            std.mem.writeInt(u32, ttl_ptr, new_ttl, .big);
        }

        pos += 10 + @as(usize, rdlen);
    }
}

/// Decrement all TTLs in Answer, Authority, and Additional sections in-place by `subtract_sec`.
/// Skips OPT pseudo-records (type 41). Uses saturating subtraction.
pub fn decrementTtlInPlace(bytes: []u8, subtract_sec: u32) void {
    rewriteTtlsInPlace(bytes, .{ .decrement = subtract_sec });
}

/// Normalize all TTLs in Answer, Authority, and Additional sections in-place to the clamp range [min_ttl, max_ttl].
/// Skips OPT pseudo-records (type 41).
pub fn normalizeTtlInPlace(bytes: []u8, min_ttl: u32, max_ttl: u32) void {
    rewriteTtlsInPlace(bytes, .{ .normalize = .{
        .min_ttl = min_ttl,
        .eff_max = @min(max_ttl, 0x7FFF_FFFF),
    } });
}

/// Force all Answer, Authority, and Additional TTLs to 1 in-place.
/// Skips OPT pseudo-records (type 41).
pub fn setTtlToOne(bytes: []u8) void {
    rewriteTtlsInPlace(bytes, .set_one);
}

// --- Packet Synthesizers ---

fn skipUncompressedName(bytes: []const u8, pos: usize) ?usize {
    var p = pos;
    var wire_len: usize = 0;
    while (p < bytes.len) {
        const b = bytes[p];
        if (b == 0) {
            wire_len += 1;
            if (wire_len > 255) return null;
            return p + 1;
        }
        if ((b & 0xC0) != 0) return null; // Reject compression pointers and reserved label types
        wire_len += 1 + @as(usize, b);
        if (wire_len > 254) return null;
        p += 1;
        if (p + @as(usize, b) > bytes.len) return null;
        p += @as(usize, b);
    }
    return null;
}

fn findUncompressedQuestionEnd(bytes: []const u8) ?usize {
    if (bytes.len < msg.HEADER_SIZE) return null;
    const qdcount = std.mem.readInt(u16, bytes[4..6], .big);
    if (qdcount == 0) return msg.HEADER_SIZE;

    var pos: usize = msg.HEADER_SIZE;
    var i: usize = 0;
    while (i < qdcount) : (i += 1) {
        const name_end = skipUncompressedName(bytes, pos) orelse return null;
        pos = name_end + 4; // + QTYPE (2) + QCLASS (2)
        if (pos > bytes.len) return null;
    }
    return pos;
}

/// Append an 11-byte EDNS0 OPT RR (UDP payload 1232, TTL=0, RDLEN=0) and set ARCOUNT=1
/// when `has_opt` is true and `out_buf` has 11 remaining bytes.
fn appendEdnsOptIfQueried(has_opt: bool, out_buf: []u8, pos: usize) usize {
    if (!has_opt) return pos;
    if (pos + 11 > out_buf.len) return pos;

    out_buf[pos] = 0x00; // Root name (.)
    std.mem.writeInt(u16, out_buf[pos + 1 ..][0..2], msg.TYPE_OPT, .big);
    std.mem.writeInt(u16, out_buf[pos + 3 ..][0..2], 1232, .big); // UDP payload size
    std.mem.writeInt(u32, out_buf[pos + 5 ..][0..4], 0, .big); // Extended RCODE / Version / Flags = 0
    std.mem.writeInt(u16, out_buf[pos + 9 ..][0..2], 0, .big); // RDLEN = 0
    std.mem.writeInt(u16, out_buf[10..12], 1, .big); // ARCOUNT = 1
    return pos + 11;
}

fn buildSimpleReply(query: []const u8, out_buf: []u8, flag2_or: u8, flag3_or: u8) ?[]const u8 {
    const q_end = findUncompressedQuestionEnd(query) orelse return null;
    if (q_end > out_buf.len or q_end < msg.HEADER_SIZE) return null;
    const has_opt = parser.hasEdnsOptAt(query, q_end);

    @memcpy(out_buf[0..q_end], query[0..q_end]);
    out_buf[2] = (out_buf[2] & 0x79) | flag2_or;
    out_buf[3] = (out_buf[3] & 0x10) | flag3_or;
    @memset(out_buf[6..12], 0); // ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    const end_pos = appendEdnsOptIfQueried(has_opt, out_buf, q_end);
    return out_buf[0..end_pos];
}

/// Build an NXDOMAIN response for the given `query`, copying question section and resetting counts.
/// Preserves query ID and flags (sets QR=1, RA=1, clears AD, preserves CD/Z, RCODE=3).
pub fn buildNxdomain(query: []const u8, out_buf: []u8) ?[]const u8 {
    return buildSimpleReply(query, out_buf, 0x80, 0x83);
}

/// Build a SERVFAIL response for the given `query`, copying question section and resetting counts.
/// Sets QR=1, RA=1, clears AD, preserves CD/Z, RCODE=2.
pub fn buildServfail(query: []const u8, out_buf: []u8) ?[]const u8 {
    return buildSimpleReply(query, out_buf, 0x80, 0x82);
}

/// Build a TC (Truncated) response for the given `query`, copying question section and resetting counts.
/// Sets QR=1, TC=1, RA=1, clears AD, preserves CD/Z, RCODE=0.
pub fn buildTc(query: []const u8, out_buf: []u8) ?[]const u8 {
    return buildSimpleReply(query, out_buf, 0x82, 0x80);
}

/// Build a NODATA empty reply (NOERROR with 0 answers) for the given `query`.
/// Sets QR=1, RA=1, clears AD, preserves CD/Z, RCODE=0.
pub fn buildEmptyReply(query: []const u8, out_buf: []u8) ?[]const u8 {
    return buildSimpleReply(query, out_buf, 0x80, 0x80);
}

/// Build a DNS response answering with the given IP addresses as Answer records.
/// Uses DNS name compression pointer `0xC00C` referencing the question name.
/// Caller provides `ttl` (default 3600).
pub fn buildHostsReply(
    query: []const u8,
    ips: []const parser.IpAddr,
    ttl: u32,
    out_buf: []u8,
) ?[]const u8 {
    const q_end = findUncompressedQuestionEnd(query) orelse return null;
    if (q_end <= msg.HEADER_SIZE) return null;
    if (std.mem.readInt(u16, query[4..6], .big) == 0) return null;
    if (ips.len > std.math.maxInt(u16)) return null;
    const has_opt = parser.hasEdnsOptAt(query, q_end);

    // Calculate required space:
    // IPv4 A record: Pointer(2) + Type(2) + Class(2) + TTL(4) + RDLen(2) + IP(4) = 16 bytes
    // IPv6 AAAA record: Pointer(2) + Type(2) + Class(2) + TTL(4) + RDLen(2) + IP(16) = 28 bytes
    var required_len: usize = q_end;
    for (ips) |ip| {
        required_len += if (ip.isV4()) 16 else 28;
    }
    if (required_len > out_buf.len) return null;

    @memcpy(out_buf[0..q_end], query[0..q_end]);
    out_buf[2] = (out_buf[2] & 0x79) | 0x80; // QR=1, clear AA/TC, preserve OPCODE/RD
    out_buf[3] = (out_buf[3] & 0x10) | 0x80; // RA=1, clear AD/Z, preserve CD, RCODE=NOERROR (0)
    @memset(out_buf[6..12], 0); // Reset counts

    var pos = q_end;
    var an_count: u16 = 0;
    for (ips) |ip| {
        // Name pointer 0xC00C to QNAME
        out_buf[pos] = 0xC0;
        out_buf[pos + 1] = 0x0C;
        pos += 2;

        switch (ip) {
            .v4 => |octets| {
                std.mem.writeInt(u16, out_buf[pos..][0..2], msg.TYPE_A, .big);
                std.mem.writeInt(u16, out_buf[pos + 2 ..][0..2], msg.CLASS_IN, .big);
                std.mem.writeInt(u32, out_buf[pos + 4 ..][0..4], ttl, .big);
                std.mem.writeInt(u16, out_buf[pos + 8 ..][0..2], 4, .big);
                @memcpy(out_buf[pos + 10 .. pos + 14], &octets);
                pos += 14;
            },
            .v6 => |octets| {
                std.mem.writeInt(u16, out_buf[pos..][0..2], msg.TYPE_AAAA, .big);
                std.mem.writeInt(u16, out_buf[pos + 2 ..][0..2], msg.CLASS_IN, .big);
                std.mem.writeInt(u32, out_buf[pos + 4 ..][0..4], ttl, .big);
                std.mem.writeInt(u16, out_buf[pos + 8 ..][0..2], 16, .big);
                @memcpy(out_buf[pos + 10 .. pos + 26], &octets);
                pos += 26;
            },
        }
        an_count += 1;
    }

    std.mem.writeInt(u16, out_buf[6..8], an_count, .big);
    pos = appendEdnsOptIfQueried(has_opt, out_buf, pos);
    return out_buf[0..pos];
}

/// Build a 28-byte DNS probe query (`.` NS IN with RD=1 and EDNS0 OPT >= 1232 bytes).
pub fn buildProbeQuery(id: u16, out_buf: []u8) ?[]const u8 {
    if (out_buf.len < 28) return null;

    std.mem.writeInt(u16, out_buf[0..2], id, .big);
    out_buf[2] = 0x01; // RD=1
    out_buf[3] = 0x00;
    std.mem.writeInt(u16, out_buf[4..6], 1, .big); // QDCOUNT=1
    std.mem.writeInt(u16, out_buf[6..8], 0, .big); // ANCOUNT=0
    std.mem.writeInt(u16, out_buf[8..10], 0, .big); // NSCOUNT=0
    std.mem.writeInt(u16, out_buf[10..12], 1, .big); // ARCOUNT=1

    out_buf[12] = 0; // Root label (.)
    std.mem.writeInt(u16, out_buf[13..15], msg.TYPE_NS, .big);
    std.mem.writeInt(u16, out_buf[15..17], msg.CLASS_IN, .big);

    // EDNS0 OPT RR: root(0), TYPE=OPT(41), UDP payload=1232, TTL=0, RDLEN=0
    out_buf[17] = 0;
    std.mem.writeInt(u16, out_buf[18..20], msg.TYPE_OPT, .big);
    std.mem.writeInt(u16, out_buf[20..22], 1232, .big);
    std.mem.writeInt(u32, out_buf[22..26], 0, .big);
    std.mem.writeInt(u16, out_buf[26..28], 0, .big);

    return out_buf[0..28];
}

/// Build a standard DNS query packet for `name` and `qtype`.
pub fn buildQuery(name: []const u8, qtype: u16, id: u16, out_buf: []u8) ?[]const u8 {
    // Minimum DNS query: Header (12) + root label (1) + QTYPE (2) + QCLASS (2) = 17 bytes
    if (out_buf.len < 17) return null;

    std.mem.writeInt(u16, out_buf[0..2], id, .big);
    out_buf[2] = 0x01; // RD=1
    out_buf[3] = 0x00;
    std.mem.writeInt(u16, out_buf[4..6], 1, .big); // QDCOUNT=1
    @memset(out_buf[6..12], 0);

    const trimmed = if (name.len > 0 and name[name.len - 1] == '.')
        name[0 .. name.len - 1]
    else
        name;

    var pos: usize = 12;
    if (trimmed.len > 0) {
        var it = std.mem.splitScalar(u8, trimmed, '.');
        while (it.next()) |part| {
            if (part.len == 0 or part.len > 63) return null;
            if ((pos - 12) + 1 + part.len + 1 > 255) return null;
            if (pos + 1 + part.len > out_buf.len) return null;

            out_buf[pos] = @intCast(part.len);
            pos += 1;
            @memcpy(out_buf[pos .. pos + part.len], part);
            pos += part.len;
        }
    }

    if (pos + 5 > out_buf.len) return null;
    out_buf[pos] = 0; // Null terminator
    pos += 1;

    std.mem.writeInt(u16, out_buf[pos..][0..2], qtype, .big);
    std.mem.writeInt(u16, out_buf[pos + 2 ..][0..2], msg.CLASS_IN, .big);
    pos += 4;

    return out_buf[0..pos];
}

test "in-place id rewrite" {
    var pkt = [_]u8{ 0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
    setIdInPlace(&pkt, 0x5678);
    try std.testing.expectEqual(@as(u16, 0x5678), std.mem.readInt(u16, pkt[0..2], .big));

    setIdInPlaceBytes(&pkt, [2]u8{ 0xAB, 0xCD });
    try std.testing.expectEqual(@as(u16, 0xABCD), std.mem.readInt(u16, pkt[0..2], .big));
}

test "in-place ttl decrement and normalize" {
    // Construct packet: Header + 1 Question + 1 Answer (TTL=300)
    var pkt_buf: [128]u8 = undefined;
    var query_buf: [64]u8 = undefined;
    const q = buildQuery("example.com", msg.TYPE_A, 0x1234, &query_buf).?;

    const ips = [_]parser.IpAddr{.{ .v4 = [4]u8{ 1, 2, 3, 4 } }};
    const resp = buildHostsReply(q, &ips, 300, &pkt_buf).?;
    var resp_copy: [128]u8 = undefined;
    @memcpy(resp_copy[0..resp.len], resp);
    const slice = resp_copy[0..resp.len];

    // Decrement TTL by 50 -> 250
    decrementTtlInPlace(slice, 50);
    try std.testing.expectEqual(@as(u32, 250), parser.getMinTtl(slice));

    // Saturating decrement by 300 -> 0
    decrementTtlInPlace(slice, 300);
    try std.testing.expectEqual(@as(u32, 0), parser.getMinTtl(slice));

    // Normalize between 60 and 3600 -> 60
    normalizeTtlInPlace(slice, 60, 3600);
    try std.testing.expectEqual(@as(u32, 60), parser.getMinTtl(slice));

    // Force TTL to 1
    setTtlToOne(slice);
    try std.testing.expectEqual(@as(u32, 1), parser.getMinTtl(slice));
}

test "packet synthesizers NXDOMAIN, SERVFAIL, TC, NODATA" {
    var query_buf: [64]u8 = undefined;
    const q = buildQuery("example.com", msg.TYPE_A, 0x1234, &query_buf).?;
    // Set AD and CD bits in query
    query_buf[3] |= 0x30;

    var out_buf: [128]u8 = undefined;

    // NXDOMAIN
    const nx = buildNxdomain(q, &out_buf).?;
    const nx_view = msg.DnsView.parse(nx).?;
    try std.testing.expectEqual(true, nx_view.isQr());
    try std.testing.expectEqual(true, nx_view.isRa());
    try std.testing.expectEqual(false, nx_view.isAd());
    try std.testing.expectEqual(true, nx_view.isCd());
    try std.testing.expectEqual(@as(u4, msg.RCODE_NXDOMAIN), nx_view.getRcode());
    try std.testing.expectEqual(@as(u16, 0), nx_view.getAnCount());

    // SERVFAIL
    const sf = buildServfail(q, &out_buf).?;
    const sf_view = msg.DnsView.parse(sf).?;
    try std.testing.expectEqual(true, sf_view.isQr());
    try std.testing.expectEqual(false, sf_view.isAd());
    try std.testing.expectEqual(true, sf_view.isCd());
    try std.testing.expectEqual(@as(u4, msg.RCODE_SERVFAIL), sf_view.getRcode());
    try std.testing.expectEqual(@as(u16, 0), sf_view.getAnCount());

    // TC
    const tc = buildTc(q, &out_buf).?;
    const tc_view = msg.DnsView.parse(tc).?;
    try std.testing.expectEqual(true, tc_view.isQr());
    try std.testing.expectEqual(true, tc_view.isTc());
    try std.testing.expectEqual(false, tc_view.isAd());
    try std.testing.expectEqual(true, tc_view.isCd());
    try std.testing.expectEqual(@as(u4, msg.RCODE_NOERROR), tc_view.getRcode());

    // NODATA Empty Reply
    const empty = buildEmptyReply(q, &out_buf).?;
    const empty_view = msg.DnsView.parse(empty).?;
    try std.testing.expectEqual(true, empty_view.isQr());
    try std.testing.expectEqual(false, empty_view.isTc());
    try std.testing.expectEqual(false, empty_view.isAd());
    try std.testing.expectEqual(true, empty_view.isCd());
    try std.testing.expectEqual(@as(u4, msg.RCODE_NOERROR), empty_view.getRcode());
    try std.testing.expectEqual(@as(u16, 0), empty_view.getAnCount());
}

test "restoreQuestionCaseInPlace restores 0x20 QNAME case and rejects compression pointers" {
    var lower_q_buf: [64]u8 = undefined;
    const lower_q = buildQuery("example.com", msg.TYPE_A, 0x1111, &lower_q_buf).?;
    var reply_buf: [128]u8 = undefined;
    const ips = [_]parser.IpAddr{.{ .v4 = [4]u8{ 1, 2, 3, 4 } }};
    const resp = buildHostsReply(lower_q, &ips, 300, &reply_buf).?;

    var mixed_q_buf: [64]u8 = undefined;
    const mixed_q = buildQuery("ExAmPlE.cOm", msg.TYPE_A, 0x2222, &mixed_q_buf).?;

    var reply_mut: [128]u8 = undefined;
    @memcpy(reply_mut[0..resp.len], resp);
    restoreQuestionCaseInPlace(reply_mut[0..resp.len], mixed_q);

    var name_buf: [256]u8 = undefined;
    const q_info = parser.parseQuestion(reply_mut[0..resp.len], &name_buf).?;
    try std.testing.expectEqualStrings("ExAmPlE.cOm", q_info.qname);

    // Compression pointer (>= 0xC0) in query or reply question must be rejected without modifying reply
    var ptr_reply = [_]u8{
        0,    1,   0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0,
        0xC0, 'a', 0,    1,    0, 1,
    };
    const ptr_query = [_]u8{
        0,    1,   0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
        0xC0, 'A', 0,    1,    0, 1,
    };
    restoreQuestionCaseInPlace(&ptr_reply, &ptr_query);
    try std.testing.expectEqual(@as(u8, 'a'), ptr_reply[13]);

    // Label length collision / mismatch must not mutate reply
    var diff_reply = [_]u8{
        0, 1,   0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0,
        3, 'a', 'b',  'c',  0, 0, 1, 0, 1,
    };
    const diff_query = [_]u8{
        0, 1,   0x01, 0x00, 0,   1, 0, 0, 0, 0, 0, 0,
        2, 'A', 'B',  1,    'C', 0, 0, 1, 0, 1,
    };
    restoreQuestionCaseInPlace(&diff_reply, &diff_query);
    try std.testing.expectEqual(@as(u8, 'a'), diff_reply[13]);
}

test "buildProbeQuery and buildHostsReply" {
    var buf: [128]u8 = undefined;
    const probe = buildProbeQuery(0x7777, &buf).?;
    try std.testing.expectEqual(@as(usize, 28), probe.len);
    const probe_view = msg.DnsView.parse(probe).?;
    try std.testing.expectEqual(@as(u16, 0x7777), probe_view.getId());
    try std.testing.expectEqual(false, probe_view.isQr());
    try std.testing.expectEqual(true, probe_view.isRd());
    try std.testing.expectEqual(@as(u16, 1), probe_view.getQdCount());
    try std.testing.expectEqual(@as(u16, 1), probe_view.getArCount());
    const opt = parser.parseOpt(probe).?;
    try std.testing.expect(opt.udp_payload_size >= 1232);

    var q_buf: [64]u8 = undefined;
    const q = buildQuery("test.org", msg.TYPE_A, 0x9999, &q_buf).?;

    const ips = [_]parser.IpAddr{
        .{ .v4 = [4]u8{ 192, 168, 1, 100 } },
        .{ .v6 = [16]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } },
    };
    const resp = buildHostsReply(q, &ips, 1800, &buf).?;
    const resp_view = msg.DnsView.parse(resp).?;
    try std.testing.expectEqual(true, resp_view.isQr());
    try std.testing.expectEqual(@as(u16, 2), resp_view.getAnCount());
    try std.testing.expectEqual(@as(u32, 1800), parser.getMinTtl(resp));
}

test "builder: preserves EDNS0 OPT record when query has OPT" {
    const q_edns = [_]u8{
        0x42, 0x42, 0x01, 0x00, 0,    1,    0,   0,   0, 0, 0, 1,
        3,    'w',  'w',  'w',  3,    'c',  'o', 'm', 0, 0, 1, 0,
        1,    0,    0,    41,   0x05, 0x00, 0,   0,   0, 0, 0, 0,
    };
    var out_buf: [128]u8 = undefined;
    const nx = buildNxdomain(&q_edns, &out_buf).?;
    try std.testing.expectEqual(@as(u16, 1), msg.DnsView.parse(nx).?.getArCount());
    try std.testing.expect(parser.hasEdnsOpt(nx));
}
