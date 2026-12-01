const std = @import("std");
const parser = @import("parser.zig");

pub const HEADER_SIZE: usize = 12;

// Standard DNS RCODEs (RFC 1035 / RFC 6895)
pub const RCODE_NOERROR: u4 = 0;
pub const RCODE_FORMERR: u4 = 1;
pub const RCODE_SERVFAIL: u4 = 2;
pub const RCODE_NXDOMAIN: u4 = 3;
pub const RCODE_NOTIMP: u4 = 4;
pub const RCODE_REFUSED: u4 = 5;
pub const RCODE_YXDOMAIN: u4 = 6;
pub const RCODE_YXRRSET: u4 = 7;
pub const RCODE_NXRRSET: u4 = 8;
pub const RCODE_NOTAUTH: u4 = 9;
pub const RCODE_NOTZONE: u4 = 10;

// Standard DNS Opcodes
pub const OPCODE_QUERY: u4 = 0;
pub const OPCODE_IQUERY: u4 = 1;
pub const OPCODE_STATUS: u4 = 2;
pub const OPCODE_NOTIFY: u4 = 4;
pub const OPCODE_UPDATE: u4 = 5;

// Common DNS Resource Record Types
pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_MX: u16 = 15;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_HTTPS: u16 = 65;
pub const TYPE_ANY: u16 = 255;

// Common DNS Classes
pub const CLASS_IN: u16 = 1;
pub const CLASS_CH: u16 = 3;
pub const CLASS_HS: u16 = 4;
pub const CLASS_ANY: u16 = 255;

pub const DnsFlags = struct {
    qr: bool,
    opcode: u4,
    aa: bool,
    tc: bool,
    rd: bool,
    ra: bool,
    z: u3,
    rcode: u4,
};

/// A borrowed zero-allocation DNS message view for hot-path packet inspection.
pub const DnsView = struct {
    bytes: []const u8,
    cached_ext_rcode_err: ?bool = null,

    /// Parse a DNS message view from bytes. Returns null if fewer than 12 bytes.
    /// Precomputes extended RCODE error once for responses with ARCOUNT > 0 so repeated
    /// checks (`hasExtendedRcodeError`, `isCacheable`, `isGood`, `isAcceptableUpstreamResponse`)
    /// do not repeat full OPT packet walks.
    pub fn parse(bytes: []const u8) ?DnsView {
        if (bytes.len < HEADER_SIZE) return null;
        const is_qr = (bytes[2] & 0x80) != 0;
        const ar_count = std.mem.readInt(u16, bytes[10..12], .big);
        const rcode: u4 = @intCast(bytes[3] & 0x0F);
        const cached_ext: ?bool = if (ar_count == 0)
            false
        else if (is_qr and (rcode == RCODE_NOERROR or rcode == RCODE_NXDOMAIN))
            parser.hasOptExtendedRcodeError(bytes)
        else
            null;
        return DnsView{
            .bytes = bytes,
            .cached_ext_rcode_err = cached_ext,
        };
    }

    /// Header-only view without scanning the Additional section for OPT extended RCODEs.
    pub fn parseHeaderOnly(bytes: []const u8) ?DnsView {
        if (bytes.len < HEADER_SIZE) return null;
        return DnsView{
            .bytes = bytes,
            .cached_ext_rcode_err = null,
        };
    }

    pub fn getId(self: DnsView) u16 {
        return std.mem.readInt(u16, self.bytes[0..2], .big);
    }

    pub fn getFlags(self: DnsView) u16 {
        return std.mem.readInt(u16, self.bytes[2..4], .big);
    }

    pub fn isQr(self: DnsView) bool {
        return (self.bytes[2] & 0x80) != 0;
    }

    pub fn getOpcode(self: DnsView) u4 {
        return @intCast((self.bytes[2] >> 3) & 0x0F);
    }

    pub fn isAa(self: DnsView) bool {
        return (self.bytes[2] & 0x04) != 0;
    }

    pub fn isTc(self: DnsView) bool {
        return (self.bytes[2] & 0x02) != 0;
    }

    pub fn isRd(self: DnsView) bool {
        return (self.bytes[2] & 0x01) != 0;
    }

    pub fn isRa(self: DnsView) bool {
        return (self.bytes[3] & 0x80) != 0;
    }

    pub fn getZ(self: DnsView) u3 {
        return @intCast((self.bytes[3] >> 4) & 0x07);
    }

    pub fn isAd(self: DnsView) bool {
        return (self.bytes[3] & 0x20) != 0;
    }

    pub fn isCd(self: DnsView) bool {
        return (self.bytes[3] & 0x10) != 0;
    }

    pub fn getRcode(self: DnsView) u4 {
        return @intCast(self.bytes[3] & 0x0F);
    }
    pub inline fn flags(self: DnsView) DnsFlags {
        return .{
            .qr = self.isQr(),
            .opcode = self.getOpcode(),
            .aa = self.isAa(),
            .tc = self.isTc(),
            .rd = self.isRd(),
            .ra = self.isRa(),
            .z = self.getZ(),
            .rcode = self.getRcode(),
        };
    }

    pub fn getQdCount(self: DnsView) u16 {
        return std.mem.readInt(u16, self.bytes[4..6], .big);
    }

    pub fn getAnCount(self: DnsView) u16 {
        return std.mem.readInt(u16, self.bytes[6..8], .big);
    }

    pub fn getNsCount(self: DnsView) u16 {
        return std.mem.readInt(u16, self.bytes[8..10], .big);
    }

    pub fn getArCount(self: DnsView) u16 {
        return std.mem.readInt(u16, self.bytes[10..12], .big);
    }

    pub fn hasExtendedRcodeError(self: DnsView) bool {
        if (self.cached_ext_rcode_err) |cached| return cached;
        if (self.getArCount() == 0) return false;
        return parser.hasOptExtendedRcodeError(self.bytes);
    }

    pub fn isGood(self: DnsView) bool {
        return self.isCacheable();
    }

    pub fn isCacheable(self: DnsView) bool {
        const qr = self.isQr();
        const tc = self.isTc();
        const rcode = self.getRcode();
        return qr and !tc and (rcode == RCODE_NOERROR or rcode == RCODE_NXDOMAIN) and !self.hasExtendedRcodeError();
    }

    pub fn isAcceptableUpstreamResponse(self: DnsView) bool {
        const qr = self.isQr();
        const rcode = self.getRcode();
        return qr and (rcode == RCODE_NOERROR or rcode == RCODE_NXDOMAIN) and !self.hasExtendedRcodeError();
    }

    pub fn isTruncated(self: DnsView) bool {
        return self.isTc();
    }
};
pub inline fn qtypeToStr(qtype: u16) []const u8 {
    return switch (qtype) {
        TYPE_A => "A",
        TYPE_NS => "NS",
        TYPE_CNAME => "CNAME",
        TYPE_SOA => "SOA",
        TYPE_PTR => "PTR",
        TYPE_MX => "MX",
        TYPE_TXT => "TXT",
        TYPE_AAAA => "AAAA",
        TYPE_SRV => "SRV",
        TYPE_OPT => "OPT",
        TYPE_HTTPS => "HTTPS",
        TYPE_ANY => "ANY",
        else => "UNKNOWN",
    };
}

test "dns_view validation and header fields" {
    // Length < 12 is rejected
    const short_buf = [_]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    try std.testing.expect(DnsView.parse(&short_buf) == null);

    // Valid standard query header
    const query_header = [_]u8{
        0x12, 0x34, // ID: 0x1234
        0x01, 0x00, // QR=0, RD=1
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00, // ANCOUNT=0
        0x00, 0x00, // NSCOUNT=0
        0x00, 0x00, // ARCOUNT=0
    };
    const view = DnsView.parse(&query_header).?;
    try std.testing.expectEqual(@as(u16, 0x1234), view.getId());
    try std.testing.expectEqual(false, view.isQr());
    try std.testing.expectEqual(@as(u4, 0), view.getOpcode());
    try std.testing.expectEqual(false, view.isAa());
    try std.testing.expectEqual(false, view.isTc());
    try std.testing.expectEqual(true, view.isRd());
    try std.testing.expectEqual(false, view.isRa());
    try std.testing.expectEqual(@as(u4, 0), view.getRcode());
    try std.testing.expectEqual(@as(u16, 1), view.getQdCount());
    try std.testing.expectEqual(@as(u16, 0), view.getAnCount());
    try std.testing.expectEqual(@as(u16, 0), view.getNsCount());
    try std.testing.expectEqual(@as(u16, 0), view.getArCount());
}

test "dns_view flags and response classification" {
    // Standard response: QR=1, RA=1, RCODE=0 (NOERROR)
    var resp_header = [_]u8{
        0xAB, 0xCD, // ID
        0x81, 0x80, // QR=1, RD=1, RA=1
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x02, // ANCOUNT=2
        0x00, 0x01, // NSCOUNT=1
        0x00, 0x00, // ARCOUNT=0
    };
    var view = DnsView.parse(&resp_header).?;
    try std.testing.expectEqual(true, view.isQr());
    try std.testing.expectEqual(true, view.isRa());
    try std.testing.expectEqual(true, view.isRd());
    try std.testing.expectEqual(true, view.isGood());
    try std.testing.expectEqual(true, view.isCacheable());
    try std.testing.expectEqual(true, view.isAcceptableUpstreamResponse());
    try std.testing.expectEqual(false, view.isTruncated());
    try std.testing.expectEqual(@as(u16, 2), view.getAnCount());

    // Truncated response: TC=1
    resp_header[2] |= 0x02;
    view = DnsView.parse(&resp_header).?;
    try std.testing.expectEqual(true, view.isTc());
    try std.testing.expectEqual(true, view.isTruncated());
    try std.testing.expectEqual(false, view.isCacheable()); // TC not cacheable
    try std.testing.expectEqual(true, view.isAcceptableUpstreamResponse());

    // NXDomain response: RCODE=3
    resp_header[2] &= ~@as(u8, 0x02); // clear TC
    resp_header[3] = (resp_header[3] & 0xF0) | RCODE_NXDOMAIN;
    view = DnsView.parse(&resp_header).?;
    try std.testing.expectEqual(@as(u4, 3), view.getRcode());
    try std.testing.expectEqual(true, view.isCacheable());
    try std.testing.expectEqual(true, view.isAcceptableUpstreamResponse());

    // SERVFAIL response: RCODE=2
    resp_header[3] = (resp_header[3] & 0xF0) | RCODE_SERVFAIL;
    view = DnsView.parse(&resp_header).?;
    try std.testing.expectEqual(@as(u4, 2), view.getRcode());
    try std.testing.expectEqual(false, view.isCacheable());
    try std.testing.expectEqual(false, view.isAcceptableUpstreamResponse());
}

test "qtype to str" {
    try std.testing.expectEqualStrings("A", qtypeToStr(TYPE_A));
    try std.testing.expectEqualStrings("AAAA", qtypeToStr(TYPE_AAAA));
    try std.testing.expectEqualStrings("CNAME", qtypeToStr(TYPE_CNAME));
    try std.testing.expectEqualStrings("OPT", qtypeToStr(TYPE_OPT));
    try std.testing.expectEqualStrings("UNKNOWN", qtypeToStr(9999));
}

test "dns_view extended RCODE error detection (BADVERS)" {
    // Response with header RCODE=0 (NOERROR), ARCOUNT=1, and OPT extended_rcode=1 (BADVERS=16)
    var pkt = [_]u8{
        0x12, 0x34, // ID
        0x81, 0x80, // QR=1, RD=1, RA=1, RCODE=0
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00, // ANCOUNT=0
        0x00, 0x00, // NSCOUNT=0
        0x00, 0x01, // ARCOUNT=1
        // Question: example.com A IN
        7,    'e',
        'x',  'a',
        'm',  'p',
        'l',  'e',
        3,    'c',
        'o',  'm',
        0,    0x00,
        0x01, 0x00,
        0x01,
        // OPT RR in Additional: root(0), TYPE_OPT(41), UDP payload 1232, TTL=[ext_rcode=1, ver=0, flags=0], RDLEN=0
        0x00,
        0x00, 41,
        0x04, 0xD0,
        0x01, 0x00,
        0x00, 0x00,
        0x00, 0x00,
    };

    const badvers_view = DnsView.parse(&pkt).?;
    try std.testing.expectEqual(true, badvers_view.hasExtendedRcodeError());
    try std.testing.expectEqual(false, badvers_view.isCacheable());
    try std.testing.expectEqual(false, badvers_view.isGood());
    try std.testing.expectEqual(false, badvers_view.isAcceptableUpstreamResponse());

    // Set OPT extended_rcode=0 -> cacheable NOERROR
    pkt[pkt.len - 6] = 0x00;
    const ok_view = DnsView.parse(&pkt).?;
    try std.testing.expectEqual(false, ok_view.hasExtendedRcodeError());
    try std.testing.expectEqual(true, ok_view.isCacheable());
    try std.testing.expectEqual(true, ok_view.isGood());
}
