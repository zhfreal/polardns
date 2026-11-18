//! TLS DNS Server for PolarDNS (DoT and DoH).
//!
//! Provides:
//! - DNS-over-TLS (DoT, RFC 7858, ALPN "\x03dot", 2-byte prefix framing up to 65535B)
//! - DNS-over-HTTPS (DoH, RFC 8484, ALPN "\x02h2" HTTP/2 & "\x08http/1.1")
//! - Non-blocking Linux epoll reactor + bounded TaskWorkerPool (handshake, body, idle & write timeouts)
//! - SNI-based multi-certificate dispatch, cert_pairs[0] fallback, single-label wildcards, DER SAN parser

const std = @import("std");
const os_compat = @import("../os_compat.zig");
const linux = os_compat.linux;
const posix = os_compat.posix;
const build_options = @import("build_options");
const enable_dot_feature: bool = if (@hasDecl(build_options, "enable_server_dot")) build_options.enable_server_dot else build_options.enable_tls;
const enable_doh_feature: bool = if (@hasDecl(build_options, "enable_server_doh")) build_options.enable_server_doh else build_options.enable_tls;
const enable_tls12_feature: bool = if (@hasDecl(build_options, "enable_tls12")) build_options.enable_tls12 else build_options.enable_tls;
const iface_watcher = @import("../iface_watcher.zig");
const SocketAddr = iface_watcher.SocketAddr;
const IpAddr = iface_watcher.IpAddr;
const config = @import("../config.zig");
const udp = @import("udp.zig");
const utils = @import("../utils.zig");
const event_loop = @import("../event_loop.zig");
const timer = @import("../timer.zig");

pub fn dupeZ(allocator: std.mem.Allocator, s: []const u8) ![:0]u8 {
    const buf = try allocator.allocSentinel(u8, s.len, 0);
    @memcpy(buf[0..s.len], s);
    return buf;
}

pub const DNS_MAX_PACKET_SIZE: usize = 65535;
pub const INITIAL_DOT_BUF_SIZE: usize = 4096;
pub const INITIAL_DOH_BUF_SIZE: usize = 8192;
pub const DOH_HTTP_BUF_SIZE: usize = 65535 + 8192;
pub const SERVER_TCP_KEEPALIVE_IDLE_SECS: c_int = 60;
pub const SERVER_TCP_KEEPALIVE_INTVL_SECS: c_int = 10;
pub const SERVER_TCP_KEEPALIVE_CNT: c_int = 3;
pub const ACCEPT_ERROR_BACKOFF_MS: u64 = 10;

pub const TlsServerConfig = struct {
    cert_file: ?[]const u8 = null,
    key_file: ?[]const u8 = null,
    cert_pairs: []const config.CertPair = &.{},
    strict_sni: bool = false,
    enable_tls12: bool = false,
    doh_path: []const u8 = "/dns-query",
    h3_profile: ?[]const u8 = null,
    h3_low_memory: bool = false,
};

pub const QueryHandlerFn = *const fn (
    ctx: *anyopaque,
    query: []const u8,
    client_addr: SocketAddr,
    is_udp: bool,
    reply_buf: []u8,
) ?usize;

// --------------------------------------------------------------------------------
// Shared RFC 7541 Huffman & Prefixed Integer Coding (used by HTTP/2 & HTTP/3)
// --------------------------------------------------------------------------------

pub const HUFFMAN_CODES: [256]u32 = [256]u32{
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8,
    0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed,
    0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4,
    0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8,
    0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb,
    0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0,
    0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75,
    0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe,
    0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4,
    0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb,
    0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
    0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda,
    0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd,
    0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0,
    0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4,
    0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7,
    0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf,
    0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7,
    0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4,
    0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
    0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb,
    0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb,
    0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
};

pub const HUFFMAN_CODE_LENS: [256]u8 = [256]u8{
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
};

pub const HuffmanNode = struct {
    left: u16 = 0,
    right: u16 = 0,
    sym: ?u8 = null,
};

fn buildHuffmanTree() [512]HuffmanNode {
    @setEvalBranchQuota(500000);
    var tree: [512]HuffmanNode = @splat(.{});
    var node_count: usize = 1;

    for (0..256) |sym| {
        const code = HUFFMAN_CODES[sym];
        const l = HUFFMAN_CODE_LENS[sym];
        var curr: usize = 0;
        var bit_pos: usize = l;
        while (bit_pos > 0) {
            bit_pos -= 1;
            const b = (code >> @intCast(bit_pos)) & 1;
            if (b == 0) {
                if (tree[curr].left == 0) {
                    tree[curr].left = @intCast(node_count);
                    node_count += 1;
                }
                curr = tree[curr].left;
            } else {
                if (tree[curr].right == 0) {
                    tree[curr].right = @intCast(node_count);
                    node_count += 1;
                }
                curr = tree[curr].right;
            }
        }
        tree[curr].sym = @intCast(sym);
    }
    return tree;
}

pub const HUFFMAN_TREE = buildHuffmanTree();

pub fn decodeHuffman(allocator: std.mem.Allocator, bytes: []const u8) ![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);

    var curr: usize = 0;
    var bits_in_partial: usize = 0;
    var partial_all_ones = true;

    for (bytes) |b| {
        var bit_idx: u5 = 8;
        while (bit_idx > 0) {
            bit_idx -= 1;
            const bit = (b >> @as(u3, @intCast(bit_idx))) & 1;
            curr = if (bit == 0) HUFFMAN_TREE[curr].left else HUFFMAN_TREE[curr].right;
            if (curr == 0) return error.InvalidHuffman;
            bits_in_partial += 1;
            if (bit == 0) partial_all_ones = false;

            if (HUFFMAN_TREE[curr].sym) |s| {
                try out.append(allocator, s);
                curr = 0;
                bits_in_partial = 0;
                partial_all_ones = true;
            } else if (bits_in_partial >= 30 and partial_all_ones) {
                return error.InvalidHuffman;
            }
        }
    }
    if (curr != 0) {
        if (!partial_all_ones or bits_in_partial > 7) return error.InvalidHuffman;
    }
    return out.toOwnedSlice(allocator);
}

pub fn decodePrefixedInt(slice: []const u8, prefix_bits: u4) !struct { val: u64, len: usize } {
    if (slice.len == 0) return error.UnexpectedEof;
    const mask: u8 = if (prefix_bits == 8) 0xFF else @intCast((@as(u16, 1) << prefix_bits) - 1);
    var val: u64 = slice[0] & mask;
    if (val < mask) return .{ .val = val, .len = 1 };

    var idx: usize = 1;
    var shift: u7 = 0;
    while (idx < slice.len) : (idx += 1) {
        if (shift >= 63) return error.IntegerOverflow;
        const b = slice[idx];
        const add_part = @as(u64, b & 0x7F) << @intCast(shift);
        const ov = @addWithOverflow(val, add_part);
        if (ov[1] != 0) return error.IntegerOverflow;
        val = ov[0];
        shift += 7;
        if ((b & 0x80) == 0) {
            return .{ .val = val, .len = idx + 1 };
        }
    }
    return error.UnexpectedEof;
}

pub fn encodePrefixedInt(buf: []u8, val: u64, prefix_bits: u4, prefix_byte_high: u8) !usize {
    if (buf.len == 0) return error.NoSpaceLeft;
    const max_prefix: u64 = if (prefix_bits == 8) 255 else (@as(u64, 1) << prefix_bits) - 1;
    if (val < max_prefix) {
        buf[0] = prefix_byte_high | @as(u8, @intCast(val));
        return 1;
    }
    buf[0] = prefix_byte_high | @as(u8, @intCast(max_prefix));
    var rem = val - max_prefix;
    var idx: usize = 1;
    while (rem >= 128) {
        if (idx >= buf.len) return error.NoSpaceLeft;
        buf[idx] = @intCast((rem & 0x7F) | 0x80);
        rem >>= 7;
        idx += 1;
    }
    if (idx >= buf.len) return error.NoSpaceLeft;
    buf[idx] = @intCast(rem);
    return idx + 1;
}

// --------------------------------------------------------------------------------
// HTTP/1.1 & URL DoH Helpers
// --------------------------------------------------------------------------------

pub fn urlDecode(src: []const u8, dest: []u8) ![]const u8 {
    var in_i: usize = 0;
    var out_i: usize = 0;
    while (in_i < src.len) {
        if (src[in_i] == '%') {
            if (in_i + 2 >= src.len) return error.InvalidUrlEncoding;
            const h1 = std.fmt.charToDigit(src[in_i + 1], 16) catch return error.InvalidUrlEncoding;
            const h2 = std.fmt.charToDigit(src[in_i + 2], 16) catch return error.InvalidUrlEncoding;
            if (out_i >= dest.len) return error.NoSpaceLeft;
            dest[out_i] = (h1 << 4) | h2;
            out_i += 1;
            in_i += 3;
        } else {
            if (out_i >= dest.len) return error.NoSpaceLeft;
            dest[out_i] = src[in_i];
            out_i += 1;
            in_i += 1;
        }
    }
    return dest[0..out_i];
}

pub fn isDnsMessageContentType(h_val: []const u8) bool {
    const semi = std.mem.indexOfScalar(u8, h_val, ';');
    const media_type = std.mem.trim(u8, if (semi) |s| h_val[0..s] else h_val, " \t");
    return std.ascii.eqlIgnoreCase(media_type, "application/dns-message");
}

pub fn decodeDnsQueryParam(allocator: std.mem.Allocator, query_str: []const u8) ![]u8 {
    var param_it = std.mem.splitScalar(u8, query_str, '&');
    var dns_param: ?[]const u8 = null;
    while (param_it.next()) |param| {
        if (std.mem.startsWith(u8, param, "dns=")) {
            dns_param = param[4..];
            break;
        }
    }

    const raw_b64 = dns_param orelse return error.BadRequest;
    if (raw_b64.len == 0) return error.BadRequest;

    const url_buf = try allocator.alloc(u8, raw_b64.len);
    defer allocator.free(url_buf);
    const decoded_url = urlDecode(raw_b64, url_buf) catch return error.BadRequest;
    const trimmed_b64 = std.mem.trimEnd(u8, decoded_url, "=");
    if (trimmed_b64.len == 0) return error.BadRequest;

    const decoded_size = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(trimmed_b64) catch return error.BadRequest;
    if (decoded_size < 12 or decoded_size > DNS_MAX_PACKET_SIZE) return error.BadRequest;

    const out = try allocator.alloc(u8, decoded_size);
    errdefer allocator.free(out);
    std.base64.url_safe_no_pad.Decoder.decode(out, trimmed_b64) catch return error.BadRequest;
    return out;
}

/// Parses an HTTP/1.1 DoH request supporting:
/// - POST <expected_path> (Content-Length + application/dns-message)
/// - GET <expected_path>?dns=<base64url>
///
/// Returns null if headers or body are incomplete (caller should read more data).
/// Returns error on invalid method, bad path, or malformed request.
pub fn parseHttpDohRequest(
    allocator: std.mem.Allocator,
    raw_req: []const u8,
    expected_path: []const u8,
) !?struct { dns_query: []u8, headers_len: usize, consumed_len: usize } {
    var headers_len: usize = 0;
    if (std.mem.indexOf(u8, raw_req, "\r\n\r\n")) |pos| {
        headers_len = pos + 4;
    } else if (std.mem.indexOf(u8, raw_req, "\n\n")) |pos| {
        headers_len = pos + 2;
    } else {
        return null;
    }

    const headers_part = raw_req[0..headers_len];

    const line_end = std.mem.indexOfScalar(u8, headers_part, '\n') orelse return error.BadRequest;
    var req_line = headers_part[0..line_end];
    if (req_line.len > 0 and req_line[req_line.len - 1] == '\r') {
        req_line = req_line[0 .. req_line.len - 1];
    }

    var words_it = std.mem.splitScalar(u8, req_line, ' ');
    const method = words_it.next() orelse return error.BadRequest;
    const target = words_it.next() orelse return error.BadRequest;
    _ = words_it.next() orelse return error.BadRequest;

    const q_pos = std.mem.indexOfScalar(u8, target, '?');
    const path = if (q_pos) |qp| target[0..qp] else target;
    const query_str = if (q_pos) |qp| target[qp + 1 ..] else "";

    if (!std.mem.eql(u8, path, expected_path)) {
        return error.NotFound;
    }

    if (std.mem.eql(u8, method, "GET")) {
        const out = try decodeDnsQueryParam(allocator, query_str);
        return .{ .dns_query = out, .headers_len = headers_len, .consumed_len = headers_len };
    } else if (std.mem.eql(u8, method, "POST")) {
        var lines_it = std.mem.splitScalar(u8, headers_part[line_end + 1 ..], '\n');
        var content_length: ?usize = null;
        var has_dns_content_type = false;

        while (lines_it.next()) |raw_line| {
            var line = raw_line;
            if (line.len > 0 and line[line.len - 1] == '\r') {
                line = line[0 .. line.len - 1];
            }
            if (line.len == 0) break;

            const colon_idx = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            const h_name = std.mem.trim(u8, line[0..colon_idx], " \t");
            const h_val = std.mem.trim(u8, line[colon_idx + 1 ..], " \t");

            if (std.ascii.eqlIgnoreCase(h_name, "Content-Type")) {
                if (isDnsMessageContentType(h_val)) {
                    has_dns_content_type = true;
                }
            } else if (std.ascii.eqlIgnoreCase(h_name, "Content-Length")) {
                content_length = std.fmt.parseInt(usize, h_val, 10) catch return error.BadRequest;
            }
        }

        if (!has_dns_content_type) {
            return error.UnsupportedMediaType;
        }

        const clen = content_length orelse return error.BadRequest;
        if (clen < 12 or clen > DNS_MAX_PACKET_SIZE) {
            return error.BadRequest;
        }

        if (raw_req.len < headers_len + clen) {
            return null;
        }

        const body = raw_req[headers_len .. headers_len + clen];
        const out = try allocator.alloc(u8, body.len);
        @memcpy(out, body);
        return .{ .dns_query = out, .headers_len = headers_len, .consumed_len = headers_len + clen };
    } else {
        return error.MethodNotAllowed;
    }
}

/// Formats an HTTP/1.1 response for DoH.
pub fn formatHttpDohResponse(buf: []u8, dns_resp: []const u8, status_code: u16) ![]const u8 {
    if (status_code == 200) {
        return std.fmt.bufPrint(
            buf,
            "HTTP/1.1 200 OK\r\n" ++
                "Content-Type: application/dns-message\r\n" ++
                "Content-Length: {d}\r\n" ++
                "Cache-Control: max-age=0\r\n" ++
                "Access-Control-Allow-Origin: *\r\n" ++
                "\r\n" ++
                "{s}",
            .{ dns_resp.len, dns_resp },
        );
    } else {
        const reason = switch (status_code) {
            400 => "Bad Request",
            404 => "Not Found",
            405 => "Method Not Allowed",
            415 => "Unsupported Media Type",
            500 => "Internal Server Error",
            503 => "Service Unavailable",
            else => "Error",
        };
        return std.fmt.bufPrint(
            buf,
            "HTTP/1.1 {d} {s}\r\n" ++
                "Content-Type: text/plain\r\n" ++
                "Content-Length: {d}\r\n" ++
                "\r\n" ++
                "{s}",
            .{ status_code, reason, dns_resp.len, dns_resp },
        );
    }
}

// --------------------------------------------------------------------------------
// HTTP/2 (h2) Frame & HPACK Helpers (RFC 9113 / RFC 7541)
// --------------------------------------------------------------------------------

const H2_CLIENT_PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn h2StaticName(idx: usize) ?[]const u8 {
    return switch (idx) {
        1 => ":authority",
        2, 3 => ":method",
        4, 5 => ":path",
        6, 7 => ":scheme",
        8...14 => ":status",
        15 => "accept-charset",
        16 => "accept-encoding",
        17 => "accept-language",
        18 => "accept-ranges",
        19 => "accept",
        20 => "access-control-allow-origin",
        21 => "age",
        22 => "allow",
        23 => "authorization",
        24 => "cache-control",
        25 => "content-disposition",
        26 => "content-encoding",
        27 => "content-language",
        28 => "content-length",
        29 => "content-location",
        30 => "content-range",
        31 => "content-type",
        32 => "cookie",
        33 => "date",
        34 => "etag",
        35 => "expect",
        36 => "expires",
        37 => "from",
        38 => "host",
        39 => "if-match",
        40 => "if-modified-since",
        41 => "if-none-match",
        42 => "if-range",
        43 => "if-unmodified-since",
        44 => "last-modified",
        45 => "link",
        46 => "location",
        47 => "max-forwards",
        48 => "proxy-authenticate",
        49 => "proxy-authorization",
        50 => "range",
        51 => "referer",
        52 => "refresh",
        53 => "retry-after",
        54 => "server",
        55 => "set-cookie",
        56 => "strict-transport-security",
        57 => "transfer-encoding",
        58 => "user-agent",
        59 => "vary",
        60 => "via",
        61 => "www-authenticate",
        else => null,
    };
}

fn readHpackString(allocator: std.mem.Allocator, slice: []const u8) !struct { str: []u8, len: usize } {
    if (slice.len == 0) return error.UnexpectedEof;
    const is_huff = (slice[0] & 0x80) != 0;
    const len_res = try decodePrefixedInt(slice, 7);
    if (len_res.val > slice.len - len_res.len) return error.UnexpectedEof;
    const str_len: usize = @intCast(len_res.val);
    const raw = slice[len_res.len .. len_res.len + str_len];
    if (is_huff) {
        return .{ .str = try decodeHuffman(allocator, raw), .len = len_res.len + str_len };
    }
    return .{ .str = try allocator.dupe(u8, raw), .len = len_res.len + str_len };
}

pub const H2DecodedHeaders = struct {
    method: ?[]u8 = null,
    path: ?[]u8 = null,
    content_type: ?[]u8 = null,

    pub fn deinit(self: *H2DecodedHeaders, allocator: std.mem.Allocator) void {
        if (self.method) |m| allocator.free(m);
        if (self.path) |p| allocator.free(p);
        if (self.content_type) |ct| allocator.free(ct);
    }
};

pub fn decodeHpackHeaders(allocator: std.mem.Allocator, block: []const u8) !H2DecodedHeaders {
    var out = H2DecodedHeaders{};
    errdefer out.deinit(allocator);

    var idx: usize = 0;
    while (idx < block.len) {
        const b = block[idx];
        if ((b & 0x80) != 0) {
            // Indexed Header Field (RFC 7541 §6.1)
            const int_res = try decodePrefixedInt(block[idx..], 7);
            idx += int_res.len;
            switch (int_res.val) {
                2 => {
                    if (out.method) |m| allocator.free(m);
                    out.method = try allocator.dupe(u8, "GET");
                },
                3 => {
                    if (out.method) |m| allocator.free(m);
                    out.method = try allocator.dupe(u8, "POST");
                },
                4 => {
                    if (out.path) |p| allocator.free(p);
                    out.path = try allocator.dupe(u8, "/");
                },
                5 => {
                    if (out.path) |p| allocator.free(p);
                    out.path = try allocator.dupe(u8, "/index.html");
                },
                else => {},
            }
        } else if ((b & 0xC0) == 0x40 or (b & 0xF0) == 0x00 or (b & 0xF0) == 0x10) {
            // Literal Header Field (6.2.1 incremental / 6.2.2 without / 6.2.3 never)
            const prefix_bits: u4 = if ((b & 0xC0) == 0x40) 6 else 4;
            const name_idx_res = try decodePrefixedInt(block[idx..], prefix_bits);
            idx += name_idx_res.len;

            var name_owned: ?[]u8 = null;
            defer if (name_owned) |n| allocator.free(n);
            const name_slice: []const u8 = if (name_idx_res.val == 0) blk: {
                const ns = try readHpackString(allocator, block[idx..]);
                idx += ns.len;
                name_owned = ns.str;
                break :blk ns.str;
            } else if (name_idx_res.val <= 61) (h2StaticName(@intCast(name_idx_res.val)) orelse "") else "";

            const val_res = try readHpackString(allocator, block[idx..]);
            idx += val_res.len;

            if (std.ascii.eqlIgnoreCase(name_slice, ":method")) {
                if (out.method) |m| allocator.free(m);
                out.method = val_res.str;
            } else if (std.ascii.eqlIgnoreCase(name_slice, ":path")) {
                if (out.path) |p| allocator.free(p);
                out.path = val_res.str;
            } else if (std.ascii.eqlIgnoreCase(name_slice, "content-type")) {
                if (out.content_type) |ct| allocator.free(ct);
                out.content_type = val_res.str;
            } else {
                allocator.free(val_res.str);
            }
        } else if ((b & 0xE0) == 0x20) {
            // Dynamic Table Size Update (RFC 7541 §6.3)
            const int_res = try decodePrefixedInt(block[idx..], 5);
            idx += int_res.len;
        } else {
            return error.BadRequest;
        }
    }
    return out;
}

fn appendH2Frame(
    allocator: std.mem.Allocator,
    out: *std.ArrayListUnmanaged(u8),
    f_type: u8,
    flags: u8,
    stream_id: u32,
    payload: []const u8,
) !void {
    const len_u24: u24 = @intCast(payload.len);
    var hdr: [9]u8 = .{
        @intCast((len_u24 >> 16) & 0xFF),
        @intCast((len_u24 >> 8) & 0xFF),
        @intCast(len_u24 & 0xFF),
        f_type,
        flags,
        @intCast((stream_id >> 24) & 0x7F),
        @intCast((stream_id >> 16) & 0xFF),
        @intCast((stream_id >> 8) & 0xFF),
        @intCast(stream_id & 0xFF),
    };
    try out.appendSlice(allocator, &hdr);
    if (payload.len > 0) {
        try out.appendSlice(allocator, payload);
    }
}

fn appendHpackLiteral(out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, static_name_idx: u8, val: []const u8) !void {
    var hdr_buf: [16]u8 = undefined;
    const n1 = try encodePrefixedInt(&hdr_buf, static_name_idx, 4, 0x00);
    try out.appendSlice(allocator, hdr_buf[0..n1]);
    const n2 = try encodePrefixedInt(&hdr_buf, val.len, 7, 0x00);
    try out.appendSlice(allocator, hdr_buf[0..n2]);
    try out.appendSlice(allocator, val);
}

pub fn appendH2DnsResponseFrames(
    allocator: std.mem.Allocator,
    out: *std.ArrayListUnmanaged(u8),
    stream_id: u32,
    status_code: u16,
    dns_resp: []const u8,
    peer_max_frame_size: usize,
) !void {
    var hpack_block: std.ArrayListUnmanaged(u8) = .empty;
    defer hpack_block.deinit(allocator);

    if (status_code == 200) {
        // :status 200 (static index 8 -> 0x88)
        try hpack_block.append(allocator, 0x80 | 8);
        // content-type (static index 31): application/dns-message
        try appendHpackLiteral(&hpack_block, allocator, 31, "application/dns-message");
        var len_buf: [24]u8 = undefined;
        const len_str = try std.fmt.bufPrint(&len_buf, "{d}", .{dns_resp.len});
        // content-length (static index 28)
        try appendHpackLiteral(&hpack_block, allocator, 28, len_str);
        // cache-control (static index 24)
        try appendHpackLiteral(&hpack_block, allocator, 24, "max-age=0");
        // access-control-allow-origin (static index 20)
        try appendHpackLiteral(&hpack_block, allocator, 20, "*");

        const has_body = dns_resp.len > 0;
        const hdr_flags: u8 = if (has_body) 0x04 else (0x04 | 0x01); // END_HEADERS [| END_STREAM]
        try appendH2Frame(allocator, out, 0x01, hdr_flags, stream_id, hpack_block.items);

        if (has_body) {
            const chunk_max = @max(@min(peer_max_frame_size, 65535), 16384);
            var off: usize = 0;
            while (off < dns_resp.len) {
                const end = @min(off + chunk_max, dns_resp.len);
                const d_flags: u8 = if (end == dns_resp.len) 0x01 else 0x00;
                try appendH2Frame(allocator, out, 0x00, d_flags, stream_id, dns_resp[off..end]);
                off = end;
            }
        }
    } else {
        switch (status_code) {
            400 => try hpack_block.append(allocator, 0x80 | 12),
            404 => try hpack_block.append(allocator, 0x80 | 13),
            500 => try hpack_block.append(allocator, 0x80 | 14),
            else => {
                var code_buf: [8]u8 = undefined;
                const code_str = try std.fmt.bufPrint(&code_buf, "{d}", .{status_code});
                try appendHpackLiteral(&hpack_block, allocator, 8, code_str);
            },
        }
        try appendHpackLiteral(&hpack_block, allocator, 28, "0");
        try appendH2Frame(allocator, out, 0x01, 0x04 | 0x01, stream_id, hpack_block.items);
    }
}

// --------------------------------------------------------------------------------
// OpenSSL C Declarations
// --------------------------------------------------------------------------------

pub const c = if (build_options.enable_tls) struct {
    pub const SSL_CTX = opaque {};
    pub const SSL = opaque {};
    pub const SSL_METHOD = opaque {};

    pub const SSL_FILETYPE_PEM: c_int = 1;
    pub const SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123;
    pub const SSL_CTRL_SET_TLSEXT_SERVERNAME_CB: c_int = 53;
    pub const SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG: c_int = 54;
    pub const TLSEXT_NAMETYPE_host_name: c_int = 0;

    pub const SSL_TLSEXT_ERR_OK: c_int = 0;
    pub const SSL_TLSEXT_ERR_ALERT_WARNING: c_int = 1;
    pub const SSL_TLSEXT_ERR_ALERT_FATAL: c_int = 2;
    pub const SSL_TLSEXT_ERR_NOACK: c_int = 3;

    pub const SSL_ERROR_NONE: c_int = 0;
    pub const SSL_ERROR_SSL: c_int = 1;
    pub const SSL_ERROR_WANT_READ: c_int = 2;
    pub const SSL_ERROR_WANT_WRITE: c_int = 3;
    pub const SSL_ERROR_SYSCALL: c_int = 5;
    pub const SSL_ERROR_ZERO_RETURN: c_int = 6;

    pub extern "c" fn TLS_server_method() ?*const SSL_METHOD;
    pub extern "c" fn SSL_CTX_new(meth: ?*const SSL_METHOD) ?*SSL_CTX;
    pub extern "c" fn SSL_CTX_free(ctx: *SSL_CTX) void;
    pub extern "c" fn SSL_CTX_use_certificate_chain_file(ctx: *SSL_CTX, file: [*:0]const u8) c_int;
    pub extern "c" fn SSL_CTX_use_PrivateKey_file(ctx: *SSL_CTX, file: [*:0]const u8, @"type": c_int) c_int;
    pub extern "c" fn SSL_CTX_check_private_key(ctx: *const SSL_CTX) c_int;
    pub extern "c" fn SSL_CTX_ctrl(ctx: *SSL_CTX, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long;
    pub extern "c" fn SSL_CTX_callback_ctrl(ctx: *SSL_CTX, cmd: c_int, cb: ?*const fn () callconv(.c) void) c_long;
    pub extern "c" fn SSL_CTX_set_alpn_select_cb(
        ctx: *SSL_CTX,
        cb: ?*const fn (
            ssl: ?*SSL,
            out: [*c][*c]const u8,
            outlen: [*c]u8,
            in: [*c]const u8,
            inlen: c_uint,
            arg: ?*anyopaque,
        ) callconv(.c) c_int,
        arg: ?*anyopaque,
    ) void;

    pub extern "c" fn SSL_new(ctx: *SSL_CTX) ?*SSL;
    pub extern "c" fn SSL_free(ssl: *SSL) void;
    pub extern "c" fn SSL_set_fd(ssl: *SSL, fd: c_int) c_int;
    pub extern "c" fn SSL_accept(ssl: *SSL) c_int;
    pub extern "c" fn SSL_read(ssl: *SSL, buf: [*]u8, num: c_int) c_int;
    pub extern "c" fn SSL_write(ssl: *SSL, buf: [*]const u8, num: c_int) c_int;
    pub extern "c" fn SSL_pending(ssl: *const SSL) c_int;
    pub extern "c" fn SSL_shutdown(ssl: *SSL) c_int;
    pub extern "c" fn SSL_get_error(ssl: *const SSL, ret: c_int) c_int;
    pub extern "c" fn SSL_get_servername(ssl: *const SSL, @"type": c_int) ?[*:0]const u8;
    pub extern "c" fn SSL_set_SSL_CTX(ssl: *SSL, ctx: *SSL_CTX) ?*SSL_CTX;
    pub extern "c" fn SSL_get0_alpn_selected(ssl: *const SSL, data: *?[*]const u8, len: *c_uint) void;
} else struct {
    pub const SSL = struct {};
    pub const SSL_CTX = struct {};
};

// --------------------------------------------------------------------------------
// Certificate, ASN.1 DER SAN Parser & SNI Helpers
// --------------------------------------------------------------------------------

pub const SniContextEntry = struct {
    ctx: *c.SSL_CTX,
    domains: std.ArrayListUnmanaged([]const u8) = .empty,

    pub fn deinit(self: *SniContextEntry, allocator: std.mem.Allocator) void {
        for (self.domains.items) |d| {
            allocator.free(d);
        }
        self.domains.deinit(allocator);
        if (build_options.enable_tls) {
            c.SSL_CTX_free(self.ctx);
        }
    }

    pub fn matches(self: *const SniContextEntry, sni: []const u8) bool {
        for (self.domains.items) |dom| {
            if (std.ascii.eqlIgnoreCase(dom, sni)) return true;
            // Single-label wildcard matching: *.example.com matches sub.example.com, NOT a.b.example.com
            if (std.mem.startsWith(u8, dom, "*.")) {
                const suffix = dom[1..]; // ".example.com"
                if (sni.len > suffix.len and std.ascii.eqlIgnoreCase(sni[sni.len - suffix.len ..], suffix)) {
                    const prefix = sni[0 .. sni.len - suffix.len];
                    if (prefix.len > 0 and std.mem.indexOfScalar(u8, prefix, '.') == null) {
                        return true;
                    }
                }
            }
        }
        return false;
    }
};

const DerTlv = struct {
    tag: u8,
    content: []const u8,
    next: usize,
};

fn readDerTlv(bytes: []const u8, offset: usize) ?DerTlv {
    if (offset + 2 > bytes.len) return null;
    const tag = bytes[offset];
    const len_b = bytes[offset + 1];
    var hdr_len: usize = 2;
    var content_len: usize = 0;

    if ((len_b & 0x80) == 0) {
        content_len = len_b;
    } else {
        const num_octets = len_b & 0x7F;
        if (num_octets == 0 or num_octets > 4 or offset + 2 + num_octets > bytes.len) return null;
        hdr_len = 2 + num_octets;
        for (0..num_octets) |i| {
            content_len = (content_len << 8) | bytes[offset + 2 + i];
        }
    }

    const start = offset + hdr_len;
    if (start + content_len > bytes.len) return null;
    return .{
        .tag = tag,
        .content = bytes[start .. start + content_len],
        .next = start + content_len,
    };
}

fn formatIpSan(allocator: std.mem.Allocator, raw: []const u8) !?[]const u8 {
    if (raw.len == 4) {
        return try std.fmt.allocPrint(allocator, "{d}.{d}.{d}.{d}", .{ raw[0], raw[1], raw[2], raw[3] });
    } else if (raw.len == 16) {
        var v6: [16]u8 = undefined;
        @memcpy(&v6, raw);
        const ip = IpAddr{ .v6 = v6 };
        return try std.fmt.allocPrint(allocator, "{f}", .{ip});
    }
    return null;
}

fn extractDerNamesRecursive(
    allocator: std.mem.Allocator,
    der: []const u8,
    out_list: *std.ArrayListUnmanaged([]const u8),
) !void {
    const cn_oid = [_]u8{ 0x55, 0x04, 0x03 };
    const san_oid = [_]u8{ 0x55, 0x1d, 0x11 };

    var off: usize = 0;
    while (off < der.len) {
        const tlv = readDerTlv(der, off) orelse break;
        off = tlv.next;

        // Check if this SEQUENCE/SET holds CN AttributeTypeAndValue (OID + string) or SAN Extension
        if (tlv.tag == 0x30) {
            if (readDerTlv(tlv.content, 0)) |first| {
                if (first.tag == 0x06 and std.mem.eql(u8, first.content, &cn_oid)) {
                    if (readDerTlv(tlv.content, first.next)) |val_tlv| {
                        if (val_tlv.content.len > 0) {
                            try out_list.append(allocator, try allocator.dupe(u8, val_tlv.content));
                        }
                    }
                    continue;
                }
                if (first.tag == 0x06 and std.mem.eql(u8, first.content, &san_oid)) {
                    // Extension: extnID (0x06), optional critical BOOLEAN (0x01), extnValue OCTET STRING (0x04)
                    var ext_off = first.next;
                    while (ext_off < tlv.content.len) {
                        const sub = readDerTlv(tlv.content, ext_off) orelse break;
                        ext_off = sub.next;
                        if (sub.tag == 0x04) {
                            // GeneralNames SEQUENCE (0x30)
                            if (readDerTlv(sub.content, 0)) |gn_seq| {
                                if (gn_seq.tag == 0x30) {
                                    var gn_off: usize = 0;
                                    while (gn_off < gn_seq.content.len) {
                                        const gn = readDerTlv(gn_seq.content, gn_off) orelse break;
                                        gn_off = gn.next;
                                        if (gn.tag == 0x82 and gn.content.len > 0) {
                                            try out_list.append(allocator, try allocator.dupe(u8, gn.content));
                                        } else if (gn.tag == 0x87) {
                                            if (try formatIpSan(allocator, gn.content)) |ip_s| {
                                                try out_list.append(allocator, ip_s);
                                            }
                                        }
                                    }
                                }
                            }
                            break;
                        }
                    }
                    continue;
                }
            }
        }

        // Recurse into constructed tags (bit 5 set: SEQUENCE=0x30, SET=0x31, EXPLICIT=[0]..[3]=0xA0..0xA3)
        if ((tlv.tag & 0x20) != 0) {
            try extractDerNamesRecursive(allocator, tlv.content, out_list);
        }
    }
}

/// Parses X.509 DER bytes structurally for CN and SubjectAltName (dNSName 0x82 & iPAddress 0x87).
pub fn extractCertDomainsFromDer(allocator: std.mem.Allocator, der_buf: []const u8, out_list: *std.ArrayListUnmanaged([]const u8)) !void {
    try extractDerNamesRecursive(allocator, der_buf, out_list);
}

/// Extracts subject commonName and SAN DNS/IP names from a PEM certificate file in pure Zig.
pub fn extractCertDomains(allocator: std.mem.Allocator, cert_path: []const u8, out_list: *std.ArrayListUnmanaged([]const u8)) !void {
    const path_z = dupeZ(allocator, cert_path) catch return;
    defer allocator.free(path_z);

    const open_rc = linux.open(path_z, .{ .ACCMODE = .RDONLY }, 0);
    const open_signed: isize = @bitCast(open_rc);
    if (open_signed < 0) return;
    const fd: i32 = @intCast(open_signed);
    defer _ = linux.close(fd);

    var raw_list = std.ArrayListUnmanaged(u8).empty;
    defer raw_list.deinit(allocator);
    var chunk: [4096]u8 = undefined;
    while (raw_list.items.len < 1024 * 1024) {
        const rc = linux.read(fd, &chunk, chunk.len);
        const n_signed: isize = @bitCast(rc);
        if (n_signed < 0) {
            if (linux.errno(rc) == .INTR) continue;
            return;
        }
        if (n_signed == 0) break;
        const n: usize = @intCast(n_signed);
        try raw_list.appendSlice(allocator, chunk[0..n]);
    }
    const content = raw_list.items;

    const begin_marker = "-----BEGIN CERTIFICATE-----";
    const end_marker = "-----END CERTIFICATE-----";
    const b_pos = std.mem.indexOf(u8, content, begin_marker) orelse return;
    const e_pos = std.mem.indexOf(u8, content, end_marker) orelse return;
    if (e_pos <= b_pos) return;

    const b64_block = content[b_pos + begin_marker.len .. e_pos];
    var clean_b64: std.ArrayListUnmanaged(u8) = .empty;
    defer clean_b64.deinit(allocator);
    for (b64_block) |ch| {
        if (!std.ascii.isWhitespace(ch)) {
            try clean_b64.append(allocator, ch);
        }
    }

    const der_size = std.base64.standard.Decoder.calcSizeForSlice(clean_b64.items) catch return;
    const der_buf = try allocator.alloc(u8, der_size);
    defer allocator.free(der_buf);
    std.base64.standard.Decoder.decode(der_buf, clean_b64.items) catch return;

    try extractCertDomainsFromDer(allocator, der_buf, out_list);
}

fn loadCtxCertAndKey(allocator: std.mem.Allocator, ctx: *c.SSL_CTX, cert_path: []const u8, key_path: []const u8) !void {
    const cf_z = try dupeZ(allocator, cert_path);
    defer allocator.free(cf_z);
    const kf_z = try dupeZ(allocator, key_path);
    defer allocator.free(kf_z);

    if (c.SSL_CTX_use_certificate_chain_file(ctx, cf_z) != 1) return error.CertificateLoadFailed;
    if (c.SSL_CTX_use_PrivateKey_file(ctx, kf_z, c.SSL_FILETYPE_PEM) != 1) return error.PrivateKeyLoadFailed;
    if (c.SSL_CTX_check_private_key(ctx) != 1) return error.PrivateKeyCheckFailed;
}

const AlpnSelectFn = *const fn (
    ssl: ?*c.SSL,
    out: [*c][*c]const u8,
    outlen: [*c]u8,
    in: [*c]const u8,
    inlen: c_uint,
    arg: ?*anyopaque,
) callconv(.c) c_int;

fn setupTlsContexts(
    allocator: std.mem.Allocator,
    tls_config: TlsServerConfig,
    alpn_cb: AlpnSelectFn,
) !struct { default_ctx: *c.SSL_CTX, sni_entries: std.ArrayListUnmanaged(SniContextEntry) } {
    const meth = c.TLS_server_method() orelse return error.OpenSslInitFailed;
    const default_ctx = c.SSL_CTX_new(meth) orelse return error.OpenSslInitFailed;
    errdefer c.SSL_CTX_free(default_ctx);

    const min_ver: c_long = if (enable_tls12_feature and tls_config.enable_tls12) 0x0303 else 0x0304;
    _ = c.SSL_CTX_ctrl(default_ctx, c.SSL_CTRL_SET_MIN_PROTO_VERSION, min_ver, null);
    c.SSL_CTX_set_alpn_select_cb(default_ctx, alpn_cb, null);

    var sni_entries: std.ArrayListUnmanaged(SniContextEntry) = .empty;
    errdefer {
        for (sni_entries.items) |*e| e.deinit(allocator);
        sni_entries.deinit(allocator);
    }

    var primary_loaded = false;
    if (tls_config.cert_file) |cf| {
        if (tls_config.key_file) |kf| {
            try loadCtxCertAndKey(allocator, default_ctx, cf, kf);
            primary_loaded = true;
        }
    }

    for (tls_config.cert_pairs) |cp| {
        const key_path = cp.key orelse cp.cert;
        if (!primary_loaded) {
            loadCtxCertAndKey(allocator, default_ctx, cp.cert, key_path) catch |err| {
                return err;
            };
            primary_loaded = true;
        }

        const pair_ctx = c.SSL_CTX_new(meth) orelse continue;
        _ = c.SSL_CTX_ctrl(pair_ctx, c.SSL_CTRL_SET_MIN_PROTO_VERSION, min_ver, null);
        c.SSL_CTX_set_alpn_select_cb(pair_ctx, alpn_cb, null);

        if (loadCtxCertAndKey(allocator, pair_ctx, cp.cert, key_path)) {
            var entry = SniContextEntry{ .ctx = pair_ctx };
            errdefer entry.deinit(allocator);
            extractCertDomains(allocator, cp.cert, &entry.domains) catch {};
            try sni_entries.append(allocator, entry);
        } else |_| {
            c.SSL_CTX_free(pair_ctx);
        }
    }

    if (!primary_loaded) {
        return error.NoCertificateConfigured;
    }

    return .{ .default_ctx = default_ctx, .sni_entries = sni_entries };
}

fn createListeningSocket(addr: SocketAddr, iface: ?[]const u8, reuse_port: bool) !i32 {
    const is_v6 = (addr.ip == .v6);
    const domain: u32 = if (is_v6) linux.AF.INET6 else linux.AF.INET;
    const sock_type: u32 = linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;

    const fd_raw = linux.socket(domain, sock_type, 0);
    if (linux.errno(fd_raw) != .SUCCESS) return error.SocketCreationFailed;
    const fd: i32 = @intCast(fd_raw);
    errdefer _ = linux.close(fd);

    const io_addr = udp.toIoIpAddress(addr);
    utils.configureListenerSocket(fd, io_addr, iface, false, iface != null) catch {};
    utils.setReusePort(fd, reuse_port) catch {};

    var sa_storage: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
    const sa_len = udp.fillSockAddr(addr, &sa_storage);

    const bind_rc = linux.bind(fd, @ptrCast(&sa_storage), sa_len);
    const err = linux.errno(bind_rc);
    if (err != .SUCCESS) {
        return switch (err) {
            .ADDRINUSE => error.AddressInUse,
            .ADDRNOTAVAIL => error.AddressNotAvailable,
            .ACCES, .PERM => error.AccessDenied,
            else => error.BindFailed,
        };
    }

    const listen_rc = linux.listen(fd, 128);
    if (linux.errno(listen_rc) != .SUCCESS) return error.ListenFailed;

    return fd;
}

// --------------------------------------------------------------------------------
// DoT Server (DNS-over-TLS)
// --------------------------------------------------------------------------------

const DotConn = struct {
    id: u64,
    fd: i32,
    ssl: *c.SSL,
    client_addr: SocketAddr,
    handshaking: bool = true,
    read_buf: []u8,
    read_len: usize = 0,
    write_buf: std.ArrayListUnmanaged(u8) = .empty,
    write_off: usize = 0,
    in_flight: bool = false,
    ssl_read_wants_write: bool = false,
    events: u32 = linux.EPOLL.IN | linux.EPOLL.RDHUP,
    last_activity_ms: i64,
    write_started_ms: ?i64 = null,

    fn deinit(self: *DotConn, allocator: std.mem.Allocator) void {
        _ = c.SSL_shutdown(self.ssl);
        c.SSL_free(self.ssl);
        _ = linux.close(self.fd);
        allocator.free(self.read_buf);
        self.write_buf.deinit(allocator);
        allocator.destroy(self);
    }
};

const DotQueryJob = struct {
    server: *DotServer,
    conn_id: u64,
    fd: i32,
    client_addr: SocketAddr,
    query: []u8,
    resp_data: ?[]u8 = null,
};

pub const DotServer = if (enable_dot_feature) struct {
    fd: i32,
    stop_fd: i32,
    notify_fd: i32,
    epoll_fd: i32,
    addr: SocketAddr,
    iface: ?[]const u8,
    running: std.atomic.Value(bool),
    accept_thread: ?std.Thread = null,
    worker_pool: *event_loop.TaskWorkerPool,
    handler: QueryHandlerFn,
    handler_ctx: *anyopaque,
    idle_timeout_ms: u32,
    max_client_connections: usize = 1024,
    active_connections: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    tls_config: TlsServerConfig,
    default_ctx: *c.SSL_CTX,
    sni_entries: std.ArrayListUnmanaged(SniContextEntry) = .empty,
    conns: std.AutoHashMapUnmanaged(i32, *DotConn) = .empty,
    next_conn_id: u64 = 1,
    completed_lock: timer.SpinLock = .{},
    completed_jobs: std.ArrayListUnmanaged(*DotQueryJob) = .empty,
    submitted_jobs: usize = 0,
    resp_pool: udp.RespBufPool = .{},
    allocator: std.mem.Allocator,

    pub fn init(
        allocator: std.mem.Allocator,
        addr: SocketAddr,
        iface: ?[]const u8,
        reuse_port: bool,
        idle_timeout_ms: u32,
        max_client_connections: usize,
        tls_config: TlsServerConfig,
        handler: QueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*DotServer {
        const ctx_bundle = try setupTlsContexts(allocator, tls_config, dotAlpnSelectCb);
        const default_ctx = ctx_bundle.default_ctx;
        var sni_entries = ctx_bundle.sni_entries;
        errdefer {
            for (sni_entries.items) |*e| e.deinit(allocator);
            sni_entries.deinit(allocator);
            c.SSL_CTX_free(default_ctx);
        }

        const fd = try createListeningSocket(addr, iface, reuse_port);
        errdefer _ = linux.close(fd);

        const stop_raw = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(stop_raw) != .SUCCESS) return error.EventFdCreateFailed;
        const stop_fd: i32 = @intCast(stop_raw);
        errdefer _ = linux.close(stop_fd);

        const notify_raw = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(notify_raw) != .SUCCESS) return error.EventFdCreateFailed;
        const notify_fd: i32 = @intCast(notify_raw);
        errdefer _ = linux.close(notify_fd);

        const ep_raw = linux.epoll_create1(linux.EPOLL.CLOEXEC);
        if (linux.errno(ep_raw) != .SUCCESS) return error.EpollCreateFailed;
        const epoll_fd: i32 = @intCast(ep_raw);
        errdefer _ = linux.close(epoll_fd);

        var ev_listen = linux.epoll_event{ .events = linux.EPOLL.IN, .data = .{ .fd = fd } };
        if (linux.errno(linux.epoll_ctl(epoll_fd, linux.EPOLL.CTL_ADD, fd, &ev_listen)) != .SUCCESS) return error.EpollCtlFailed;
        var ev_stop = linux.epoll_event{ .events = linux.EPOLL.IN, .data = .{ .fd = stop_fd } };
        if (linux.errno(linux.epoll_ctl(epoll_fd, linux.EPOLL.CTL_ADD, stop_fd, &ev_stop)) != .SUCCESS) return error.EpollCtlFailed;
        var ev_notify = linux.epoll_event{ .events = linux.EPOLL.IN, .data = .{ .fd = notify_fd } };
        if (linux.errno(linux.epoll_ctl(epoll_fd, linux.EPOLL.CTL_ADD, notify_fd, &ev_notify)) != .SUCCESS) return error.EpollCtlFailed;

        const worker_pool = try event_loop.TaskWorkerPool.init(allocator, 0);
        errdefer worker_pool.deinit();

        const self = try allocator.create(DotServer);
        errdefer allocator.destroy(self);
        const iface_copy: ?[]const u8 = if (iface) |i| try allocator.dupe(u8, i) else null;
        errdefer if (iface_copy) |ic| allocator.free(ic);

        self.* = .{
            .fd = fd,
            .stop_fd = stop_fd,
            .notify_fd = notify_fd,
            .epoll_fd = epoll_fd,
            .addr = addr,
            .iface = iface_copy,
            .running = std.atomic.Value(bool).init(true),
            .accept_thread = null,
            .worker_pool = worker_pool,
            .handler = handler,
            .handler_ctx = handler_ctx,
            .idle_timeout_ms = if (idle_timeout_ms > 0) idle_timeout_ms else 10000,
            .max_client_connections = if (max_client_connections > 0) max_client_connections else 1024,
            .active_connections = std.atomic.Value(usize).init(0),
            .tls_config = tls_config,
            .default_ctx = default_ctx,
            .sni_entries = sni_entries,
            .allocator = allocator,
        };

        const cb_fn = @as(?*const fn () callconv(.c) void, @ptrCast(&sniCallback));
        _ = c.SSL_CTX_callback_ctrl(default_ctx, c.SSL_CTRL_SET_TLSEXT_SERVERNAME_CB, cb_fn);
        _ = c.SSL_CTX_ctrl(default_ctx, c.SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG, 0, @ptrCast(self));

        self.accept_thread = try std.Thread.spawn(.{ .stack_size = event_loop.getDefaultStackSize() }, reactorLoop, .{self});
        return self;
    }

    pub fn deinit(self: *DotServer) void {
        self.running.store(false, .release);
        const one: u64 = 1;
        _ = posix.system.write(self.stop_fd, std.mem.asBytes(&one).ptr, 8);
        if (self.accept_thread) |t| t.join();

        self.worker_pool.deinit();
        self.resp_pool.deinit(self.allocator);

        self.completed_lock.lock();
        for (self.completed_jobs.items) |job| {
            self.freeQueryJob(job);
        }
        self.completed_jobs.deinit(self.allocator);
        self.completed_lock.unlock();

        var it = self.conns.valueIterator();
        while (it.next()) |conn_ptr| {
            conn_ptr.*.deinit(self.allocator);
        }
        self.conns.deinit(self.allocator);
        self.active_connections.store(0, .release);

        _ = linux.close(self.epoll_fd);
        _ = linux.close(self.fd);
        _ = linux.close(self.stop_fd);
        _ = linux.close(self.notify_fd);

        for (self.sni_entries.items) |*e| e.deinit(self.allocator);
        self.sni_entries.deinit(self.allocator);
        c.SSL_CTX_free(self.default_ctx);

        if (self.iface) |i| self.allocator.free(i);
        self.allocator.destroy(self);
    }

    fn closeConn(self: *DotServer, fd: i32) void {
        if (self.conns.fetchRemove(fd)) |kv| {
            _ = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_DEL, fd, null);
            kv.value.deinit(self.allocator);
            _ = self.active_connections.fetchSub(1, .release);
        }
    }

    fn updateConnEvents(self: *DotServer, conn: *DotConn, desired: u32) void {
        if (conn.events == desired) return;
        var ev = linux.epoll_event{ .events = desired, .data = .{ .fd = conn.fd } };
        _ = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_MOD, conn.fd, &ev);
        conn.events = desired;
    }

    fn syncConnEvents(self: *DotServer, conn: *DotConn) void {
        if (conn.handshaking) return;
        const allow_in = !(conn.in_flight and conn.read_len >= conn.read_buf.len);
        const need_out = (conn.write_off < conn.write_buf.items.len) or conn.ssl_read_wants_write;
        var desired: u32 = linux.EPOLL.RDHUP;
        if (allow_in) desired |= linux.EPOLL.IN;
        if (need_out) desired |= linux.EPOLL.OUT;
        self.updateConnEvents(conn, desired);
    }

    fn reactorLoop(self: *DotServer) void {
        var events_buf: [64]linux.epoll_event = undefined;
        var last_sweep_ms = timer.nowMs();

        while (self.running.load(.acquire)) {
            const rc = linux.epoll_wait(self.epoll_fd, &events_buf, events_buf.len, 100);
            const ep_err = linux.errno(rc);
            if (ep_err == .INTR) continue;
            if (ep_err != .SUCCESS) break;

            const count: usize = @intCast(rc);
            for (events_buf[0..count]) |ev| {
                const ev_fd = ev.data.fd;
                if (ev_fd == self.stop_fd) {
                    return;
                } else if (ev_fd == self.notify_fd) {
                    self.handleCompletedJobs();
                } else if (ev_fd == self.fd) {
                    self.acceptPending();
                } else {
                    self.handleConnEvent(ev_fd, ev.events);
                }
            }

            const now = timer.nowMs();
            if (now - last_sweep_ms >= 100) {
                last_sweep_ms = now;
                self.sweepTimeouts(now);
            }
        }
    }

    fn acceptPending(self: *DotServer) void {
        while (self.running.load(.acquire)) {
            var client_sa: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
            var sa_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);

            const client_fd_raw = linux.accept4(
                self.fd,
                @ptrCast(&client_sa),
                &sa_len,
                linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC,
            );
            const err = linux.errno(client_fd_raw);
            if (err == .AGAIN) break;
            if (err == .INTR) continue;
            if (err != .SUCCESS) {
                event_loop.sleepMs(ACCEPT_ERROR_BACKOFF_MS);
                break;
            }
            const client_fd: i32 = @intCast(client_fd_raw);

            if (self.max_client_connections > 0 and self.active_connections.load(.monotonic) >= self.max_client_connections) {
                _ = linux.close(client_fd);
                continue;
            }

            const opt_one: c_int = 1;
            _ = posix.setsockopt(client_fd, posix.SOL.SOCKET, posix.SO.KEEPALIVE, std.mem.asBytes(&opt_one)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.KEEPIDLE, std.mem.asBytes(&SERVER_TCP_KEEPALIVE_IDLE_SECS)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.KEEPINTVL, std.mem.asBytes(&SERVER_TCP_KEEPALIVE_INTVL_SECS)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.KEEPCNT, std.mem.asBytes(&SERVER_TCP_KEEPALIVE_CNT)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.NODELAY, std.mem.asBytes(&opt_one)) catch {};

            const ssl = c.SSL_new(self.default_ctx) orelse {
                _ = linux.close(client_fd);
                continue;
            };
            if (c.SSL_set_fd(ssl, client_fd) != 1) {
                c.SSL_free(ssl);
                _ = linux.close(client_fd);
                continue;
            }

            const read_buf = self.allocator.alloc(u8, INITIAL_DOT_BUF_SIZE) catch {
                c.SSL_free(ssl);
                _ = linux.close(client_fd);
                continue;
            };
            const conn = self.allocator.create(DotConn) catch {
                self.allocator.free(read_buf);
                c.SSL_free(ssl);
                _ = linux.close(client_fd);
                continue;
            };
            const conn_id = self.next_conn_id;
            self.next_conn_id +%= 1;

            conn.* = .{
                .id = conn_id,
                .fd = client_fd,
                .ssl = ssl,
                .client_addr = udp.parseSockAddrStorage(&client_sa),
                .read_buf = read_buf,
                .last_activity_ms = timer.nowMs(),
            };

            self.conns.put(self.allocator, client_fd, conn) catch {
                conn.deinit(self.allocator);
                continue;
            };
            var ev = linux.epoll_event{ .events = conn.events, .data = .{ .fd = client_fd } };
            if (linux.errno(linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_ADD, client_fd, &ev)) != .SUCCESS) {
                _ = self.conns.remove(client_fd);
                conn.deinit(self.allocator);
                continue;
            }
            _ = self.active_connections.fetchAdd(1, .release);

            self.advanceHandshake(conn, timer.nowMs());
        }
    }

    fn advanceHandshake(self: *DotServer, conn: *DotConn, now: i64) void {
        const rc = c.SSL_accept(conn.ssl);
        if (rc == 1) {
            conn.handshaking = false;
            conn.last_activity_ms = now;
            self.updateConnEvents(conn, linux.EPOLL.IN | linux.EPOLL.RDHUP);
            return;
        }
        const ssl_err = c.SSL_get_error(conn.ssl, rc);
        if (ssl_err == c.SSL_ERROR_WANT_READ) {
            self.updateConnEvents(conn, linux.EPOLL.IN | linux.EPOLL.RDHUP);
        } else if (ssl_err == c.SSL_ERROR_WANT_WRITE) {
            self.updateConnEvents(conn, linux.EPOLL.IN | linux.EPOLL.OUT | linux.EPOLL.RDHUP);
        } else {
            self.closeConn(conn.fd);
        }
    }

    fn drainSslAndDispatch(self: *DotServer, conn: *DotConn, now: i64) bool {
        var eof = false;
        while (true) {
            if (conn.read_len == conn.read_buf.len) {
                if (!conn.in_flight and c.SSL_pending(conn.ssl) > 0 and conn.read_buf.len < 2 + DNS_MAX_PACKET_SIZE) {
                    const next_cap = @min(conn.read_buf.len * 2, 2 + DNS_MAX_PACKET_SIZE);
                    conn.read_buf = self.allocator.realloc(conn.read_buf, next_cap) catch return false;
                } else {
                    break;
                }
            }
            const n = c.SSL_read(conn.ssl, conn.read_buf[conn.read_len..].ptr, @intCast(conn.read_buf.len - conn.read_len));
            if (n > 0) {
                conn.ssl_read_wants_write = false;
                conn.read_len += @intCast(n);
                conn.last_activity_ms = now;
                if (!self.tryDispatchFrame(conn)) return false;
                continue;
            }
            const ssl_err = c.SSL_get_error(conn.ssl, n);
            if (ssl_err == c.SSL_ERROR_WANT_READ) {
                conn.ssl_read_wants_write = false;
                break;
            }
            if (ssl_err == c.SSL_ERROR_WANT_WRITE) {
                conn.ssl_read_wants_write = true;
                break;
            }
            if (ssl_err == c.SSL_ERROR_ZERO_RETURN) {
                eof = true;
                break;
            }
            return false;
        }

        if (!self.tryDispatchFrame(conn)) return false;
        self.syncConnEvents(conn);
        if (eof and !conn.in_flight and conn.write_off >= conn.write_buf.items.len) return false;
        return true;
    }

    fn handleConnEvent(self: *DotServer, fd: i32, events: u32) void {
        const conn = self.conns.get(fd) orelse return;
        const now = timer.nowMs();

        if ((events & (linux.EPOLL.ERR | linux.EPOLL.HUP)) != 0) {
            self.closeConn(fd);
            return;
        }

        var should_read = (events & linux.EPOLL.IN) != 0;
        if (conn.handshaking) {
            self.advanceHandshake(conn, now);
            if (!self.conns.contains(fd) or conn.handshaking) return;
            should_read = true;
        }
        if (conn.ssl_read_wants_write and (events & linux.EPOLL.OUT) != 0) {
            should_read = true;
        }

        if (should_read) {
            if (!self.drainSslAndDispatch(conn, now)) {
                self.closeConn(fd);
                return;
            }
        }

        if ((events & linux.EPOLL.OUT) != 0) {
            if (!self.flushConnWrites(conn, now)) {
                self.closeConn(fd);
                return;
            }
        }

        if ((events & linux.EPOLL.RDHUP) != 0 and !conn.in_flight and conn.write_off >= conn.write_buf.items.len) {
            self.closeConn(fd);
        }
    }

    fn tryDispatchFrame(self: *DotServer, conn: *DotConn) bool {
        if (conn.in_flight) return true;
        if (conn.read_len < 2) return true;

        const query_len = (@as(usize, conn.read_buf[0]) << 8) | @as(usize, conn.read_buf[1]);
        if (query_len < 12 or query_len > DNS_MAX_PACKET_SIZE) return false;
        if (2 + query_len > conn.read_buf.len) {
            conn.read_buf = self.allocator.realloc(conn.read_buf, 2 + query_len) catch return false;
        }
        if (conn.read_len < 2 + query_len) return true;

        const query_copy = self.allocator.alloc(u8, query_len) catch return false;
        @memcpy(query_copy, conn.read_buf[2 .. 2 + query_len]);
        const job = self.allocator.create(DotQueryJob) catch {
            self.allocator.free(query_copy);
            return false;
        };
        job.* = .{
            .server = self,
            .conn_id = conn.id,
            .fd = conn.fd,
            .client_addr = conn.client_addr,
            .query = query_copy,
            .resp_data = null,
        };

        self.completed_lock.lock();
        self.completed_jobs.ensureTotalCapacity(self.allocator, self.submitted_jobs + 1) catch {
            self.completed_lock.unlock();
            self.allocator.free(query_copy);
            self.allocator.destroy(job);
            return false;
        };
        self.submitted_jobs += 1;
        self.completed_lock.unlock();

        const consumed = 2 + query_len;
        if (conn.read_len > consumed) {
            std.mem.copyForwards(u8, conn.read_buf[0 .. conn.read_len - consumed], conn.read_buf[consumed..conn.read_len]);
            conn.read_len -= consumed;
        } else {
            conn.read_len = 0;
            event_loop.shrinkSliceToInitial(self.allocator, &conn.read_buf, INITIAL_DOT_BUF_SIZE);
        }

        conn.in_flight = true;
        self.worker_pool.submit(executeQueryJob, @ptrCast(job)) catch {
            self.completed_lock.lock();
            if (self.submitted_jobs > 0) self.submitted_jobs -= 1;
            self.completed_lock.unlock();
            self.allocator.free(query_copy);
            self.allocator.destroy(job);
            conn.in_flight = false;
            return false;
        };
        return true;
    }

    fn executeQueryJob(ctx: *anyopaque) void {
        const job: *DotQueryJob = @ptrCast(@alignCast(ctx));
        const self = job.server;
        if (self.resp_pool.acquire(self.allocator, DNS_MAX_PACKET_SIZE)) |resp_buf| {
            defer self.resp_pool.release(self.allocator, resp_buf);
            if (self.handler(self.handler_ctx, job.query, job.client_addr, false, resp_buf)) |r_len| {
                if (r_len > 0 and r_len <= DNS_MAX_PACKET_SIZE) {
                    job.resp_data = self.allocator.dupe(u8, resp_buf[0..r_len]) catch null;
                }
            }
        }

        self.completed_lock.lock();
        self.completed_jobs.appendAssumeCapacity(job);
        self.completed_lock.unlock();

        const one: u64 = 1;
        _ = posix.system.write(self.notify_fd, std.mem.asBytes(&one).ptr, 8);
    }

    fn freeQueryJob(self: *DotServer, job: *DotQueryJob) void {
        self.allocator.free(job.query);
        if (job.resp_data) |rd| self.allocator.free(rd);
        self.allocator.destroy(job);
    }

    fn finishCompletedJob(self: *DotServer, job: *DotQueryJob) void {
        defer self.freeQueryJob(job);

        const conn = self.conns.get(job.fd) orelse return;
        if (conn.id != job.conn_id) return;

        conn.in_flight = false;
        const now = timer.nowMs();
        conn.last_activity_ms = now;

        if (job.resp_data) |resp_slice| {
            if (resp_slice.len > 0 and resp_slice.len <= DNS_MAX_PACKET_SIZE) {
                const r_len_u16: u16 = @intCast(resp_slice.len);
                const prefix = [2]u8{ @intCast(r_len_u16 >> 8), @intCast(r_len_u16 & 0xFF) };
                conn.write_buf.appendSlice(self.allocator, &prefix) catch {
                    self.closeConn(conn.fd);
                    return;
                };
                conn.write_buf.appendSlice(self.allocator, resp_slice) catch {
                    self.closeConn(conn.fd);
                    return;
                };
                if (conn.write_started_ms == null) conn.write_started_ms = now;
                if (!self.flushConnWrites(conn, now)) {
                    self.closeConn(conn.fd);
                    return;
                }
                if (!self.tryDispatchFrame(conn)) {
                    self.closeConn(conn.fd);
                    return;
                }
                if (!conn.in_flight and c.SSL_pending(conn.ssl) > 0) {
                    if (!self.drainSslAndDispatch(conn, now)) {
                        self.closeConn(conn.fd);
                        return;
                    }
                }
                self.syncConnEvents(conn);
            } else {
                self.closeConn(conn.fd);
            }
        } else {
            self.closeConn(conn.fd);
        }
    }

    fn handleCompletedJobs(self: *DotServer) void {
        var drain: u64 = 0;
        _ = posix.system.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);

        var batch: std.ArrayListUnmanaged(*DotQueryJob) = .empty;
        if (event_loop.swapCompletedBatch(*DotQueryJob, self.allocator, &self.completed_lock, &self.completed_jobs, &self.submitted_jobs, &batch)) {
            var processed: usize = 0;
            defer {
                for (batch.items[processed..]) |rem| self.freeQueryJob(rem);
                batch.deinit(self.allocator);
            }
            for (batch.items) |job| {
                processed += 1;
                self.finishCompletedJob(job);
            }
            return;
        }

        while (true) {
            const job_opt: ?*DotQueryJob = blk: {
                self.completed_lock.lock();
                defer self.completed_lock.unlock();
                if (self.completed_jobs.items.len == 0) break :blk null;
                if (self.submitted_jobs > 0) self.submitted_jobs -= 1;
                break :blk self.completed_jobs.orderedRemove(0);
            };
            const job = job_opt orelse break;
            self.finishCompletedJob(job);
        }
    }

    fn flushConnWrites(self: *DotServer, conn: *DotConn, now: i64) bool {
        while (conn.write_off < conn.write_buf.items.len) {
            const rem = conn.write_buf.items[conn.write_off..];
            const n = c.SSL_write(conn.ssl, rem.ptr, @intCast(rem.len));
            if (n > 0) {
                conn.write_off += @intCast(n);
                conn.last_activity_ms = now;
                continue;
            }
            const ssl_err = c.SSL_get_error(conn.ssl, n);
            if (ssl_err == c.SSL_ERROR_WANT_WRITE) {
                const allow_in = !(conn.in_flight and conn.read_len >= conn.read_buf.len);
                self.updateConnEvents(conn, @as(u32, if (allow_in) linux.EPOLL.IN else 0) | linux.EPOLL.OUT | linux.EPOLL.RDHUP);
                return true;
            }
            if (ssl_err == c.SSL_ERROR_WANT_READ) {
                self.updateConnEvents(conn, linux.EPOLL.IN | @as(u32, if (conn.ssl_read_wants_write) linux.EPOLL.OUT else 0) | linux.EPOLL.RDHUP);
                return true;
            }
            return false;
        }
        event_loop.resetAndShrinkList(u8, self.allocator, &conn.write_buf, 4096);
        conn.write_off = 0;
        conn.write_started_ms = null;
        self.syncConnEvents(conn);
        return true;
    }

    fn sweepTimeouts(self: *DotServer, now: i64) void {
        var expired: [64]i32 = undefined;
        var count: usize = 0;

        var it = self.conns.valueIterator();
        while (it.next()) |conn_ptr| {
            const conn = conn_ptr.*;
            const timeout_i64: i64 = @intCast(self.idle_timeout_ms);
            const handshake_expired = conn.handshaking and (now - conn.last_activity_ms >= timeout_i64);
            const write_expired = if (conn.write_started_ms) |ws| (now - ws >= timeout_i64) else false;
            const idle_expired = !conn.handshaking and !conn.in_flight and conn.write_started_ms == null and (now - conn.last_activity_ms >= timeout_i64);
            if (handshake_expired or write_expired or idle_expired) {
                if (count < expired.len) {
                    expired[count] = conn.fd;
                    count += 1;
                }
            }
        }
        for (expired[0..count]) |fd| {
            self.closeConn(fd);
        }
    }
} else struct {
    pub fn init(
        _: std.mem.Allocator,
        _: SocketAddr,
        _: ?[]const u8,
        _: bool,
        _: u32,
        _: usize,
        _: TlsServerConfig,
        _: QueryHandlerFn,
        _: *anyopaque,
    ) !*DotServer {
        return error.TlsDisabled;
    }
    pub fn deinit(_: *DotServer) void {}
};

// --------------------------------------------------------------------------------
// DoH Server (DNS-over-HTTPS: HTTP/2 + HTTP/1.1)
// --------------------------------------------------------------------------------

const H2Stream = struct {
    stream_id: u32,
    header_block: std.ArrayListUnmanaged(u8) = .empty,
    body: std.ArrayListUnmanaged(u8) = .empty,
    headers_done: bool = false,
    end_stream: bool = false,
    dispatched: bool = false,
    method: ?[]u8 = null,
    path: ?[]u8 = null,
    content_type: ?[]u8 = null,

    fn deinit(self: *H2Stream, allocator: std.mem.Allocator) void {
        self.header_block.deinit(allocator);
        self.body.deinit(allocator);
        if (self.method) |m| allocator.free(m);
        if (self.path) |p| allocator.free(p);
        if (self.content_type) |ct| allocator.free(ct);
    }
};

const DohProto = enum {
    handshaking,
    http1,
    h2_preface,
    h2_active,
};

const DohConn = struct {
    id: u64,
    fd: i32,
    ssl: *c.SSL,
    client_addr: SocketAddr,
    proto: DohProto = .handshaking,
    http_buf: []u8,
    http_len: usize = 0,
    write_buf: std.ArrayListUnmanaged(u8) = .empty,
    write_off: usize = 0,
    in_flight: bool = false,
    ssl_read_wants_write: bool = false,
    close_after_write: bool = false,
    events: u32 = linux.EPOLL.IN | linux.EPOLL.RDHUP,
    last_activity_ms: i64,
    write_started_ms: ?i64 = null,
    h2_streams: std.AutoHashMapUnmanaged(u32, *H2Stream) = .empty,
    h2_in_flight: usize = 0,
    h2_peer_max_frame: usize = 16384,

    fn deinit(self: *DohConn, allocator: std.mem.Allocator) void {
        var it = self.h2_streams.valueIterator();
        while (it.next()) |st| {
            st.*.deinit(allocator);
            allocator.destroy(st.*);
        }
        self.h2_streams.deinit(allocator);
        _ = c.SSL_shutdown(self.ssl);
        c.SSL_free(self.ssl);
        _ = linux.close(self.fd);
        allocator.free(self.http_buf);
        self.write_buf.deinit(allocator);
        allocator.destroy(self);
    }
};

const DohQueryJob = struct {
    server: *DohServer,
    conn_id: u64,
    fd: i32,
    is_h2: bool,
    stream_id: u32,
    client_addr: SocketAddr,
    query: []u8,
    resp_data: ?[]u8 = null,
};

pub const DohServer = if (enable_doh_feature) struct {
    fd: i32,
    stop_fd: i32,
    notify_fd: i32,
    epoll_fd: i32,
    addr: SocketAddr,
    iface: ?[]const u8,
    running: std.atomic.Value(bool),
    accept_thread: ?std.Thread = null,
    worker_pool: *event_loop.TaskWorkerPool,
    handler: QueryHandlerFn,
    handler_ctx: *anyopaque,
    idle_timeout_ms: u32,
    max_client_connections: usize = 1024,
    active_connections: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    tls_config: TlsServerConfig,
    default_ctx: *c.SSL_CTX,
    sni_entries: std.ArrayListUnmanaged(SniContextEntry) = .empty,
    conns: std.AutoHashMapUnmanaged(i32, *DohConn) = .empty,
    next_conn_id: u64 = 1,
    completed_lock: timer.SpinLock = .{},
    completed_jobs: std.ArrayListUnmanaged(*DohQueryJob) = .empty,
    submitted_jobs: usize = 0,
    resp_pool: udp.RespBufPool = .{},
    allocator: std.mem.Allocator,

    pub fn init(
        allocator: std.mem.Allocator,
        addr: SocketAddr,
        iface: ?[]const u8,
        reuse_port: bool,
        idle_timeout_ms: u32,
        max_client_connections: usize,
        tls_config: TlsServerConfig,
        handler: QueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*DohServer {
        const ctx_bundle = try setupTlsContexts(allocator, tls_config, dohAlpnSelectCb);
        const default_ctx = ctx_bundle.default_ctx;
        var sni_entries = ctx_bundle.sni_entries;
        errdefer {
            for (sni_entries.items) |*e| e.deinit(allocator);
            sni_entries.deinit(allocator);
            c.SSL_CTX_free(default_ctx);
        }

        const fd = try createListeningSocket(addr, iface, reuse_port);
        errdefer _ = linux.close(fd);

        const stop_raw = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(stop_raw) != .SUCCESS) return error.EventFdCreateFailed;
        const stop_fd: i32 = @intCast(stop_raw);
        errdefer _ = linux.close(stop_fd);

        const notify_raw = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(notify_raw) != .SUCCESS) return error.EventFdCreateFailed;
        const notify_fd: i32 = @intCast(notify_raw);
        errdefer _ = linux.close(notify_fd);

        const ep_raw = linux.epoll_create1(linux.EPOLL.CLOEXEC);
        if (linux.errno(ep_raw) != .SUCCESS) return error.EpollCreateFailed;
        const epoll_fd: i32 = @intCast(ep_raw);
        errdefer _ = linux.close(epoll_fd);

        var ev_listen = linux.epoll_event{ .events = linux.EPOLL.IN, .data = .{ .fd = fd } };
        if (linux.errno(linux.epoll_ctl(epoll_fd, linux.EPOLL.CTL_ADD, fd, &ev_listen)) != .SUCCESS) return error.EpollCtlFailed;
        var ev_stop = linux.epoll_event{ .events = linux.EPOLL.IN, .data = .{ .fd = stop_fd } };
        if (linux.errno(linux.epoll_ctl(epoll_fd, linux.EPOLL.CTL_ADD, stop_fd, &ev_stop)) != .SUCCESS) return error.EpollCtlFailed;
        var ev_notify = linux.epoll_event{ .events = linux.EPOLL.IN, .data = .{ .fd = notify_fd } };
        if (linux.errno(linux.epoll_ctl(epoll_fd, linux.EPOLL.CTL_ADD, notify_fd, &ev_notify)) != .SUCCESS) return error.EpollCtlFailed;

        const worker_pool = try event_loop.TaskWorkerPool.init(allocator, 0);
        errdefer worker_pool.deinit();

        const self = try allocator.create(DohServer);
        errdefer allocator.destroy(self);
        const iface_copy: ?[]const u8 = if (iface) |i| try allocator.dupe(u8, i) else null;
        errdefer if (iface_copy) |ic| allocator.free(ic);

        self.* = .{
            .fd = fd,
            .stop_fd = stop_fd,
            .notify_fd = notify_fd,
            .epoll_fd = epoll_fd,
            .addr = addr,
            .iface = iface_copy,
            .running = std.atomic.Value(bool).init(true),
            .accept_thread = null,
            .worker_pool = worker_pool,
            .handler = handler,
            .handler_ctx = handler_ctx,
            .idle_timeout_ms = if (idle_timeout_ms > 0) idle_timeout_ms else 10000,
            .max_client_connections = if (max_client_connections > 0) max_client_connections else 1024,
            .active_connections = std.atomic.Value(usize).init(0),
            .tls_config = tls_config,
            .default_ctx = default_ctx,
            .sni_entries = sni_entries,
            .allocator = allocator,
        };

        const cb_fn = @as(?*const fn () callconv(.c) void, @ptrCast(&sniCallbackDoh));
        _ = c.SSL_CTX_callback_ctrl(default_ctx, c.SSL_CTRL_SET_TLSEXT_SERVERNAME_CB, cb_fn);
        _ = c.SSL_CTX_ctrl(default_ctx, c.SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG, 0, @ptrCast(self));

        self.accept_thread = try std.Thread.spawn(.{ .stack_size = event_loop.getDefaultStackSize() }, reactorLoop, .{self});
        return self;
    }

    pub fn deinit(self: *DohServer) void {
        self.running.store(false, .release);
        const one: u64 = 1;
        _ = posix.system.write(self.stop_fd, std.mem.asBytes(&one).ptr, 8);
        if (self.accept_thread) |t| t.join();

        self.worker_pool.deinit();
        self.resp_pool.deinit(self.allocator);

        self.completed_lock.lock();
        for (self.completed_jobs.items) |job| {
            self.freeQueryJob(job);
        }
        self.completed_jobs.deinit(self.allocator);
        self.completed_lock.unlock();

        var it = self.conns.valueIterator();
        while (it.next()) |conn_ptr| {
            conn_ptr.*.deinit(self.allocator);
        }
        self.conns.deinit(self.allocator);
        self.active_connections.store(0, .release);

        _ = linux.close(self.epoll_fd);
        _ = linux.close(self.fd);
        _ = linux.close(self.stop_fd);
        _ = linux.close(self.notify_fd);

        for (self.sni_entries.items) |*e| e.deinit(self.allocator);
        self.sni_entries.deinit(self.allocator);
        c.SSL_CTX_free(self.default_ctx);

        if (self.iface) |i| self.allocator.free(i);
        self.allocator.destroy(self);
    }

    fn closeConn(self: *DohServer, fd: i32) void {
        if (self.conns.fetchRemove(fd)) |kv| {
            _ = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_DEL, fd, null);
            kv.value.deinit(self.allocator);
            _ = self.active_connections.fetchSub(1, .release);
        }
    }

    fn updateConnEvents(self: *DohServer, conn: *DohConn, desired: u32) void {
        if (conn.events == desired) return;
        var ev = linux.epoll_event{ .events = desired, .data = .{ .fd = conn.fd } };
        _ = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_MOD, conn.fd, &ev);
        conn.events = desired;
    }

    fn syncConnEvents(self: *DohServer, conn: *DohConn) void {
        if (conn.proto == .handshaking) return;
        const allow_in = !(conn.in_flight and conn.http_len >= conn.http_buf.len);
        const need_out = (conn.write_off < conn.write_buf.items.len) or conn.ssl_read_wants_write;
        var desired: u32 = linux.EPOLL.RDHUP;
        if (allow_in) desired |= linux.EPOLL.IN;
        if (need_out) desired |= linux.EPOLL.OUT;
        self.updateConnEvents(conn, desired);
    }

    fn reactorLoop(self: *DohServer) void {
        var events_buf: [64]linux.epoll_event = undefined;
        var last_sweep_ms = timer.nowMs();

        while (self.running.load(.acquire)) {
            const rc = linux.epoll_wait(self.epoll_fd, &events_buf, events_buf.len, 100);
            const ep_err = linux.errno(rc);
            if (ep_err == .INTR) continue;
            if (ep_err != .SUCCESS) break;

            const count: usize = @intCast(rc);
            for (events_buf[0..count]) |ev| {
                const ev_fd = ev.data.fd;
                if (ev_fd == self.stop_fd) {
                    return;
                } else if (ev_fd == self.notify_fd) {
                    self.handleCompletedJobs();
                } else if (ev_fd == self.fd) {
                    self.acceptPending();
                } else {
                    self.handleConnEvent(ev_fd, ev.events);
                }
            }

            const now = timer.nowMs();
            if (now - last_sweep_ms >= 100) {
                last_sweep_ms = now;
                self.sweepTimeouts(now);
            }
        }
    }

    fn acceptPending(self: *DohServer) void {
        while (self.running.load(.acquire)) {
            var client_sa: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
            var sa_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);

            const client_fd_raw = linux.accept4(
                self.fd,
                @ptrCast(&client_sa),
                &sa_len,
                linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC,
            );
            const err = linux.errno(client_fd_raw);
            if (err == .AGAIN) break;
            if (err == .INTR) continue;
            if (err != .SUCCESS) {
                event_loop.sleepMs(ACCEPT_ERROR_BACKOFF_MS);
                break;
            }
            const client_fd: i32 = @intCast(client_fd_raw);

            if (self.max_client_connections > 0 and self.active_connections.load(.monotonic) >= self.max_client_connections) {
                _ = linux.close(client_fd);
                continue;
            }

            const opt_one: c_int = 1;
            _ = posix.setsockopt(client_fd, posix.SOL.SOCKET, posix.SO.KEEPALIVE, std.mem.asBytes(&opt_one)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.KEEPIDLE, std.mem.asBytes(&SERVER_TCP_KEEPALIVE_IDLE_SECS)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.KEEPINTVL, std.mem.asBytes(&SERVER_TCP_KEEPALIVE_INTVL_SECS)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.KEEPCNT, std.mem.asBytes(&SERVER_TCP_KEEPALIVE_CNT)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.NODELAY, std.mem.asBytes(&opt_one)) catch {};

            const ssl = c.SSL_new(self.default_ctx) orelse {
                _ = linux.close(client_fd);
                continue;
            };
            if (c.SSL_set_fd(ssl, client_fd) != 1) {
                c.SSL_free(ssl);
                _ = linux.close(client_fd);
                continue;
            }

            const http_buf = self.allocator.alloc(u8, INITIAL_DOH_BUF_SIZE) catch {
                c.SSL_free(ssl);
                _ = linux.close(client_fd);
                continue;
            };
            const conn = self.allocator.create(DohConn) catch {
                self.allocator.free(http_buf);
                c.SSL_free(ssl);
                _ = linux.close(client_fd);
                continue;
            };
            const conn_id = self.next_conn_id;
            self.next_conn_id +%= 1;

            conn.* = .{
                .id = conn_id,
                .fd = client_fd,
                .ssl = ssl,
                .client_addr = udp.parseSockAddrStorage(&client_sa),
                .http_buf = http_buf,
                .last_activity_ms = timer.nowMs(),
            };

            self.conns.put(self.allocator, client_fd, conn) catch {
                conn.deinit(self.allocator);
                continue;
            };
            var ev = linux.epoll_event{ .events = conn.events, .data = .{ .fd = client_fd } };
            if (linux.errno(linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_ADD, client_fd, &ev)) != .SUCCESS) {
                _ = self.conns.remove(client_fd);
                conn.deinit(self.allocator);
                continue;
            }
            _ = self.active_connections.fetchAdd(1, .release);

            self.advanceHandshake(conn, timer.nowMs());
        }
    }

    fn advanceHandshake(self: *DohServer, conn: *DohConn, now: i64) void {
        const rc = c.SSL_accept(conn.ssl);
        if (rc == 1) {
            conn.last_activity_ms = now;
            var alpn_ptr: ?[*]const u8 = null;
            var alpn_len: c_uint = 0;
            c.SSL_get0_alpn_selected(conn.ssl, &alpn_ptr, &alpn_len);
            if (alpn_ptr != null and alpn_len == 2 and std.mem.eql(u8, alpn_ptr.?[0..2], "h2")) {
                conn.proto = .h2_preface;
                // Send server SETTINGS: HEADER_TABLE_SIZE=0, MAX_CONCURRENT_STREAMS=128, INITIAL_WINDOW_SIZE=65535, MAX_FRAME_SIZE=65535
                const settings_payload = [_]u8{
                    0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x03, 0x00, 0x00, 0x00, 0x80,
                    0x00, 0x04, 0x00, 0x00, 0xFF, 0xFF,
                    0x00, 0x05, 0x00, 0x00, 0xFF, 0xFF,
                };
                appendH2Frame(self.allocator, &conn.write_buf, 0x04, 0x00, 0, &settings_payload) catch {
                    self.closeConn(conn.fd);
                    return;
                };
                if (conn.write_started_ms == null) conn.write_started_ms = now;
                if (!self.flushConnWrites(conn, now)) {
                    self.closeConn(conn.fd);
                    return;
                }
            } else {
                conn.proto = .http1;
                self.updateConnEvents(conn, linux.EPOLL.IN | linux.EPOLL.RDHUP);
            }
            return;
        }
        const ssl_err = c.SSL_get_error(conn.ssl, rc);
        if (ssl_err == c.SSL_ERROR_WANT_READ) {
            self.updateConnEvents(conn, linux.EPOLL.IN | linux.EPOLL.RDHUP);
        } else if (ssl_err == c.SSL_ERROR_WANT_WRITE) {
            self.updateConnEvents(conn, linux.EPOLL.IN | linux.EPOLL.OUT | linux.EPOLL.RDHUP);
        } else {
            self.closeConn(conn.fd);
        }
    }

    fn drainSslAndProcess(self: *DohServer, conn: *DohConn, now: i64) bool {
        var eof = false;
        while (true) {
            var made_progress = false;
            while (true) {
                if (conn.http_len == conn.http_buf.len) {
                    if (conn.in_flight or conn.http_buf.len >= DOH_HTTP_BUF_SIZE) break;
                    const next_cap = @min(conn.http_buf.len * 2, DOH_HTTP_BUF_SIZE);
                    conn.http_buf = self.allocator.realloc(conn.http_buf, next_cap) catch return false;
                }
                const n = c.SSL_read(conn.ssl, conn.http_buf[conn.http_len..].ptr, @intCast(conn.http_buf.len - conn.http_len));
                if (n > 0) {
                    conn.ssl_read_wants_write = false;
                    conn.http_len += @intCast(n);
                    conn.last_activity_ms = now;
                    made_progress = true;
                    continue;
                }
                const ssl_err = c.SSL_get_error(conn.ssl, n);
                if (ssl_err == c.SSL_ERROR_WANT_READ) {
                    conn.ssl_read_wants_write = false;
                    break;
                }
                if (ssl_err == c.SSL_ERROR_WANT_WRITE) {
                    conn.ssl_read_wants_write = true;
                    break;
                }
                if (ssl_err == c.SSL_ERROR_ZERO_RETURN) {
                    eof = true;
                    break;
                }
                return false;
            }

            const len_before = conn.http_len;
            if (!self.processIncomingData(conn, now)) return false;
            if (conn.close_after_write and conn.write_off >= conn.write_buf.items.len) return false;
            const consumed = conn.http_len < len_before;

            if (eof or conn.close_after_write) break;
            if (c.SSL_pending(conn.ssl) <= 0) break;
            if (!made_progress and !consumed) break;
            if (conn.http_len >= DOH_HTTP_BUF_SIZE and !consumed) break;
        }

        self.syncConnEvents(conn);
        if (eof and !conn.in_flight and conn.h2_in_flight == 0 and conn.write_off >= conn.write_buf.items.len) return false;
        return true;
    }

    fn handleConnEvent(self: *DohServer, fd: i32, events: u32) void {
        const conn = self.conns.get(fd) orelse return;
        const now = timer.nowMs();

        if ((events & (linux.EPOLL.ERR | linux.EPOLL.HUP)) != 0) {
            self.closeConn(fd);
            return;
        }

        var should_read = (events & linux.EPOLL.IN) != 0;
        if (conn.proto == .handshaking) {
            self.advanceHandshake(conn, now);
            if (!self.conns.contains(fd) or conn.proto == .handshaking) return;
            should_read = true;
        }
        if (conn.ssl_read_wants_write and (events & linux.EPOLL.OUT) != 0) {
            should_read = true;
        }

        if (should_read) {
            if (!self.drainSslAndProcess(conn, now)) {
                self.closeConn(fd);
                return;
            }
        }

        if ((events & linux.EPOLL.OUT) != 0) {
            if (!self.flushConnWrites(conn, now)) {
                self.closeConn(fd);
                return;
            }
            if (conn.close_after_write and conn.write_off >= conn.write_buf.items.len) {
                self.closeConn(fd);
                return;
            }
        }

        if ((events & linux.EPOLL.RDHUP) != 0 and !conn.in_flight and conn.h2_in_flight == 0 and conn.write_off >= conn.write_buf.items.len) {
            self.closeConn(fd);
        }
    }

    fn processIncomingData(self: *DohServer, conn: *DohConn, now: i64) bool {
        return switch (conn.proto) {
            .handshaking => true,
            .http1 => self.processHttp1Buffer(conn, now),
            .h2_preface, .h2_active => self.processH2Buffer(conn, now),
        };
    }

    fn processHttp1Buffer(self: *DohServer, conn: *DohConn, now: i64) bool {
        if (conn.close_after_write or conn.in_flight or conn.http_len == 0) return true;

        const parse_res = parseHttpDohRequest(self.allocator, conn.http_buf[0..conn.http_len], self.tls_config.doh_path) catch |err| {
            const status_code: u16 = switch (err) {
                error.NotFound => 404,
                error.MethodNotAllowed => 400,
                error.UnsupportedMediaType => 415,
                else => 400,
            };
            var err_buf: [512]u8 = undefined;
            const err_resp = formatHttpDohResponse(&err_buf, "Bad Request", status_code) catch return false;
            conn.write_buf.appendSlice(self.allocator, err_resp) catch return false;
            conn.close_after_write = true;
            if (conn.write_started_ms == null) conn.write_started_ms = now;
            if (!self.flushConnWrites(conn, now)) return false;
            if (conn.close_after_write and conn.write_off >= conn.write_buf.items.len) return false;
            return true;
        };

        const res = parse_res orelse {
            // Buffer full without complete request -> 400
            if (conn.http_len >= conn.http_buf.len) return false;
            return true;
        };

        const job = self.allocator.create(DohQueryJob) catch {
            self.allocator.free(res.dns_query);
            return false;
        };
        job.* = .{
            .server = self,
            .conn_id = conn.id,
            .fd = conn.fd,
            .is_h2 = false,
            .stream_id = 0,
            .client_addr = conn.client_addr,
            .query = res.dns_query,
            .resp_data = null,
        };

        self.completed_lock.lock();
        self.completed_jobs.ensureTotalCapacity(self.allocator, self.submitted_jobs + 1) catch {
            self.completed_lock.unlock();
            self.allocator.free(res.dns_query);
            self.allocator.destroy(job);
            return false;
        };
        self.submitted_jobs += 1;
        self.completed_lock.unlock();

        // Shift buffer by consumed_len (headers_len for GET, headers_len + body_len for POST)
        consumeHttpBuf(self.allocator, conn, res.consumed_len);

        conn.in_flight = true;
        self.worker_pool.submit(executeQueryJob, @ptrCast(job)) catch {
            self.completed_lock.lock();
            if (self.submitted_jobs > 0) self.submitted_jobs -= 1;
            self.completed_lock.unlock();
            self.allocator.free(job.query);
            self.allocator.destroy(job);
            conn.in_flight = false;
            return false;
        };
        return true;
    }

    fn consumeHttpBuf(allocator: std.mem.Allocator, conn: *DohConn, consumed: usize) void {
        if (conn.http_len > consumed) {
            std.mem.copyForwards(u8, conn.http_buf[0 .. conn.http_len - consumed], conn.http_buf[consumed..conn.http_len]);
            conn.http_len -= consumed;
        } else {
            conn.http_len = 0;
            event_loop.shrinkSliceToInitial(allocator, &conn.http_buf, INITIAL_DOH_BUF_SIZE);
        }
    }

    fn processH2Buffer(self: *DohServer, conn: *DohConn, now: i64) bool {
        if (conn.proto == .h2_preface) {
            if (conn.http_len < H2_CLIENT_PREFACE.len) return true;
            if (!std.mem.eql(u8, conn.http_buf[0..H2_CLIENT_PREFACE.len], H2_CLIENT_PREFACE)) {
                return false;
            }
            consumeHttpBuf(self.allocator, conn, H2_CLIENT_PREFACE.len);
            conn.proto = .h2_active;
        }

        var off: usize = 0;
        while (off + 9 <= conn.http_len) {
            const f_len: usize = (@as(usize, conn.http_buf[off]) << 16) |
                (@as(usize, conn.http_buf[off + 1]) << 8) |
                @as(usize, conn.http_buf[off + 2]);
            if (f_len > 65535) return false;
            if (off + 9 + f_len > conn.http_len) break;

            const f_type = conn.http_buf[off + 3];
            const flags = conn.http_buf[off + 4];
            const stream_id: u32 = ((@as(u32, conn.http_buf[off + 5] & 0x7F)) << 24) |
                (@as(u32, conn.http_buf[off + 6]) << 16) |
                (@as(u32, conn.http_buf[off + 7]) << 8) |
                @as(u32, conn.http_buf[off + 8]);
            const payload = conn.http_buf[off + 9 .. off + 9 + f_len];
            off += 9 + f_len;

            switch (f_type) {
                0x04 => { // SETTINGS
                    if ((flags & 0x01) == 0) {
                        var si: usize = 0;
                        while (si + 6 <= payload.len) : (si += 6) {
                            const sid = std.mem.readInt(u16, payload[si..][0..2], .big);
                            const sval = std.mem.readInt(u32, payload[si + 2 ..][0..4], .big);
                            if (sid == 0x05 and sval >= 16384) {
                                conn.h2_peer_max_frame = @min(@as(usize, sval), 65535);
                            }
                        }
                        appendH2Frame(self.allocator, &conn.write_buf, 0x04, 0x01, 0, &.{}) catch return false;
                        if (conn.write_started_ms == null) conn.write_started_ms = now;
                    }
                },
                0x06 => { // PING
                    if ((flags & 0x01) == 0 and payload.len == 8) {
                        appendH2Frame(self.allocator, &conn.write_buf, 0x06, 0x01, 0, payload) catch return false;
                        if (conn.write_started_ms == null) conn.write_started_ms = now;
                    }
                },
                0x07 => { // GOAWAY
                    conn.close_after_write = true;
                },
                0x03 => { // RST_STREAM
                    if (conn.h2_streams.fetchRemove(stream_id)) |kv| {
                        kv.value.deinit(self.allocator);
                        self.allocator.destroy(kv.value);
                    }
                },
                0x01 => { // HEADERS
                    if (stream_id == 0) return false;
                    var frag = payload;
                    var pad_len: usize = 0;
                    if ((flags & 0x08) != 0) {
                        if (frag.len < 1) return false;
                        pad_len = frag[0];
                        frag = frag[1..];
                    }
                    if ((flags & 0x20) != 0) {
                        if (frag.len < 5) return false;
                        frag = frag[5..];
                    }
                    if (pad_len > frag.len) return false;
                    frag = frag[0 .. frag.len - pad_len];

                    const st = conn.h2_streams.get(stream_id) orelse blk: {
                        if (conn.h2_streams.count() >= 128) return false;
                        const created = self.allocator.create(H2Stream) catch return false;
                        created.* = .{ .stream_id = stream_id };
                        conn.h2_streams.put(self.allocator, stream_id, created) catch {
                            self.allocator.destroy(created);
                            return false;
                        };
                        break :blk created;
                    };
                    if (st.header_block.items.len + frag.len > 16384) return false;
                    st.header_block.appendSlice(self.allocator, frag) catch return false;
                    if ((flags & 0x01) != 0) st.end_stream = true;
                    if ((flags & 0x04) != 0) {
                        if (!self.finalizeH2Headers(conn, st, now)) return false;
                    }
                },
                0x09 => { // CONTINUATION
                    if (conn.h2_streams.get(stream_id)) |st| {
                        if (st.header_block.items.len + payload.len > 16384) return false;
                        st.header_block.appendSlice(self.allocator, payload) catch return false;
                        if ((flags & 0x04) != 0) {
                            if (!self.finalizeH2Headers(conn, st, now)) return false;
                        }
                    }
                },
                0x00 => { // DATA
                    if (conn.h2_streams.get(stream_id)) |st| {
                        var body_frag = payload;
                        if ((flags & 0x08) != 0) {
                            if (body_frag.len < 1) return false;
                            const pad_len = body_frag[0];
                            body_frag = body_frag[1..];
                            if (pad_len > body_frag.len) return false;
                            body_frag = body_frag[0 .. body_frag.len - pad_len];
                        }
                        if (st.body.items.len + body_frag.len > DNS_MAX_PACKET_SIZE) {
                            appendH2DnsResponseFrames(self.allocator, &conn.write_buf, stream_id, 400, &.{}, conn.h2_peer_max_frame) catch return false;
                            if (conn.write_started_ms == null) conn.write_started_ms = now;
                            if (conn.h2_streams.fetchRemove(stream_id)) |kv| {
                                kv.value.deinit(self.allocator);
                                self.allocator.destroy(kv.value);
                            }
                            continue;
                        }
                        st.body.appendSlice(self.allocator, body_frag) catch return false;
                        if (body_frag.len > 0) {
                            var wu: [4]u8 = undefined;
                            std.mem.writeInt(u32, &wu, @intCast(body_frag.len), .big);
                            appendH2Frame(self.allocator, &conn.write_buf, 0x08, 0, 0, &wu) catch return false;
                            appendH2Frame(self.allocator, &conn.write_buf, 0x08, 0, stream_id, &wu) catch return false;
                            if (conn.write_started_ms == null) conn.write_started_ms = now;
                        }
                        if ((flags & 0x01) != 0) {
                            st.end_stream = true;
                            if (st.headers_done and !st.dispatched) {
                                if (!self.dispatchH2Stream(conn, st, now)) return false;
                            }
                        }
                    }
                },
                else => {}, // WINDOW_UPDATE, PRIORITY, etc.
            }
        }

        if (off > 0) {
            consumeHttpBuf(self.allocator, conn, off);
        }

        if (conn.write_off < conn.write_buf.items.len) {
            if (!self.flushConnWrites(conn, now)) return false;
        }
        return true;
    }

    fn finalizeH2Headers(self: *DohServer, conn: *DohConn, st: *H2Stream, now: i64) bool {
        var hdrs = decodeHpackHeaders(self.allocator, st.header_block.items) catch {
            appendH2DnsResponseFrames(self.allocator, &conn.write_buf, st.stream_id, 400, &.{}, conn.h2_peer_max_frame) catch return false;
            if (conn.write_started_ms == null) conn.write_started_ms = now;
            if (conn.h2_streams.fetchRemove(st.stream_id)) |kv| {
                kv.value.deinit(self.allocator);
                self.allocator.destroy(kv.value);
            }
            return true;
        };
        if (st.method) |m| self.allocator.free(m);
        if (st.path) |p| self.allocator.free(p);
        if (st.content_type) |ct| self.allocator.free(ct);
        st.method = hdrs.method;
        st.path = hdrs.path;
        st.content_type = hdrs.content_type;
        hdrs.method = null;
        hdrs.path = null;
        hdrs.content_type = null;
        st.headers_done = true;

        if (st.end_stream and !st.dispatched) {
            return self.dispatchH2Stream(conn, st, now);
        }
        return true;
    }

    fn dispatchH2Stream(self: *DohServer, conn: *DohConn, st: *H2Stream, now: i64) bool {
        st.dispatched = true;
        const sid = st.stream_id;

        const finishBad = struct {
            fn send(srv: *DohServer, c_ptr: *DohConn, s_id: u32, code: u16, ts: i64) bool {
                appendH2DnsResponseFrames(srv.allocator, &c_ptr.write_buf, s_id, code, &.{}, c_ptr.h2_peer_max_frame) catch return false;
                if (c_ptr.write_started_ms == null) c_ptr.write_started_ms = ts;
                if (c_ptr.h2_streams.fetchRemove(s_id)) |kv| {
                    kv.value.deinit(srv.allocator);
                    srv.allocator.destroy(kv.value);
                }
                return true;
            }
        }.send;

        const full_path = st.path orelse return finishBad(self, conn, sid, 400, now);
        const q_pos = std.mem.indexOfScalar(u8, full_path, '?');
        const path_only = if (q_pos) |qp| full_path[0..qp] else full_path;
        const query_str = if (q_pos) |qp| full_path[qp + 1 ..] else "";
        if (!std.mem.eql(u8, path_only, self.tls_config.doh_path)) {
            return finishBad(self, conn, sid, 404, now);
        }

        const method = st.method orelse return finishBad(self, conn, sid, 400, now);
        var query_alloc: []u8 = undefined;
        if (std.mem.eql(u8, method, "GET")) {
            query_alloc = decodeDnsQueryParam(self.allocator, query_str) catch {
                return finishBad(self, conn, sid, 400, now);
            };
        } else if (std.mem.eql(u8, method, "POST")) {
            const ct = st.content_type orelse return finishBad(self, conn, sid, 415, now);
            if (!isDnsMessageContentType(ct)) return finishBad(self, conn, sid, 415, now);
            if (st.body.items.len < 12 or st.body.items.len > DNS_MAX_PACKET_SIZE) {
                return finishBad(self, conn, sid, 400, now);
            }
            query_alloc = self.allocator.alloc(u8, st.body.items.len) catch return false;
            @memcpy(query_alloc, st.body.items);
        } else {
            return finishBad(self, conn, sid, 400, now);
        }

        if (conn.h2_streams.fetchRemove(sid)) |kv| {
            kv.value.deinit(self.allocator);
            self.allocator.destroy(kv.value);
        }

        const job = self.allocator.create(DohQueryJob) catch {
            self.allocator.free(query_alloc);
            return false;
        };
        job.* = .{
            .server = self,
            .conn_id = conn.id,
            .fd = conn.fd,
            .is_h2 = true,
            .stream_id = sid,
            .client_addr = conn.client_addr,
            .query = query_alloc,
            .resp_data = null,
        };

        self.completed_lock.lock();
        self.completed_jobs.ensureTotalCapacity(self.allocator, self.submitted_jobs + 1) catch {
            self.completed_lock.unlock();
            self.allocator.free(job.query);
            self.allocator.destroy(job);
            return false;
        };
        self.submitted_jobs += 1;
        self.completed_lock.unlock();

        conn.h2_in_flight += 1;
        self.worker_pool.submit(executeQueryJob, @ptrCast(job)) catch {
            if (conn.h2_in_flight > 0) conn.h2_in_flight -= 1;
            self.completed_lock.lock();
            if (self.submitted_jobs > 0) self.submitted_jobs -= 1;
            self.completed_lock.unlock();
            self.allocator.free(job.query);
            self.allocator.destroy(job);
            return false;
        };
        return true;
    }

    fn executeQueryJob(ctx: *anyopaque) void {
        const job: *DohQueryJob = @ptrCast(@alignCast(ctx));
        const self = job.server;
        if (self.resp_pool.acquire(self.allocator, DNS_MAX_PACKET_SIZE)) |resp_buf| {
            defer self.resp_pool.release(self.allocator, resp_buf);
            if (self.handler(self.handler_ctx, job.query, job.client_addr, false, resp_buf)) |r_len| {
                if (r_len > 0 and r_len <= DNS_MAX_PACKET_SIZE) {
                    job.resp_data = self.allocator.dupe(u8, resp_buf[0..r_len]) catch null;
                }
            }
        }

        self.completed_lock.lock();
        self.completed_jobs.appendAssumeCapacity(job);
        self.completed_lock.unlock();

        const one: u64 = 1;
        _ = posix.system.write(self.notify_fd, std.mem.asBytes(&one).ptr, 8);
    }

    fn freeQueryJob(self: *DohServer, job: *DohQueryJob) void {
        self.allocator.free(job.query);
        if (job.resp_data) |rd| self.allocator.free(rd);
        self.allocator.destroy(job);
    }

    fn finishCompletedJob(self: *DohServer, job: *DohQueryJob) void {
        defer self.freeQueryJob(job);

        const conn = self.conns.get(job.fd) orelse return;
        if (conn.id != job.conn_id) return;

        const now = timer.nowMs();
        conn.last_activity_ms = now;

        if (job.is_h2) {
            if (conn.h2_in_flight > 0) conn.h2_in_flight -= 1;
            if (job.resp_data) |resp_slice| {
                if (resp_slice.len > 0 and resp_slice.len <= DNS_MAX_PACKET_SIZE) {
                    appendH2DnsResponseFrames(self.allocator, &conn.write_buf, job.stream_id, 200, resp_slice, conn.h2_peer_max_frame) catch {
                        self.closeConn(conn.fd);
                        return;
                    };
                } else {
                    appendH2DnsResponseFrames(self.allocator, &conn.write_buf, job.stream_id, 503, &.{}, conn.h2_peer_max_frame) catch {
                        self.closeConn(conn.fd);
                        return;
                    };
                }
            } else {
                appendH2DnsResponseFrames(self.allocator, &conn.write_buf, job.stream_id, 503, &.{}, conn.h2_peer_max_frame) catch {
                    self.closeConn(conn.fd);
                    return;
                };
            }
            if (conn.write_started_ms == null) conn.write_started_ms = now;
            if (!self.flushConnWrites(conn, now)) {
                self.closeConn(conn.fd);
                return;
            }
            if (c.SSL_pending(conn.ssl) > 0) {
                if (!self.drainSslAndProcess(conn, now)) {
                    self.closeConn(conn.fd);
                    return;
                }
            }
            self.syncConnEvents(conn);
        } else {
            conn.in_flight = false;
            const payload_cap = (if (job.resp_data) |rd| rd.len else 64) + 512;
            const http_resp_buf = self.allocator.alloc(u8, payload_cap) catch {
                self.closeConn(conn.fd);
                return;
            };
            defer self.allocator.free(http_resp_buf);

            if (job.resp_data) |resp_slice| {
                if (resp_slice.len > 0 and resp_slice.len <= DNS_MAX_PACKET_SIZE) {
                    const out = formatHttpDohResponse(http_resp_buf, resp_slice, 200) catch {
                        self.closeConn(conn.fd);
                        return;
                    };
                    conn.write_buf.appendSlice(self.allocator, out) catch {
                        self.closeConn(conn.fd);
                        return;
                    };
                } else {
                    const err_out = formatHttpDohResponse(http_resp_buf, "Service Unavailable", 503) catch {
                        self.closeConn(conn.fd);
                        return;
                    };
                    conn.write_buf.appendSlice(self.allocator, err_out) catch {
                        self.closeConn(conn.fd);
                        return;
                    };
                }
            } else {
                const err_out = formatHttpDohResponse(http_resp_buf, "Service Unavailable", 503) catch {
                    self.closeConn(conn.fd);
                    return;
                };
                conn.write_buf.appendSlice(self.allocator, err_out) catch {
                    self.closeConn(conn.fd);
                    return;
                };
            }
            if (conn.write_started_ms == null) conn.write_started_ms = now;
            if (!self.flushConnWrites(conn, now)) {
                self.closeConn(conn.fd);
                return;
            }
            if (!self.processHttp1Buffer(conn, now)) {
                self.closeConn(conn.fd);
                return;
            }
            if (!conn.in_flight and c.SSL_pending(conn.ssl) > 0) {
                if (!self.drainSslAndProcess(conn, now)) {
                    self.closeConn(conn.fd);
                    return;
                }
            }
            self.syncConnEvents(conn);
        }
    }

    fn handleCompletedJobs(self: *DohServer) void {
        var drain: u64 = 0;
        _ = posix.system.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);

        var batch: std.ArrayListUnmanaged(*DohQueryJob) = .empty;
        if (event_loop.swapCompletedBatch(*DohQueryJob, self.allocator, &self.completed_lock, &self.completed_jobs, &self.submitted_jobs, &batch)) {
            var processed: usize = 0;
            defer {
                for (batch.items[processed..]) |rem| self.freeQueryJob(rem);
                batch.deinit(self.allocator);
            }
            for (batch.items) |job| {
                processed += 1;
                self.finishCompletedJob(job);
            }
            return;
        }

        while (true) {
            const job_opt: ?*DohQueryJob = blk: {
                self.completed_lock.lock();
                defer self.completed_lock.unlock();
                if (self.completed_jobs.items.len == 0) break :blk null;
                if (self.submitted_jobs > 0) self.submitted_jobs -= 1;
                break :blk self.completed_jobs.orderedRemove(0);
            };
            const job = job_opt orelse break;
            self.finishCompletedJob(job);
        }
    }

    fn flushConnWrites(self: *DohServer, conn: *DohConn, now: i64) bool {
        while (conn.write_off < conn.write_buf.items.len) {
            const rem = conn.write_buf.items[conn.write_off..];
            const n = c.SSL_write(conn.ssl, rem.ptr, @intCast(rem.len));
            if (n > 0) {
                conn.write_off += @intCast(n);
                conn.last_activity_ms = now;
                continue;
            }
            const ssl_err = c.SSL_get_error(conn.ssl, n);
            if (ssl_err == c.SSL_ERROR_WANT_WRITE) {
                const allow_in = !(conn.in_flight and conn.http_len >= conn.http_buf.len);
                self.updateConnEvents(conn, @as(u32, if (allow_in) linux.EPOLL.IN else 0) | linux.EPOLL.OUT | linux.EPOLL.RDHUP);
                return true;
            }
            if (ssl_err == c.SSL_ERROR_WANT_READ) {
                self.updateConnEvents(conn, linux.EPOLL.IN | @as(u32, if (conn.ssl_read_wants_write) linux.EPOLL.OUT else 0) | linux.EPOLL.RDHUP);
                return true;
            }
            return false;
        }
        event_loop.resetAndShrinkList(u8, self.allocator, &conn.write_buf, 4096);
        conn.write_off = 0;
        conn.write_started_ms = null;
        self.syncConnEvents(conn);
        return true;
    }

    fn sweepTimeouts(self: *DohServer, now: i64) void {
        var expired: [64]i32 = undefined;
        var count: usize = 0;

        var it = self.conns.valueIterator();
        while (it.next()) |conn_ptr| {
            const conn = conn_ptr.*;
            const timeout_i64: i64 = @intCast(self.idle_timeout_ms);
            const handshake_expired = (conn.proto == .handshaking) and (now - conn.last_activity_ms >= timeout_i64);
            const write_expired = if (conn.write_started_ms) |ws| (now - ws >= timeout_i64) else false;
            const body_or_idle_expired = (conn.proto != .handshaking) and !conn.in_flight and conn.h2_in_flight == 0 and conn.write_started_ms == null and (now - conn.last_activity_ms >= timeout_i64);
            if (handshake_expired or write_expired or body_or_idle_expired) {
                if (count < expired.len) {
                    expired[count] = conn.fd;
                    count += 1;
                }
            }
        }
        for (expired[0..count]) |fd| {
            self.closeConn(fd);
        }
    }
} else struct {
    pub fn init(
        _: std.mem.Allocator,
        _: SocketAddr,
        _: ?[]const u8,
        _: bool,
        _: u32,
        _: usize,
        _: TlsServerConfig,
        _: QueryHandlerFn,
        _: *anyopaque,
    ) !*DohServer {
        return error.TlsDisabled;
    }
    pub fn deinit(_: *DohServer) void {}
};

// --------------------------------------------------------------------------------
// Shared TLS / SNI / ALPN Callbacks
// --------------------------------------------------------------------------------

fn dotAlpnSelectCb(
    _: ?*c.SSL,
    out: [*c][*c]const u8,
    outlen: [*c]u8,
    in: [*c]const u8,
    inlen: c_uint,
    _: ?*anyopaque,
) callconv(.c) c_int {
    var i: usize = 0;
    while (i < inlen) {
        const len = in[i];
        if (i + 1 + len > inlen) break;
        const proto = in[i + 1 .. i + 1 + len];
        if (std.mem.eql(u8, proto, "dot")) {
            out.* = proto.ptr;
            outlen.* = len;
            return c.SSL_TLSEXT_ERR_OK;
        }
        i += 1 + len;
    }
    return c.SSL_TLSEXT_ERR_NOACK;
}

fn dohAlpnSelectCb(
    _: ?*c.SSL,
    out: [*c][*c]const u8,
    outlen: [*c]u8,
    in: [*c]const u8,
    inlen: c_uint,
    _: ?*anyopaque,
) callconv(.c) c_int {
    // Prefer HTTP/2 ("h2") if offered, else "http/1.1"
    var fallback_ptr: ?[*]const u8 = null;
    var fallback_len: u8 = 0;

    var i: usize = 0;
    while (i < inlen) {
        const len = in[i];
        if (i + 1 + len > inlen) break;
        const proto = in[i + 1 .. i + 1 + len];
        if (std.mem.eql(u8, proto, "h2")) {
            out.* = proto.ptr;
            outlen.* = len;
            return c.SSL_TLSEXT_ERR_OK;
        }
        if (std.mem.eql(u8, proto, "http/1.1")) {
            fallback_ptr = proto.ptr;
            fallback_len = len;
        }
        i += 1 + len;
    }
    if (fallback_ptr) |p| {
        out.* = p;
        outlen.* = fallback_len;
        return c.SSL_TLSEXT_ERR_OK;
    }
    return c.SSL_TLSEXT_ERR_NOACK;
}

fn sniCallback(ssl: ?*c.SSL, ad: ?*c_int, arg: ?*anyopaque) callconv(.c) c_int {
    if (ssl == null or arg == null) return c.SSL_TLSEXT_ERR_NOACK;
    const server: *DotServer = @ptrCast(@alignCast(arg.?));
    const sni_c = c.SSL_get_servername(ssl.?, c.TLSEXT_NAMETYPE_host_name);

    if (sni_c) |name_ptr| {
        const sni = std.mem.span(name_ptr);
        for (server.sni_entries.items) |entry| {
            if (entry.matches(sni)) {
                _ = c.SSL_set_SSL_CTX(ssl.?, entry.ctx);
                return c.SSL_TLSEXT_ERR_OK;
            }
        }
        if (server.tls_config.strict_sni) {
            if (ad) |a| a.* = 112;
            return c.SSL_TLSEXT_ERR_ALERT_FATAL;
        }
        return c.SSL_TLSEXT_ERR_OK;
    } else {
        if (server.tls_config.strict_sni) {
            if (ad) |a| a.* = 112;
            return c.SSL_TLSEXT_ERR_ALERT_FATAL;
        }
        return c.SSL_TLSEXT_ERR_OK;
    }
}

fn sniCallbackDoh(ssl: ?*c.SSL, ad: ?*c_int, arg: ?*anyopaque) callconv(.c) c_int {
    if (ssl == null or arg == null) return c.SSL_TLSEXT_ERR_NOACK;
    const server: *DohServer = @ptrCast(@alignCast(arg.?));
    const sni_c = c.SSL_get_servername(ssl.?, c.TLSEXT_NAMETYPE_host_name);

    if (sni_c) |name_ptr| {
        const sni = std.mem.span(name_ptr);
        for (server.sni_entries.items) |entry| {
            if (entry.matches(sni)) {
                _ = c.SSL_set_SSL_CTX(ssl.?, entry.ctx);
                return c.SSL_TLSEXT_ERR_OK;
            }
        }
        if (server.tls_config.strict_sni) {
            if (ad) |a| a.* = 112;
            return c.SSL_TLSEXT_ERR_ALERT_FATAL;
        }
        return c.SSL_TLSEXT_ERR_OK;
    } else {
        if (server.tls_config.strict_sni) {
            if (ad) |a| a.* = 112;
            return c.SSL_TLSEXT_ERR_ALERT_FATAL;
        }
        return c.SSL_TLSEXT_ERR_OK;
    }
}

// --------------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------------

test "parseHttpDohRequest GET with base64url query parameter" {
    const allocator = std.testing.allocator;

    const raw_query = [_]u8{ 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    var b64_buf: [64]u8 = undefined;
    const encoded = std.base64.url_safe_no_pad.Encoder.encode(&b64_buf, &raw_query);

    var req_buf: [256]u8 = undefined;
    const req = try std.fmt.bufPrint(&req_buf, "GET /dns-query?dns={s} HTTP/1.1\r\nHost: localhost\r\n\r\n", .{encoded});

    const parsed = (try parseHttpDohRequest(allocator, req, "/dns-query")).?;
    defer allocator.free(parsed.dns_query);

    try std.testing.expectEqualSlices(u8, &raw_query, parsed.dns_query);
    try std.testing.expect(parsed.headers_len == req.len);
    try std.testing.expect(parsed.consumed_len == req.len);
}

test "parseHttpDohRequest pipelined GET does not consume next request and accepts case-insensitive Content-Type" {
    const allocator = std.testing.allocator;

    const q1 = [_]u8{ 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    var b64_buf: [64]u8 = undefined;
    const enc = std.base64.url_safe_no_pad.Encoder.encode(&b64_buf, &q1);

    const q2 = [_]u8{ 0x55, 0x66, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    var stream_buf: [512]u8 = undefined;
    const combined = try std.fmt.bufPrint(
        &stream_buf,
        "GET /dns-query?dns={s} HTTP/1.1\r\nHost: localhost\r\n\r\n" ++
            "POST /dns-query HTTP/1.1\r\nContent-Type: APPLICATION/DNS-MESSAGE; charset=utf-8\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ enc, q2.len, q2 },
    );

    const p1 = (try parseHttpDohRequest(allocator, combined, "/dns-query")).?;
    defer allocator.free(p1.dns_query);
    try std.testing.expectEqualSlices(u8, &q1, p1.dns_query);

    const rest = combined[p1.consumed_len..];
    const p2 = (try parseHttpDohRequest(allocator, rest, "/dns-query")).?;
    defer allocator.free(p2.dns_query);
    try std.testing.expectEqualSlices(u8, &q2, p2.dns_query);
    try std.testing.expectEqual(rest.len, p2.consumed_len);
}

test "parseHttpDohRequest POST with application/dns-message" {
    const allocator = std.testing.allocator;

    const raw_query = [_]u8{ 0xaa, 0xbb, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    var req_buf: [256]u8 = undefined;
    const req = try std.fmt.bufPrint(
        &req_buf,
        "POST /dns-query HTTP/1.1\r\n" ++
            "Host: localhost\r\n" ++
            "Content-Type: application/dns-message\r\n" ++
            "Content-Length: {d}\r\n" ++
            "\r\n" ++
            "{s}",
        .{ raw_query.len, raw_query },
    );

    const parsed = (try parseHttpDohRequest(allocator, req, "/dns-query")).?;
    defer allocator.free(parsed.dns_query);

    try std.testing.expectEqualSlices(u8, &raw_query, parsed.dns_query);
    try std.testing.expectEqual(req.len, parsed.consumed_len);
}

test "parseHttpDohRequest bad path and bad method" {
    const allocator = std.testing.allocator;

    const req1 = "GET /wrong-path?dns=AAABAAABAAAAAAAA HTTP/1.1\r\nHost: localhost\r\n\r\n";
    try std.testing.expectError(error.NotFound, parseHttpDohRequest(allocator, req1, "/dns-query"));

    const req2 = "DELETE /dns-query HTTP/1.1\r\nHost: localhost\r\n\r\n";
    try std.testing.expectError(error.MethodNotAllowed, parseHttpDohRequest(allocator, req2, "/dns-query"));
}

test "parseHttpDohRequest incomplete headers and body" {
    const allocator = std.testing.allocator;

    const req1 = "GET /dns-query?dns=AAABAAABAAAAAAAA HTTP/1.1\r\nHost: localhost";
    try std.testing.expect((try parseHttpDohRequest(allocator, req1, "/dns-query")) == null);

    const req2 = "POST /dns-query HTTP/1.1\r\nContent-Type: application/dns-message\r\nContent-Length: 12\r\n\r\n12345";
    try std.testing.expect((try parseHttpDohRequest(allocator, req2, "/dns-query")) == null);
}

test "formatHttpDohResponse 200 OK and errors" {
    var buf: [512]u8 = undefined;

    const dns_resp = [_]u8{ 0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 };
    const resp200 = try formatHttpDohResponse(&buf, &dns_resp, 200);

    try std.testing.expect(std.mem.startsWith(u8, resp200, "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, resp200, "Content-Type: application/dns-message\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp200, "Content-Length: 12\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp200, "Access-Control-Allow-Origin: *\r\n") != null);

    var err_buf: [512]u8 = undefined;
    const resp503 = try formatHttpDohResponse(&err_buf, "Service Unavailable", 503);
    try std.testing.expect(std.mem.startsWith(u8, resp503, "HTTP/1.1 503 Service Unavailable\r\n"));
}

test "SniContextEntry single-label wildcard matching" {
    const allocator = std.testing.allocator;
    var entry = SniContextEntry{ .ctx = undefined };
    try entry.domains.append(allocator, try allocator.dupe(u8, "*.example.com"));
    defer {
        for (entry.domains.items) |d| allocator.free(d);
        entry.domains.deinit(allocator);
    }

    try std.testing.expect(entry.matches("dns.example.com"));
    try std.testing.expect(entry.matches("DNS.EXAMPLE.COM"));
    try std.testing.expect(!entry.matches("a.b.example.com"));
    try std.testing.expect(!entry.matches(".example.com"));
    try std.testing.expect(!entry.matches("example.com"));
}

test "extractCertDomainsFromDer parses long-form lengths, dNSName 0x82, and IP SAN 0x87" {
    const allocator = std.testing.allocator;

    // Build synthetic DER SEQUENCE containing:
    // 1. SAN Extension SEQUENCE { OID 2.5.29.17, OCTET STRING { SEQUENCE { [2] "dns.example.com", [7] 192.0.2.1 } } }
    // Pad with long-form length > 127 bytes to exercise 0x81 length decoding
    var inner_san = std.ArrayListUnmanaged(u8).empty;
    defer inner_san.deinit(allocator);
    const dns_name = "dns.example.com";
    try inner_san.appendSlice(allocator, &.{ 0x82, @intCast(dns_name.len) });
    try inner_san.appendSlice(allocator, dns_name);
    // Long DNS SAN (>130 chars) to exercise long-form 0x81 length
    var long_dns: [135]u8 = @splat('a');
    @memcpy(long_dns[123..135], ".example.org");
    try inner_san.appendSlice(allocator, &.{ 0x82, 0x81, @intCast(long_dns.len) });
    try inner_san.appendSlice(allocator, &long_dns);
    // IPv4 SAN
    try inner_san.appendSlice(allocator, &.{ 0x87, 4, 192, 0, 2, 1 });

    var gn_seq = std.ArrayListUnmanaged(u8).empty;
    defer gn_seq.deinit(allocator);
    try gn_seq.appendSlice(allocator, &.{ 0x30, 0x81, @intCast(inner_san.items.len) });
    try gn_seq.appendSlice(allocator, inner_san.items);

    var ext_seq = std.ArrayListUnmanaged(u8).empty;
    defer ext_seq.deinit(allocator);
    try ext_seq.appendSlice(allocator, &.{ 0x06, 0x03, 0x55, 0x1d, 0x11 }); // SAN OID
    try ext_seq.appendSlice(allocator, &.{ 0x04, 0x81, @intCast(gn_seq.items.len) });
    try ext_seq.appendSlice(allocator, gn_seq.items);

    var outer = std.ArrayListUnmanaged(u8).empty;
    defer outer.deinit(allocator);
    try outer.appendSlice(allocator, &.{ 0x30, 0x81, @intCast(ext_seq.items.len) });
    try outer.appendSlice(allocator, ext_seq.items);

    var domains: std.ArrayListUnmanaged([]const u8) = .empty;
    defer {
        for (domains.items) |d| allocator.free(d);
        domains.deinit(allocator);
    }

    try extractCertDomainsFromDer(allocator, outer.items, &domains);
    try std.testing.expectEqual(@as(usize, 3), domains.items.len);
    try std.testing.expectEqualStrings("dns.example.com", domains.items[0]);
    try std.testing.expectEqualStrings(&long_dns, domains.items[1]);
    try std.testing.expectEqualStrings("192.0.2.1", domains.items[2]);
}

test "HTTP/2 HPACK decodeHpackHeaders and response encoding" {
    const allocator = std.testing.allocator;

    // HPACK: :method GET (0x82), :path literal w/ static idx 4 (/dns-query?dns=AAABAAABAAAAAAAA)
    const path = "/dns-query?dns=AAABAAABAAAAAAAA";
    var block: std.ArrayListUnmanaged(u8) = .empty;
    defer block.deinit(allocator);
    try block.append(allocator, 0x82); // :method GET
    try block.append(allocator, 0x04); // literal without indexing, name idx 4 (:path)
    try block.append(allocator, @intCast(path.len));
    try block.appendSlice(allocator, path);

    var decoded = try decodeHpackHeaders(allocator, block.items);
    defer decoded.deinit(allocator);
    try std.testing.expectEqualStrings("GET", decoded.method.?);
    try std.testing.expectEqualStrings(path, decoded.path.?);

    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(allocator);
    const dns_resp = [_]u8{ 0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0 };
    try appendH2DnsResponseFrames(allocator, &out, 1, 200, &dns_resp, 16384);
    // First frame must be HEADERS (0x01) on stream 1 with END_HEADERS (0x04)
    try std.testing.expectEqual(@as(u8, 0x01), out.items[3]);
    try std.testing.expectEqual(@as(u8, 0x04), out.items[4]);
    try std.testing.expectEqual(@as(u8, 0x01), out.items[8]);
}

test "DotServer and DohServer fail startup if no certificate is configured" {
    if (build_options.enable_tls) {
        const allocator = std.testing.allocator;
        const sa = SocketAddr.parse("127.0.0.1:0", 0).?;
        var dummy: u8 = 0;
        const noop = struct {
            fn handle(_: *anyopaque, _: []const u8, _: SocketAddr, _: bool, _: []u8) ?usize {
                return null;
            }
        }.handle;
        try std.testing.expectError(error.NoCertificateConfigured, DotServer.init(allocator, sa, null, false, 5000, 16, .{}, noop, &dummy));
        try std.testing.expectError(error.NoCertificateConfigured, DohServer.init(allocator, sa, null, false, 5000, 16, .{}, noop, &dummy));
    }
}

test "HPACK bounds check rejects huge string length without intCast panic" {
    const allocator = std.testing.allocator;
    // Literal without indexing, static name idx 4 (:path), string length > 2^32 (0x7F + varint > 0xFFFFFFFF)
    const bad = [_]u8{ 0x04, 0x7F, 0x80, 0x80, 0x80, 0x80, 0x10 };
    try std.testing.expectError(error.UnexpectedEof, decodeHpackHeaders(allocator, &bad));
}
