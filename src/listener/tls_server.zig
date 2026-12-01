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
const enable_shared_codecs: bool = build_options.enable_tls or build_options.enable_quic;
const enable_server_tls: bool = enable_dot_feature or enable_doh_feature;
const is_wolfssl: bool = true;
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
pub const INITIAL_DOT_BUF_SIZE: usize = 1024;
pub const INITIAL_DOH_BUF_SIZE: usize = 2048;
pub const DOH_HTTP_BUF_SIZE: usize = 65535 + 8192;
pub const MAX_H2_CONCURRENT_STREAMS: usize = 32;
pub const MAX_H2_HEADER_BLOCK_BYTES: usize = 16384;
pub const MAX_H2_CONTINUATION_DISCARD_FRAMES: usize = 64;
pub const MAX_H2_CTRL_FRAMES_PER_SEC: u32 = 200;
pub const ACCEPT_BATCH_LIMIT: usize = 32;
pub const SWEEP_MIN_INTERVAL_MS: i64 = 500;
const upstream_tls = if (build_options.enable_tls) @import("../upstream/tls.zig") else struct {};
pub const MAX_ASN1_DER_DEPTH: usize = 16;
pub const MAX_CERT_FILE_BYTES: usize = 1024 * 1024;
pub const DOT_WRITE_HIGH_WATER: usize = 512 * 1024;
pub const MAX_DOT_WRITE_BUF: usize = 2 * 1024 * 1024;
pub const DOH_WRITE_HIGH_WATER: usize = 512 * 1024;
pub const MAX_DOH_WRITE_BUF: usize = 2 * 1024 * 1024;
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

const HuffmanCodecs = struct {
    const Self = @This();
    pub const HUFFMAN_CODES: [256]u32 = [256]u32{
        0x1ff8,    0x7fffd8,   0xfffffe2, 0xfffffe3, 0xfffffe4,  0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8,
        0xffffea,  0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed, 0xfffffee,
        0xfffffef, 0xffffff0,  0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4, 0xffffff5, 0xffffff6,
        0xffffff7, 0xffffff8,  0xffffff9, 0xffffffa, 0xffffffb,  0x14,      0x3f8,     0x3f9,     0xffa,
        0x1ff9,    0x15,       0xf8,      0x7fa,     0x3fa,      0x3fb,     0xf9,      0x7fb,     0xfa,
        0x16,      0x17,       0x18,      0x0,       0x1,        0x2,       0x19,      0x1a,      0x1b,
        0x1c,      0x1d,       0x1e,      0x1f,      0x5c,       0xfb,      0x7ffc,    0x20,      0xffb,
        0x3fc,     0x1ffa,     0x21,      0x5d,      0x5e,       0x5f,      0x60,      0x61,      0x62,
        0x63,      0x64,       0x65,      0x66,      0x67,       0x68,      0x69,      0x6a,      0x6b,
        0x6c,      0x6d,       0x6e,      0x6f,      0x70,       0x71,      0x72,      0xfc,      0x73,
        0xfd,      0x1ffb,     0x7fff0,   0x1ffc,    0x3ffc,     0x22,      0x7ffd,    0x3,       0x23,
        0x4,       0x24,       0x5,       0x25,      0x26,       0x27,      0x6,       0x74,      0x75,
        0x28,      0x29,       0x2a,      0x7,       0x2b,       0x76,      0x2c,      0x8,       0x9,
        0x2d,      0x77,       0x78,      0x79,      0x7a,       0x7b,      0x7ffe,    0x7fc,     0x3ffd,
        0x1ffd,    0xffffffc,  0xfffe6,   0x3fffd2,  0xfffe7,    0xfffe8,   0x3fffd3,  0x3fffd4,  0x3fffd5,
        0x7fffd9,  0x3fffd6,   0x7fffda,  0x7fffdb,  0x7fffdc,   0x7fffdd,  0x7fffde,  0xffffeb,  0x7fffdf,
        0xffffec,  0xffffed,   0x3fffd7,  0x7fffe0,  0xffffee,   0x7fffe1,  0x7fffe2,  0x7fffe3,  0x7fffe4,
        0x1fffdc,  0x3fffd8,   0x7fffe5,  0x3fffd9,  0x7fffe6,   0x7fffe7,  0xffffef,  0x3fffda,  0x1fffdd,
        0xfffe9,   0x3fffdb,   0x3fffdc,  0x7fffe8,  0x7fffe9,   0x1fffde,  0x7fffea,  0x3fffdd,  0x3fffde,
        0xfffff0,  0x1fffdf,   0x3fffdf,  0x7fffeb,  0x7fffec,   0x1fffe0,  0x1fffe1,  0x3fffe0,  0x1fffe2,
        0x7fffed,  0x3fffe1,   0x7fffee,  0x7fffef,  0xfffea,    0x3fffe2,  0x3fffe3,  0x3fffe4,  0x7ffff0,
        0x3fffe5,  0x3fffe6,   0x7ffff1,  0x3ffffe0, 0x3ffffe1,  0xfffeb,   0x7fff1,   0x3fffe7,  0x7ffff2,
        0x3fffe8,  0x1ffffec,  0x3ffffe2, 0x3ffffe3, 0x3ffffe4,  0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1,
        0x1ffffed, 0x7fff2,    0x1fffe3,  0x3ffffe6, 0x7ffffe0,  0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2,
        0x1fffe4,  0x1fffe5,   0x3ffffe8, 0x3ffffe9, 0xffffffd,  0x7ffffe3, 0x7ffffe4, 0x7ffffe5, 0xfffec,
        0xfffff3,  0xfffed,    0x1fffe6,  0x3fffe9,  0x1fffe7,   0x1fffe8,  0x7ffff3,  0x3fffea,  0x3fffeb,
        0x1ffffee, 0x1ffffef,  0xfffff4,  0xfffff5,  0x3ffffea,  0x7ffff4,  0x3ffffeb, 0x7ffffe6, 0x3ffffec,
        0x3ffffed, 0x7ffffe7,  0x7ffffe8, 0x7ffffe9, 0x7ffffea,  0x7ffffeb, 0xffffffe, 0x7ffffec, 0x7ffffed,
        0x7ffffee, 0x7ffffef,  0x7fffff0, 0x3ffffee,
    };

    pub const HUFFMAN_CODE_LENS: [256]u8 = [256]u8{
        13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
        28, 28, 28, 28, 28, 28, 28, 28, 6,  10, 10, 12, 13, 6,  8,  11, 10, 10, 8,  11, 8,  6,  6,  6,
        5,  5,  5,  6,  6,  6,  6,  6,  6,  6,  7,  8,  15, 6,  12, 10, 13, 6,  7,  7,  7,  7,  7,  7,
        7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  8,  7,  8,  13, 19, 13, 14, 6,
        15, 5,  6,  5,  6,  5,  6,  6,  6,  5,  7,  7,  6,  6,  6,  5,  6,  7,  6,  5,  5,  6,  7,  7,
        7,  7,  7,  15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
        24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22, 21, 20, 22, 22, 23, 23, 21,
        23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
        26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24,
        21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
        26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
    };

    pub const HuffmanNode = struct {
        left: u16 = 0,
        right: u16 = 0,
        sym: ?u8 = null,
    };

    fn buildHuffmanTree() [512]Self.HuffmanNode {
        @setEvalBranchQuota(500000);
        var tree: [512]Self.HuffmanNode = @splat(.{});
        var node_count: usize = 1;

        for (0..256) |sym| {
            const code = Self.HUFFMAN_CODES[sym];
            const l = Self.HUFFMAN_CODE_LENS[sym];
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
        // Shortest HPACK Huffman code is 5 bits, so output is bounded by ceil(bytes.len * 8 / 5)
        try out.ensureTotalCapacity(allocator, (bytes.len * 8) / 5 + 1);

        var curr: usize = 0;
        var bits_in_partial: usize = 0;
        var partial_all_ones = true;

        for (bytes) |b| {
            var bit_idx: u5 = 8;
            while (bit_idx > 0) {
                bit_idx -= 1;
                const bit = (b >> @as(u3, @intCast(bit_idx))) & 1;
                curr = if (bit == 0) Self.HUFFMAN_TREE[curr].left else Self.HUFFMAN_TREE[curr].right;
                if (curr == 0) return error.InvalidHuffman;
                bits_in_partial += 1;
                if (bit == 0) partial_all_ones = false;

                if (Self.HUFFMAN_TREE[curr].sym) |s| {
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

        var stack_url_buf: [1024]u8 = undefined;
        var url_heap_opt: ?[]u8 = null;
        defer if (url_heap_opt) |b| allocator.free(b);
        const decoded_url: []const u8 = if (std.mem.indexOfScalar(u8, raw_b64, '%') != null) blk: {
            const dst: []u8 = if (raw_b64.len <= stack_url_buf.len)
                &stack_url_buf
            else alloc_blk: {
                const url_buf = try allocator.alloc(u8, raw_b64.len);
                url_heap_opt = url_buf;
                break :alloc_blk url_buf;
            };
            break :blk Self.urlDecode(raw_b64, dst) catch return error.BadRequest;
        } else raw_b64;
        const trimmed_b64 = std.mem.trimEnd(u8, decoded_url, "=");
        if (trimmed_b64.len == 0) return error.BadRequest;

        const decoded_size = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(trimmed_b64) catch return error.BadRequest;
        if (decoded_size < 12 or decoded_size > DNS_MAX_PACKET_SIZE) return error.BadRequest;

        const out = try allocator.alloc(u8, decoded_size);
        errdefer allocator.free(out);
        std.base64.url_safe_no_pad.Decoder.decode(out, trimmed_b64) catch return error.BadRequest;
        return out;
    }
};

pub const HUFFMAN_CODES = HuffmanCodecs.HUFFMAN_CODES;
pub const HUFFMAN_CODE_LENS = HuffmanCodecs.HUFFMAN_CODE_LENS;
pub const HuffmanNode = HuffmanCodecs.HuffmanNode;
pub const HUFFMAN_TREE = HuffmanCodecs.HUFFMAN_TREE;
pub const decodeHuffman = HuffmanCodecs.decodeHuffman;
pub const decodePrefixedInt = HuffmanCodecs.decodePrefixedInt;
pub const encodePrefixedInt = HuffmanCodecs.encodePrefixedInt;
pub const urlDecode = HuffmanCodecs.urlDecode;
pub const isDnsMessageContentType = HuffmanCodecs.isDnsMessageContentType;
pub const decodeDnsQueryParam = HuffmanCodecs.decodeDnsQueryParam;

// --------------------------------------------------------------------------------
// HTTP/1.1 & HTTP/2 DoH Helpers (only compiled when DoH server enabled)
// --------------------------------------------------------------------------------

const DohCodecs = if (enable_doh_feature) struct {
    const Self = @This();
    pub fn parseHttpDohRequest(
        allocator: std.mem.Allocator,
        raw_req: []const u8,
        expected_path: []const u8,
    ) !?struct { dns_query: []u8, headers_len: usize, consumed_len: usize, wants_close: bool } {
        const crlf_pos = std.mem.indexOf(u8, raw_req, "\r\n\r\n") orelse {
            if (std.mem.indexOf(u8, raw_req, "\n\n") != null) return error.BadRequest;
            return null;
        };
        const headers_len: usize = crlf_pos + 4;
        const headers_part = raw_req[0..headers_len];

        const line_end = std.mem.indexOf(u8, headers_part, "\r\n") orelse return error.BadRequest;
        const req_line = headers_part[0..line_end];
        if (std.mem.indexOfScalar(u8, req_line, '\n') != null) return error.BadRequest;

        var words_it = std.mem.splitScalar(u8, req_line, ' ');
        const method = words_it.next() orelse return error.BadRequest;
        const target = words_it.next() orelse return error.BadRequest;
        const version = words_it.next() orelse return error.BadRequest;
        if (words_it.next() != null) return error.BadRequest;
        const is_http10 = std.mem.eql(u8, version, "HTTP/1.0");
        const is_http11 = std.mem.eql(u8, version, "HTTP/1.1");
        if (!is_http10 and !is_http11) return error.BadRequest;

        const q_pos = std.mem.indexOfScalar(u8, target, '?');
        const path = if (q_pos) |qp| target[0..qp] else target;
        const query_str = if (q_pos) |qp| target[qp + 1 ..] else "";

        if (!std.mem.eql(u8, path, expected_path)) {
            return error.NotFound;
        }

        const is_get = std.mem.eql(u8, method, "GET");
        const is_post = !is_get and std.mem.eql(u8, method, "POST");
        if (!is_get and !is_post) {
            return error.MethodNotAllowed;
        }

        // Parse headers strictly with CRLF framing to block HTTP/1.1 smuggling
        var lines_it = std.mem.splitSequence(u8, headers_part[line_end + 2 ..], "\r\n");
        var content_length: ?usize = null;
        var has_dns_content_type = false;
        var conn_close = false;
        var conn_keep_alive = false;

        while (lines_it.next()) |line| {
            if (line.len == 0) break;
            if (std.mem.indexOfScalar(u8, line, '\n') != null or std.mem.indexOfScalar(u8, line, '\r') != null) {
                return error.BadRequest;
            }
            const colon_idx = std.mem.indexOfScalar(u8, line, ':') orelse return error.BadRequest;
            const h_name = line[0..colon_idx];
            if (h_name.len == 0 or std.mem.indexOfAny(u8, h_name, " \t") != null) {
                return error.BadRequest;
            }
            const h_val = std.mem.trim(u8, line[colon_idx + 1 ..], " \t");

            if (std.ascii.eqlIgnoreCase(h_name, "Transfer-Encoding")) {
                return error.BadRequest;
            } else if (std.ascii.eqlIgnoreCase(h_name, "Content-Type")) {
                if (isDnsMessageContentType(h_val)) {
                    has_dns_content_type = true;
                }
            } else if (std.ascii.eqlIgnoreCase(h_name, "Content-Length")) {
                if (h_val.len == 0) return error.BadRequest;
                for (h_val) |ch| {
                    if (ch < '0' or ch > '9') return error.BadRequest;
                }
                const parsed_clen = std.fmt.parseInt(usize, h_val, 10) catch return error.BadRequest;
                if (content_length != null) return error.BadRequest;
                content_length = parsed_clen;
            } else if (std.ascii.eqlIgnoreCase(h_name, "Connection")) {
                var tok_it = std.mem.splitScalar(u8, h_val, ',');
                while (tok_it.next()) |tok| {
                    const t = std.mem.trim(u8, tok, " \t");
                    if (std.ascii.eqlIgnoreCase(t, "close")) conn_close = true;
                    if (std.ascii.eqlIgnoreCase(t, "keep-alive")) conn_keep_alive = true;
                }
            }
        }
        const wants_close = conn_close or (is_http10 and !conn_keep_alive);

        if (is_get) {
            if (content_length) |cl| {
                if (cl != 0) return error.BadRequest;
            }
            const out = try decodeDnsQueryParam(allocator, query_str);
            return .{ .dns_query = out, .headers_len = headers_len, .consumed_len = headers_len, .wants_close = wants_close };
        } else {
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
            return .{ .dns_query = out, .headers_len = headers_len, .consumed_len = headers_len + clen, .wants_close = wants_close };
        }
    }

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

    pub const H2_CLIENT_PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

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

    fn skipHpackString(slice: []const u8) !usize {
        if (slice.len == 0) return error.UnexpectedEof;
        const len_res = try decodePrefixedInt(slice, 7);
        if (len_res.val > slice.len - len_res.len) return error.UnexpectedEof;
        const str_len: usize = @intCast(len_res.val);
        return len_res.len + str_len;
    }

    fn readHpackString(allocator: std.mem.Allocator, slice: []const u8) !struct { str: []const u8, len: usize } {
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
        method: ?[]const u8 = null,
        method_owned: bool = false,
        path: ?[]const u8 = null,
        path_owned: bool = false,
        content_type: ?[]const u8 = null,
        content_type_owned: bool = false,

        pub fn deinit(self: *@This(), allocator: std.mem.Allocator) void {
            if (self.method_owned) if (self.method) |m| allocator.free(m);
            if (self.path_owned) if (self.path) |p| allocator.free(p);
            if (self.content_type_owned) if (self.content_type) |ct| allocator.free(ct);
        }
    };

    pub fn decodeHpackHeaders(allocator: std.mem.Allocator, block: []const u8) !Self.H2DecodedHeaders {
        var out = Self.H2DecodedHeaders{};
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
                        if (out.method_owned) if (out.method) |m| allocator.free(m);
                        out.method = "GET";
                        out.method_owned = false;
                    },
                    3 => {
                        if (out.method_owned) if (out.method) |m| allocator.free(m);
                        out.method = "POST";
                        out.method_owned = false;
                    },
                    4 => {
                        if (out.path_owned) if (out.path) |p| allocator.free(p);
                        out.path = "/";
                        out.path_owned = false;
                    },
                    5 => {
                        if (out.path_owned) if (out.path) |p| allocator.free(p);
                        out.path = "/index.html";
                        out.path_owned = false;
                    },
                    else => {},
                }
            } else if ((b & 0xC0) == 0x40 or (b & 0xF0) == 0x00 or (b & 0xF0) == 0x10) {
                // Literal Header Field (6.2.1 incremental / 6.2.2 without / 6.2.3 never)
                const prefix_bits: u4 = if ((b & 0xC0) == 0x40) 6 else 4;
                const name_idx_res = try decodePrefixedInt(block[idx..], prefix_bits);
                idx += name_idx_res.len;

                var name_owned: ?[]const u8 = null;
                defer if (name_owned) |n| allocator.free(n);
                const name_slice: []const u8 = if (name_idx_res.val == 0) blk: {
                    const ns = try readHpackString(allocator, block[idx..]);
                    idx += ns.len;
                    name_owned = ns.str;
                    break :blk ns.str;
                } else if (name_idx_res.val <= 61) (h2StaticName(@intCast(name_idx_res.val)) orelse "") else "";

                const want_method = std.ascii.eqlIgnoreCase(name_slice, ":method");
                const want_path = !want_method and std.ascii.eqlIgnoreCase(name_slice, ":path");
                const want_ct = !want_method and !want_path and std.ascii.eqlIgnoreCase(name_slice, "content-type");
                if (want_method or want_path or want_ct) {
                    const val_res = try readHpackString(allocator, block[idx..]);
                    idx += val_res.len;
                    if (want_method) {
                        if (out.method_owned) if (out.method) |m| allocator.free(m);
                        out.method = val_res.str;
                        out.method_owned = true;
                    } else if (want_path) {
                        if (out.path_owned) if (out.path) |p| allocator.free(p);
                        out.path = val_res.str;
                        out.path_owned = true;
                    } else {
                        if (out.content_type_owned) if (out.content_type) |ct| allocator.free(ct);
                        out.content_type = val_res.str;
                        out.content_type_owned = true;
                    }
                } else {
                    idx += try skipHpackString(block[idx..]);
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

    pub fn appendH2Frame(
        allocator: std.mem.Allocator,
        out: *std.ArrayListUnmanaged(u8),
        f_type: u8,
        flags: u8,
        stream_id: u32,
        payload: []const u8,
    ) !void {
        const len_u24: u24 = @intCast(payload.len);
        const hdr = [9]u8{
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
        try out.ensureUnusedCapacity(allocator, 9 + payload.len);
        out.appendSliceAssumeCapacity(&hdr);
        if (payload.len > 0) {
            out.appendSliceAssumeCapacity(payload);
        }
    }

    fn appendHpackLiteralBuf(buf: []u8, pos: *usize, static_name_idx: u8, val: []const u8) !void {
        const n1 = try encodePrefixedInt(buf[pos.*..], static_name_idx, 4, 0x00);
        pos.* += n1;
        const n2 = try encodePrefixedInt(buf[pos.*..], val.len, 7, 0x00);
        pos.* += n2;
        if (pos.* + val.len > buf.len) return error.NoSpaceLeft;
        @memcpy(buf[pos.* .. pos.* + val.len], val);
        pos.* += val.len;
    }

    pub fn appendH2Dns200HeadersFrame(
        allocator: std.mem.Allocator,
        out: *std.ArrayListUnmanaged(u8),
        stream_id: u32,
        content_len: usize,
        end_stream: bool,
    ) !void {
        var hpack_buf: [256]u8 = undefined;
        var pos: usize = 0;

        // :status 200 (static index 8 -> 0x88)
        hpack_buf[pos] = 0x80 | 8;
        pos += 1;
        // content-type (static index 31): application/dns-message
        try appendHpackLiteralBuf(&hpack_buf, &pos, 31, "application/dns-message");
        var len_buf: [24]u8 = undefined;
        const len_str = try std.fmt.bufPrint(&len_buf, "{d}", .{content_len});
        // content-length (static index 28)
        try appendHpackLiteralBuf(&hpack_buf, &pos, 28, len_str);
        // cache-control (static index 24)
        try appendHpackLiteralBuf(&hpack_buf, &pos, 24, "max-age=0");
        // access-control-allow-origin (static index 20)
        try appendHpackLiteralBuf(&hpack_buf, &pos, 20, "*");

        const hdr_flags: u8 = if (end_stream) (0x04 | 0x01) else 0x04; // END_HEADERS [| END_STREAM]
        try appendH2Frame(allocator, out, 0x01, hdr_flags, stream_id, hpack_buf[0..pos]);
    }

    pub fn appendH2DnsResponseFrames(
        allocator: std.mem.Allocator,
        out: *std.ArrayListUnmanaged(u8),
        stream_id: u32,
        status_code: u16,
        dns_resp: []const u8,
        peer_max_frame_size: usize,
    ) !void {
        if (status_code == 200) {
            const has_body = dns_resp.len > 0;
            try appendH2Dns200HeadersFrame(allocator, out, stream_id, dns_resp.len, !has_body);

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
            var hpack_buf: [64]u8 = undefined;
            var pos: usize = 0;
            switch (status_code) {
                400 => {
                    hpack_buf[pos] = 0x80 | 12;
                    pos += 1;
                },
                404 => {
                    hpack_buf[pos] = 0x80 | 13;
                    pos += 1;
                },
                500 => {
                    hpack_buf[pos] = 0x80 | 14;
                    pos += 1;
                },
                else => {
                    var code_buf: [8]u8 = undefined;
                    const code_str = try std.fmt.bufPrint(&code_buf, "{d}", .{status_code});
                    try appendHpackLiteralBuf(&hpack_buf, &pos, 8, code_str);
                },
            }
            try appendHpackLiteralBuf(&hpack_buf, &pos, 28, "0");
            try appendH2Frame(allocator, out, 0x01, 0x04 | 0x01, stream_id, hpack_buf[0..pos]);
        }
    }
} else struct {};

pub const parseHttpDohRequest = if (enable_doh_feature) DohCodecs.parseHttpDohRequest else struct {};
pub const formatHttpDohResponse = if (enable_doh_feature) DohCodecs.formatHttpDohResponse else struct {};
pub const H2DecodedHeaders = if (enable_doh_feature) DohCodecs.H2DecodedHeaders else struct {};
pub const decodeHpackHeaders = if (enable_doh_feature) DohCodecs.decodeHpackHeaders else struct {};
pub const appendH2DnsResponseFrames = if (enable_doh_feature) DohCodecs.appendH2DnsResponseFrames else struct {};

// --------------------------------------------------------------------------------
// TLS C Declarations (wolfSSL)
// --------------------------------------------------------------------------------

pub const c = if (!enable_server_tls) struct {
    pub const SSL = struct {};
    pub const SSL_CTX = struct {};
    pub fn ERR_clear_error() void {}
} else struct {
    pub const SSL_CTX = opaque {};
    pub const SSL = opaque {};
    pub const SSL_METHOD = opaque {};
    pub const SSL_CIPHER = opaque {};
    pub const WOLFSSL_STACK = opaque {};

    pub const SSL_FILETYPE_PEM: c_int = 1;
    pub const SSL_CTRL_MODE: c_int = 33;
    pub const SSL_CTRL_SET_SESS_CACHE_SIZE: c_int = 42;
    pub const SSL_MODE_ENABLE_PARTIAL_WRITE: c_long = 2;
    pub const SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER: c_long = 4;
    pub const SSL_OP_IGNORE_UNEXPECTED_EOF: u64 = 0;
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

    pub extern "c" fn wolfSSL_Init() c_int;
    pub extern "c" fn wolfTLS_server_method() ?*const SSL_METHOD;
    pub extern "c" fn wolfSSL_CTX_new(meth: ?*const SSL_METHOD) ?*SSL_CTX;
    pub extern "c" fn wolfSSL_CTX_free(ctx: *SSL_CTX) void;
    pub extern "c" fn wolfSSL_CTX_use_certificate_chain_file(ctx: *SSL_CTX, file: [*:0]const u8) c_int;
    pub extern "c" fn wolfSSL_CTX_use_PrivateKey_file(ctx: *SSL_CTX, file: [*:0]const u8, @"type": c_int) c_int;
    pub extern "c" fn wolfSSL_CTX_use_certificate_buffer(ctx: *SSL_CTX, in: [*]const u8, sz: c_long, format: c_int) c_int;
    pub extern "c" fn wolfSSL_CTX_use_PrivateKey_buffer(ctx: *SSL_CTX, in: [*]const u8, sz: c_long, format: c_int) c_int;
    pub extern "c" fn wolfSSL_CTX_check_private_key(ctx: *const SSL_CTX) c_int;
    pub extern "c" fn wolfSSL_CTX_set_min_proto_version(ctx: *SSL_CTX, version: c_int) c_int;
    pub extern "c" fn wolfSSL_CTX_set_mode(ctx: *SSL_CTX, mode: c_long) c_long;
    pub extern "c" fn wolfSSL_CTX_sess_set_cache_size(ctx: *SSL_CTX, sz: c_long) c_long;
    pub extern "c" fn wolfSSL_CTX_set_options(ctx: *SSL_CTX, op: c_long) c_long;
    pub extern "c" fn wolfSSL_CTX_set_cipher_list(ctx: *SSL_CTX, list: [*:0]const u8) c_int;
    pub extern "c" fn wolfSSL_CTX_set_servername_callback(
        ctx: *SSL_CTX,
        cb: ?*const fn (ssl: ?*SSL, ad: ?*c_int, arg: ?*anyopaque) callconv(.c) c_int,
    ) void;
    pub extern "c" fn wolfSSL_CTX_set_servername_arg(ctx: *SSL_CTX, arg: ?*anyopaque) c_int;
    pub extern "c" fn wolfSSL_CTX_set_alpn_select_cb(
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

    pub extern "c" fn wolfSSL_new(ctx: *SSL_CTX) ?*SSL;
    pub extern "c" fn wolfSSL_free(ssl: *SSL) void;
    pub extern "c" fn wolfSSL_set_fd(ssl: *SSL, fd: c_int) c_int;
    pub extern "c" fn wolfSSL_accept(ssl: *SSL) c_int;
    pub extern "c" fn wolfSSL_read(ssl: *SSL, buf: [*]u8, num: c_int) c_int;
    pub extern "c" fn wolfSSL_write(ssl: *SSL, buf: [*]const u8, num: c_int) c_int;
    pub extern "c" fn wolfSSL_pending(ssl: *const SSL) c_int;
    pub extern "c" fn wolfSSL_shutdown(ssl: *SSL) c_int;
    pub extern "c" fn wolfSSL_get_error(ssl: *const SSL, ret: c_int) c_int;
    pub extern "c" fn wolfSSL_get_ciphers_compat(ssl: *const SSL) ?*WOLFSSL_STACK;
    pub extern "c" fn wolfSSL_sk_SSL_CIPHER_num(sk: *const WOLFSSL_STACK) c_int;
    pub extern "c" fn wolfSSL_sk_SSL_CIPHER_value(sk: *WOLFSSL_STACK, i: c_int) ?*SSL_CIPHER;
    pub extern "c" fn wolfSSL_CIPHER_get_name(cipher: *const SSL_CIPHER) ?[*:0]const u8;
    pub extern "c" fn wolfSSL_sk_SSL_CIPHER_free(sk: *WOLFSSL_STACK) void;
    pub extern "c" fn wolfSSL_get_servername(ssl: *const SSL, @"type": u8) ?[*:0]const u8;
    pub extern "c" fn wolfSSL_set_SSL_CTX(ssl: *SSL, ctx: *SSL_CTX) ?*SSL_CTX;
    pub extern "c" fn wolfSSL_set_cipher_list(ssl: *SSL, list: [*:0]const u8) c_int;
    pub extern "c" fn wolfSSL_get0_alpn_selected(ssl: *const SSL, data: *?[*]const u8, len: *c_uint) void;
    pub extern "c" fn wolfSSL_ERR_clear_error() void;

    pub const TLS_server_method = wolfTLS_server_method;
    pub const SSL_CTX_new = wolfSSL_CTX_new;
    pub const SSL_CTX_free = wolfSSL_CTX_free;
    pub const SSL_CTX_use_certificate_chain_file = wolfSSL_CTX_use_certificate_chain_file;
    pub const SSL_CTX_use_PrivateKey_file = wolfSSL_CTX_use_PrivateKey_file;
    pub const SSL_CTX_check_private_key = wolfSSL_CTX_check_private_key;
    pub fn SSL_CTX_set_options(ctx: *SSL_CTX, op: u64) u64 {
        if (op == 0) return 0;
        const rc = wolfSSL_CTX_set_options(ctx, @intCast(op));
        return if (rc < 0) 0 else @intCast(rc);
    }
    pub const SSL_CTX_set_alpn_select_cb = wolfSSL_CTX_set_alpn_select_cb;

    pub const SSL_new = wolfSSL_new;
    pub const SSL_free = wolfSSL_free;
    pub const SSL_set_fd = wolfSSL_set_fd;
    pub const SSL_accept = wolfSSL_accept;
    pub const SSL_read = wolfSSL_read;
    pub const SSL_write = wolfSSL_write;
    pub const SSL_pending = wolfSSL_pending;
    pub const SSL_shutdown = wolfSSL_shutdown;
    pub const SSL_get_error = wolfSSL_get_error;
    pub fn SSL_get_servername(ssl: *const SSL, @"type": c_int) ?[*:0]const u8 {
        return wolfSSL_get_servername(ssl, @intCast(@"type"));
    }
    pub const SSL_set_SSL_CTX = wolfSSL_set_SSL_CTX;
    pub const SSL_get0_alpn_selected = wolfSSL_get0_alpn_selected;
    pub const ERR_clear_error = wolfSSL_ERR_clear_error;

    pub fn SSL_CTX_callback_ctrl(ctx: *SSL_CTX, cmd: c_int, cb: ?*const fn () callconv(.c) void) c_long {
        if (cmd == SSL_CTRL_SET_TLSEXT_SERVERNAME_CB) {
            const sni_cb: ?*const fn (?*SSL, ?*c_int, ?*anyopaque) callconv(.c) c_int = @ptrCast(cb);
            wolfSSL_CTX_set_servername_callback(ctx, sni_cb);
            return 1;
        }
        return 0;
    }

    pub fn SSL_CTX_ctrl(ctx: *SSL_CTX, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long {
        if (cmd == SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG) {
            return wolfSSL_CTX_set_servername_arg(ctx, parg);
        }
        if (cmd == SSL_CTRL_SET_MIN_PROTO_VERSION) {
            return wolfSSL_CTX_set_min_proto_version(ctx, @intCast(larg));
        }
        if (cmd == SSL_CTRL_MODE) {
            return wolfSSL_CTX_set_mode(ctx, larg);
        }
        if (cmd == SSL_CTRL_SET_SESS_CACHE_SIZE) {
            return wolfSSL_CTX_sess_set_cache_size(ctx, larg);
        }
        return 1;
    }
};

// --------------------------------------------------------------------------------
// Certificate, ASN.1 DER SAN Parser & SNI Helpers
// --------------------------------------------------------------------------------

const CertCodecs = struct {
    const Self = @This();
    pub fn SniEntry(comptime CtxType: type, comptime free_ctx: *const fn (*CtxType) callconv(.c) void) type {
        return struct {
            const EntrySelf = @This();
            ctx: *CtxType,
            domains: std.ArrayListUnmanaged([]const u8) = .empty,

            pub fn deinit(self: *EntrySelf, allocator: std.mem.Allocator) void {
                for (self.domains.items) |d| {
                    allocator.free(d);
                }
                self.domains.deinit(allocator);
                free_ctx(self.ctx);
            }

            pub fn matches(self: *const EntrySelf, sni: []const u8) bool {
                return Self.matchesDomainList(self.domains.items, sni);
            }
        };
    }

    pub fn matchesDomainList(domains: []const []const u8, sni: []const u8) bool {
        for (domains) |dom| {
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
        var content_len_u64: u64 = 0;

        if ((len_b & 0x80) == 0) {
            content_len_u64 = len_b;
        } else {
            const num_octets = len_b & 0x7F;
            if (num_octets == 0 or num_octets > 4 or offset + 2 + num_octets > bytes.len) return null;
            hdr_len = 2 + num_octets;
            for (0..num_octets) |i| {
                content_len_u64 = (content_len_u64 << 8) | bytes[offset + 2 + i];
            }
        }

        const start = offset + hdr_len;
        if (start > bytes.len or content_len_u64 > bytes.len - start) return null;
        const content_len: usize = @intCast(content_len_u64);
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
        depth: usize,
    ) !void {
        if (depth >= MAX_ASN1_DER_DEPTH) return;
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
                                const duped = try allocator.dupe(u8, val_tlv.content);
                                errdefer allocator.free(duped);
                                try out_list.append(allocator, duped);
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
                                                const duped = try allocator.dupe(u8, gn.content);
                                                errdefer allocator.free(duped);
                                                try out_list.append(allocator, duped);
                                            } else if (gn.tag == 0x87) {
                                                if (try formatIpSan(allocator, gn.content)) |ip_s| {
                                                    errdefer allocator.free(ip_s);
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
                try extractDerNamesRecursive(allocator, tlv.content, out_list, depth + 1);
            }
        }
    }

    /// Parses X.509 DER bytes structurally for Subject CN and SubjectAltName (dNSName 0x82 & iPAddress 0x87),
    /// skipping the Issuer DN when given a full X.509 Certificate -> TBSCertificate structure.
    pub fn extractCertDomainsFromDer(allocator: std.mem.Allocator, der_buf: []const u8, out_list: *std.ArrayListUnmanaged([]const u8)) !void {
        if (readDerTlv(der_buf, 0)) |cert_tlv| {
            if (cert_tlv.tag == 0x30) {
                if (readDerTlv(cert_tlv.content, 0)) |tbs_tlv| {
                    if (tbs_tlv.tag == 0x30) {
                        // Check if tbsCertificate starts with optional [0] version + serialNumber (INTEGER 0x02)
                        var tbs_off: usize = 0;
                        if (readDerTlv(tbs_tlv.content, tbs_off)) |f0| {
                            var serial_tlv = f0;
                            if (f0.tag == 0xA0) {
                                tbs_off = f0.next;
                                serial_tlv = readDerTlv(tbs_tlv.content, tbs_off) orelse {
                                    try extractDerNamesRecursive(allocator, der_buf, out_list, 0);
                                    return;
                                };
                            }
                            if (serial_tlv.tag == 0x02) {
                                // Full TBSCertificate: serialNumber -> signature -> issuer (SKIP) -> validity (SKIP) -> subject -> spki -> [3] extensions
                                tbs_off = serial_tlv.next;
                                const sig_tlv = readDerTlv(tbs_tlv.content, tbs_off) orelse return;
                                tbs_off = sig_tlv.next;
                                const issuer_tlv = readDerTlv(tbs_tlv.content, tbs_off) orelse return;
                                tbs_off = issuer_tlv.next; // Skip Issuer DN
                                const validity_tlv = readDerTlv(tbs_tlv.content, tbs_off) orelse return;
                                tbs_off = validity_tlv.next;
                                const subject_tlv = readDerTlv(tbs_tlv.content, tbs_off) orelse return;
                                tbs_off = subject_tlv.next;
                                if (subject_tlv.tag == 0x30) {
                                    try extractDerNamesRecursive(allocator, subject_tlv.content, out_list, 0);
                                }
                                const spki_tlv = readDerTlv(tbs_tlv.content, tbs_off) orelse return;
                                tbs_off = spki_tlv.next;
                                while (tbs_off < tbs_tlv.content.len) {
                                    const opt_tlv = readDerTlv(tbs_tlv.content, tbs_off) orelse break;
                                    tbs_off = opt_tlv.next;
                                    if (opt_tlv.tag == 0xA3) {
                                        try extractDerNamesRecursive(allocator, opt_tlv.content, out_list, 0);
                                    }
                                }
                                return;
                            }
                        }
                    }
                }
            }
        }
        try extractDerNamesRecursive(allocator, der_buf, out_list, 0);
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
        while (raw_list.items.len < MAX_CERT_FILE_BYTES) {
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

        try Self.extractCertDomainsFromDer(allocator, der_buf, out_list);
    }
};

pub const SniEntry = CertCodecs.SniEntry;
pub const SniContextEntry = if (enable_server_tls) CertCodecs.SniEntry(c.SSL_CTX, c.SSL_CTX_free) else struct {};
pub const matchesDomainList = CertCodecs.matchesDomainList;
pub const extractCertDomainsFromDer = CertCodecs.extractCertDomainsFromDer;
pub const extractCertDomains = CertCodecs.extractCertDomains;

// wolfSSL's wolfSSL_CTX_set_cipher_list controls both TLS 1.3 and TLS 1.2 suites,
// so TLS 1.3 suites must be listed explicitly alongside the TLS 1.2 AEAD PFS suites.
const TLS13_AND_TLS12_AEAD_PFS_CIPHERS: [*:0]const u8 =
    "TLS13-AES128-GCM-SHA256:TLS13-AES256-GCM-SHA384:TLS13-CHACHA20-POLY1305-SHA256:" ++
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:" ++
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:" ++
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305";

const TlsCtxHelpers = if (enable_server_tls) struct {
    fn loadCtxCertAndKey(allocator: std.mem.Allocator, ctx: *c.SSL_CTX, cert_path: []const u8, key_path: []const u8) !void {
        const cf_z = try dupeZ(allocator, cert_path);
        defer allocator.free(cf_z);
        const kf_z = try dupeZ(allocator, key_path);
        defer allocator.free(kf_z);

        c.ERR_clear_error();
        if (c.SSL_CTX_use_certificate_chain_file(ctx, cf_z) != 1) {
            c.ERR_clear_error();
            return error.CertificateLoadFailed;
        }
        if (c.SSL_CTX_use_PrivateKey_file(ctx, kf_z, c.SSL_FILETYPE_PEM) != 1) {
            c.ERR_clear_error();
            return error.PrivateKeyLoadFailed;
        }
        if (c.SSL_CTX_check_private_key(ctx) != 1) {
            c.ERR_clear_error();
            return error.PrivateKeyCheckFailed;
        }
    }

    pub const AlpnSelectFn = *const fn (
        ssl: ?*c.SSL,
        out: [*c][*c]const u8,
        outlen: [*c]u8,
        in: [*c]const u8,
        inlen: c_uint,
        arg: ?*anyopaque,
    ) callconv(.c) c_int;

    fn configureSslCtx(ctx: *c.SSL_CTX, min_ver: c_long, alpn_cb: AlpnSelectFn) void {
        _ = c.SSL_CTX_ctrl(ctx, c.SSL_CTRL_SET_MIN_PROTO_VERSION, min_ver, null);
        if (min_ver <= 0x0303) {
            _ = c.wolfSSL_CTX_set_cipher_list(ctx, TLS13_AND_TLS12_AEAD_PFS_CIPHERS);
        }
        _ = c.SSL_CTX_ctrl(ctx, c.SSL_CTRL_MODE, c.SSL_MODE_ENABLE_PARTIAL_WRITE | c.SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER, null);
        _ = c.SSL_CTX_set_options(ctx, c.SSL_OP_IGNORE_UNEXPECTED_EOF);
        _ = c.SSL_CTX_ctrl(ctx, c.SSL_CTRL_SET_SESS_CACHE_SIZE, 1024, null);
        c.SSL_CTX_set_alpn_select_cb(ctx, alpn_cb, null);
    }

    var wolfssl_server_init_state = std.atomic.Value(u8).init(0); // 0=uninit, 1=initing, 2=done

    pub fn setupTlsContexts(
        allocator: std.mem.Allocator,
        tls_config: TlsServerConfig,
        alpn_cb: AlpnSelectFn,
    ) !struct { default_ctx: *c.SSL_CTX, default_domains: std.ArrayListUnmanaged([]const u8), sni_entries: std.ArrayListUnmanaged(SniContextEntry) } {
        if (comptime build_options.enable_tls) {
            upstream_tls.ensureWolfsslInit();
        } else if (wolfssl_server_init_state.load(.acquire) != 2) {
            if (wolfssl_server_init_state.cmpxchgStrong(0, 1, .acq_rel, .acquire) == null) {
                _ = c.wolfSSL_Init();
                wolfssl_server_init_state.store(2, .release);
            } else {
                while (wolfssl_server_init_state.load(.acquire) != 2) {
                    std.atomic.spinLoopHint();
                }
            }
        }
        c.ERR_clear_error();
        const meth = c.TLS_server_method() orelse {
            c.ERR_clear_error();
            return error.TlsInitFailed;
        };
        const default_ctx = c.SSL_CTX_new(meth) orelse {
            c.ERR_clear_error();
            return error.TlsInitFailed;
        };
        errdefer c.SSL_CTX_free(default_ctx);

        const min_ver: c_long = if (enable_tls12_feature and tls_config.enable_tls12) 0x0303 else 0x0304;
        configureSslCtx(default_ctx, min_ver, alpn_cb);

        var default_domains: std.ArrayListUnmanaged([]const u8) = .empty;
        errdefer {
            for (default_domains.items) |d| allocator.free(d);
            default_domains.deinit(allocator);
        }

        var sni_entries: std.ArrayListUnmanaged(SniContextEntry) = .empty;
        errdefer {
            for (sni_entries.items) |*e| e.deinit(allocator);
            sni_entries.deinit(allocator);
        }

        var primary_loaded = false;
        if (tls_config.cert_file) |cf| {
            if (tls_config.key_file) |kf| {
                try loadCtxCertAndKey(allocator, default_ctx, cf, kf);
                extractCertDomains(allocator, cf, &default_domains) catch {};
                primary_loaded = true;
            }
        }

        for (tls_config.cert_pairs) |cp| {
            const key_path = cp.key orelse cp.cert;
            if (!primary_loaded) {
                try loadCtxCertAndKey(allocator, default_ctx, cp.cert, key_path);
                extractCertDomains(allocator, cp.cert, &default_domains) catch {};
                primary_loaded = true;
                continue;
            }

            const pair_meth = c.TLS_server_method() orelse {
                c.ERR_clear_error();
                continue;
            };
            const pair_ctx = c.SSL_CTX_new(pair_meth) orelse {
                c.ERR_clear_error();
                continue;
            };
            configureSslCtx(pair_ctx, min_ver, alpn_cb);

            if (loadCtxCertAndKey(allocator, pair_ctx, cp.cert, key_path)) {
                var entry = SniContextEntry{ .ctx = pair_ctx };
                errdefer entry.deinit(allocator);
                extractCertDomains(allocator, cp.cert, &entry.domains) catch {};
                try sni_entries.append(allocator, entry);
            } else |_| {
                c.ERR_clear_error();
                c.SSL_CTX_free(pair_ctx);
            }
        }

        if (!primary_loaded) {
            return error.NoCertificateConfigured;
        }

        return .{ .default_ctx = default_ctx, .default_domains = default_domains, .sni_entries = sni_entries };
    }

    pub fn createListeningSocket(addr: SocketAddr, iface: ?[]const u8, reuse_port: bool) !i32 {
        const is_v6 = (addr.ip == .v6);
        const domain: u32 = if (is_v6) linux.AF.INET6 else linux.AF.INET;
        const sock_type: u32 = linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;

        const fd_raw = linux.socket(domain, sock_type, 0);
        if (linux.errno(fd_raw) != .SUCCESS) return error.SocketCreationFailed;
        const fd: i32 = @intCast(fd_raw);
        errdefer _ = linux.close(fd);

        const io_addr = udp.toIoIpAddress(addr);
        utils.configureListenerSocket(fd, io_addr, iface, false, iface != null) catch {
            if (iface != null) return error.AddressNotAvailable;
        };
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

        const listen_rc = linux.listen(fd, 512);
        if (linux.errno(listen_rc) != .SUCCESS) return error.ListenFailed;

        return fd;
    }

    pub fn sniSelectForServer(comptime ServerType: type, ssl: ?*c.SSL, ad: ?*c_int, arg: ?*anyopaque) c_int {
        if (ssl == null or arg == null) return c.SSL_TLSEXT_ERR_NOACK;
        const server: *ServerType = @ptrCast(@alignCast(arg.?));
        const sni_c = c.SSL_get_servername(ssl.?, c.TLSEXT_NAMETYPE_host_name);

        if (sni_c) |name_ptr| {
            var sni: []const u8 = std.mem.span(name_ptr);
            if (sni.len > 1 and sni[sni.len - 1] == '.') {
                sni = sni[0 .. sni.len - 1];
            }
            for (server.sni_entries.items) |entry| {
                if (entry.matches(sni)) {
                    _ = c.SSL_set_SSL_CTX(ssl.?, entry.ctx);
                    if (enable_tls12_feature and server.tls_config.enable_tls12) {
                        _ = c.wolfSSL_set_cipher_list(ssl.?, TLS13_AND_TLS12_AEAD_PFS_CIPHERS);
                    }
                    return c.SSL_TLSEXT_ERR_OK;
                }
            }
            if (matchesDomainList(server.default_domains.items, sni)) {
                return c.SSL_TLSEXT_ERR_OK;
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
} else struct {};

const setupTlsContexts = if (enable_server_tls) TlsCtxHelpers.setupTlsContexts else struct {};
const createListeningSocket = if (enable_server_tls) TlsCtxHelpers.createListeningSocket else struct {};

// --------------------------------------------------------------------------------
// DoT Server (DNS-over-TLS)
// --------------------------------------------------------------------------------

const DotConn = if (enable_dot_feature) struct {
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
    ssl_write_wants_read: bool = false,
    read_eof: bool = false,
    fatal_ssl_error: bool = false,
    in_epoll: bool = true,
    events: u32 = linux.EPOLL.IN | linux.EPOLL.RDHUP,
    last_activity_ms: i64,
    frame_started_ms: ?i64 = null,
    write_started_ms: ?i64 = null,
    pending_ssl_write_len: usize = 0,

    fn deinit(self: *DotConn, allocator: std.mem.Allocator) void {
        if (!self.fatal_ssl_error and !self.handshaking) {
            _ = c.SSL_shutdown(self.ssl);
            c.ERR_clear_error();
        }
        c.SSL_free(self.ssl);
        _ = linux.close(self.fd);
        allocator.free(self.read_buf);
        self.write_buf.deinit(allocator);
        allocator.destroy(self);
    }
} else struct {};

const DotQueryJob = if (enable_dot_feature) struct {
    server: *DotServer,
    conn_id: u64,
    fd: i32,
    client_addr: SocketAddr,
    query: []u8,
    resp_data: ?[]u8 = null,
} else struct {};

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
    owns_worker_pool: bool = true,
    handler: QueryHandlerFn,
    handler_ctx: *anyopaque,
    idle_timeout_ms: u32,
    max_client_connections: usize = 1024,
    active_connections: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    global_conn_count: ?*std.atomic.Value(usize) = null,
    tls_config: TlsServerConfig,
    default_ctx: *c.SSL_CTX,
    default_domains: std.ArrayListUnmanaged([]const u8) = .empty,
    sni_entries: std.ArrayListUnmanaged(SniContextEntry) = .empty,
    conns: std.AutoHashMapUnmanaged(i32, *DotConn) = .empty,
    next_conn_id: u64 = 1,
    completed_lock: timer.SpinLock = .{},
    completed_jobs: std.ArrayListUnmanaged(*DotQueryJob) = .empty,
    scratch_batch: std.ArrayListUnmanaged(*DotQueryJob) = .empty,
    submitted_jobs: usize = 0,
    pending_worker_jobs: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    next_sweep_ms: ?i64 = null,
    resp_pool_ptr: *udp.RespBufPool,
    owned_resp_pool: udp.RespBufPool = .{},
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
        return initWithPools(allocator, addr, iface, reuse_port, idle_timeout_ms, max_client_connections, tls_config, null, handler, handler_ctx);
    }

    pub fn initWithPools(
        allocator: std.mem.Allocator,
        addr: SocketAddr,
        iface: ?[]const u8,
        reuse_port: bool,
        idle_timeout_ms: u32,
        max_client_connections: usize,
        tls_config: TlsServerConfig,
        shared_pools: ?udp.SharedPools,
        handler: QueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*DotServer {
        const ctx_bundle = try setupTlsContexts(allocator, tls_config, dotAlpnSelectCb);
        const default_ctx = ctx_bundle.default_ctx;
        var default_domains = ctx_bundle.default_domains;
        var sni_entries = ctx_bundle.sni_entries;
        errdefer {
            for (default_domains.items) |d| allocator.free(d);
            default_domains.deinit(allocator);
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

        const owns_worker_pool = (shared_pools == null);
        const worker_pool = if (shared_pools) |sp|
            sp.worker_pool
        else
            try event_loop.TaskWorkerPool.init(allocator, 0);
        errdefer if (owns_worker_pool) worker_pool.deinit();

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
            .owns_worker_pool = owns_worker_pool,
            .handler = handler,
            .handler_ctx = handler_ctx,
            .idle_timeout_ms = if (idle_timeout_ms > 0) idle_timeout_ms else 10000,
            .max_client_connections = if (max_client_connections > 0) max_client_connections else 1024,
            .active_connections = std.atomic.Value(usize).init(0),
            .global_conn_count = if (shared_pools) |sp| sp.global_conn_count else null,
            .tls_config = tls_config,
            .default_ctx = default_ctx,
            .default_domains = default_domains,
            .sni_entries = sni_entries,
            .resp_pool_ptr = undefined,
            .allocator = allocator,
        };
        self.resp_pool_ptr = if (shared_pools) |sp| sp.resp_pool else &self.owned_resp_pool;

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

        if (self.owns_worker_pool) {
            self.worker_pool.deinitWithCleanup(cleanupPendingJob);
            self.owned_resp_pool.deinit(self.allocator);
        } else {
            self.drainSharedWorkerJobs();
        }

        self.completed_lock.lock();
        for (self.completed_jobs.items) |job| {
            self.freeQueryJob(job);
        }
        self.completed_jobs.deinit(self.allocator);
        self.completed_lock.unlock();
        self.scratch_batch.deinit(self.allocator);

        const rem_conns = self.conns.count();
        var it = self.conns.valueIterator();
        while (it.next()) |conn_ptr| {
            conn_ptr.*.deinit(self.allocator);
        }
        self.conns.deinit(self.allocator);
        self.active_connections.store(0, .release);
        if (self.global_conn_count) |gc| {
            if (rem_conns > 0) _ = gc.fetchSub(rem_conns, .release);
        }

        _ = linux.close(self.epoll_fd);
        _ = linux.close(self.fd);
        _ = linux.close(self.stop_fd);
        _ = linux.close(self.notify_fd);

        for (self.default_domains.items) |d| self.allocator.free(d);
        self.default_domains.deinit(self.allocator);
        for (self.sni_entries.items) |*e| e.deinit(self.allocator);
        self.sni_entries.deinit(self.allocator);
        c.SSL_CTX_free(self.default_ctx);
        c.ERR_clear_error();

        if (self.iface) |i| self.allocator.free(i);
        self.allocator.destroy(self);
    }

    fn drainSharedWorkerJobs(self: *DotServer) void {
        var pfd = [1]linux.pollfd{.{ .fd = self.notify_fd, .events = linux.POLL.IN, .revents = 0 }};
        while (self.pending_worker_jobs.load(.acquire) > 0) {
            _ = linux.poll(&pfd, 1, 5);
            if ((pfd[0].revents & linux.POLL.IN) != 0) {
                var drain: u64 = 0;
                if (comptime os_compat.is_linux) {
                    _ = posix.system.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);
                } else {
                    while (true) {
                        const rc = linux.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);
                        const err = linux.errno(rc);
                        if (err == .INTR) continue;
                        if (err == .AGAIN or err != .SUCCESS or rc == 0) break;
                    }
                }
            } else {
                std.Thread.yield() catch {};
            }
        }
    }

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

    fn sniCallback(ssl: ?*c.SSL, ad: ?*c_int, arg: ?*anyopaque) callconv(.c) c_int {
        return TlsCtxHelpers.sniSelectForServer(DotServer, ssl, ad, arg);
    }

    fn closeConn(self: *DotServer, fd: i32) void {
        if (self.conns.fetchRemove(fd)) |kv| {
            if (kv.value.in_epoll) {
                _ = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_DEL, fd, null);
            }
            kv.value.deinit(self.allocator);
            _ = self.active_connections.fetchSub(1, .release);
            if (self.global_conn_count) |gc| {
                _ = gc.fetchSub(1, .release);
            }
        }
    }

    fn updateConnEvents(self: *DotServer, conn: *DotConn, desired: u32) void {
        if (conn.events == desired and conn.in_epoll == (desired != 0)) return;
        if (desired == 0) {
            if (conn.in_epoll) {
                _ = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_DEL, conn.fd, null);
                conn.in_epoll = false;
            }
            conn.events = 0;
            return;
        }
        var ev = linux.epoll_event{ .events = desired, .data = .{ .fd = conn.fd } };
        const op: u32 = if (conn.in_epoll) linux.EPOLL.CTL_MOD else linux.EPOLL.CTL_ADD;
        if (linux.errno(linux.epoll_ctl(self.epoll_fd, op, conn.fd, &ev)) == .SUCCESS) {
            conn.in_epoll = true;
            conn.events = desired;
        }
    }

    fn syncConnEvents(self: *DotServer, conn: *DotConn) void {
        if (conn.handshaking) return;
        const pending_write_bytes = conn.write_buf.items.len - conn.write_off;
        const allow_in = !conn.read_eof and (pending_write_bytes < DOT_WRITE_HIGH_WATER) and !(conn.in_flight and conn.read_len >= conn.read_buf.len);
        const pending_write = pending_write_bytes > 0;
        const need_out = (pending_write and !conn.ssl_write_wants_read) or conn.ssl_read_wants_write;
        var desired: u32 = 0;
        if (allow_in) desired |= linux.EPOLL.IN | linux.EPOLL.RDHUP;
        if (conn.ssl_write_wants_read and pending_write) desired |= linux.EPOLL.IN;
        if (need_out) desired |= linux.EPOLL.OUT;
        self.updateConnEvents(conn, desired);
    }

    fn reactorLoop(self: *DotServer) void {
        var events_buf: [64]linux.epoll_event = undefined;

        while (self.running.load(.acquire)) {
            const ep_timeout: i32 = if (self.conns.count() == 0) -1 else blk: {
                const now = timer.nowMs();
                const next_ms = self.next_sweep_ms orelse (now + @as(i64, @intCast(self.idle_timeout_ms)));
                self.next_sweep_ms = next_ms;
                const rem = next_ms - now;
                if (rem <= 0) break :blk 0;
                break :blk @intCast(@min(rem, @as(i64, std.math.maxInt(i32))));
            };
            const rc = linux.epoll_wait(self.epoll_fd, &events_buf, events_buf.len, ep_timeout);
            const ep_err = linux.errno(rc);
            if (ep_err == .INTR) continue;
            if (ep_err != .SUCCESS) break;

            const count: usize = @intCast(rc);
            var should_accept = false;
            for (events_buf[0..count]) |ev| {
                const ev_fd = ev.data.fd;
                if (ev_fd == self.stop_fd) {
                    return;
                } else if (ev_fd == self.notify_fd) {
                    self.handleCompletedJobs();
                } else if (ev_fd == self.fd) {
                    should_accept = true;
                } else {
                    self.handleConnEvent(ev_fd, ev.events);
                }
            }
            if (should_accept) {
                self.acceptPending();
            }

            if (self.conns.count() == 0) {
                self.next_sweep_ms = null;
            } else {
                const now = timer.nowMs();
                const next_ms = self.next_sweep_ms orelse (now + @as(i64, @intCast(self.idle_timeout_ms)));
                if (now >= next_ms) {
                    self.sweepTimeouts(now);
                }
            }
        }
    }

    fn acceptPending(self: *DotServer) void {
        var accepted: usize = 0;
        while (accepted < ACCEPT_BATCH_LIMIT and self.running.load(.acquire)) : (accepted += 1) {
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
            if (err == .INTR or err == .CONNABORTED or err == .CONNRESET) continue;
            if (comptime @hasField(linux.E, "PROTO")) {
                if (err == .PROTO) continue;
            }
            if (comptime @hasField(linux.E, "MFILE")) {
                if (err == .MFILE) {
                    event_loop.sleepMs(ACCEPT_ERROR_BACKOFF_MS);
                    break;
                }
            }
            if (comptime @hasField(linux.E, "NFILE")) {
                if (err == .NFILE) {
                    event_loop.sleepMs(ACCEPT_ERROR_BACKOFF_MS);
                    break;
                }
            }
            if (err == .NOMEM or err == .NOBUFS) {
                event_loop.sleepMs(ACCEPT_ERROR_BACKOFF_MS);
                break;
            }
            if (err != .SUCCESS) break;
            const client_fd: i32 = @intCast(client_fd_raw);

            if (self.max_client_connections > 0 and self.active_connections.load(.monotonic) >= self.max_client_connections) {
                _ = linux.close(client_fd);
                continue;
            }
            var reserved_global = false;
            if (self.global_conn_count) |gc| {
                const prev = gc.fetchAdd(1, .acq_rel);
                if (self.max_client_connections > 0 and prev >= self.max_client_connections) {
                    _ = gc.fetchSub(1, .release);
                    _ = linux.close(client_fd);
                    continue;
                }
                reserved_global = true;
            }

            const opt_one: c_int = 1;
            _ = posix.setsockopt(client_fd, posix.SOL.SOCKET, posix.SO.KEEPALIVE, std.mem.asBytes(&opt_one)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.KEEPIDLE, std.mem.asBytes(&SERVER_TCP_KEEPALIVE_IDLE_SECS)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.KEEPINTVL, std.mem.asBytes(&SERVER_TCP_KEEPALIVE_INTVL_SECS)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.KEEPCNT, std.mem.asBytes(&SERVER_TCP_KEEPALIVE_CNT)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.NODELAY, std.mem.asBytes(&opt_one)) catch {};

            const ssl = c.SSL_new(self.default_ctx) orelse {
                if (reserved_global) _ = self.global_conn_count.?.fetchSub(1, .release);
                c.ERR_clear_error();
                _ = linux.close(client_fd);
                continue;
            };
            const ssl_fd = os_compat.nativeSocketForSsl(client_fd);
            if (ssl_fd < 0 or c.SSL_set_fd(ssl, ssl_fd) != 1) {
                if (reserved_global) _ = self.global_conn_count.?.fetchSub(1, .release);
                c.ERR_clear_error();
                c.SSL_free(ssl);
                _ = linux.close(client_fd);
                continue;
            }

            const read_buf = self.allocator.alloc(u8, INITIAL_DOT_BUF_SIZE) catch {
                if (reserved_global) _ = self.global_conn_count.?.fetchSub(1, .release);
                c.SSL_free(ssl);
                _ = linux.close(client_fd);
                continue;
            };
            const conn = self.allocator.create(DotConn) catch {
                if (reserved_global) _ = self.global_conn_count.?.fetchSub(1, .release);
                self.allocator.free(read_buf);
                c.SSL_free(ssl);
                _ = linux.close(client_fd);
                continue;
            };
            const conn_id = self.next_conn_id;
            self.next_conn_id +%= 1;
            const now = timer.nowMs();

            conn.* = .{
                .id = conn_id,
                .fd = client_fd,
                .ssl = ssl,
                .client_addr = udp.parseSockAddrStorageLen(&client_sa, sa_len),
                .read_buf = read_buf,
                .last_activity_ms = now,
            };

            self.conns.put(self.allocator, client_fd, conn) catch {
                if (reserved_global) _ = self.global_conn_count.?.fetchSub(1, .release);
                conn.deinit(self.allocator);
                continue;
            };
            var ev = linux.epoll_event{ .events = conn.events, .data = .{ .fd = client_fd } };
            if (linux.errno(linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_ADD, client_fd, &ev)) != .SUCCESS) {
                if (reserved_global) _ = self.global_conn_count.?.fetchSub(1, .release);
                _ = self.conns.remove(client_fd);
                conn.deinit(self.allocator);
                continue;
            }
            _ = self.active_connections.fetchAdd(1, .release);
            if (self.next_sweep_ms == null) {
                self.next_sweep_ms = now + @as(i64, @intCast(self.idle_timeout_ms));
            }

            self.advanceHandshake(conn, now);
        }
    }

    fn advanceHandshake(self: *DotServer, conn: *DotConn, now: i64) void {
        c.ERR_clear_error();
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
            conn.fatal_ssl_error = (ssl_err == c.SSL_ERROR_SSL or ssl_err == c.SSL_ERROR_SYSCALL);
            c.ERR_clear_error();
            self.closeConn(conn.fd);
        }
    }

    fn drainSslAndDispatch(self: *DotServer, conn: *DotConn, now: i64) bool {
        while (true) {
            if (conn.read_len == conn.read_buf.len) {
                if (!conn.in_flight and c.SSL_pending(conn.ssl) > 0 and conn.read_buf.len < 2 + DNS_MAX_PACKET_SIZE) {
                    const next_cap = @min(conn.read_buf.len * 2, 2 + DNS_MAX_PACKET_SIZE);
                    conn.read_buf = self.allocator.realloc(conn.read_buf, next_cap) catch return false;
                } else {
                    break;
                }
            }
            c.ERR_clear_error();
            const n = c.SSL_read(conn.ssl, conn.read_buf[conn.read_len..].ptr, @intCast(conn.read_buf.len - conn.read_len));
            if (n > 0) {
                conn.ssl_read_wants_write = false;
                conn.read_len += @intCast(n);
                conn.last_activity_ms = now;
                if (conn.frame_started_ms == null) conn.frame_started_ms = now;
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
            if (ssl_err == c.SSL_ERROR_ZERO_RETURN or (n == 0 and ssl_err == c.SSL_ERROR_SYSCALL)) {
                conn.read_eof = true;
                break;
            }
            if (ssl_err == c.SSL_ERROR_SSL or ssl_err == c.SSL_ERROR_SYSCALL) {
                conn.fatal_ssl_error = true;
                c.ERR_clear_error();
            }
            return false;
        }

        if (!self.tryDispatchFrame(conn)) return false;
        self.syncConnEvents(conn);
        if (conn.read_eof and !conn.in_flight and conn.write_off >= conn.write_buf.items.len) return false;
        return true;
    }

    fn handleConnEvent(self: *DotServer, fd: i32, events: u32) void {
        const conn = self.conns.get(fd) orelse return;
        const now = timer.nowMs();

        if ((events & linux.EPOLL.ERR) != 0 or ((events & linux.EPOLL.HUP) != 0 and (events & linux.EPOLL.IN) == 0)) {
            if ((events & linux.EPOLL.ERR) != 0) conn.fatal_ssl_error = true;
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

        if (should_read and !conn.read_eof) {
            if (!self.drainSslAndDispatch(conn, now)) {
                self.closeConn(fd);
                return;
            }
        }

        if ((events & linux.EPOLL.OUT) != 0 or (conn.ssl_write_wants_read and (events & linux.EPOLL.IN) != 0)) {
            if (!self.flushConnWrites(conn, now)) {
                self.closeConn(fd);
                return;
            }
            if ((conn.write_buf.items.len - conn.write_off) < DOT_WRITE_HIGH_WATER) {
                if (!self.tryDispatchFrame(conn)) {
                    self.closeConn(fd);
                    return;
                }
                if (!conn.read_eof and (conn.write_buf.items.len - conn.write_off) < DOT_WRITE_HIGH_WATER and c.SSL_pending(conn.ssl) > 0) {
                    if (!self.drainSslAndDispatch(conn, now)) {
                        self.closeConn(fd);
                        return;
                    }
                }
            }
            self.syncConnEvents(conn);
        }

        if ((events & (linux.EPOLL.RDHUP | linux.EPOLL.HUP)) != 0) {
            const pending_write = conn.write_buf.items.len - conn.write_off;
            const read_paused = conn.ssl_read_wants_write or (pending_write >= DOT_WRITE_HIGH_WATER) or (conn.in_flight and conn.read_len >= conn.read_buf.len);
            if (!read_paused and c.SSL_pending(conn.ssl) <= 0) {
                conn.read_eof = true;
                self.syncConnEvents(conn);
            }
        }
        if ((events & linux.EPOLL.ERR) != 0 and !conn.in_flight) {
            conn.fatal_ssl_error = true;
            self.closeConn(fd);
            return;
        }

        if (conn.read_eof and !conn.in_flight and conn.write_off >= conn.write_buf.items.len) {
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
            conn.frame_started_ms = timer.nowMs();
        } else {
            conn.read_len = 0;
            conn.frame_started_ms = null;
            event_loop.shrinkSliceToInitial(self.allocator, &conn.read_buf, INITIAL_DOT_BUF_SIZE);
        }

        conn.in_flight = true;
        _ = self.pending_worker_jobs.fetchAdd(1, .acq_rel);
        self.worker_pool.submit(executeQueryJob, @ptrCast(job)) catch {
            _ = self.pending_worker_jobs.fetchSub(1, .acq_rel);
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
        if (self.running.load(.acquire)) {
            if (self.resp_pool_ptr.acquire(self.allocator, DNS_MAX_PACKET_SIZE)) |resp_buf| {
                defer self.resp_pool_ptr.release(self.allocator, resp_buf);
                if (self.handler(self.handler_ctx, job.query, job.client_addr, false, resp_buf)) |r_len| {
                    if (r_len > 0 and r_len <= DNS_MAX_PACKET_SIZE) {
                        job.resp_data = self.allocator.dupe(u8, resp_buf[0..r_len]) catch null;
                    }
                }
            }
        }

        self.completed_lock.lock();
        self.completed_jobs.appendAssumeCapacity(job);
        self.completed_lock.unlock();

        const one: u64 = 1;
        _ = posix.system.write(self.notify_fd, std.mem.asBytes(&one).ptr, 8);
        _ = self.pending_worker_jobs.fetchSub(1, .acq_rel);
    }

    fn cleanupPendingJob(ctx: *anyopaque) void {
        const job: *DotQueryJob = @ptrCast(@alignCast(ctx));
        job.server.freeQueryJob(job);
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
                conn.write_buf.ensureUnusedCapacity(self.allocator, 2 + resp_slice.len) catch {
                    self.closeConn(conn.fd);
                    return;
                };
                conn.write_buf.appendSliceAssumeCapacity(&prefix);
                conn.write_buf.appendSliceAssumeCapacity(resp_slice);
                if (conn.write_started_ms == null) conn.write_started_ms = now;
                if (!self.flushConnWrites(conn, now)) {
                    self.closeConn(conn.fd);
                    return;
                }
                const pending_write = conn.write_buf.items.len - conn.write_off;
                if (pending_write > MAX_DOT_WRITE_BUF) {
                    self.closeConn(conn.fd);
                    return;
                }
                if (pending_write < DOT_WRITE_HIGH_WATER) {
                    if (!self.tryDispatchFrame(conn)) {
                        self.closeConn(conn.fd);
                        return;
                    }
                    if (!conn.in_flight and !conn.read_eof and c.SSL_pending(conn.ssl) > 0) {
                        if (!self.drainSslAndDispatch(conn, now)) {
                            self.closeConn(conn.fd);
                            return;
                        }
                    }
                }
                if (conn.read_eof and !conn.in_flight and conn.write_off >= conn.write_buf.items.len) {
                    self.closeConn(conn.fd);
                    return;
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
        if (comptime os_compat.is_linux) {
            _ = posix.system.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);
        } else {
            while (true) {
                const rc = linux.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);
                const err = linux.errno(rc);
                if (err == .INTR) continue;
                if (err == .AGAIN or err != .SUCCESS or rc == 0) break;
            }
        }

        if (event_loop.swapCompletedBatch(*DotQueryJob, self.allocator, &self.completed_lock, &self.completed_jobs, &self.submitted_jobs, &self.scratch_batch)) {
            for (self.scratch_batch.items) |job| {
                self.finishCompletedJob(job);
            }
            event_loop.resetAndShrinkList(*DotQueryJob, self.allocator, &self.scratch_batch, event_loop.SCRATCH_BATCH_SHRINK_KEEP);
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
            const wanted = if (conn.pending_ssl_write_len > 0) @min(rem.len, conn.pending_ssl_write_len) else @min(rem.len, 16384);
            const chunk_len: c_int = @intCast(wanted);
            c.ERR_clear_error();
            const n = c.SSL_write(conn.ssl, rem.ptr, chunk_len);
            if (n > 0) {
                conn.pending_ssl_write_len = 0;
                conn.ssl_write_wants_read = false;
                conn.write_off += @intCast(n);
                conn.last_activity_ms = now;
                if (conn.write_started_ms == null) conn.write_started_ms = now;
                continue;
            }
            const ssl_err = c.SSL_get_error(conn.ssl, n);
            if (ssl_err == c.SSL_ERROR_WANT_WRITE) {
                conn.pending_ssl_write_len = @intCast(chunk_len);
                conn.ssl_write_wants_read = false;
                if (conn.write_off >= event_loop.WRITE_BUF_COMPACT_THRESHOLD and conn.write_off * 2 >= conn.write_buf.items.len) {
                    const remaining = conn.write_buf.items.len - conn.write_off;
                    std.mem.copyForwards(u8, conn.write_buf.items[0..remaining], conn.write_buf.items[conn.write_off..]);
                    conn.write_buf.items.len = remaining;
                    conn.write_off = 0;
                }
                self.syncConnEvents(conn);
                return true;
            }
            if (ssl_err == c.SSL_ERROR_WANT_READ) {
                conn.pending_ssl_write_len = @intCast(chunk_len);
                conn.ssl_write_wants_read = true;
                if (conn.write_off >= event_loop.WRITE_BUF_COMPACT_THRESHOLD and conn.write_off * 2 >= conn.write_buf.items.len) {
                    const remaining = conn.write_buf.items.len - conn.write_off;
                    std.mem.copyForwards(u8, conn.write_buf.items[0..remaining], conn.write_buf.items[conn.write_off..]);
                    conn.write_buf.items.len = remaining;
                    conn.write_off = 0;
                }
                self.syncConnEvents(conn);
                return true;
            }
            conn.pending_ssl_write_len = 0;
            if (ssl_err == c.SSL_ERROR_SSL or ssl_err == c.SSL_ERROR_SYSCALL) {
                conn.fatal_ssl_error = true;
                c.ERR_clear_error();
            }
            return false;
        }
        conn.pending_ssl_write_len = 0;
        conn.ssl_write_wants_read = false;
        event_loop.resetAndShrinkList(u8, self.allocator, &conn.write_buf, event_loop.WRITE_BUF_SHRINK_KEEP);
        conn.write_off = 0;
        conn.write_started_ms = null;
        self.syncConnEvents(conn);
        return true;
    }

    fn sweepTimeouts(self: *DotServer, now: i64) void {
        const timeout_i64: i64 = @intCast(self.idle_timeout_ms);
        while (true) {
            var expired: [64]i32 = undefined;
            var count: usize = 0;

            var it = self.conns.valueIterator();
            while (it.next()) |conn_ptr| {
                const conn = conn_ptr.*;
                const handshake_expired = conn.handshaking and (now - conn.last_activity_ms >= timeout_i64);
                const write_expired = if (conn.write_started_ms) |ws| (now - ws >= timeout_i64) else false;
                const frame_expired = if (conn.frame_started_ms) |fs| (!conn.in_flight and conn.read_len > 0 and (now - fs >= timeout_i64)) else false;
                const idle_expired = !conn.handshaking and !conn.in_flight and conn.write_started_ms == null and (now - conn.last_activity_ms >= timeout_i64);
                if (handshake_expired or write_expired or frame_expired or idle_expired) {
                    expired[count] = conn.fd;
                    count += 1;
                    if (count == expired.len) break;
                }
            }
            for (expired[0..count]) |fd| {
                self.closeConn(fd);
            }
            if (count < expired.len) break;
        }

        var earliest: ?i64 = null;
        var it2 = self.conns.valueIterator();
        while (it2.next()) |conn_ptr| {
            const conn = conn_ptr.*;
            if (conn.write_started_ms) |ws| {
                const d = ws + timeout_i64;
                if (earliest == null or d < earliest.?) earliest = d;
            } else if (conn.handshaking) {
                const d = conn.last_activity_ms + timeout_i64;
                if (earliest == null or d < earliest.?) earliest = d;
            } else if (!conn.in_flight) {
                const d_idle = conn.last_activity_ms + timeout_i64;
                if (earliest == null or d_idle < earliest.?) earliest = d_idle;
                if (conn.frame_started_ms) |fs| {
                    const d_frame = fs + timeout_i64;
                    if (earliest == null or d_frame < earliest.?) earliest = d_frame;
                }
            }
        }
        const floor_ms = now + @min(timeout_i64, SWEEP_MIN_INTERVAL_MS);
        self.next_sweep_ms = if (self.conns.count() == 0)
            null
        else
            @max(earliest orelse (now + timeout_i64), floor_ms);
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
    pub fn initWithPools(
        _: std.mem.Allocator,
        _: SocketAddr,
        _: ?[]const u8,
        _: bool,
        _: u32,
        _: usize,
        _: TlsServerConfig,
        _: ?udp.SharedPools,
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

const H2Stream = if (enable_doh_feature) struct {
    stream_id: u32,
    created_ms: i64 = 0,
    send_window: i64 = 65535,
    recv_window_consumed: u32 = 0,
    header_block: std.ArrayListUnmanaged(u8) = .empty,
    body: std.ArrayListUnmanaged(u8) = .empty,
    headers_done: bool = false,
    end_stream: bool = false,
    dispatched: bool = false,
    method: ?[]const u8 = null,
    method_owned: bool = false,
    path: ?[]const u8 = null,
    path_owned: bool = false,
    content_type: ?[]const u8 = null,
    content_type_owned: bool = false,

    fn deinit(self: *H2Stream, allocator: std.mem.Allocator) void {
        self.header_block.deinit(allocator);
        self.body.deinit(allocator);
        if (self.method_owned) {
            if (self.method) |m| allocator.free(m);
        }
        if (self.path_owned) {
            if (self.path) |p| allocator.free(p);
        }
        if (self.content_type_owned) {
            if (self.content_type) |ct| allocator.free(ct);
        }
    }
} else struct {};

const PendingH2Data = if (enable_doh_feature) struct {
    stream_id: u32,
    send_window: i64,
    data: []u8,
    offset: usize = 0,
} else struct {};

const DohProto = enum {
    handshaking,
    http1,
    h2_preface,
    h2_active,
};

const DohConn = if (enable_doh_feature) struct {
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
    ssl_write_wants_read: bool = false,
    read_eof: bool = false,
    close_after_write: bool = false,
    fatal_ssl_error: bool = false,
    in_epoll: bool = true,
    events: u32 = linux.EPOLL.IN | linux.EPOLL.RDHUP,
    last_activity_ms: i64,
    req_started_ms: ?i64 = null,
    write_started_ms: ?i64 = null,
    pending_ssl_write_len: usize = 0,
    h2_pending_since_ms: ?i64 = null,
    h2_streams: std.AutoHashMapUnmanaged(u32, *H2Stream) = .empty,
    h2_in_flight_windows: std.AutoHashMapUnmanaged(u32, i64) = .empty,
    h2_in_flight: usize = 0,
    h2_peer_max_frame: usize = 16384,
    h2_last_stream_id: u32 = 0,
    h2_conn_send_window: i64 = 65535,
    h2_peer_initial_window: i64 = 65535,
    h2_conn_recv_consumed: u32 = 0,
    h2_ctrl_frames: u32 = 0,
    h2_ctrl_window_ms: i64 = 0,
    h2_pending_data: std.ArrayListUnmanaged(PendingH2Data) = .empty,
    h2_pending_data_bytes: usize = 0,
    h2_continuation_stream: u32 = 0,
    h2_continuation_frames: usize = 0,
    h2_continuation_discard: bool = false,
    h2_continuation_discard_bytes: usize = 0,
    h2_continuation_discard_frames: usize = 0,
    h2_continuation_started_ms: i64 = 0,

    fn deinit(self: *DohConn, allocator: std.mem.Allocator) void {
        var it = self.h2_streams.valueIterator();
        while (it.next()) |st| {
            st.*.deinit(allocator);
            allocator.destroy(st.*);
        }
        self.h2_streams.deinit(allocator);
        self.h2_in_flight_windows.deinit(allocator);
        for (self.h2_pending_data.items) |item| {
            allocator.free(item.data);
        }
        self.h2_pending_data.deinit(allocator);
        if (!self.fatal_ssl_error and self.proto != .handshaking) {
            _ = c.SSL_shutdown(self.ssl);
            c.ERR_clear_error();
        }
        c.SSL_free(self.ssl);
        _ = linux.close(self.fd);
        allocator.free(self.http_buf);
        self.write_buf.deinit(allocator);
        allocator.destroy(self);
    }
} else struct {};

const DohQueryJob = if (enable_doh_feature) struct {
    server: *DohServer,
    conn_id: u64,
    fd: i32,
    is_h2: bool,
    stream_id: u32,
    client_addr: SocketAddr,
    query: []u8,
    resp_data: ?[]u8 = null,
} else struct {};

pub const DohServer = if (enable_doh_feature) struct {
    const appendH2Frame = DohCodecs.appendH2Frame;
    const appendH2Dns200HeadersFrame = DohCodecs.appendH2Dns200HeadersFrame;
    const H2_CLIENT_PREFACE = DohCodecs.H2_CLIENT_PREFACE;

    fd: i32,
    stop_fd: i32,
    notify_fd: i32,
    epoll_fd: i32,
    addr: SocketAddr,
    iface: ?[]const u8,
    running: std.atomic.Value(bool),
    accept_thread: ?std.Thread = null,
    worker_pool: *event_loop.TaskWorkerPool,
    owns_worker_pool: bool = true,
    handler: QueryHandlerFn,
    handler_ctx: *anyopaque,
    idle_timeout_ms: u32,
    max_client_connections: usize = 1024,
    active_connections: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    global_conn_count: ?*std.atomic.Value(usize) = null,
    tls_config: TlsServerConfig,
    default_ctx: *c.SSL_CTX,
    default_domains: std.ArrayListUnmanaged([]const u8) = .empty,
    sni_entries: std.ArrayListUnmanaged(SniContextEntry) = .empty,
    conns: std.AutoHashMapUnmanaged(i32, *DohConn) = .empty,
    next_conn_id: u64 = 1,
    completed_lock: timer.SpinLock = .{},
    completed_jobs: std.ArrayListUnmanaged(*DohQueryJob) = .empty,
    scratch_batch: std.ArrayListUnmanaged(*DohQueryJob) = .empty,
    submitted_jobs: usize = 0,
    pending_worker_jobs: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    next_sweep_ms: ?i64 = null,
    resp_pool_ptr: *udp.RespBufPool,
    owned_resp_pool: udp.RespBufPool = .{},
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
        return initWithPools(allocator, addr, iface, reuse_port, idle_timeout_ms, max_client_connections, tls_config, null, handler, handler_ctx);
    }

    pub fn initWithPools(
        allocator: std.mem.Allocator,
        addr: SocketAddr,
        iface: ?[]const u8,
        reuse_port: bool,
        idle_timeout_ms: u32,
        max_client_connections: usize,
        tls_config: TlsServerConfig,
        shared_pools: ?udp.SharedPools,
        handler: QueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*DohServer {
        const ctx_bundle = try setupTlsContexts(allocator, tls_config, dohAlpnSelectCb);
        const default_ctx = ctx_bundle.default_ctx;
        var default_domains = ctx_bundle.default_domains;
        var sni_entries = ctx_bundle.sni_entries;
        errdefer {
            for (default_domains.items) |d| allocator.free(d);
            default_domains.deinit(allocator);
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

        const owns_worker_pool = (shared_pools == null);
        const worker_pool = if (shared_pools) |sp|
            sp.worker_pool
        else
            try event_loop.TaskWorkerPool.init(allocator, 0);
        errdefer if (owns_worker_pool) worker_pool.deinit();

        const self = try allocator.create(DohServer);
        errdefer allocator.destroy(self);
        const iface_copy: ?[]const u8 = if (iface) |i| try allocator.dupe(u8, i) else null;
        errdefer if (iface_copy) |ic| allocator.free(ic);
        const doh_path_copy = try allocator.dupe(u8, tls_config.doh_path);
        errdefer allocator.free(doh_path_copy);
        var cfg_copy = tls_config;
        cfg_copy.doh_path = doh_path_copy;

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
            .owns_worker_pool = owns_worker_pool,
            .handler = handler,
            .handler_ctx = handler_ctx,
            .idle_timeout_ms = if (idle_timeout_ms > 0) idle_timeout_ms else 10000,
            .max_client_connections = if (max_client_connections > 0) max_client_connections else 1024,
            .active_connections = std.atomic.Value(usize).init(0),
            .global_conn_count = if (shared_pools) |sp| sp.global_conn_count else null,
            .tls_config = cfg_copy,
            .default_ctx = default_ctx,
            .default_domains = default_domains,
            .sni_entries = sni_entries,
            .resp_pool_ptr = undefined,
            .allocator = allocator,
        };
        self.resp_pool_ptr = if (shared_pools) |sp| sp.resp_pool else &self.owned_resp_pool;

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

        if (self.owns_worker_pool) {
            self.worker_pool.deinitWithCleanup(cleanupPendingJob);
            self.owned_resp_pool.deinit(self.allocator);
        } else {
            self.drainSharedWorkerJobs();
        }

        self.completed_lock.lock();
        for (self.completed_jobs.items) |job| {
            self.freeQueryJob(job);
        }
        self.completed_jobs.deinit(self.allocator);
        self.completed_lock.unlock();
        self.scratch_batch.deinit(self.allocator);

        const rem_conns = self.conns.count();
        var it = self.conns.valueIterator();
        while (it.next()) |conn_ptr| {
            conn_ptr.*.deinit(self.allocator);
        }
        self.conns.deinit(self.allocator);
        self.active_connections.store(0, .release);
        if (self.global_conn_count) |gc| {
            if (rem_conns > 0) _ = gc.fetchSub(rem_conns, .release);
        }

        _ = linux.close(self.epoll_fd);
        _ = linux.close(self.fd);
        _ = linux.close(self.stop_fd);
        _ = linux.close(self.notify_fd);

        for (self.default_domains.items) |d| self.allocator.free(d);
        self.default_domains.deinit(self.allocator);
        for (self.sni_entries.items) |*e| e.deinit(self.allocator);
        self.sni_entries.deinit(self.allocator);
        c.SSL_CTX_free(self.default_ctx);
        c.ERR_clear_error();

        if (self.iface) |i| self.allocator.free(i);
        self.allocator.free(self.tls_config.doh_path);
        self.allocator.destroy(self);
    }

    fn drainSharedWorkerJobs(self: *DohServer) void {
        var pfd = [1]linux.pollfd{.{ .fd = self.notify_fd, .events = linux.POLL.IN, .revents = 0 }};
        while (self.pending_worker_jobs.load(.acquire) > 0) {
            _ = linux.poll(&pfd, 1, 5);
            if ((pfd[0].revents & linux.POLL.IN) != 0) {
                var drain: u64 = 0;
                if (comptime os_compat.is_linux) {
                    _ = posix.system.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);
                } else {
                    while (true) {
                        const rc = linux.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);
                        const err = linux.errno(rc);
                        if (err == .INTR) continue;
                        if (err == .AGAIN or err != .SUCCESS or rc == 0) break;
                    }
                }
            } else {
                std.Thread.yield() catch {};
            }
        }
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

    fn sniCallbackDoh(ssl: ?*c.SSL, ad: ?*c_int, arg: ?*anyopaque) callconv(.c) c_int {
        return TlsCtxHelpers.sniSelectForServer(DohServer, ssl, ad, arg);
    }

    fn closeConn(self: *DohServer, fd: i32) void {
        if (self.conns.fetchRemove(fd)) |kv| {
            if (kv.value.in_epoll) {
                _ = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_DEL, fd, null);
            }
            kv.value.deinit(self.allocator);
            _ = self.active_connections.fetchSub(1, .release);
            if (self.global_conn_count) |gc| {
                _ = gc.fetchSub(1, .release);
            }
        }
    }

    fn updateConnEvents(self: *DohServer, conn: *DohConn, desired: u32) void {
        if (conn.events == desired and conn.in_epoll == (desired != 0)) return;
        if (desired == 0) {
            if (conn.in_epoll) {
                _ = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_DEL, conn.fd, null);
                conn.in_epoll = false;
            }
            conn.events = 0;
            return;
        }
        var ev = linux.epoll_event{ .events = desired, .data = .{ .fd = conn.fd } };
        const op: u32 = if (conn.in_epoll) linux.EPOLL.CTL_MOD else linux.EPOLL.CTL_ADD;
        if (linux.errno(linux.epoll_ctl(self.epoll_fd, op, conn.fd, &ev)) == .SUCCESS) {
            conn.in_epoll = true;
            conn.events = desired;
        }
    }

    fn syncConnEvents(self: *DohServer, conn: *DohConn) void {
        if (conn.proto == .handshaking) return;
        const pending_write = conn.write_buf.items.len - conn.write_off;
        const pause_http1_reads = (conn.proto == .http1 and conn.close_after_write);
        const allow_in = !conn.read_eof and !pause_http1_reads and (pending_write < DOH_WRITE_HIGH_WATER) and !(conn.in_flight and conn.http_len >= conn.http_buf.len);
        const need_out = (pending_write > 0 and !conn.ssl_write_wants_read) or conn.ssl_read_wants_write;
        var desired: u32 = 0;
        if (allow_in) desired |= linux.EPOLL.IN | linux.EPOLL.RDHUP;
        if (conn.ssl_write_wants_read and pending_write > 0) desired |= linux.EPOLL.IN;
        if (need_out) desired |= linux.EPOLL.OUT;
        self.updateConnEvents(conn, desired);
    }

    fn reactorLoop(self: *DohServer) void {
        var events_buf: [64]linux.epoll_event = undefined;

        while (self.running.load(.acquire)) {
            const ep_timeout: i32 = if (self.conns.count() == 0) -1 else blk: {
                const now = timer.nowMs();
                const next_ms = self.next_sweep_ms orelse (now + @as(i64, @intCast(self.idle_timeout_ms)));
                self.next_sweep_ms = next_ms;
                const rem = next_ms - now;
                if (rem <= 0) break :blk 0;
                break :blk @intCast(@min(rem, @as(i64, std.math.maxInt(i32))));
            };
            const rc = linux.epoll_wait(self.epoll_fd, &events_buf, events_buf.len, ep_timeout);
            const ep_err = linux.errno(rc);
            if (ep_err == .INTR) continue;
            if (ep_err != .SUCCESS) break;

            const count: usize = @intCast(rc);
            var should_accept = false;
            for (events_buf[0..count]) |ev| {
                const ev_fd = ev.data.fd;
                if (ev_fd == self.stop_fd) {
                    return;
                } else if (ev_fd == self.notify_fd) {
                    self.handleCompletedJobs();
                } else if (ev_fd == self.fd) {
                    should_accept = true;
                } else {
                    self.handleConnEvent(ev_fd, ev.events);
                }
            }
            if (should_accept) {
                self.acceptPending();
            }

            if (self.conns.count() == 0) {
                self.next_sweep_ms = null;
            } else {
                const now = timer.nowMs();
                const next_ms = self.next_sweep_ms orelse (now + @as(i64, @intCast(self.idle_timeout_ms)));
                if (now >= next_ms) {
                    self.sweepTimeouts(now);
                }
            }
        }
    }

    fn acceptPending(self: *DohServer) void {
        var accepted: usize = 0;
        while (accepted < ACCEPT_BATCH_LIMIT and self.running.load(.acquire)) : (accepted += 1) {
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
            if (err == .INTR or err == .CONNABORTED or err == .CONNRESET) continue;
            if (comptime @hasField(linux.E, "PROTO")) {
                if (err == .PROTO) continue;
            }
            if (comptime @hasField(linux.E, "MFILE")) {
                if (err == .MFILE) {
                    event_loop.sleepMs(ACCEPT_ERROR_BACKOFF_MS);
                    break;
                }
            }
            if (comptime @hasField(linux.E, "NFILE")) {
                if (err == .NFILE) {
                    event_loop.sleepMs(ACCEPT_ERROR_BACKOFF_MS);
                    break;
                }
            }
            if (err == .NOMEM or err == .NOBUFS) {
                event_loop.sleepMs(ACCEPT_ERROR_BACKOFF_MS);
                break;
            }
            if (err != .SUCCESS) break;
            const client_fd: i32 = @intCast(client_fd_raw);

            if (self.max_client_connections > 0 and self.active_connections.load(.monotonic) >= self.max_client_connections) {
                _ = linux.close(client_fd);
                continue;
            }
            var reserved_global = false;
            if (self.global_conn_count) |gc| {
                const prev = gc.fetchAdd(1, .acq_rel);
                if (self.max_client_connections > 0 and prev >= self.max_client_connections) {
                    _ = gc.fetchSub(1, .release);
                    _ = linux.close(client_fd);
                    continue;
                }
                reserved_global = true;
            }

            const opt_one: c_int = 1;
            _ = posix.setsockopt(client_fd, posix.SOL.SOCKET, posix.SO.KEEPALIVE, std.mem.asBytes(&opt_one)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.KEEPIDLE, std.mem.asBytes(&SERVER_TCP_KEEPALIVE_IDLE_SECS)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.KEEPINTVL, std.mem.asBytes(&SERVER_TCP_KEEPALIVE_INTVL_SECS)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.KEEPCNT, std.mem.asBytes(&SERVER_TCP_KEEPALIVE_CNT)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.NODELAY, std.mem.asBytes(&opt_one)) catch {};

            const ssl = c.SSL_new(self.default_ctx) orelse {
                if (reserved_global) _ = self.global_conn_count.?.fetchSub(1, .release);
                c.ERR_clear_error();
                _ = linux.close(client_fd);
                continue;
            };
            const ssl_fd = os_compat.nativeSocketForSsl(client_fd);
            if (ssl_fd < 0 or c.SSL_set_fd(ssl, ssl_fd) != 1) {
                if (reserved_global) _ = self.global_conn_count.?.fetchSub(1, .release);
                c.ERR_clear_error();
                c.SSL_free(ssl);
                _ = linux.close(client_fd);
                continue;
            }

            const http_buf = self.allocator.alloc(u8, INITIAL_DOH_BUF_SIZE) catch {
                if (reserved_global) _ = self.global_conn_count.?.fetchSub(1, .release);
                c.SSL_free(ssl);
                _ = linux.close(client_fd);
                continue;
            };
            const conn = self.allocator.create(DohConn) catch {
                if (reserved_global) _ = self.global_conn_count.?.fetchSub(1, .release);
                self.allocator.free(http_buf);
                c.SSL_free(ssl);
                _ = linux.close(client_fd);
                continue;
            };
            const conn_id = self.next_conn_id;
            self.next_conn_id +%= 1;
            const now = timer.nowMs();

            conn.* = .{
                .id = conn_id,
                .fd = client_fd,
                .ssl = ssl,
                .client_addr = udp.parseSockAddrStorageLen(&client_sa, sa_len),
                .http_buf = http_buf,
                .last_activity_ms = now,
            };

            self.conns.put(self.allocator, client_fd, conn) catch {
                if (reserved_global) _ = self.global_conn_count.?.fetchSub(1, .release);
                conn.deinit(self.allocator);
                continue;
            };
            var ev = linux.epoll_event{ .events = conn.events, .data = .{ .fd = client_fd } };
            if (linux.errno(linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_ADD, client_fd, &ev)) != .SUCCESS) {
                if (reserved_global) _ = self.global_conn_count.?.fetchSub(1, .release);
                _ = self.conns.remove(client_fd);
                conn.deinit(self.allocator);
                continue;
            }
            _ = self.active_connections.fetchAdd(1, .release);
            if (self.next_sweep_ms == null) {
                self.next_sweep_ms = now + @as(i64, @intCast(self.idle_timeout_ms));
            }

            self.advanceHandshake(conn, now);
        }
    }

    fn advanceHandshake(self: *DohServer, conn: *DohConn, now: i64) void {
        c.ERR_clear_error();
        const rc = c.SSL_accept(conn.ssl);
        if (rc == 1) {
            conn.last_activity_ms = now;
            var alpn_ptr: ?[*]const u8 = null;
            var alpn_len: c_uint = 0;
            c.SSL_get0_alpn_selected(conn.ssl, &alpn_ptr, &alpn_len);
            if (alpn_ptr != null and alpn_len == 2 and std.mem.eql(u8, alpn_ptr.?[0..2], "h2")) {
                conn.proto = .h2_preface;
                // Send server SETTINGS: HEADER_TABLE_SIZE=0, MAX_CONCURRENT_STREAMS=32, INITIAL_WINDOW_SIZE=65535, MAX_FRAME_SIZE=65535
                const settings_payload = [_]u8{
                    0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x03, 0x00, 0x00, 0x00, @intCast(MAX_H2_CONCURRENT_STREAMS),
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
            conn.fatal_ssl_error = (ssl_err == c.SSL_ERROR_SSL or ssl_err == c.SSL_ERROR_SYSCALL);
            c.ERR_clear_error();
            self.closeConn(conn.fd);
        }
    }

    fn drainSslAndProcess(self: *DohServer, conn: *DohConn, now: i64) bool {
        while (true) {
            var made_progress = false;
            while (true) {
                if (conn.http_len == conn.http_buf.len) {
                    if (conn.in_flight or conn.http_buf.len >= DOH_HTTP_BUF_SIZE) break;
                    const next_cap = @min(conn.http_buf.len * 2, DOH_HTTP_BUF_SIZE);
                    conn.http_buf = self.allocator.realloc(conn.http_buf, next_cap) catch return false;
                }
                c.ERR_clear_error();
                const n = c.SSL_read(conn.ssl, conn.http_buf[conn.http_len..].ptr, @intCast(conn.http_buf.len - conn.http_len));
                if (n > 0) {
                    conn.ssl_read_wants_write = false;
                    conn.http_len += @intCast(n);
                    conn.last_activity_ms = now;
                    if (conn.proto == .http1 and conn.req_started_ms == null) conn.req_started_ms = now;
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
                if (ssl_err == c.SSL_ERROR_ZERO_RETURN or (n == 0 and ssl_err == c.SSL_ERROR_SYSCALL)) {
                    conn.read_eof = true;
                    break;
                }
                if (ssl_err == c.SSL_ERROR_SSL or ssl_err == c.SSL_ERROR_SYSCALL) {
                    conn.fatal_ssl_error = true;
                    c.ERR_clear_error();
                }
                return false;
            }

            const len_before = conn.http_len;
            if (!self.processIncomingData(conn, now)) return false;
            if (!conn.in_flight and conn.h2_in_flight == 0 and conn.write_off >= conn.write_buf.items.len and (conn.read_eof or (conn.close_after_write and conn.h2_pending_data.items.len == 0))) return false;
            const consumed = conn.http_len < len_before;

            if (conn.read_eof or (conn.close_after_write and conn.h2_in_flight == 0 and conn.h2_pending_data.items.len == 0)) break;
            if (c.SSL_pending(conn.ssl) <= 0) break;
            if (!made_progress and !consumed) break;
            if (conn.http_len >= DOH_HTTP_BUF_SIZE and !consumed) break;
        }

        self.syncConnEvents(conn);
        if (conn.read_eof and !conn.in_flight and conn.h2_in_flight == 0 and conn.write_off >= conn.write_buf.items.len) return false;
        return true;
    }

    fn handleConnEvent(self: *DohServer, fd: i32, events: u32) void {
        const conn = self.conns.get(fd) orelse return;
        const now = timer.nowMs();

        if ((events & linux.EPOLL.ERR) != 0 or ((events & linux.EPOLL.HUP) != 0 and (events & linux.EPOLL.IN) == 0)) {
            if ((events & linux.EPOLL.ERR) != 0) conn.fatal_ssl_error = true;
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

        if (should_read and !conn.read_eof) {
            if (!self.drainSslAndProcess(conn, now)) {
                self.closeConn(fd);
                return;
            }
        }

        if ((events & linux.EPOLL.OUT) != 0 or (conn.ssl_write_wants_read and (events & linux.EPOLL.IN) != 0)) {
            if (!self.flushConnWrites(conn, now)) {
                self.closeConn(fd);
                return;
            }
            if (!conn.in_flight and conn.h2_in_flight == 0 and conn.write_off >= conn.write_buf.items.len and (conn.read_eof or (conn.close_after_write and conn.h2_pending_data.items.len == 0))) {
                self.closeConn(fd);
                return;
            }
            if ((!conn.close_after_write or (conn.proto == .h2_active and (conn.h2_in_flight > 0 or conn.h2_pending_data.items.len > 0))) and (conn.write_buf.items.len - conn.write_off) < DOH_WRITE_HIGH_WATER) {
                if (!self.processIncomingData(conn, now)) {
                    self.closeConn(fd);
                    return;
                }
                if ((!conn.close_after_write or (conn.proto == .h2_active and (conn.h2_in_flight > 0 or conn.h2_pending_data.items.len > 0))) and !conn.read_eof and (conn.write_buf.items.len - conn.write_off) < DOH_WRITE_HIGH_WATER and c.SSL_pending(conn.ssl) > 0) {
                    if (!self.drainSslAndProcess(conn, now)) {
                        self.closeConn(fd);
                        return;
                    }
                }
            }
            self.syncConnEvents(conn);
        }

        if ((events & (linux.EPOLL.RDHUP | linux.EPOLL.HUP)) != 0) {
            const pending_write = conn.write_buf.items.len - conn.write_off;
            const read_paused = conn.ssl_read_wants_write or (pending_write >= DOH_WRITE_HIGH_WATER) or (conn.in_flight and conn.http_len >= conn.http_buf.len);
            if (!read_paused and c.SSL_pending(conn.ssl) <= 0) {
                conn.read_eof = true;
                self.syncConnEvents(conn);
            }
        }
        if ((events & linux.EPOLL.ERR) != 0 and !conn.in_flight and conn.h2_in_flight == 0) {
            conn.fatal_ssl_error = true;
            self.closeConn(fd);
            return;
        }

        if (!conn.in_flight and conn.h2_in_flight == 0 and conn.write_off >= conn.write_buf.items.len and (conn.read_eof or (conn.close_after_write and conn.h2_pending_data.items.len == 0))) {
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
                error.MethodNotAllowed => 405,
                error.UnsupportedMediaType => 415,
                else => 400,
            };
            const err_body: []const u8 = switch (status_code) {
                404 => "Not Found",
                405 => "Method Not Allowed",
                415 => "Unsupported Media Type",
                else => "Bad Request",
            };
            var err_buf: [512]u8 = undefined;
            const err_resp = formatHttpDohResponse(&err_buf, err_body, status_code) catch return false;
            conn.write_buf.appendSlice(self.allocator, err_resp) catch return false;
            conn.close_after_write = true;
            if (conn.write_started_ms == null) conn.write_started_ms = now;
            if (!self.flushConnWrites(conn, now)) return false;
            if (conn.close_after_write and !conn.in_flight and conn.h2_in_flight == 0 and conn.write_off >= conn.write_buf.items.len) return false;
            return true;
        };

        const res = parse_res orelse {
            // Buffer full without complete request -> 400
            if (conn.http_len >= DOH_HTTP_BUF_SIZE) return false;
            return true;
        };

        if (res.wants_close) {
            conn.close_after_write = true;
        }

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
        _ = self.pending_worker_jobs.fetchAdd(1, .acq_rel);
        self.worker_pool.submit(executeQueryJob, @ptrCast(job)) catch {
            _ = self.pending_worker_jobs.fetchSub(1, .acq_rel);
            self.completed_lock.lock();
            if (self.submitted_jobs > 0) self.submitted_jobs -= 1;
            self.completed_lock.unlock();
            self.allocator.free(job.query);
            self.allocator.destroy(job);
            conn.in_flight = false;
            var err_buf: [512]u8 = undefined;
            const err_resp = formatHttpDohResponse(&err_buf, "Service Unavailable", 503) catch return false;
            conn.write_buf.appendSlice(self.allocator, err_resp) catch return false;
            conn.close_after_write = true;
            if (conn.write_started_ms == null) conn.write_started_ms = now;
            if (!self.flushConnWrites(conn, now)) return false;
            if (conn.close_after_write and !conn.in_flight and conn.h2_in_flight == 0 and conn.write_off >= conn.write_buf.items.len) return false;
            return true;
        };
        return true;
    }

    fn consumeHttpBuf(allocator: std.mem.Allocator, conn: *DohConn, consumed: usize) void {
        if (conn.http_len > consumed) {
            std.mem.copyForwards(u8, conn.http_buf[0 .. conn.http_len - consumed], conn.http_buf[consumed..conn.http_len]);
            conn.http_len -= consumed;
            if (conn.proto == .http1) conn.req_started_ms = timer.nowMs();
        } else {
            conn.http_len = 0;
            conn.req_started_ms = null;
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
            if (f_len > DNS_MAX_PACKET_SIZE) return false;
            if (off + 9 + f_len > conn.http_len) break;

            const f_type = conn.http_buf[off + 3];
            const flags = conn.http_buf[off + 4];
            const stream_id: u32 = ((@as(u32, conn.http_buf[off + 5] & 0x7F)) << 24) |
                (@as(u32, conn.http_buf[off + 6]) << 16) |
                (@as(u32, conn.http_buf[off + 7]) << 8) |
                @as(u32, conn.http_buf[off + 8]);
            const payload = conn.http_buf[off + 9 .. off + 9 + f_len];
            off += 9 + f_len;

            if (conn.h2_continuation_stream != 0) {
                if (f_type != 0x09 or stream_id != conn.h2_continuation_stream) return false;
            } else if (f_type == 0x09) {
                return false;
            }

            switch (f_type) {
                0x04, 0x06, 0x07, 0x03, 0x08, 0x02 => {
                    if (now - conn.h2_ctrl_window_ms >= 1000) {
                        conn.h2_ctrl_window_ms = now;
                        conn.h2_ctrl_frames = 0;
                    }
                    conn.h2_ctrl_frames += 1;
                    if (conn.h2_ctrl_frames > MAX_H2_CTRL_FRAMES_PER_SEC) return false;
                },
                else => {},
            }

            switch (f_type) {
                0x04 => { // SETTINGS
                    if ((flags & 0x01) == 0) {
                        var window_increased = false;
                        var si: usize = 0;
                        while (si + 6 <= payload.len) : (si += 6) {
                            const sid = std.mem.readInt(u16, payload[si..][0..2], .big);
                            const sval = std.mem.readInt(u32, payload[si + 2 ..][0..4], .big);
                            if (sid == 0x04) {
                                if (sval > 0x7FFFFFFF) return false;
                                const new_win: i64 = @intCast(sval);
                                const delta: i64 = new_win - conn.h2_peer_initial_window;
                                conn.h2_peer_initial_window = new_win;
                                var st_it = conn.h2_streams.valueIterator();
                                while (st_it.next()) |st_ptr| {
                                    st_ptr.*.send_window += delta;
                                    if (st_ptr.*.send_window > 0x7FFFFFFF) return false;
                                }
                                var if_it = conn.h2_in_flight_windows.valueIterator();
                                while (if_it.next()) |win_ptr| {
                                    win_ptr.* += delta;
                                    if (win_ptr.* > 0x7FFFFFFF) return false;
                                }
                                for (conn.h2_pending_data.items) |*entry| {
                                    entry.send_window += delta;
                                    if (entry.send_window > 0x7FFFFFFF) return false;
                                }
                                if (delta > 0) window_increased = true;
                            } else if (sid == 0x05 and sval >= 16384) {
                                conn.h2_peer_max_frame = @min(@as(usize, sval), 65535);
                            }
                        }
                        appendH2Frame(self.allocator, &conn.write_buf, 0x04, 0x01, 0, &.{}) catch return false;
                        if (conn.write_started_ms == null) conn.write_started_ms = now;
                        if (window_increased) {
                            if (!self.flushPendingH2Data(conn, now)) return false;
                        }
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
                    _ = conn.h2_in_flight_windows.remove(stream_id);
                    var pi: usize = 0;
                    while (pi < conn.h2_pending_data.items.len) {
                        if (conn.h2_pending_data.items[pi].stream_id == stream_id) {
                            const removed = conn.h2_pending_data.orderedRemove(pi);
                            const rem_bytes = removed.data.len - removed.offset;
                            if (conn.h2_pending_data_bytes >= rem_bytes) {
                                conn.h2_pending_data_bytes -= rem_bytes;
                            } else {
                                conn.h2_pending_data_bytes = 0;
                            }
                            self.allocator.free(removed.data);
                        } else {
                            pi += 1;
                        }
                    }
                    if (conn.h2_pending_data.items.len == 0) conn.h2_pending_since_ms = null;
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

                    if (conn.h2_streams.get(stream_id)) |existing| {
                        // Duplicate HEADERS on an existing stream: only valid as trailers (must have END_STREAM)
                        if (!existing.headers_done or (flags & 0x01) == 0) return false;
                        existing.end_stream = true;
                        if ((flags & 0x04) == 0) {
                            conn.h2_continuation_stream = stream_id;
                            conn.h2_continuation_discard = true;
                            conn.h2_continuation_discard_bytes = payload.len;
                            conn.h2_continuation_discard_frames = 1;
                            conn.h2_continuation_started_ms = now;
                        } else if (!existing.dispatched) {
                            if (!self.dispatchH2Stream(conn, existing, now)) return false;
                        }
                        continue;
                    }
                    if ((stream_id & 1) == 0 or stream_id <= conn.h2_last_stream_id) return false;
                    conn.h2_last_stream_id = stream_id;
                    if (conn.h2_streams.count() + conn.h2_in_flight + conn.h2_pending_data.items.len >= MAX_H2_CONCURRENT_STREAMS) {
                        const refused = [4]u8{ 0, 0, 0, 0x07 }; // REFUSED_STREAM
                        appendH2Frame(self.allocator, &conn.write_buf, 0x03, 0, stream_id, &refused) catch return false;
                        if (conn.write_started_ms == null) conn.write_started_ms = now;
                        if (conn.write_buf.items.len - conn.write_off > MAX_DOH_WRITE_BUF) return false;
                        if ((flags & 0x04) == 0) {
                            conn.h2_continuation_stream = stream_id;
                            conn.h2_continuation_discard = true;
                            conn.h2_continuation_discard_bytes = payload.len;
                            conn.h2_continuation_discard_frames = 1;
                            conn.h2_continuation_started_ms = now;
                        }
                        continue;
                    }
                    // Single-frame H2 GET fast path (END_STREAM | END_HEADERS): decode inline without heap H2Stream
                    if ((flags & 0x05) == 0x05) {
                        if (frag.len > MAX_H2_HEADER_BLOCK_BYTES) return false;
                        var hdrs = decodeHpackHeaders(self.allocator, frag) catch {
                            appendH2DnsResponseFrames(self.allocator, &conn.write_buf, stream_id, 400, &.{}, conn.h2_peer_max_frame) catch return false;
                            if (conn.write_started_ms == null) conn.write_started_ms = now;
                            continue;
                        };
                        defer hdrs.deinit(self.allocator);
                        if (!self.dispatchH2Decoded(conn, stream_id, hdrs.path, hdrs.method, conn.h2_peer_initial_window, null, now)) {
                            return false;
                        }
                        continue;
                    }
                    const st = self.allocator.create(H2Stream) catch return false;
                    st.* = .{ .stream_id = stream_id, .created_ms = now, .send_window = conn.h2_peer_initial_window };
                    conn.h2_streams.put(self.allocator, stream_id, st) catch {
                        self.allocator.destroy(st);
                        return false;
                    };
                    if (st.header_block.items.len + frag.len > MAX_H2_HEADER_BLOCK_BYTES) return false;
                    st.header_block.appendSlice(self.allocator, frag) catch return false;
                    if ((flags & 0x01) != 0) st.end_stream = true;
                    if ((flags & 0x04) != 0) {
                        if (!self.finalizeH2Headers(conn, st, now)) return false;
                    } else {
                        conn.h2_continuation_stream = stream_id;
                        conn.h2_continuation_frames = 1;
                        conn.h2_continuation_started_ms = now;
                    }
                },
                0x09 => { // CONTINUATION
                    if (conn.h2_continuation_discard) {
                        conn.h2_continuation_discard_bytes += payload.len;
                        conn.h2_continuation_discard_frames += 1;
                        if (conn.h2_continuation_discard_bytes > MAX_H2_HEADER_BLOCK_BYTES or conn.h2_continuation_discard_frames > MAX_H2_CONTINUATION_DISCARD_FRAMES) return false;
                        if ((flags & 0x04) != 0) {
                            conn.h2_continuation_stream = 0;
                            conn.h2_continuation_discard = false;
                            conn.h2_continuation_discard_bytes = 0;
                            conn.h2_continuation_discard_frames = 0;
                            conn.h2_continuation_started_ms = 0;
                            if (conn.h2_streams.get(stream_id)) |st| {
                                if (st.end_stream and !st.dispatched) {
                                    if (!self.dispatchH2Stream(conn, st, now)) return false;
                                }
                            }
                        }
                    } else if (conn.h2_streams.get(stream_id)) |st| {
                        if (st.headers_done) return false;
                        conn.h2_continuation_frames += 1;
                        if (conn.h2_continuation_frames > 64) return false;
                        if (st.header_block.items.len + payload.len > MAX_H2_HEADER_BLOCK_BYTES) return false;
                        st.header_block.appendSlice(self.allocator, payload) catch return false;
                        if ((flags & 0x04) != 0) {
                            conn.h2_continuation_stream = 0;
                            conn.h2_continuation_frames = 0;
                            conn.h2_continuation_started_ms = 0;
                            if (!self.finalizeH2Headers(conn, st, now)) return false;
                        }
                    } else {
                        return false;
                    }
                },
                0x00 => { // DATA
                    if (stream_id == 0) return false;
                    if (payload.len > 0) {
                        conn.h2_conn_recv_consumed +|= @intCast(payload.len);
                        if (conn.h2_conn_recv_consumed >= 32768) {
                            var wu: [4]u8 = undefined;
                            std.mem.writeInt(u32, &wu, conn.h2_conn_recv_consumed, .big);
                            appendH2Frame(self.allocator, &conn.write_buf, 0x08, 0, 0, &wu) catch return false;
                            conn.h2_conn_recv_consumed = 0;
                            if (conn.write_started_ms == null) conn.write_started_ms = now;
                        }
                    }
                    if (conn.h2_streams.get(stream_id)) |st| {
                        if (st.headers_done) {
                            if (st.method) |m| {
                                if (std.mem.eql(u8, m, "GET")) {
                                    appendH2DnsResponseFrames(self.allocator, &conn.write_buf, stream_id, 400, &.{}, conn.h2_peer_max_frame) catch return false;
                                    if (conn.write_started_ms == null) conn.write_started_ms = now;
                                    if (conn.h2_streams.fetchRemove(stream_id)) |kv| {
                                        kv.value.deinit(self.allocator);
                                        self.allocator.destroy(kv.value);
                                    }
                                    continue;
                                }
                            }
                        }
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
                        if (payload.len > 0 and (flags & 0x01) == 0) {
                            st.recv_window_consumed +|= @intCast(payload.len);
                            if (st.recv_window_consumed >= 32768) {
                                var wu: [4]u8 = undefined;
                                std.mem.writeInt(u32, &wu, st.recv_window_consumed, .big);
                                appendH2Frame(self.allocator, &conn.write_buf, 0x08, 0, stream_id, &wu) catch return false;
                                st.recv_window_consumed = 0;
                                if (conn.write_started_ms == null) conn.write_started_ms = now;
                            }
                        }
                        if ((flags & 0x01) != 0) {
                            st.end_stream = true;
                            if (st.headers_done and !st.dispatched) {
                                if (!self.dispatchH2Stream(conn, st, now)) return false;
                            }
                        }
                    }
                },
                0x08 => { // WINDOW_UPDATE
                    if (payload.len != 4) return false;
                    const inc = std.mem.readInt(u32, payload[0..4], .big) & 0x7FFFFFFF;
                    if (inc == 0) return false;
                    if (stream_id == 0) {
                        conn.h2_conn_send_window += @as(i64, inc);
                        if (conn.h2_conn_send_window > 0x7FFFFFFF) return false;
                        if (!self.flushPendingH2Data(conn, now)) return false;
                    } else {
                        var stream_overflow = false;
                        if (conn.h2_streams.get(stream_id)) |st| {
                            st.send_window += @as(i64, inc);
                            if (st.send_window > 0x7FFFFFFF) {
                                if (conn.h2_streams.fetchRemove(stream_id)) |kv| {
                                    kv.value.deinit(self.allocator);
                                    self.allocator.destroy(kv.value);
                                }
                                stream_overflow = true;
                            }
                        } else if (conn.h2_in_flight_windows.getPtr(stream_id)) |win_ptr| {
                            win_ptr.* += @as(i64, inc);
                            if (win_ptr.* > 0x7FFFFFFF) {
                                _ = conn.h2_in_flight_windows.remove(stream_id);
                                stream_overflow = true;
                            }
                        } else {
                            var overflow_idx: ?usize = null;
                            for (conn.h2_pending_data.items, 0..) |*entry, idx| {
                                if (entry.stream_id == stream_id) {
                                    entry.send_window += @as(i64, inc);
                                    if (entry.send_window > 0x7FFFFFFF) {
                                        overflow_idx = idx;
                                        break;
                                    }
                                    if (!self.flushPendingH2Data(conn, now)) return false;
                                    break;
                                }
                            }
                            if (overflow_idx) |idx| {
                                const removed = conn.h2_pending_data.orderedRemove(idx);
                                const rem_bytes = removed.data.len - removed.offset;
                                if (conn.h2_pending_data_bytes >= rem_bytes) {
                                    conn.h2_pending_data_bytes -= rem_bytes;
                                } else {
                                    conn.h2_pending_data_bytes = 0;
                                }
                                self.allocator.free(removed.data);
                                stream_overflow = true;
                            }
                        }
                        if (stream_overflow) {
                            const fc_err = [4]u8{ 0, 0, 0, 0x03 }; // FLOW_CONTROL_ERROR
                            appendH2Frame(self.allocator, &conn.write_buf, 0x03, 0, stream_id, &fc_err) catch return false;
                            if (conn.write_started_ms == null) conn.write_started_ms = now;
                        }
                    }
                },
                else => {}, // PRIORITY, etc.
            }
            if (conn.write_buf.items.len - conn.write_off > MAX_DOH_WRITE_BUF) {
                return false;
            }
        }

        if (off > 0) {
            consumeHttpBuf(self.allocator, conn, off);
        }

        if (conn.write_buf.items.len - conn.write_off > MAX_DOH_WRITE_BUF) {
            return false;
        }
        if (conn.write_off < conn.write_buf.items.len) {
            if (!self.flushConnWrites(conn, now)) return false;
        }
        return true;
    }

    fn flushPendingH2Data(self: *DohServer, conn: *DohConn, now: i64) bool {
        if (conn.h2_pending_data.items.len == 0) return true;
        const chunk_max = @max(@min(conn.h2_peer_max_frame, 65535), 16384);
        var i: usize = 0;
        while (i < conn.h2_pending_data.items.len) {
            if (conn.h2_conn_send_window <= 0) break;
            const entry = &conn.h2_pending_data.items[i];
            const avail_i64: i64 = @min(conn.h2_conn_send_window, entry.send_window);
            if (avail_i64 <= 0) {
                i += 1;
                continue;
            }
            const rem_len = entry.data.len - entry.offset;
            const to_send: usize = @min(rem_len, @as(usize, @intCast(avail_i64)));
            var sent: usize = 0;
            while (sent < to_send) {
                const chunk_len = @min(chunk_max, to_send - sent);
                const start = entry.offset + sent;
                const end = start + chunk_len;
                const is_final = (end == entry.data.len);
                const d_flags: u8 = if (is_final) 0x01 else 0x00;
                appendH2Frame(self.allocator, &conn.write_buf, 0x00, d_flags, entry.stream_id, entry.data[start..end]) catch return false;
                sent += chunk_len;
            }
            if (sent > 0) {
                const sent_i64: i64 = @intCast(sent);
                conn.h2_conn_send_window -= sent_i64;
                entry.send_window -= sent_i64;
                entry.offset += sent;
                if (conn.h2_pending_data_bytes >= sent) {
                    conn.h2_pending_data_bytes -= sent;
                } else {
                    conn.h2_pending_data_bytes = 0;
                }
                if (conn.write_started_ms == null) conn.write_started_ms = now;
                if (conn.write_buf.items.len - conn.write_off > MAX_DOH_WRITE_BUF) return false;
            }
            if (entry.offset >= entry.data.len) {
                const removed = conn.h2_pending_data.orderedRemove(i);
                self.allocator.free(removed.data);
            } else {
                i += 1;
            }
        }
        if (conn.h2_pending_data.items.len == 0) {
            conn.h2_pending_since_ms = null;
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
        if (st.method_owned) {
            if (st.method) |m| self.allocator.free(m);
        }
        if (st.path_owned) {
            if (st.path) |p| self.allocator.free(p);
        }
        if (st.content_type_owned) {
            if (st.content_type) |ct| self.allocator.free(ct);
        }
        st.method = hdrs.method;
        st.method_owned = hdrs.method_owned;
        st.path = hdrs.path;
        st.path_owned = hdrs.path_owned;
        st.content_type = hdrs.content_type;
        st.content_type_owned = hdrs.content_type_owned;
        hdrs.method = null;
        hdrs.method_owned = false;
        hdrs.path = null;
        hdrs.path_owned = false;
        hdrs.content_type = null;
        hdrs.content_type_owned = false;
        st.header_block.clearAndFree(self.allocator);
        st.headers_done = true;

        if (st.end_stream and !st.dispatched) {
            return self.dispatchH2Stream(conn, st, now);
        }
        return true;
    }

    fn dispatchH2Decoded(
        self: *DohServer,
        conn: *DohConn,
        sid: u32,
        path_opt: ?[]const u8,
        method_opt: ?[]const u8,
        stream_send_window: i64,
        st_opt: ?*H2Stream,
        now: i64,
    ) bool {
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

        const full_path = path_opt orelse return finishBad(self, conn, sid, 400, now);
        const q_pos = std.mem.indexOfScalar(u8, full_path, '?');
        const path_only = if (q_pos) |qp| full_path[0..qp] else full_path;
        const query_str = if (q_pos) |qp| full_path[qp + 1 ..] else "";
        if (!std.mem.eql(u8, path_only, self.tls_config.doh_path)) {
            return finishBad(self, conn, sid, 404, now);
        }

        const method = method_opt orelse return finishBad(self, conn, sid, 400, now);
        var query_alloc: []u8 = undefined;
        if (std.mem.eql(u8, method, "GET")) {
            query_alloc = decodeDnsQueryParam(self.allocator, query_str) catch {
                return finishBad(self, conn, sid, 400, now);
            };
        } else if (std.mem.eql(u8, method, "POST")) {
            const st = st_opt orelse return finishBad(self, conn, sid, 400, now);
            const ct = st.content_type orelse return finishBad(self, conn, sid, 415, now);
            if (!isDnsMessageContentType(ct)) return finishBad(self, conn, sid, 415, now);
            if (st.body.items.len < 12 or st.body.items.len > DNS_MAX_PACKET_SIZE) {
                return finishBad(self, conn, sid, 400, now);
            }
            query_alloc = st.body.toOwnedSlice(self.allocator) catch return false;
        } else {
            return finishBad(self, conn, sid, 405, now);
        }

        if (st_opt != null) {
            if (conn.h2_streams.fetchRemove(sid)) |kv| {
                kv.value.deinit(self.allocator);
                self.allocator.destroy(kv.value);
            }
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

        conn.h2_in_flight_windows.put(self.allocator, sid, stream_send_window) catch {
            self.completed_lock.lock();
            if (self.submitted_jobs > 0) self.submitted_jobs -= 1;
            self.completed_lock.unlock();
            self.allocator.free(job.query);
            self.allocator.destroy(job);
            return false;
        };

        conn.h2_in_flight += 1;
        _ = self.pending_worker_jobs.fetchAdd(1, .acq_rel);
        self.worker_pool.submit(executeQueryJob, @ptrCast(job)) catch {
            _ = self.pending_worker_jobs.fetchSub(1, .acq_rel);
            _ = conn.h2_in_flight_windows.remove(sid);
            if (conn.h2_in_flight > 0) conn.h2_in_flight -= 1;
            self.completed_lock.lock();
            if (self.submitted_jobs > 0) self.submitted_jobs -= 1;
            self.completed_lock.unlock();
            self.allocator.free(job.query);
            self.allocator.destroy(job);
            appendH2DnsResponseFrames(self.allocator, &conn.write_buf, sid, 503, &.{}, conn.h2_peer_max_frame) catch return false;
            if (conn.write_started_ms == null) conn.write_started_ms = now;
            return true;
        };
        return true;
    }

    fn dispatchH2Stream(self: *DohServer, conn: *DohConn, st: *H2Stream, now: i64) bool {
        st.dispatched = true;
        return self.dispatchH2Decoded(conn, st.stream_id, st.path, st.method, st.send_window, st, now);
    }

    fn executeQueryJob(ctx: *anyopaque) void {
        const job: *DohQueryJob = @ptrCast(@alignCast(ctx));
        const self = job.server;
        if (self.running.load(.acquire)) {
            if (self.resp_pool_ptr.acquire(self.allocator, DNS_MAX_PACKET_SIZE)) |resp_buf| {
                defer self.resp_pool_ptr.release(self.allocator, resp_buf);
                if (self.handler(self.handler_ctx, job.query, job.client_addr, false, resp_buf)) |r_len| {
                    if (r_len > 0 and r_len <= DNS_MAX_PACKET_SIZE) {
                        job.resp_data = self.allocator.dupe(u8, resp_buf[0..r_len]) catch null;
                    }
                }
            }
        }

        self.completed_lock.lock();
        self.completed_jobs.appendAssumeCapacity(job);
        self.completed_lock.unlock();

        const one: u64 = 1;
        _ = posix.system.write(self.notify_fd, std.mem.asBytes(&one).ptr, 8);
        _ = self.pending_worker_jobs.fetchSub(1, .acq_rel);
    }

    fn cleanupPendingJob(ctx: *anyopaque) void {
        const job: *DohQueryJob = @ptrCast(@alignCast(ctx));
        job.server.freeQueryJob(job);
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
            if (conn.h2_in_flight_windows.fetchRemove(job.stream_id)) |kv| {
                if (job.resp_data) |resp_slice| {
                    if (resp_slice.len > 0 and resp_slice.len <= DNS_MAX_PACKET_SIZE) {
                        appendH2Dns200HeadersFrame(self.allocator, &conn.write_buf, job.stream_id, resp_slice.len, false) catch {
                            self.closeConn(conn.fd);
                            return;
                        };
                        var stream_win: i64 = kv.value;
                        const avail_i64: i64 = @min(conn.h2_conn_send_window, stream_win);
                        const to_send: usize = if (avail_i64 > 0) @min(resp_slice.len, @as(usize, @intCast(avail_i64))) else 0;
                        const chunk_max = @max(@min(conn.h2_peer_max_frame, 65535), 16384);
                        var sent: usize = 0;
                        while (sent < to_send) {
                            const end = @min(sent + chunk_max, to_send);
                            const d_flags: u8 = if (end == resp_slice.len) 0x01 else 0x00;
                            appendH2Frame(self.allocator, &conn.write_buf, 0x00, d_flags, job.stream_id, resp_slice[sent..end]) catch {
                                self.closeConn(conn.fd);
                                return;
                            };
                            sent = end;
                        }
                        if (sent > 0) {
                            const sent_i64: i64 = @intCast(sent);
                            conn.h2_conn_send_window -= sent_i64;
                            stream_win -= sent_i64;
                        }
                        if (sent < resp_slice.len) {
                            const rem_slice = resp_slice[sent..];
                            if (conn.h2_pending_data_bytes + rem_slice.len > MAX_DOH_WRITE_BUF) {
                                self.closeConn(conn.fd);
                                return;
                            }
                            const rem_copy = self.allocator.dupe(u8, rem_slice) catch {
                                self.closeConn(conn.fd);
                                return;
                            };
                            conn.h2_pending_data.append(self.allocator, .{
                                .stream_id = job.stream_id,
                                .send_window = stream_win,
                                .data = rem_copy,
                                .offset = 0,
                            }) catch {
                                self.allocator.free(rem_copy);
                                self.closeConn(conn.fd);
                                return;
                            };
                            conn.h2_pending_data_bytes += rem_copy.len;
                            if (conn.h2_pending_since_ms == null) conn.h2_pending_since_ms = now;
                        }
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
            }
            const pending_write = conn.write_buf.items.len - conn.write_off;
            if (pending_write > MAX_DOH_WRITE_BUF) {
                self.closeConn(conn.fd);
                return;
            }
            if (pending_write < DOH_WRITE_HIGH_WATER and !conn.read_eof and c.SSL_pending(conn.ssl) > 0) {
                if (!self.drainSslAndProcess(conn, now)) {
                    self.closeConn(conn.fd);
                    return;
                }
            }
            if (!conn.in_flight and conn.h2_in_flight == 0 and conn.write_off >= conn.write_buf.items.len and (conn.read_eof or (conn.close_after_write and conn.h2_pending_data.items.len == 0))) {
                self.closeConn(conn.fd);
                return;
            }
            self.syncConnEvents(conn);
        } else {
            conn.in_flight = false;
            var hdr_buf: [256]u8 = undefined;
            if (job.resp_data) |resp_slice| {
                if (resp_slice.len > 0 and resp_slice.len <= DNS_MAX_PACKET_SIZE) {
                    const hdr = std.fmt.bufPrint(
                        &hdr_buf,
                        "HTTP/1.1 200 OK\r\n" ++
                            "Content-Type: application/dns-message\r\n" ++
                            "Content-Length: {d}\r\n" ++
                            "Cache-Control: max-age=0\r\n" ++
                            "Access-Control-Allow-Origin: *\r\n" ++
                            "\r\n",
                        .{resp_slice.len},
                    ) catch {
                        self.closeConn(conn.fd);
                        return;
                    };
                    conn.write_buf.ensureUnusedCapacity(self.allocator, hdr.len + resp_slice.len) catch {
                        self.closeConn(conn.fd);
                        return;
                    };
                    conn.write_buf.appendSliceAssumeCapacity(hdr);
                    conn.write_buf.appendSliceAssumeCapacity(resp_slice);
                } else {
                    const err_out = formatHttpDohResponse(&hdr_buf, "Service Unavailable", 503) catch {
                        self.closeConn(conn.fd);
                        return;
                    };
                    conn.write_buf.appendSlice(self.allocator, err_out) catch {
                        self.closeConn(conn.fd);
                        return;
                    };
                }
            } else {
                const err_out = formatHttpDohResponse(&hdr_buf, "Service Unavailable", 503) catch {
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
            const pending_write = conn.write_buf.items.len - conn.write_off;
            if (pending_write > MAX_DOH_WRITE_BUF) {
                self.closeConn(conn.fd);
                return;
            }
            if (pending_write < DOH_WRITE_HIGH_WATER) {
                if (!self.processHttp1Buffer(conn, now)) {
                    self.closeConn(conn.fd);
                    return;
                }
                if (!conn.in_flight and !conn.read_eof and (c.SSL_pending(conn.ssl) > 0 or (conn.http_len >= conn.http_buf.len and conn.http_buf.len < DOH_HTTP_BUF_SIZE))) {
                    if (!self.drainSslAndProcess(conn, now)) {
                        self.closeConn(conn.fd);
                        return;
                    }
                }
            }
            if ((conn.read_eof or conn.close_after_write) and !conn.in_flight and conn.h2_in_flight == 0 and conn.write_off >= conn.write_buf.items.len) {
                self.closeConn(conn.fd);
                return;
            }
            self.syncConnEvents(conn);
        }
    }

    fn handleCompletedJobs(self: *DohServer) void {
        var drain: u64 = 0;
        if (comptime os_compat.is_linux) {
            _ = posix.system.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);
        } else {
            while (true) {
                const rc = linux.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);
                const err = linux.errno(rc);
                if (err == .INTR) continue;
                if (err == .AGAIN or err != .SUCCESS or rc == 0) break;
            }
        }

        if (event_loop.swapCompletedBatch(*DohQueryJob, self.allocator, &self.completed_lock, &self.completed_jobs, &self.submitted_jobs, &self.scratch_batch)) {
            for (self.scratch_batch.items) |job| {
                self.finishCompletedJob(job);
            }
            event_loop.resetAndShrinkList(*DohQueryJob, self.allocator, &self.scratch_batch, event_loop.SCRATCH_BATCH_SHRINK_KEEP);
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
            const wanted = if (conn.pending_ssl_write_len > 0) @min(rem.len, conn.pending_ssl_write_len) else @min(rem.len, 16384);
            const chunk_len: c_int = @intCast(wanted);
            c.ERR_clear_error();
            const n = c.SSL_write(conn.ssl, rem.ptr, chunk_len);
            if (n > 0) {
                conn.pending_ssl_write_len = 0;
                conn.ssl_write_wants_read = false;
                conn.write_off += @intCast(n);
                conn.last_activity_ms = now;
                if (conn.write_started_ms == null) conn.write_started_ms = now;
                continue;
            }
            const ssl_err = c.SSL_get_error(conn.ssl, n);
            if (ssl_err == c.SSL_ERROR_WANT_WRITE) {
                conn.pending_ssl_write_len = @intCast(chunk_len);
                conn.ssl_write_wants_read = false;
                if (conn.write_off >= event_loop.WRITE_BUF_COMPACT_THRESHOLD and conn.write_off * 2 >= conn.write_buf.items.len) {
                    const remaining = conn.write_buf.items.len - conn.write_off;
                    std.mem.copyForwards(u8, conn.write_buf.items[0..remaining], conn.write_buf.items[conn.write_off..]);
                    conn.write_buf.items.len = remaining;
                    conn.write_off = 0;
                }
                self.syncConnEvents(conn);
                return true;
            }
            if (ssl_err == c.SSL_ERROR_WANT_READ) {
                conn.pending_ssl_write_len = @intCast(chunk_len);
                conn.ssl_write_wants_read = true;
                if (conn.write_off >= event_loop.WRITE_BUF_COMPACT_THRESHOLD and conn.write_off * 2 >= conn.write_buf.items.len) {
                    const remaining = conn.write_buf.items.len - conn.write_off;
                    std.mem.copyForwards(u8, conn.write_buf.items[0..remaining], conn.write_buf.items[conn.write_off..]);
                    conn.write_buf.items.len = remaining;
                    conn.write_off = 0;
                }
                self.syncConnEvents(conn);
                return true;
            }
            conn.pending_ssl_write_len = 0;
            if (ssl_err == c.SSL_ERROR_SSL or ssl_err == c.SSL_ERROR_SYSCALL) {
                conn.fatal_ssl_error = true;
                c.ERR_clear_error();
            }
            return false;
        }
        conn.pending_ssl_write_len = 0;
        conn.ssl_write_wants_read = false;
        event_loop.resetAndShrinkList(u8, self.allocator, &conn.write_buf, event_loop.WRITE_BUF_SHRINK_KEEP);
        conn.write_off = 0;
        conn.write_started_ms = null;
        self.syncConnEvents(conn);
        return true;
    }

    fn sweepTimeouts(self: *DohServer, now: i64) void {
        const timeout_i64: i64 = @intCast(self.idle_timeout_ms);
        while (true) {
            var expired: [64]i32 = undefined;
            var count: usize = 0;

            var it = self.conns.valueIterator();
            while (it.next()) |conn_ptr| {
                const conn = conn_ptr.*;
                const handshake_expired = (conn.proto == .handshaking) and (now - conn.last_activity_ms >= timeout_i64);
                const write_expired = if (conn.write_started_ms) |ws| (now - ws >= timeout_i64) else false;
                const h2_pending_expired = if (conn.h2_pending_since_ms) |ps| (now - ps >= timeout_i64) else false;
                const req_expired = if (conn.req_started_ms) |rs| (conn.proto == .http1 and !conn.in_flight and conn.http_len > 0 and (now - rs >= timeout_i64)) else false;
                const body_or_idle_expired = (conn.proto != .handshaking) and !conn.in_flight and conn.h2_in_flight == 0 and conn.write_started_ms == null and conn.h2_pending_since_ms == null and (now - conn.last_activity_ms >= timeout_i64);
                const continuation_expired = (conn.h2_continuation_stream != 0) and (now - conn.h2_continuation_started_ms >= timeout_i64);
                if (handshake_expired or write_expired or h2_pending_expired or req_expired or body_or_idle_expired or continuation_expired) {
                    expired[count] = conn.fd;
                    count += 1;
                    if (count == expired.len) break;
                    continue;
                }
                if (conn.proto == .h2_active and conn.h2_streams.count() > 0) {
                    var close_conn = false;
                    while (true) {
                        var exp_sids: [32]u32 = undefined;
                        var exp_count: usize = 0;
                        var st_it = conn.h2_streams.valueIterator();
                        while (st_it.next()) |st_ptr| {
                            const st = st_ptr.*;
                            if (!st.dispatched and (now - st.created_ms >= timeout_i64)) {
                                exp_sids[exp_count] = st.stream_id;
                                exp_count += 1;
                                if (exp_count == exp_sids.len) break;
                            }
                        }
                        if (exp_count == 0) break;
                        const cancel_payload = [4]u8{ 0, 0, 0, 0x08 }; // CANCEL
                        for (exp_sids[0..exp_count]) |sid| {
                            if (conn.h2_continuation_stream != 0 and sid == conn.h2_continuation_stream) {
                                close_conn = true;
                                break;
                            }
                            if (conn.h2_streams.fetchRemove(sid)) |kv| {
                                kv.value.deinit(self.allocator);
                                self.allocator.destroy(kv.value);
                            }
                            appendH2Frame(self.allocator, &conn.write_buf, 0x03, 0, sid, &cancel_payload) catch {
                                close_conn = true;
                                break;
                            };
                        }
                        if (close_conn or exp_count < exp_sids.len) break;
                    }
                    if (!close_conn and conn.write_off < conn.write_buf.items.len) {
                        if (conn.write_started_ms == null) conn.write_started_ms = now;
                        if (!self.flushConnWrites(conn, now)) close_conn = true;
                    }
                    if (close_conn) {
                        expired[count] = conn.fd;
                        count += 1;
                        if (count == expired.len) break;
                    }
                }
            }
            for (expired[0..count]) |fd| {
                self.closeConn(fd);
            }
            if (count < expired.len) break;
        }

        var earliest: ?i64 = null;
        var it2 = self.conns.valueIterator();
        while (it2.next()) |conn_ptr| {
            const conn = conn_ptr.*;
            if (conn.write_started_ms) |ws| {
                const d = ws + timeout_i64;
                if (earliest == null or d < earliest.?) earliest = d;
            }
            if (conn.h2_pending_since_ms) |ps| {
                const d_ps = ps + timeout_i64;
                if (earliest == null or d_ps < earliest.?) earliest = d_ps;
            }
            if (conn.h2_continuation_stream != 0) {
                const d_cont = conn.h2_continuation_started_ms + timeout_i64;
                if (earliest == null or d_cont < earliest.?) earliest = d_cont;
            }
            if (conn.proto == .http1 and !conn.in_flight and conn.http_len > 0) {
                if (conn.req_started_ms) |rs| {
                    const d_req = rs + timeout_i64;
                    if (earliest == null or d_req < earliest.?) earliest = d_req;
                }
            }
            if (conn.proto == .handshaking or (!conn.in_flight and conn.h2_in_flight == 0 and conn.write_started_ms == null)) {
                const d_idle = conn.last_activity_ms + timeout_i64;
                if (earliest == null or d_idle < earliest.?) earliest = d_idle;
            }
            if (conn.proto == .h2_active and conn.h2_streams.count() > 0) {
                var st_it2 = conn.h2_streams.valueIterator();
                while (st_it2.next()) |st_ptr| {
                    const st = st_ptr.*;
                    if (!st.dispatched) {
                        const d_st = st.created_ms + timeout_i64;
                        if (earliest == null or d_st < earliest.?) earliest = d_st;
                    }
                }
            }
        }
        const floor_ms = now + @min(timeout_i64, SWEEP_MIN_INTERVAL_MS);
        self.next_sweep_ms = if (self.conns.count() == 0)
            null
        else
            @max(earliest orelse (now + timeout_i64), floor_ms);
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
    pub fn initWithPools(
        _: std.mem.Allocator,
        _: SocketAddr,
        _: ?[]const u8,
        _: bool,
        _: u32,
        _: usize,
        _: TlsServerConfig,
        _: ?udp.SharedPools,
        _: QueryHandlerFn,
        _: *anyopaque,
    ) !*DohServer {
        return error.TlsDisabled;
    }
    pub fn deinit(_: *DohServer) void {}
};

// --------------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------------

test "parseHttpDohRequest GET with base64url query parameter" {
    if (comptime !enable_doh_feature) return;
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
    try std.testing.expect(!parsed.wants_close);
}

test "parseHttpDohRequest Connection: close and HTTP/1.0" {
    if (comptime !enable_doh_feature) return;
    const allocator = std.testing.allocator;

    const raw_query = [_]u8{ 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    var b64_buf: [64]u8 = undefined;
    const encoded = std.base64.url_safe_no_pad.Encoder.encode(&b64_buf, &raw_query);

    var req_buf: [256]u8 = undefined;
    const req1 = try std.fmt.bufPrint(&req_buf, "GET /dns-query?dns={s} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", .{encoded});
    const parsed1 = (try parseHttpDohRequest(allocator, req1, "/dns-query")).?;
    defer allocator.free(parsed1.dns_query);
    try std.testing.expect(parsed1.wants_close);

    const req2 = try std.fmt.bufPrint(&req_buf, "GET /dns-query?dns={s} HTTP/1.0\r\nHost: localhost\r\n\r\n", .{encoded});
    const parsed2 = (try parseHttpDohRequest(allocator, req2, "/dns-query")).?;
    defer allocator.free(parsed2.dns_query);
    try std.testing.expect(parsed2.wants_close);
}

test "parseHttpDohRequest pipelined GET does not consume next request and accepts case-insensitive Content-Type" {
    if (comptime !enable_doh_feature) return;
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
    if (comptime !enable_doh_feature) return;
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
    if (comptime !enable_doh_feature) return;
    const allocator = std.testing.allocator;

    const req1 = "GET /wrong-path?dns=AAABAAABAAAAAAAA HTTP/1.1\r\nHost: localhost\r\n\r\n";
    try std.testing.expectError(error.NotFound, parseHttpDohRequest(allocator, req1, "/dns-query"));

    const req2 = "DELETE /dns-query HTTP/1.1\r\nHost: localhost\r\n\r\n";
    try std.testing.expectError(error.MethodNotAllowed, parseHttpDohRequest(allocator, req2, "/dns-query"));
}

test "parseHttpDohRequest incomplete headers and body" {
    if (comptime !enable_doh_feature) return;
    const allocator = std.testing.allocator;

    const req1 = "GET /dns-query?dns=AAABAAABAAAAAAAA HTTP/1.1\r\nHost: localhost";
    try std.testing.expect((try parseHttpDohRequest(allocator, req1, "/dns-query")) == null);

    const req2 = "POST /dns-query HTTP/1.1\r\nContent-Type: application/dns-message\r\nContent-Length: 12\r\n\r\n12345";
    try std.testing.expect((try parseHttpDohRequest(allocator, req2, "/dns-query")) == null);
}

test "formatHttpDohResponse 200 OK and errors" {
    if (comptime !enable_doh_feature) return;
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
    if (comptime !enable_server_tls) return;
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

test "matchesDomainList case-insensitivity and exact matches" {
    const list = [_][]const u8{ "example.com", "*.sub.example.com" };
    try std.testing.expect(matchesDomainList(&list, "example.com"));
    try std.testing.expect(matchesDomainList(&list, "EXAMPLE.COM"));
    try std.testing.expect(matchesDomainList(&list, "node1.sub.example.com"));
    try std.testing.expect(!matchesDomainList(&list, "a.b.sub.example.com"));
    try std.testing.expect(!matchesDomainList(&list, "other.com"));
}

test "extractCertDomainsFromDer parses long-form lengths, dNSName 0x82, and IP SAN 0x87" {
    if (comptime !enable_shared_codecs) return;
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
    if (comptime !enable_doh_feature) return;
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
    const allocator = std.testing.allocator;
    const sa = SocketAddr.parse("127.0.0.1:0", 0).?;
    var dummy: u8 = 0;
    const noop = struct {
        fn handle(_: *anyopaque, _: []const u8, _: SocketAddr, _: bool, _: []u8) ?usize {
            return null;
        }
    }.handle;
    if (enable_dot_feature) {
        try std.testing.expectError(error.NoCertificateConfigured, DotServer.init(allocator, sa, null, false, 5000, 16, .{}, noop, &dummy));
        try std.testing.expectError(error.NoCertificateConfigured, DotServer.initWithPools(allocator, sa, null, false, 5000, 16, .{}, null, noop, &dummy));
    } else {
        try std.testing.expectError(error.TlsDisabled, DotServer.init(allocator, sa, null, false, 5000, 16, .{}, noop, &dummy));
        try std.testing.expectError(error.TlsDisabled, DotServer.initWithPools(allocator, sa, null, false, 5000, 16, .{}, null, noop, &dummy));
    }
    if (enable_doh_feature) {
        try std.testing.expectError(error.NoCertificateConfigured, DohServer.init(allocator, sa, null, false, 5000, 16, .{}, noop, &dummy));
        try std.testing.expectError(error.NoCertificateConfigured, DohServer.initWithPools(allocator, sa, null, false, 5000, 16, .{}, null, noop, &dummy));
    } else {
        try std.testing.expectError(error.TlsDisabled, DohServer.init(allocator, sa, null, false, 5000, 16, .{}, noop, &dummy));
        try std.testing.expectError(error.TlsDisabled, DohServer.initWithPools(allocator, sa, null, false, 5000, 16, .{}, null, noop, &dummy));
    }
}

test "HPACK bounds check rejects huge string length without intCast panic" {
    if (comptime !enable_doh_feature) return;
    const allocator = std.testing.allocator;
    // Literal without indexing, static name idx 4 (:path), string length > 2^32 (0x7F + varint > 0xFFFFFFFF)
    const bad = [_]u8{ 0x04, 0x7F, 0x80, 0x80, 0x80, 0x80, 0x10 };
    try std.testing.expectError(error.UnexpectedEof, decodeHpackHeaders(allocator, &bad));
}

fn expectWolfsslConfiguredCiphers(min_ver: c_long, expected: []const []const u8) !void {
    if (comptime !enable_server_tls) return;

    const noopAlpn = struct {
        fn select(
            _: ?*c.SSL,
            _: [*c][*c]const u8,
            _: [*c]u8,
            _: [*c]const u8,
            _: c_uint,
            _: ?*anyopaque,
        ) callconv(.c) c_int {
            return c.SSL_TLSEXT_ERR_NOACK;
        }
    }.select;

    _ = c.wolfSSL_Init();
    const meth = c.TLS_server_method() orelse return error.TlsInitFailed;
    const ctx = c.SSL_CTX_new(meth) orelse return error.TlsInitFailed;
    defer c.SSL_CTX_free(ctx);

    const test_cert_pem =
        "-----BEGIN CERTIFICATE-----\n" ++
        "MIIBfTCCASOgAwIBAgIUe1DeHRnSaG+2takm+YoeqD/HEtMwCgYIKoZIzj0EAwIw\n" ++
        "FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIwMTA0MjMyOFoXDTM2MTEyODA0\n" ++
        "MjMyOFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D\n" ++
        "AQcDQgAECZZCISdpej+E0cuSSKdAi6DIIkDnVWXfMMqPCJm+8qTcyHwm7d2783rw\n" ++
        "iqcmbURo7TrV3Bw8074FKKz5HXsxRKNTMFEwHQYDVR0OBBYEFIAkWfP1bVS6cMKw\n" ++
        "Cor2EyjqYBomMB8GA1UdIwQYMBaAFIAkWfP1bVS6cMKwCor2EyjqYBomMA8GA1Ud\n" ++
        "EwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgBlxiUcxpnVYWfy0hvf6PJg4H\n" ++
        "Iu3UcbYUeZDJHHuyOfoCIQCo8qybuha4dIQ5ggBT/lpOog8NJuQgaJBGCT97/eDY\n" ++
        "Cw==\n" ++
        "-----END CERTIFICATE-----\n";
    const test_key_pem =
        "-----BEGIN PRIVATE KEY-----\n" ++
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgY0kKubjaoSVP67dt\n" ++
        "F+dk6fwqiSMaq0TwRjsJ+SZS4/ihRANCAAQJlkIhJ2l6P4TRy5JIp0CLoMgiQOdV\n" ++
        "Zd8wyo8Imb7ypNzIfCbt3bvzevCKpyZtRGjtOtXcHDzTvgUorPkdezFE\n" ++
        "-----END PRIVATE KEY-----\n";
    try std.testing.expectEqual(@as(c_int, 1), c.wolfSSL_CTX_use_certificate_buffer(ctx, test_cert_pem.ptr, @intCast(test_cert_pem.len), c.SSL_FILETYPE_PEM));
    try std.testing.expectEqual(@as(c_int, 1), c.wolfSSL_CTX_use_PrivateKey_buffer(ctx, test_key_pem.ptr, @intCast(test_key_pem.len), c.SSL_FILETYPE_PEM));

    TlsCtxHelpers.configureSslCtx(ctx, min_ver, noopAlpn);

    const ssl = c.SSL_new(ctx) orelse return error.TlsInitFailed;
    defer c.SSL_free(ssl);

    const sk = c.wolfSSL_get_ciphers_compat(ssl) orelse return error.TestUnexpectedResult;
    defer c.wolfSSL_sk_SSL_CIPHER_free(sk);

    const count = c.wolfSSL_sk_SSL_CIPHER_num(sk);
    try std.testing.expectEqual(@as(c_int, @intCast(expected.len)), count);

    var seen: [16]bool = @splat(false);
    std.debug.assert(expected.len <= seen.len);

    var i: c_int = 0;
    while (i < count) : (i += 1) {
        const cipher = c.wolfSSL_sk_SSL_CIPHER_value(sk, i) orelse return error.TestUnexpectedResult;
        const name_ptr = c.wolfSSL_CIPHER_get_name(cipher) orelse return error.TestUnexpectedResult;
        const cipher_name = std.mem.span(name_ptr);

        var matched_idx: ?usize = null;
        for (expected, 0..) |exp, idx| {
            if (std.mem.eql(u8, cipher_name, exp)) {
                matched_idx = idx;
                break;
            }
        }
        try std.testing.expect(matched_idx != null);
        seen[matched_idx.?] = true;
    }

    for (0..expected.len) |idx| {
        try std.testing.expect(seen[idx]);
    }
}

test "TLS13_AND_TLS12_AEAD_PFS_CIPHERS includes TLS 1.3 and only AEAD PFS TLS 1.2 suites" {
    const expected = [_][]const u8{
        "TLS13-AES128-GCM-SHA256",
        "TLS13-AES256-GCM-SHA384",
        "TLS13-CHACHA20-POLY1305-SHA256",
        "ECDHE-ECDSA-AES128-GCM-SHA256",
        "ECDHE-RSA-AES128-GCM-SHA256",
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES256-GCM-SHA384",
        "ECDHE-ECDSA-CHACHA20-POLY1305",
        "ECDHE-RSA-CHACHA20-POLY1305",
    };

    var seen: [expected.len]bool = @splat(false);
    var total: usize = 0;
    var it = std.mem.splitScalar(u8, std.mem.span(TLS13_AND_TLS12_AEAD_PFS_CIPHERS), ':');
    while (it.next()) |suite| {
        total += 1;
        var matched: ?usize = null;
        for (expected, 0..) |exp, idx| {
            if (std.mem.eql(u8, suite, exp)) {
                matched = idx;
                break;
            }
        }
        try std.testing.expect(matched != null);
        seen[matched.?] = true;
    }

    try std.testing.expectEqual(expected.len, total);
    for (seen) |s| {
        try std.testing.expect(s);
    }
}

test "configureSslCtx with TLS 1.2 enabled keeps TLS 1.3 and TLS 1.2 AEAD ciphers" {
    if (comptime !enable_server_tls) return;
    const expected = [_][]const u8{
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    };
    try expectWolfsslConfiguredCiphers(0x0303, &expected);
}

test "configureSslCtx with TLS 1.3 only keeps all 3 TLS 1.3 suites" {
    if (comptime !enable_server_tls) return;
    const expected = [_][]const u8{
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
    };
    try expectWolfsslConfiguredCiphers(0x0304, &expected);
}
