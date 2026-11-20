//! QUIC DNS Server for PolarDNS (DoQ and DoH3).
//!
//! Provides:
//! - DNS-over-QUIC (DoQ, RFC 9250, ALPN "\x03doq", 2-byte length-delimited streams up to 65535B)
//! - DNS-over-HTTP/3 (DoH3, RFC 9114 / RFC 9204, ALPN "h3"/"h3-29".."h3-32", server control + SETTINGS, QPACK)
//! - Non-blocking OpenSSL 3.5 OSSL_QUIC_server_method + bounded TaskWorkerPool (no blocking inside serverLoop/mutex)
//! - Multi-cert SNI dispatch + strict_sni, cert_pairs[0] fallback, 0-RTT early data, H3ResourceLimits, peer client_addr

const std = @import("std");
const os_compat = @import("../os_compat.zig");
const linux = os_compat.linux;
const posix = os_compat.posix;
const build_options = @import("build_options");
const enable_server_quic: bool = if (@hasDecl(build_options, "enable_server_h3")) build_options.enable_server_h3 else build_options.enable_quic;
const is_wolfssl = (build_options.crypto_backend == .wolfssl);
const quic_server_ngtcp2 = if (is_wolfssl) @import("quic_server_ngtcp2.zig") else struct {};
const iface_watcher = @import("../iface_watcher.zig");
const SocketAddr = iface_watcher.SocketAddr;
const IpAddr = iface_watcher.IpAddr;
const udp = @import("udp.zig");
const utils = @import("../utils.zig");
const event_loop = @import("../event_loop.zig");
const tls_server = @import("tls_server.zig");
const timer = @import("../timer.zig");

pub const DNS_MAX_PACKET_SIZE: usize = 65535;
pub const STREAM_CLEANUP_INTERVAL_MS: i64 = 1000;
pub const MAX_STREAMS_PER_CONN: usize = 128;

pub const QuicAlpnMode = enum {
    DoQ,
    DoH3,
};

pub const QueryHandlerFn = *const fn (
    ctx: *anyopaque,
    query: []const u8,
    client_addr: SocketAddr,
    is_udp: bool,
    reply_buf: []u8,
) ?usize;

pub const H3ResourceLimits = struct {
    max_conn_data: u64,
    max_stream_data: u64,
    client_max_pending: usize,
    max_header_list_size: u64,
    max_response_size: usize,
    max_udp_payload_size: usize,
    stream_timeout_ms: u64,
    body_buffer_size: usize,
    max_active_cids: usize,

    pub const low: H3ResourceLimits = .{
        .max_conn_data = 262_144,
        .max_stream_data = 16_384,
        .client_max_pending = 64,
        .max_header_list_size = 4096,
        .max_response_size = 65535,
        .max_udp_payload_size = 1350,
        .stream_timeout_ms = 5000,
        .body_buffer_size = 1024,
        .max_active_cids = 2,
    };

    pub const balanced: H3ResourceLimits = .{
        .max_conn_data = 1_048_576,
        .max_stream_data = 131_072,
        .client_max_pending = 1024,
        .max_header_list_size = 8192,
        .max_response_size = 65535,
        .max_udp_payload_size = 1350,
        .stream_timeout_ms = 5000,
        .body_buffer_size = 4096,
        .max_active_cids = 2,
    };

    pub const high: H3ResourceLimits = .{
        .max_conn_data = 8_388_608,
        .max_stream_data = 262_144,
        .client_max_pending = 8192,
        .max_header_list_size = 16384,
        .max_response_size = 65535,
        .max_udp_payload_size = 1350,
        .stream_timeout_ms = 10000,
        .body_buffer_size = 8192,
        .max_active_cids = 4,
    };

    pub fn fromProfile(profile: ?[]const u8, low_memory: bool) H3ResourceLimits {
        if (profile) |p| {
            if (std.mem.eql(u8, p, "low")) return low;
            if (std.mem.eql(u8, p, "high")) return high;
            if (std.mem.eql(u8, p, "balanced")) return balanced;
        }
        if (low_memory) return low;
        return balanced;
    }
};

// --------------------------------------------------------------------------------
// QUIC & HTTP/3 VarInt Helpers (RFC 9000 section 16)
// --------------------------------------------------------------------------------

pub fn readVarInt(slice: []const u8) !struct { val: u64, len: usize } {
    if (slice.len == 0) return error.UnexpectedEof;
    const first = slice[0];
    const prefix = first >> 6;
    switch (prefix) {
        0 => return .{ .val = first & 0x3F, .len = 1 },
        1 => {
            if (slice.len < 2) return error.UnexpectedEof;
            const val = (@as(u64, first & 0x3F) << 8) | @as(u64, slice[1]);
            return .{ .val = val, .len = 2 };
        },
        2 => {
            if (slice.len < 4) return error.UnexpectedEof;
            const val = (@as(u64, first & 0x3F) << 24) |
                (@as(u64, slice[1]) << 16) |
                (@as(u64, slice[2]) << 8) |
                @as(u64, slice[3]);
            return .{ .val = val, .len = 4 };
        },
        3 => {
            if (slice.len < 8) return error.UnexpectedEof;
            const val = (@as(u64, first & 0x3F) << 56) |
                (@as(u64, slice[1]) << 48) |
                (@as(u64, slice[2]) << 40) |
                (@as(u64, slice[3]) << 32) |
                (@as(u64, slice[4]) << 24) |
                (@as(u64, slice[5]) << 16) |
                (@as(u64, slice[6]) << 8) |
                @as(u64, slice[7]);
            return .{ .val = val, .len = 8 };
        },
        else => unreachable,
    }
}

pub fn writeVarInt(buf: []u8, val: u64) !usize {
    if (val <= 63) {
        if (buf.len < 1) return error.NoSpaceLeft;
        buf[0] = @intCast(val);
        return 1;
    } else if (val <= 16383) {
        if (buf.len < 2) return error.NoSpaceLeft;
        buf[0] = @intCast(0x40 | (val >> 8));
        buf[1] = @intCast(val & 0xFF);
        return 2;
    } else if (val <= 1073741823) {
        if (buf.len < 4) return error.NoSpaceLeft;
        buf[0] = @intCast(0x80 | (val >> 24));
        buf[1] = @intCast((val >> 16) & 0xFF);
        buf[2] = @intCast((val >> 8) & 0xFF);
        buf[3] = @intCast(val & 0xFF);
        return 4;
    } else {
        if (buf.len < 8) return error.NoSpaceLeft;
        buf[0] = @intCast(0xC0 | (val >> 56));
        buf[1] = @intCast((val >> 48) & 0xFF);
        buf[2] = @intCast((val >> 40) & 0xFF);
        buf[3] = @intCast((val >> 32) & 0xFF);
        buf[4] = @intCast((val >> 24) & 0xFF);
        buf[5] = @intCast((val >> 16) & 0xFF);
        buf[6] = @intCast((val >> 8) & 0xFF);
        buf[7] = @intCast(val & 0xFF);
        return 8;
    }
}

// --------------------------------------------------------------------------------
// RFC 7541 / RFC 9204 QPACK Huffman & Integer Decoding
// --------------------------------------------------------------------------------

pub const decodeHuffman = tls_server.decodeHuffman;

pub const decodeQpackInt = tls_server.decodePrefixedInt;

pub fn readQpackString(allocator: std.mem.Allocator, slice: []const u8) !struct { str: []u8, len: usize } {
    if (slice.len == 0) return error.UnexpectedEof;
    const is_huff = (slice[0] & 0x80) != 0;
    const int_res = try decodeQpackInt(slice, 7);
    if (int_res.val > slice.len - int_res.len) return error.UnexpectedEof;
    const str_len: usize = @intCast(int_res.val);

    const raw_bytes = slice[int_res.len .. int_res.len + str_len];
    const total_consumed = int_res.len + str_len;

    if (is_huff) {
        const decoded = try decodeHuffman(allocator, raw_bytes);
        return .{ .str = decoded, .len = total_consumed };
    } else {
        const out = try allocator.alloc(u8, raw_bytes.len);
        @memcpy(out, raw_bytes);
        return .{ .str = out, .len = total_consumed };
    }
}

fn readQpackNameLiteral(allocator: std.mem.Allocator, slice: []const u8) !struct { str: []u8, len: usize } {
    // RFC 9204 §4.5.6: 0 | 0 | 1 | N | H | NameLen(3+)
    if (slice.len == 0) return error.UnexpectedEof;
    const is_huff = (slice[0] & 0x08) != 0;
    const int_res = try decodeQpackInt(slice, 3);
    if (int_res.val > slice.len - int_res.len) return error.UnexpectedEof;
    const str_len: usize = @intCast(int_res.val);

    const raw_bytes = slice[int_res.len .. int_res.len + str_len];
    const total_consumed = int_res.len + str_len;
    if (is_huff) {
        return .{ .str = try decodeHuffman(allocator, raw_bytes), .len = total_consumed };
    }
    return .{ .str = try allocator.dupe(u8, raw_bytes), .len = total_consumed };
}

// --------------------------------------------------------------------------------
// Pure-Zig HTTP/3 Request Decoder & Response Encoder
// --------------------------------------------------------------------------------

pub fn decodeH3Request(
    allocator: std.mem.Allocator,
    raw_stream: []const u8,
    expected_path: []const u8,
) !?[]u8 {
    return decodeH3RequestWithLimits(allocator, raw_stream, expected_path, 16384, true);
}

pub fn decodeH3RequestWithLimits(
    allocator: std.mem.Allocator,
    raw_stream: []const u8,
    expected_path: []const u8,
    max_header_list_size: u64,
    stream_eof: bool,
) !?[]u8 {
    var offset: usize = 0;
    var method_opt: ?[]const u8 = null;
    var method_owned: bool = false;
    defer if (method_owned) if (method_opt) |m| allocator.free(m);
    var path_opt: ?[]const u8 = null;
    var path_owned: bool = false;
    defer if (path_owned) if (path_opt) |p| allocator.free(p);
    var content_type_opt: ?[]const u8 = null;
    var content_type_owned: bool = false;
    defer if (content_type_owned) if (content_type_opt) |ct| allocator.free(ct);
    var data_body: std.ArrayListUnmanaged(u8) = .empty;
    defer data_body.deinit(allocator);
    var total_data_len: usize = 0;
    var seen_headers = false;

    while (offset < raw_stream.len) {
        const type_res = readVarInt(raw_stream[offset..]) catch {
            if (stream_eof) return error.BadRequest;
            return null;
        };
        const f_type = type_res.val;
        const len_offset = offset + type_res.len;

        const len_res = readVarInt(raw_stream[len_offset..]) catch {
            if (stream_eof) return error.BadRequest;
            return null;
        };
        if (f_type == 0x00 and len_res.val > DNS_MAX_PACKET_SIZE) return error.PayloadTooLarge;
        if (len_res.val > DNS_MAX_PACKET_SIZE + 16384) return error.BadRequest;
        const f_len: usize = @intCast(len_res.val);
        const data_offset = len_offset + len_res.len;

        if (raw_stream.len < data_offset + f_len) {
            if (stream_eof) return error.BadRequest;
            return null;
        }
        const frame_payload = raw_stream[data_offset .. data_offset + f_len];
        offset = data_offset + f_len;

        if (f_type == 0x01) { // HEADERS
            if (frame_payload.len > max_header_list_size) return error.BadRequest;
            if (frame_payload.len < 2) return error.BadRequest;

            var q_idx: usize = 0;
            const ric = decodeQpackInt(frame_payload[q_idx..], 8) catch return error.BadRequest;
            q_idx += ric.len;
            if (ric.val != 0) return error.BadRequest; // We advertise QPACK_MAX_TABLE_CAPACITY = 0
            if (q_idx >= frame_payload.len) return error.BadRequest;
            const base = decodeQpackInt(frame_payload[q_idx..], 7) catch return error.BadRequest;
            q_idx += base.len;

            seen_headers = true;
            while (q_idx < frame_payload.len) {
                const b = frame_payload[q_idx];
                if ((b & 0xC0) == 0xC0) {
                    // Indexed Field Line, Static Table (RFC 9204 §4.5.2, T=1)
                    const idx_res = try decodeQpackInt(frame_payload[q_idx..], 6);
                    q_idx += idx_res.len;
                    switch (idx_res.val) {
                        1 => {
                            if (path_owned) if (path_opt) |p| allocator.free(p);
                            path_opt = "/";
                            path_owned = false;
                        },
                        15 => {
                            if (method_owned) if (method_opt) |m| allocator.free(m);
                            method_opt = "CONNECT";
                            method_owned = false;
                        },
                        16 => {
                            if (method_owned) if (method_opt) |m| allocator.free(m);
                            method_opt = "DELETE";
                            method_owned = false;
                        },
                        17 => {
                            if (method_owned) if (method_opt) |m| allocator.free(m);
                            method_opt = "GET";
                            method_owned = false;
                        },
                        18 => {
                            if (method_owned) if (method_opt) |m| allocator.free(m);
                            method_opt = "HEAD";
                            method_owned = false;
                        },
                        19 => {
                            if (method_owned) if (method_opt) |m| allocator.free(m);
                            method_opt = "OPTIONS";
                            method_owned = false;
                        },
                        20 => {
                            if (method_owned) if (method_opt) |m| allocator.free(m);
                            method_opt = "POST";
                            method_owned = false;
                        },
                        21 => {
                            if (method_owned) if (method_opt) |m| allocator.free(m);
                            method_opt = "PUT";
                            method_owned = false;
                        },
                        44 => {
                            if (content_type_owned) if (content_type_opt) |ct| allocator.free(ct);
                            content_type_opt = "application/dns-message";
                            content_type_owned = false;
                        },
                        else => {},
                    }
                } else if ((b & 0xD0) == 0x50) {
                    // Literal Field Line With Static Name Reference (RFC 9204 §4.5.4: 01 N T=1 NameIdx(4+))
                    const name_res = try decodeQpackInt(frame_payload[q_idx..], 4);
                    q_idx += name_res.len;
                    const str_res = try readQpackString(allocator, frame_payload[q_idx..]);
                    q_idx += str_res.len;

                    if (name_res.val == 1) {
                        if (path_owned) if (path_opt) |p| allocator.free(p);
                        path_opt = str_res.str;
                        path_owned = true;
                    } else if (name_res.val >= 15 and name_res.val <= 21) {
                        if (method_owned) if (method_opt) |m| allocator.free(m);
                        method_opt = str_res.str;
                        method_owned = true;
                    } else if (name_res.val >= 44 and name_res.val <= 54) {
                        if (content_type_owned) if (content_type_opt) |ct| allocator.free(ct);
                        content_type_opt = str_res.str;
                        content_type_owned = true;
                    } else {
                        allocator.free(str_res.str);
                    }
                } else if ((b & 0xE0) == 0x20) {
                    // Literal Field Line With Literal Name (RFC 9204 §4.5.6: 001 N H NameLen(3+))
                    const name_res = try readQpackNameLiteral(allocator, frame_payload[q_idx..]);
                    q_idx += name_res.len;
                    errdefer allocator.free(name_res.str);

                    const val_res = try readQpackString(allocator, frame_payload[q_idx..]);
                    q_idx += val_res.len;

                    if (std.ascii.eqlIgnoreCase(name_res.str, ":method")) {
                        if (method_owned) if (method_opt) |m| allocator.free(m);
                        method_opt = val_res.str;
                        method_owned = true;
                    } else if (std.ascii.eqlIgnoreCase(name_res.str, ":path")) {
                        if (path_owned) if (path_opt) |p| allocator.free(p);
                        path_opt = val_res.str;
                        path_owned = true;
                    } else if (std.ascii.eqlIgnoreCase(name_res.str, "content-type")) {
                        if (content_type_owned) if (content_type_opt) |ct| allocator.free(ct);
                        content_type_opt = val_res.str;
                        content_type_owned = true;
                    } else {
                        allocator.free(val_res.str);
                    }
                    allocator.free(name_res.str);
                } else {
                    return error.BadRequest;
                }
            }
        } else if (f_type == 0x00) { // DATA (append across multiple DATA frames)
            if (total_data_len + frame_payload.len > DNS_MAX_PACKET_SIZE) {
                return error.PayloadTooLarge;
            }
            total_data_len += frame_payload.len;
            if (stream_eof) {
                try data_body.appendSlice(allocator, frame_payload);
            }
        }
    }

    if (!seen_headers) {
        if (stream_eof) return error.BadRequest;
        return null;
    }

    const path = path_opt orelse return if (stream_eof) error.BadRequest else null;
    const q_pos = std.mem.indexOfScalar(u8, path, '?');
    const path_only = if (q_pos) |qp| path[0..qp] else path;
    const query_str = if (q_pos) |qp| path[qp + 1 ..] else "";

    if (!std.mem.eql(u8, path_only, expected_path)) {
        return error.NotFound;
    }

    const method = method_opt orelse return error.BadRequest;

    if (std.mem.eql(u8, method, "GET")) {
        return try tls_server.decodeDnsQueryParam(allocator, query_str);
    } else if (std.mem.eql(u8, method, "POST")) {
        if (content_type_opt) |ct| {
            if (!tls_server.isDnsMessageContentType(ct)) {
                return error.UnsupportedMediaType;
            }
        } else {
            return error.UnsupportedMediaType;
        }
        if (!stream_eof) {
            return null;
        }
        if (data_body.items.len < 12) {
            return error.BadRequest;
        }
        return try data_body.toOwnedSlice(allocator);
    } else {
        return error.MethodNotAllowed;
    }
}

fn appendQpackLiteralNameVal(buf: []u8, pos: *usize, name: []const u8, val: []const u8) !void {
    // 001 N=0 H=0 + 3-bit prefix NameLen
    const n1 = try tls_server.encodePrefixedInt(buf[pos.*..], name.len, 3, 0x20);
    pos.* += n1;
    if (pos.* + name.len > buf.len) return error.NoSpaceLeft;
    @memcpy(buf[pos.* .. pos.* + name.len], name);
    pos.* += name.len;

    const n2 = try tls_server.encodePrefixedInt(buf[pos.*..], val.len, 7, 0x00);
    pos.* += n2;
    if (pos.* + val.len > buf.len) return error.NoSpaceLeft;
    @memcpy(buf[pos.* .. pos.* + val.len], val);
    pos.* += val.len;
}

/// Encodes an HTTP/3 response containing HEADERS frame and optional DATA frame.
pub fn encodeH3Response(buf: []u8, dns_resp: []const u8, status_code: u16) ![]const u8 {
    var total: usize = 0;
    var qpack_buf: [512]u8 = undefined;
    var qp_len: usize = 0;

    qpack_buf[0] = 0x00; // RIC=0
    qpack_buf[1] = 0x00; // Base=0
    qp_len = 2;

    if (status_code == 200) {
        // :status 200 (0xD9), content-type: application/dns-message (0xEC)
        qpack_buf[qp_len] = 0xD9;
        qpack_buf[qp_len + 1] = 0xEC;
        qp_len += 2;

        // content-length: <len> (literal with static name ref 4 -> 0x54)
        var len_str_buf: [24]u8 = undefined;
        const len_str = try std.fmt.bufPrint(&len_str_buf, "{d}", .{dns_resp.len});
        qpack_buf[qp_len] = 0x54;
        qp_len += 1;
        qp_len += try tls_server.encodePrefixedInt(qpack_buf[qp_len..], len_str.len, 7, 0x00);
        if (qp_len + len_str.len > qpack_buf.len) return error.NoSpaceLeft;
        @memcpy(qpack_buf[qp_len .. qp_len + len_str.len], len_str);
        qp_len += len_str.len;

        // cache-control: max-age=0
        try appendQpackLiteralNameVal(&qpack_buf, &qp_len, "cache-control", "max-age=0");
        // access-control-allow-origin: *
        try appendQpackLiteralNameVal(&qpack_buf, &qp_len, "access-control-allow-origin", "*");

        total += try writeVarInt(buf[total..], 0x01);
        total += try writeVarInt(buf[total..], qp_len);
        if (buf.len < total + qp_len) return error.NoSpaceLeft;
        @memcpy(buf[total .. total + qp_len], qpack_buf[0..qp_len]);
        total += qp_len;

        if (dns_resp.len > 0) {
            total += try writeVarInt(buf[total..], 0x00);
            total += try writeVarInt(buf[total..], dns_resp.len);
            if (buf.len < total + dns_resp.len) return error.NoSpaceLeft;
            @memcpy(buf[total .. total + dns_resp.len], dns_resp);
            total += dns_resp.len;
        }
    } else {
        if (status_code == 400) {
            qpack_buf[qp_len] = 0xFF;
            qpack_buf[qp_len + 1] = 0x04;
            qp_len += 2;
        } else if (status_code == 404) {
            qpack_buf[qp_len] = 0xDB;
            qp_len += 1;
        } else if (status_code == 500) {
            qpack_buf[qp_len] = 0xFF;
            qpack_buf[qp_len + 1] = 0x08;
            qp_len += 2;
        } else if (status_code == 503) {
            // :status 503 (QPACK static index 28 -> 0xC0 | 28 = 0xDC)
            qpack_buf[qp_len] = 0xDC;
            qp_len += 1;
        } else {
            var code_buf: [8]u8 = undefined;
            const code_str = try std.fmt.bufPrint(&code_buf, "{d}", .{status_code});
            try appendQpackLiteralNameVal(&qpack_buf, &qp_len, ":status", code_str);
        }
        // content-length: 0 (static index 4 -> 0xC4)
        qpack_buf[qp_len] = 0xC4;
        qp_len += 1;

        total += try writeVarInt(buf[total..], 0x01);
        total += try writeVarInt(buf[total..], qp_len);
        if (buf.len < total + qp_len) return error.NoSpaceLeft;
        @memcpy(buf[total .. total + qp_len], qpack_buf[0..qp_len]);
        total += qp_len;
    }

    return buf[0..total];
}

pub fn encodeH3ServerControlStream(buf: []u8, max_field_section_size: u64) ![]const u8 {
    // Unidirectional Control Stream type 0x00 + SETTINGS frame (0x04)
    var settings_payload: [32]u8 = undefined;
    var sp_len: usize = 0;
    // SETTINGS_QPACK_MAX_TABLE_CAPACITY (0x01) = 0
    sp_len += try writeVarInt(settings_payload[sp_len..], 0x01);
    sp_len += try writeVarInt(settings_payload[sp_len..], 0);
    // SETTINGS_MAX_FIELD_SECTION_SIZE (0x06) = max_field_section_size
    sp_len += try writeVarInt(settings_payload[sp_len..], 0x06);
    sp_len += try writeVarInt(settings_payload[sp_len..], max_field_section_size);
    // SETTINGS_QPACK_BLOCKED_STREAMS (0x07) = 0
    sp_len += try writeVarInt(settings_payload[sp_len..], 0x07);
    sp_len += try writeVarInt(settings_payload[sp_len..], 0);

    var pos: usize = 0;
    pos += try writeVarInt(buf[pos..], 0x00); // Control stream type
    pos += try writeVarInt(buf[pos..], 0x04); // SETTINGS frame type
    pos += try writeVarInt(buf[pos..], sp_len);
    if (pos + sp_len > buf.len) return error.NoSpaceLeft;
    @memcpy(buf[pos .. pos + sp_len], settings_payload[0..sp_len]);
    pos += sp_len;
    return buf[0..pos];
}

// --------------------------------------------------------------------------------
// OpenSSL QUIC C Declarations (OpenSSL 3.5)
// --------------------------------------------------------------------------------

pub const c = if (build_options.enable_quic and !is_wolfssl) struct {
    pub const SSL_CTX = opaque {};
    pub const SSL = opaque {};
    pub const SSL_METHOD = opaque {};
    pub const BIO = opaque {};
    pub const BIO_ADDR = opaque {};

    pub const SSL_FILETYPE_PEM: c_int = 1;
    pub const SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123;
    pub const SSL_CTRL_SET_SESS_CACHE_SIZE: c_int = 42;
    pub const SSL_CTRL_SET_TLSEXT_SERVERNAME_CB: c_int = 53;
    pub const SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG: c_int = 54;
    pub const SSL_CTRL_CHAIN: c_int = 88;
    pub const SSL_CTRL_GET_CHAIN_CERTS: c_int = 115;
    pub const TLSEXT_NAMETYPE_host_name: c_int = 0;

    pub const SSL_TLSEXT_ERR_OK: c_int = 0;
    pub const SSL_TLSEXT_ERR_ALERT_FATAL: c_int = 2;
    pub const SSL_TLSEXT_ERR_NOACK: c_int = 3;

    pub const SSL_OP_NO_ANTI_REPLAY: u64 = @as(u64, 1) << 24;

    pub const SSL_ACCEPT_CONNECTION_NO_BLOCK: u64 = 1;
    pub const SSL_ACCEPT_STREAM_NO_BLOCK: u64 = 1;
    pub const SSL_STREAM_FLAG_UNI: u64 = 1;
    pub const SSL_STREAM_FLAG_NO_BLOCK: u64 = 2;
    pub const SSL_SHUTDOWN_FLAG_RAPID: u64 = 1;
    pub const SSL_SHUTDOWN_FLAG_NO_BLOCK: u64 = 4;

    pub const SSL_STREAM_TYPE_NONE: c_int = 0;
    pub const SSL_STREAM_TYPE_READ: c_int = 1;
    pub const SSL_STREAM_TYPE_WRITE: c_int = 2;
    pub const SSL_STREAM_TYPE_BIDI: c_int = 3;

    pub const SSL_STREAM_STATE_FINISHED: c_int = 3;
    pub const SSL_STREAM_STATE_RESET_LOCAL: c_int = 4;
    pub const SSL_STREAM_STATE_RESET_REMOTE: c_int = 5;
    pub const SSL_STREAM_STATE_CONN_CLOSED: c_int = 6;

    pub const SSL_VALUE_CLASS_GENERIC: u32 = 0;
    pub const SSL_VALUE_QUIC_IDLE_TIMEOUT: u32 = 5;
    pub const SSL_VALUE_QUIC_MAX_PENDING_CONNS: u32 = 16;

    pub const BIO_CTRL_DGRAM_GET_PEER: c_int = 46;

    pub const SSL_ERROR_NONE: c_int = 0;
    pub const SSL_ERROR_WANT_READ: c_int = 2;
    pub const SSL_ERROR_WANT_WRITE: c_int = 3;
    pub const SSL_ERROR_ZERO_RETURN: c_int = 6;

    pub const SSL_CONN_CLOSE_INFO = extern struct {
        error_code: u64,
        frame_type: u64,
        reason: ?[*:0]const u8,
        reason_len: usize,
        flags: u32,
    };

    pub const SSL_SHUTDOWN_EX_ARGS = extern struct {
        quic_error_code: u64,
        quic_reason: ?[*:0]const u8,
    };

    pub const SSL_STREAM_RESET_ARGS = extern struct {
        quic_error_code: u64,
    };

    pub const Timeval = extern struct {
        tv_sec: c_long,
        tv_usec: if (os_compat.is_macos) i32 else c_long,
    };

    pub extern "c" fn OSSL_QUIC_server_method() ?*const SSL_METHOD;
    pub extern "c" fn SSL_CTX_new(meth: ?*const SSL_METHOD) ?*SSL_CTX;
    pub extern "c" fn SSL_CTX_free(ctx: *SSL_CTX) void;
    pub extern "c" fn SSL_CTX_use_certificate_chain_file(ctx: *SSL_CTX, file: [*:0]const u8) c_int;
    pub extern "c" fn SSL_CTX_use_PrivateKey_file(ctx: *SSL_CTX, file: [*:0]const u8, @"type": c_int) c_int;
    pub extern "c" fn SSL_CTX_check_private_key(ctx: *const SSL_CTX) c_int;
    pub extern "c" fn SSL_CTX_ctrl(ctx: *SSL_CTX, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long;
    pub extern "c" fn SSL_CTX_callback_ctrl(ctx: *SSL_CTX, cmd: c_int, cb: ?*const fn () callconv(.c) void) c_long;
    pub extern "c" fn SSL_CTX_set_options(ctx: *SSL_CTX, op: u64) u64;
    pub extern "c" fn SSL_CTX_set_max_early_data(ctx: *SSL_CTX, max_early_data: u32) c_int;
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

    pub extern "c" fn SSL_new_listener(ctx: *SSL_CTX, flags: u64) ?*SSL;
    pub extern "c" fn SSL_set_fd(ssl: *SSL, fd: c_int) c_int;
    pub extern "c" fn SSL_listen(ssl: *SSL) c_int;
    pub extern "c" fn SSL_accept_connection(ssl: *SSL, flags: u64) ?*SSL;
    pub extern "c" fn SSL_accept_stream(ssl: *SSL, flags: u64) ?*SSL;
    pub extern "c" fn SSL_new_stream(ssl: *SSL, flags: u64) ?*SSL;
    pub extern "c" fn SSL_get_stream_type(ssl: *SSL) c_int;
    pub extern "c" fn SSL_get_stream_read_state(ssl: *SSL) c_int;
    pub extern "c" fn SSL_read(ssl: *SSL, buf: [*]u8, num: c_int) c_int;
    pub extern "c" fn SSL_write(ssl: *SSL, buf: [*]const u8, num: c_int) c_int;
    pub extern "c" fn SSL_stream_conclude(ssl: *SSL, flags: u64) c_int;
    pub extern "c" fn SSL_stream_reset(ssl: *SSL, args: ?*const SSL_STREAM_RESET_ARGS, args_len: usize) c_int;
    pub extern "c" fn SSL_handle_events(ssl: *SSL) c_int;
    pub extern "c" fn SSL_get_event_timeout(ssl: *SSL, tv: *Timeval, is_infinite: *c_int) c_int;
    pub extern "c" fn SSL_shutdown(ssl: *SSL) c_int;
    pub extern "c" fn SSL_shutdown_ex(ssl: *SSL, flags: u64, args: ?*const SSL_SHUTDOWN_EX_ARGS, args_len: usize) c_int;
    pub extern "c" fn SSL_free(ssl: *SSL) void;
    pub extern "c" fn SSL_get_error(ssl: *const SSL, ret: c_int) c_int;
    pub extern "c" fn SSL_get_servername(ssl: *const SSL, @"type": c_int) ?[*:0]const u8;
    pub extern "c" fn SSL_set_SSL_CTX(ssl: *SSL, ctx: *SSL_CTX) ?*SSL_CTX;
    pub extern "c" fn SSL_CTX_get0_certificate(ctx: *const SSL_CTX) ?*anyopaque;
    pub extern "c" fn SSL_CTX_get0_privatekey(ctx: *const SSL_CTX) ?*anyopaque;
    pub extern "c" fn SSL_use_certificate(ssl: *SSL, x: *anyopaque) c_int;
    pub extern "c" fn SSL_use_PrivateKey(ssl: *SSL, pkey: *anyopaque) c_int;
    pub extern "c" fn SSL_ctrl(ssl: *SSL, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long;
    pub extern "c" fn SSL_get_conn_close_info(ssl: *SSL, info: *SSL_CONN_CLOSE_INFO, info_len: usize) c_int;
    pub extern "c" fn SSL_set_value_uint(ssl: *SSL, class_: u32, id: u32, v: u64) c_int;
    pub extern "c" fn SSL_get_rbio(ssl: *const SSL) ?*BIO;

    pub extern "c" fn BIO_ctrl(bp: *BIO, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long;
    pub extern "c" fn BIO_ADDR_new() ?*BIO_ADDR;
    pub extern "c" fn BIO_ADDR_free(a: *BIO_ADDR) void;
    pub extern "c" fn BIO_ADDR_family(ap: *const BIO_ADDR) c_int;
    pub extern "c" fn BIO_ADDR_rawaddress(ap: *const BIO_ADDR, p: ?*anyopaque, l: *usize) c_int;
    pub extern "c" fn BIO_ADDR_rawport(ap: *const BIO_ADDR) u16;
    pub extern "c" fn ERR_clear_error() void;
} else struct {
    pub const SSL = struct {};
    pub const SSL_CTX = struct {};
    pub const SSL_TLSEXT_ERR_OK: c_int = 0;
    pub const SSL_TLSEXT_ERR_NOACK: c_int = 3;
    pub fn SSL_CTX_free(_: ?*SSL_CTX) void {}
    pub fn SSL_free(_: ?*SSL) void {}
    pub fn ERR_clear_error() void {}
};

// --------------------------------------------------------------------------------
// QuicServer Implementation
// --------------------------------------------------------------------------------

const OpenSslQuicServer = struct {
    const QuicSniEntry = tls_server.SniEntry(c.SSL_CTX, c.SSL_CTX_free);

    const QuicStreamState = struct {
        id: u64,
        stream: *c.SSL,
        is_uni: bool = false,
        uni_bytes_read: usize = 0,
        read_buf: std.ArrayListUnmanaged(u8) = .empty,
        read_eof: bool = false,
        write_buf: std.ArrayListUnmanaged(u8) = .empty,
        write_off: usize = 0,
        write_ready: bool = false,
        in_flight: bool = false,
        created_ms: i64,

        fn deinit(self: *QuicStreamState, allocator: std.mem.Allocator) void {
            c.SSL_free(self.stream);
            self.read_buf.deinit(allocator);
            self.write_buf.deinit(allocator);
            allocator.destroy(self);
        }
    };

    const QuicConnState = struct {
        id: u64,
        conn: *c.SSL,
        peer_addr: SocketAddr,
        ctrl_stream: ?*c.SSL = null,
        ctrl_buf: [64]u8 = undefined,
        ctrl_len: usize = 0,
        ctrl_off: usize = 0,
        ctrl_sent: bool = false,
        streams: std.AutoArrayHashMapUnmanaged(u64, *QuicStreamState) = .empty,
        in_flight_count: usize = 0,
        last_activity_ms: i64,

        fn deinit(self: *QuicConnState, allocator: std.mem.Allocator) void {
            for (self.streams.values()) |st| st.deinit(allocator);
            self.streams.deinit(allocator);
            if (self.ctrl_stream) |cs| c.SSL_free(cs);
            _ = c.SSL_shutdown_ex(self.conn, c.SSL_SHUTDOWN_FLAG_NO_BLOCK | c.SSL_SHUTDOWN_FLAG_RAPID, null, 0);
            c.SSL_free(self.conn);
            allocator.destroy(self);
        }
    };

    const QuicQueryJob = struct {
        server: *QuicServer,
        conn_id: u64,
        stream_id: u64,
        peer_addr: SocketAddr,
        query: []u8,
        resp_data: ?[]u8 = null,
    };

    fd: i32,
    stop_fd: i32,
    notify_fd: i32,
    addr: SocketAddr,
    iface: ?[]const u8,
    running: std.atomic.Value(bool),
    server_thread: ?std.Thread = null,
    worker_pool: *event_loop.TaskWorkerPool,
    owns_worker_pool: bool = true,
    handler: QueryHandlerFn,
    handler_ctx: *anyopaque,
    idle_timeout_ms: u32,
    max_client_connections: usize = 1024,
    limits: H3ResourceLimits,
    tls_config: tls_server.TlsServerConfig,
    mode: QuicAlpnMode,
    default_ctx: *c.SSL_CTX,
    default_domains: std.ArrayListUnmanaged([]const u8) = .empty,
    sni_entries: std.ArrayListUnmanaged(QuicSniEntry) = .empty,
    listener: *c.SSL,
    connections: std.AutoArrayHashMapUnmanaged(u64, *QuicConnState) = .empty,
    next_id: u64 = 1,
    completed_lock: timer.SpinLock = .{},
    completed_jobs: std.ArrayListUnmanaged(*QuicQueryJob) = .empty,
    scratch_batch: std.ArrayListUnmanaged(*QuicQueryJob) = .empty,
    pending_worker_jobs: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    submitted_jobs: usize = 0,
    resp_pool_ptr: *udp.RespBufPool,
    owned_resp_pool: udp.RespBufPool = .{},
    cached_bio_addr: ?*c.BIO_ADDR = null,
    allocator: std.mem.Allocator,

    fn loadQuicCert(allocator: std.mem.Allocator, ctx: *c.SSL_CTX, cert_path: []const u8, key_path: []const u8) !void {
        const cf_z = try tls_server.dupeZ(allocator, cert_path);
        defer allocator.free(cf_z);
        const kf_z = try tls_server.dupeZ(allocator, key_path);
        defer allocator.free(kf_z);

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

    fn configureQuicCtx(ctx: *c.SSL_CTX, mode: QuicAlpnMode) void {
        _ = c.SSL_CTX_ctrl(ctx, c.SSL_CTRL_SET_MIN_PROTO_VERSION, 0x0304, null);
        _ = c.SSL_CTX_ctrl(ctx, c.SSL_CTRL_SET_SESS_CACHE_SIZE, 1024, null);
        // Enable 0-RTT early data on QUIC server connections
        _ = c.SSL_CTX_set_max_early_data(ctx, 16384);
        _ = c.SSL_CTX_set_options(ctx, c.SSL_OP_NO_ANTI_REPLAY);
        switch (mode) {
            .DoQ => c.SSL_CTX_set_alpn_select_cb(ctx, quicDoqAlpnSelectCb, null),
            .DoH3 => c.SSL_CTX_set_alpn_select_cb(ctx, quicDoH3AlpnSelectCb, null),
        }
    }

    pub fn init(
        allocator: std.mem.Allocator,
        addr: SocketAddr,
        iface: ?[]const u8,
        reuse_port: bool,
        buffer_size: usize,
        idle_timeout_ms: u32,
        tls_config: tls_server.TlsServerConfig,
        mode: QuicAlpnMode,
        handler: QueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*QuicServer {
        return initWithCapacity(allocator, addr, iface, reuse_port, buffer_size, idle_timeout_ms, 1024, tls_config, mode, handler, handler_ctx);
    }

    pub fn initWithCapacity(
        allocator: std.mem.Allocator,
        addr: SocketAddr,
        iface: ?[]const u8,
        reuse_port: bool,
        buffer_size: usize,
        idle_timeout_ms: u32,
        max_client_connections: usize,
        tls_config: tls_server.TlsServerConfig,
        mode: QuicAlpnMode,
        handler: QueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*QuicServer {
        return initWithPools(allocator, addr, iface, reuse_port, buffer_size, idle_timeout_ms, max_client_connections, tls_config, mode, null, handler, handler_ctx);
    }

    pub fn initWithPools(
        allocator: std.mem.Allocator,
        addr: SocketAddr,
        iface: ?[]const u8,
        reuse_port: bool,
        buffer_size: usize,
        idle_timeout_ms: u32,
        max_client_connections: usize,
        tls_config: tls_server.TlsServerConfig,
        mode: QuicAlpnMode,
        shared_pools: ?udp.SharedPools,
        handler: QueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*QuicServer {
        const is_v6 = (addr.ip == .v6);
        const domain: u32 = if (is_v6) linux.AF.INET6 else linux.AF.INET;
        const sock_type: u32 = linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;

        const fd_raw = linux.socket(domain, sock_type, 0);
        if (linux.errno(fd_raw) != .SUCCESS) return error.SocketCreationFailed;
        const fd: i32 = @intCast(fd_raw);
        errdefer _ = linux.close(fd);

        const stop_raw = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(stop_raw) != .SUCCESS) return error.EventFdCreateFailed;
        const stop_fd: i32 = @intCast(stop_raw);
        errdefer _ = linux.close(stop_fd);

        const notify_raw = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(notify_raw) != .SUCCESS) return error.EventFdCreateFailed;
        const notify_fd: i32 = @intCast(notify_raw);
        errdefer _ = linux.close(notify_fd);

        const io_addr = udp.toIoIpAddress(addr);
        utils.configureListenerSocket(fd, io_addr, iface, true, iface != null) catch {
            if (iface != null) return error.AddressNotAvailable;
        };
        utils.setReusePort(fd, reuse_port) catch {};

        if (buffer_size > 0) {
            const buf_sz: c_int = @intCast(@min(buffer_size, std.math.maxInt(c_int)));
            _ = posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVBUF, std.mem.asBytes(&buf_sz)) catch {};
            _ = posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&buf_sz)) catch {};
        }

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

        c.ERR_clear_error();
        const meth = c.OSSL_QUIC_server_method() orelse {
            c.ERR_clear_error();
            return error.OpenSslQuicMethodFailed;
        };
        const default_ctx = c.SSL_CTX_new(meth) orelse {
            c.ERR_clear_error();
            return error.OpenSslCtxNewFailed;
        };
        errdefer c.SSL_CTX_free(default_ctx);
        configureQuicCtx(default_ctx, mode);

        var default_domains: std.ArrayListUnmanaged([]const u8) = .empty;
        errdefer {
            for (default_domains.items) |d| allocator.free(d);
            default_domains.deinit(allocator);
        }

        var sni_entries: std.ArrayListUnmanaged(QuicSniEntry) = .empty;
        errdefer {
            for (sni_entries.items) |*e| e.deinit(allocator);
            sni_entries.deinit(allocator);
        }

        var primary_loaded = false;
        if (tls_config.cert_file) |cf| {
            if (tls_config.key_file) |kf| {
                try loadQuicCert(allocator, default_ctx, cf, kf);
                tls_server.extractCertDomains(allocator, cf, &default_domains) catch {};
                primary_loaded = true;
            }
        }

        for (tls_config.cert_pairs) |cp| {
            const key_path = cp.key orelse cp.cert;
            if (!primary_loaded) {
                try loadQuicCert(allocator, default_ctx, cp.cert, key_path);
                tls_server.extractCertDomains(allocator, cp.cert, &default_domains) catch {};
                primary_loaded = true;
                continue;
            }

            const pair_ctx = c.SSL_CTX_new(meth) orelse {
                c.ERR_clear_error();
                continue;
            };
            configureQuicCtx(pair_ctx, mode);
            if (loadQuicCert(allocator, pair_ctx, cp.cert, key_path)) {
                var entry = QuicSniEntry{ .ctx = pair_ctx };
                errdefer entry.deinit(allocator);
                tls_server.extractCertDomains(allocator, cp.cert, &entry.domains) catch {};
                try sni_entries.append(allocator, entry);
            } else |_| {
                c.ERR_clear_error();
                c.SSL_CTX_free(pair_ctx);
            }
        }

        if (!primary_loaded) {
            return error.NoCertificateConfigured;
        }

        const limits = H3ResourceLimits.fromProfile(tls_config.h3_profile, tls_config.h3_low_memory);

        const owns_worker_pool = (shared_pools == null);
        const worker_pool = if (shared_pools) |sp| sp.worker_pool else try event_loop.TaskWorkerPool.init(allocator, 0);
        errdefer if (owns_worker_pool) worker_pool.deinit();

        const self = try allocator.create(QuicServer);
        errdefer allocator.destroy(self);
        const iface_copy: ?[]const u8 = if (iface) |i| try allocator.dupe(u8, i) else null;
        errdefer if (iface_copy) |ic| allocator.free(ic);

        // Register SNI callback on default_ctx before SSL_new_listener so the listener
        // and accepted QUIC child SSL connections inherit the servername callback.
        const cb_fn = @as(?*const fn () callconv(.c) void, @ptrCast(&quicSniCallback));
        _ = c.SSL_CTX_callback_ctrl(default_ctx, c.SSL_CTRL_SET_TLSEXT_SERVERNAME_CB, cb_fn);
        _ = c.SSL_CTX_ctrl(default_ctx, c.SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG, 0, @ptrCast(self));

        const listener = c.SSL_new_listener(default_ctx, 0) orelse return error.OpenSslNewListenerFailed;
        errdefer c.SSL_free(listener);

        _ = c.SSL_set_value_uint(listener, c.SSL_VALUE_CLASS_GENERIC, c.SSL_VALUE_QUIC_MAX_PENDING_CONNS, limits.client_max_pending);
        const ssl_fd = os_compat.nativeSocketForSsl(fd);
        if (ssl_fd < 0 or c.SSL_set_fd(listener, ssl_fd) != 1) return error.OpenSslSetFdFailed;
        if (c.SSL_listen(listener) != 1) return error.OpenSslListenFailed;

        self.* = .{
            .fd = fd,
            .stop_fd = stop_fd,
            .notify_fd = notify_fd,
            .addr = addr,
            .iface = iface_copy,
            .running = std.atomic.Value(bool).init(true),
            .server_thread = null,
            .worker_pool = worker_pool,
            .owns_worker_pool = owns_worker_pool,
            .handler = handler,
            .handler_ctx = handler_ctx,
            .idle_timeout_ms = if (idle_timeout_ms > 0) idle_timeout_ms else 30000,
            .max_client_connections = if (max_client_connections > 0) max_client_connections else 1024,
            .limits = limits,
            .tls_config = tls_config,
            .mode = mode,
            .default_ctx = default_ctx,
            .default_domains = default_domains,
            .sni_entries = sni_entries,
            .listener = listener,
            .connections = .empty,
            .resp_pool_ptr = if (shared_pools) |sp| sp.resp_pool else undefined,
            .owned_resp_pool = .{},
            .cached_bio_addr = null,
            .allocator = allocator,
        };
        if (shared_pools == null) {
            self.resp_pool_ptr = &self.owned_resp_pool;
        }

        self.server_thread = try std.Thread.spawn(.{ .stack_size = event_loop.getDefaultStackSize() }, serverLoop, .{self});
        return self;
    }

    pub fn deinit(self: *QuicServer) void {
        self.running.store(false, .release);
        const one: u64 = 1;
        _ = posix.system.write(self.stop_fd, std.mem.asBytes(&one).ptr, 8);
        if (self.server_thread) |t| t.join();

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

        for (self.connections.values()) |cs| cs.deinit(self.allocator);
        self.connections.deinit(self.allocator);

        if (self.cached_bio_addr) |ba| {
            c.BIO_ADDR_free(ba);
            self.cached_bio_addr = null;
        }

        _ = c.SSL_shutdown_ex(self.listener, c.SSL_SHUTDOWN_FLAG_NO_BLOCK, null, 0);
        c.SSL_free(self.listener);
        for (self.default_domains.items) |d| self.allocator.free(d);
        self.default_domains.deinit(self.allocator);
        for (self.sni_entries.items) |*e| e.deinit(self.allocator);
        self.sni_entries.deinit(self.allocator);
        c.SSL_CTX_free(self.default_ctx);
        c.ERR_clear_error();

        _ = linux.close(self.fd);
        _ = linux.close(self.stop_fd);
        _ = linux.close(self.notify_fd);

        if (self.iface) |i| self.allocator.free(i);
        self.allocator.destroy(self);
    }

    fn drainSharedWorkerJobs(self: *QuicServer) void {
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
            }
            self.completed_lock.lock();
            while (self.completed_jobs.items.len > 0) {
                const job = self.completed_jobs.orderedRemove(0);
                self.freeQueryJob(job);
            }
            self.completed_lock.unlock();
            std.Thread.yield() catch {};
        }
    }

    fn resolvePeerAddr(self: *QuicServer, conn: *c.SSL) SocketAddr {
        const bio = c.SSL_get_rbio(conn) orelse return self.addr;
        const bio_addr = self.cached_bio_addr orelse blk: {
            const ba = c.BIO_ADDR_new() orelse return self.addr;
            self.cached_bio_addr = ba;
            break :blk ba;
        };

        if (c.BIO_ctrl(bio, c.BIO_CTRL_DGRAM_GET_PEER, 0, @ptrCast(bio_addr)) <= 0) {
            return self.addr;
        }
        const fam = c.BIO_ADDR_family(bio_addr);
        const port_be = c.BIO_ADDR_rawport(bio_addr);
        const port = std.mem.bigToNative(u16, port_be);

        if (fam == linux.AF.INET) {
            var v4: [4]u8 = undefined;
            var len: usize = v4.len;
            if (c.BIO_ADDR_rawaddress(bio_addr, &v4, &len) == 1 and len == 4) {
                return .{ .ip = .{ .v4 = v4 }, .port = port };
            }
        } else if (fam == linux.AF.INET6) {
            var v6: [16]u8 = undefined;
            var len: usize = v6.len;
            if (c.BIO_ADDR_rawaddress(bio_addr, &v6, &len) == 1 and len == 16) {
                return .{ .ip = .{ .v6 = v6 }, .port = port };
            }
        }
        return self.addr;
    }

    fn timevalToPollMs(tv: c.Timeval) i32 {
        if (tv.tv_sec < 0) return 0;
        if (tv.tv_sec >= STREAM_CLEANUP_INTERVAL_MS) return @intCast(STREAM_CLEANUP_INTERVAL_MS);
        const sec_ms: i64 = @as(i64, tv.tv_sec) * 1000;
        const usec_ms: i64 = if (tv.tv_usec > 0) @divTrunc(@as(i64, tv.tv_usec) + 999, 1000) else 0;
        const total = sec_ms + usec_ms;
        if (total > STREAM_CLEANUP_INTERVAL_MS) return @intCast(STREAM_CLEANUP_INTERVAL_MS);
        return @intCast(@max(total, 0));
    }

    fn serverLoop(self: *QuicServer) void {
        var last_cleanup_ms = timer.nowMs();

        while (self.running.load(.acquire)) {
            var pfds = [3]linux.pollfd{
                .{ .fd = self.fd, .events = linux.POLL.IN, .revents = 0 },
                .{ .fd = self.stop_fd, .events = linux.POLL.IN, .revents = 0 },
                .{ .fd = self.notify_fd, .events = linux.POLL.IN, .revents = 0 },
            };

            var poll_ms: i32 = -1;
            var tv: c.Timeval = .{ .tv_sec = 0, .tv_usec = 0 };
            var is_inf: c_int = 0;
            if (c.SSL_get_event_timeout(self.listener, &tv, &is_inf) == 1 and is_inf == 0) {
                poll_ms = timevalToPollMs(tv);
            }
            if (self.connections.count() > 0) {
                const sweep_ms: i32 = @intCast(STREAM_CLEANUP_INTERVAL_MS);
                if (poll_ms < 0 or sweep_ms < poll_ms) poll_ms = sweep_ms;
                for (self.connections.values()) |cs| {
                    is_inf = 0;
                    if (c.SSL_get_event_timeout(cs.conn, &tv, &is_inf) == 1 and is_inf == 0) {
                        const ms = timevalToPollMs(tv);
                        if (ms < poll_ms) poll_ms = ms;
                        if (poll_ms == 0) break;
                    }
                }
            }
            const poll_rc = linux.poll(&pfds, 3, poll_ms);
            const p_err = linux.errno(poll_rc);
            if (p_err != .SUCCESS) {
                if (p_err == .INTR) continue;
                break;
            }
            if (poll_rc > 0) {
                if ((pfds[1].revents & (linux.POLL.IN | linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL)) != 0) break;

                if ((pfds[2].revents & linux.POLL.IN) != 0) {
                    self.handleCompletedJobs();
                }
            }

            // Drive QUIC listener I/O and timers
            _ = c.SSL_handle_events(self.listener);

            // Accept incoming QUIC connections
            while (c.SSL_accept_connection(self.listener, c.SSL_ACCEPT_CONNECTION_NO_BLOCK)) |conn| {
                if (self.max_client_connections > 0 and self.connections.count() >= self.max_client_connections) {
                    _ = c.SSL_shutdown_ex(conn, c.SSL_SHUTDOWN_FLAG_NO_BLOCK | c.SSL_SHUTDOWN_FLAG_RAPID, null, 0);
                    c.SSL_free(conn);
                    continue;
                }
                _ = c.SSL_set_value_uint(conn, c.SSL_VALUE_CLASS_GENERIC, c.SSL_VALUE_QUIC_IDLE_TIMEOUT, self.idle_timeout_ms);

                const cs = self.allocator.create(QuicConnState) catch {
                    _ = c.SSL_shutdown_ex(conn, c.SSL_SHUTDOWN_FLAG_NO_BLOCK, null, 0);
                    c.SSL_free(conn);
                    continue;
                };
                const cid = self.next_id;
                self.next_id +%= 1;

                cs.* = .{
                    .id = cid,
                    .conn = conn,
                    .peer_addr = self.resolvePeerAddr(conn),
                    .last_activity_ms = timer.nowMs(),
                };

                if (self.mode == .DoH3) {
                    if (c.SSL_new_stream(conn, c.SSL_STREAM_FLAG_UNI | c.SSL_STREAM_FLAG_NO_BLOCK)) |ctrl| {
                        if (encodeH3ServerControlStream(&cs.ctrl_buf, self.limits.max_header_list_size)) |enc| {
                            cs.ctrl_stream = ctrl;
                            cs.ctrl_len = enc.len;
                        } else |_| {
                            c.SSL_free(ctrl);
                        }
                    }
                }

                self.connections.put(self.allocator, cid, cs) catch {
                    cs.deinit(self.allocator);
                };
            }

            const now = timer.nowMs();
            const do_sweep = (now - last_cleanup_ms >= STREAM_CLEANUP_INTERVAL_MS);
            if (do_sweep) last_cleanup_ms = now;

            // Drive each active connection and its non-blocking streams
            var ci: usize = 0;
            while (ci < self.connections.count()) {
                const cs = self.connections.values()[ci];
                var made_quic_write = false;

                // Retry opening HTTP/3 server control stream if handshake was not ready on accept
                if (self.mode == .DoH3 and cs.ctrl_stream == null and !cs.ctrl_sent) {
                    if (c.SSL_new_stream(cs.conn, c.SSL_STREAM_FLAG_UNI | c.SSL_STREAM_FLAG_NO_BLOCK)) |ctrl| {
                        if (encodeH3ServerControlStream(&cs.ctrl_buf, self.limits.max_header_list_size)) |enc| {
                            cs.ctrl_stream = ctrl;
                            cs.ctrl_len = enc.len;
                            cs.ctrl_off = 0;
                        } else |_| {
                            c.SSL_free(ctrl);
                        }
                    }
                }

                // Flush server HTTP/3 control + SETTINGS stream if pending
                var ctrl_failed = false;
                if (cs.ctrl_stream) |ctrl| {
                    while (cs.ctrl_off < cs.ctrl_len) {
                        const rem = cs.ctrl_buf[cs.ctrl_off..cs.ctrl_len];
                        const w = c.SSL_write(ctrl, rem.ptr, @intCast(rem.len));
                        if (w > 0) {
                            made_quic_write = true;
                            cs.ctrl_off += @intCast(w);
                        } else {
                            const err = c.SSL_get_error(ctrl, w);
                            if (err != c.SSL_ERROR_WANT_WRITE and err != c.SSL_ERROR_WANT_READ) {
                                ctrl_failed = true;
                            }
                            break;
                        }
                    }
                    if (!ctrl_failed and cs.ctrl_off >= cs.ctrl_len and cs.ctrl_len > 0) {
                        cs.ctrl_sent = true;
                    }
                }
                if (ctrl_failed) {
                    self.connections.swapRemoveAt(ci);
                    cs.deinit(self.allocator);
                    continue;
                }

                // Accept newly opened client streams (bidi & uni)
                while (c.SSL_accept_stream(cs.conn, c.SSL_ACCEPT_STREAM_NO_BLOCK)) |stream| {
                    if (cs.streams.count() >= MAX_STREAMS_PER_CONN) {
                        const reset_args = c.SSL_STREAM_RESET_ARGS{ .quic_error_code = 0 };
                        _ = c.SSL_stream_reset(stream, &reset_args, @sizeOf(c.SSL_STREAM_RESET_ARGS));
                        c.SSL_free(stream);
                        continue;
                    }
                    const st_type = c.SSL_get_stream_type(stream);
                    const is_uni = (st_type == c.SSL_STREAM_TYPE_READ);
                    if (self.mode == .DoQ and st_type != c.SSL_STREAM_TYPE_BIDI) {
                        const reset_args = c.SSL_STREAM_RESET_ARGS{ .quic_error_code = 0 };
                        _ = c.SSL_stream_reset(stream, &reset_args, @sizeOf(c.SSL_STREAM_RESET_ARGS));
                        c.SSL_free(stream);
                        continue;
                    }
                    if (is_uni) {
                        var uni_count: usize = 0;
                        for (cs.streams.values()) |existing| {
                            if (existing.is_uni) uni_count += 1;
                        }
                        if (uni_count >= 4) {
                            const reset_args = c.SSL_STREAM_RESET_ARGS{ .quic_error_code = 0 };
                            _ = c.SSL_stream_reset(stream, &reset_args, @sizeOf(c.SSL_STREAM_RESET_ARGS));
                            c.SSL_free(stream);
                            continue;
                        }
                    }

                    const st = self.allocator.create(QuicStreamState) catch {
                        c.SSL_free(stream);
                        continue;
                    };
                    const sid = self.next_id;
                    self.next_id +%= 1;
                    st.* = .{
                        .id = sid,
                        .stream = stream,
                        .is_uni = is_uni,
                        .created_ms = now,
                    };
                    cs.streams.put(self.allocator, sid, st) catch {
                        st.deinit(self.allocator);
                        continue;
                    };
                    cs.last_activity_ms = now;
                }

                // Process streams on this connection
                var si: usize = 0;
                while (si < cs.streams.count()) {
                    const st = cs.streams.values()[si];
                    if (self.driveStream(cs, st, now, do_sweep, &made_quic_write)) {
                        si += 1;
                    } else {
                        if (st.in_flight) {
                            st.in_flight = false;
                            if (cs.in_flight_count > 0) cs.in_flight_count -= 1;
                        }
                        cs.streams.swapRemoveAt(si);
                        st.deinit(self.allocator);
                    }
                }

                // Flush any queued QUIC frames/writes if a write occurred
                if (made_quic_write) {
                    _ = c.SSL_handle_events(cs.conn);
                }

                // Check proper QUIC close info + idle timeout
                var close_info = std.mem.zeroes(c.SSL_CONN_CLOSE_INFO);
                const is_closed = c.SSL_get_conn_close_info(cs.conn, &close_info, @sizeOf(c.SSL_CONN_CLOSE_INFO)) == 1;
                const idle_expired = (cs.in_flight_count == 0) and (now - cs.last_activity_ms >= @as(i64, @intCast(self.idle_timeout_ms)));
                if (is_closed or idle_expired) {
                    self.connections.swapRemoveAt(ci);
                    cs.deinit(self.allocator);
                    continue;
                }
                ci += 1;
            }
        }
    }

    fn driveStream(self: *QuicServer, cs: *QuicConnState, st: *QuicStreamState, now: i64, do_sweep: bool, made_quic_write: *bool) bool {
        // Client unidirectional HTTP/3 streams (control / QPACK encoder / QPACK decoder): drain into stack buffer
        if (st.is_uni) {
            const max_uni_per_tick: usize = 16 * 1024;
            const max_uni_total: usize = 64 * 1024;
            var discard: [4096]u8 = undefined;
            var drained_this_tick: usize = 0;
            while (!st.read_eof and drained_this_tick < max_uni_per_tick) {
                const to_read = @min(discard.len, max_uni_per_tick - drained_this_tick);
                const n = c.SSL_read(st.stream, &discard, @intCast(to_read));
                if (n > 0) {
                    const read_n: usize = @intCast(n);
                    drained_this_tick += read_n;
                    st.uni_bytes_read += read_n;
                    cs.last_activity_ms = now;
                    if (st.uni_bytes_read > max_uni_total) {
                        return false;
                    }
                    continue;
                }
                const err = c.SSL_get_error(st.stream, n);
                const r_state = c.SSL_get_stream_read_state(st.stream);
                if (err == c.SSL_ERROR_ZERO_RETURN or r_state == c.SSL_STREAM_STATE_FINISHED) {
                    st.read_eof = true;
                    break;
                }
                if (r_state == c.SSL_STREAM_STATE_RESET_REMOTE or r_state == c.SSL_STREAM_STATE_CONN_CLOSED) {
                    return false;
                }
                if (err == c.SSL_ERROR_WANT_READ or err == c.SSL_ERROR_WANT_WRITE) {
                    break;
                }
                return false;
            }
            return !st.read_eof;
        }

        // 1. Read incoming bytes non-blockingly
        if (!st.read_eof and !st.in_flight and !st.write_ready) {
            const max_read: usize = switch (self.mode) {
                .DoQ => 2 + DNS_MAX_PACKET_SIZE,
                .DoH3 => @intCast(@min(self.limits.max_stream_data, @as(u64, DNS_MAX_PACKET_SIZE) + self.limits.max_header_list_size)),
            };
            var tmp: [4096]u8 = undefined;
            var read_progressed = false;
            while (st.read_buf.items.len < max_read) {
                const n = c.SSL_read(st.stream, &tmp, @intCast(@min(tmp.len, max_read - st.read_buf.items.len)));
                if (n > 0) {
                    st.read_buf.appendSlice(self.allocator, tmp[0..@intCast(n)]) catch return false;
                    cs.last_activity_ms = now;
                    read_progressed = true;
                    continue;
                }
                const err = c.SSL_get_error(st.stream, n);
                const r_state = c.SSL_get_stream_read_state(st.stream);
                if (err == c.SSL_ERROR_ZERO_RETURN or r_state == c.SSL_STREAM_STATE_FINISHED) {
                    st.read_eof = true;
                    read_progressed = true;
                    break;
                }
                if (r_state == c.SSL_STREAM_STATE_RESET_REMOTE or r_state == c.SSL_STREAM_STATE_CONN_CLOSED) {
                    return false;
                }
                if (err == c.SSL_ERROR_WANT_READ or err == c.SSL_ERROR_WANT_WRITE) {
                    break;
                }
                return false;
            }

            if (st.read_buf.items.len >= max_read and !st.read_eof) {
                var probe: [1]u8 = undefined;
                const n = c.SSL_read(st.stream, &probe, 1);
                if (n > 0) {
                    if (!self.queueStreamError(st, 413)) return false;
                    read_progressed = false;
                } else {
                    const err = c.SSL_get_error(st.stream, n);
                    const r_state = c.SSL_get_stream_read_state(st.stream);
                    if (err == c.SSL_ERROR_ZERO_RETURN or r_state == c.SSL_STREAM_STATE_FINISHED) {
                        st.read_eof = true;
                        read_progressed = true;
                    } else if (r_state == c.SSL_STREAM_STATE_RESET_REMOTE or r_state == c.SSL_STREAM_STATE_CONN_CLOSED) {
                        return false;
                    } else if (err != c.SSL_ERROR_WANT_READ and err != c.SSL_ERROR_WANT_WRITE) {
                        return false;
                    }
                }
            }

            // Try framing / decoding request only when new bytes or EOF arrived
            if (read_progressed) {
                if (!self.tryDispatchStream(cs, st)) {
                    return false;
                }
            }
        }

        // 2. Write outgoing response non-blockingly
        if (st.write_ready) {
            while (st.write_off < st.write_buf.items.len) {
                const rem = st.write_buf.items[st.write_off..];
                const w = c.SSL_write(st.stream, rem.ptr, @intCast(rem.len));
                if (w > 0) {
                    made_quic_write.* = true;
                    st.write_off += @intCast(w);
                    cs.last_activity_ms = now;
                    st.created_ms = now;
                    continue;
                }
                const err = c.SSL_get_error(st.stream, w);
                if (err == c.SSL_ERROR_WANT_WRITE or err == c.SSL_ERROR_WANT_READ) {
                    break;
                }
                return false;
            }
            if (st.write_off >= st.write_buf.items.len) {
                _ = c.SSL_stream_conclude(st.stream, 0);
                made_quic_write.* = true;
                return false; // Response complete -> remove & free stream
            }
        }

        // 3. Enforce per-stream timeout cleanup
        if (do_sweep and !st.in_flight and (now - st.created_ms >= @as(i64, @intCast(self.limits.stream_timeout_ms)))) {
            return false;
        }
        return true;
    }

    fn queueStreamError(self: *QuicServer, st: *QuicStreamState, status_code: u16) bool {
        if (self.mode == .DoH3) {
            var err_buf: [256]u8 = undefined;
            const enc = encodeH3Response(&err_buf, "", status_code) catch return false;
            st.write_buf.appendSlice(self.allocator, enc) catch return false;
            st.read_buf.clearAndFree(self.allocator);
            st.write_ready = true;
            st.created_ms = timer.nowMs();
            return true;
        }
        return false;
    }

    fn tryDispatchStream(self: *QuicServer, cs: *QuicConnState, st: *QuicStreamState) bool {
        var query_alloc: []u8 = undefined;
        switch (self.mode) {
            .DoQ => {
                if (st.read_buf.items.len < 2) return !st.read_eof;
                const q_len = (@as(usize, st.read_buf.items[0]) << 8) | @as(usize, st.read_buf.items[1]);
                if (q_len < 12 or q_len > DNS_MAX_PACKET_SIZE) return false;
                if (st.read_buf.items.len < 2 + q_len) return !st.read_eof;
                query_alloc = self.allocator.alloc(u8, q_len) catch return false;
                @memcpy(query_alloc, st.read_buf.items[2 .. 2 + q_len]);
            },
            .DoH3 => {
                const dec_opt = decodeH3RequestWithLimits(
                    self.allocator,
                    st.read_buf.items,
                    self.tls_config.doh_path,
                    self.limits.max_header_list_size,
                    st.read_eof,
                ) catch |err| {
                    const code: u16 = switch (err) {
                        error.NotFound => 404,
                        error.MethodNotAllowed => 405,
                        error.PayloadTooLarge => 413,
                        error.UnsupportedMediaType => 415,
                        else => 400,
                    };
                    return self.queueStreamError(st, code);
                };
                query_alloc = dec_opt orelse return !st.read_eof;
            },
        }

        const job = self.allocator.create(QuicQueryJob) catch {
            self.allocator.free(query_alloc);
            return false;
        };
        job.* = .{
            .server = self,
            .conn_id = cs.id,
            .stream_id = st.id,
            .peer_addr = cs.peer_addr,
            .query = query_alloc,
            .resp_data = null,
        };

        self.completed_lock.lock();
        self.completed_jobs.ensureTotalCapacity(self.allocator, self.submitted_jobs + 1) catch {
            self.completed_lock.unlock();
            self.allocator.free(query_alloc);
            self.allocator.destroy(job);
            return false;
        };
        self.submitted_jobs += 1;
        self.completed_lock.unlock();

        st.in_flight = true;
        cs.in_flight_count += 1;
        _ = self.pending_worker_jobs.fetchAdd(1, .monotonic);
        self.worker_pool.submit(executeQueryJob, @ptrCast(job)) catch {
            _ = self.pending_worker_jobs.fetchSub(1, .monotonic);
            self.completed_lock.lock();
            if (self.submitted_jobs > 0) self.submitted_jobs -= 1;
            self.completed_lock.unlock();
            self.allocator.free(query_alloc);
            self.allocator.destroy(job);
            st.in_flight = false;
            if (cs.in_flight_count > 0) cs.in_flight_count -= 1;
            return false;
        };
        st.read_buf.clearAndFree(self.allocator);
        return true;
    }

    fn executeQueryJob(ctx: *anyopaque) void {
        const job: *QuicQueryJob = @ptrCast(@alignCast(ctx));
        const self = job.server;
        defer _ = self.pending_worker_jobs.fetchSub(1, .release);

        // DNS resolution executes on worker thread outside serverLoop with NO lock held
        if (self.resp_pool_ptr.acquire(self.allocator, DNS_MAX_PACKET_SIZE)) |resp_buf| {
            defer self.resp_pool_ptr.release(self.allocator, resp_buf);
            if (self.handler(self.handler_ctx, job.query, job.peer_addr, false, resp_buf)) |r_len| {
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

    fn cleanupPendingJob(ctx: *anyopaque) void {
        const job: *QuicQueryJob = @ptrCast(@alignCast(ctx));
        job.server.freeQueryJob(job);
    }

    fn freeQueryJob(self: *QuicServer, job: *QuicQueryJob) void {
        self.allocator.free(job.query);
        if (job.resp_data) |rd| self.allocator.free(rd);
        self.allocator.destroy(job);
    }

    fn closeAndRemoveStream(self: *QuicServer, cs: *QuicConnState, st: *QuicStreamState) void {
        if (st.in_flight) {
            st.in_flight = false;
            if (cs.in_flight_count > 0) cs.in_flight_count -= 1;
        }
        _ = c.SSL_stream_conclude(st.stream, 0);
        _ = cs.streams.swapRemove(st.id);
        st.deinit(self.allocator);
    }

    fn finishCompletedJob(self: *QuicServer, job: *QuicQueryJob) void {
        defer self.freeQueryJob(job);

        const cs = self.connections.get(job.conn_id) orelse return;
        const st = cs.streams.get(job.stream_id) orelse return;
        if (st.in_flight) {
            st.in_flight = false;
            if (cs.in_flight_count > 0) cs.in_flight_count -= 1;
        }
        cs.last_activity_ms = timer.nowMs();

        switch (self.mode) {
            .DoQ => {
                if (job.resp_data) |resp_slice| {
                    if (resp_slice.len > 0 and resp_slice.len <= DNS_MAX_PACKET_SIZE) {
                        const r_len_u16: u16 = @intCast(resp_slice.len);
                        const prefix = [2]u8{ @intCast(r_len_u16 >> 8), @intCast(r_len_u16 & 0xFF) };
                        st.write_buf.ensureUnusedCapacity(self.allocator, 2 + resp_slice.len) catch {
                            self.closeAndRemoveStream(cs, st);
                            return;
                        };
                        st.write_buf.appendSliceAssumeCapacity(&prefix);
                        st.write_buf.appendSliceAssumeCapacity(resp_slice);
                        st.write_ready = true;
                        st.created_ms = timer.nowMs();
                        return;
                    }
                }
                self.closeAndRemoveStream(cs, st);
            },
            .DoH3 => {
                if (job.resp_data) |resp_slice| {
                    if (resp_slice.len > 0 and resp_slice.len <= DNS_MAX_PACKET_SIZE) {
                        var qpack_buf: [160]u8 = undefined;
                        var qp_len: usize = 4;
                        qpack_buf[0] = 0x00; // RIC=0
                        qpack_buf[1] = 0x00; // Base=0
                        qpack_buf[2] = 0xD9; // :status 200
                        qpack_buf[3] = 0xEC; // content-type: application/dns-message

                        var hdr_buf: [256]u8 = undefined;
                        const hdr_ok: ?[]const u8 = blk: {
                            var len_str_buf: [24]u8 = undefined;
                            const len_str = std.fmt.bufPrint(&len_str_buf, "{d}", .{resp_slice.len}) catch break :blk null;
                            qpack_buf[qp_len] = 0x54;
                            qp_len += 1;
                            qp_len += tls_server.encodePrefixedInt(qpack_buf[qp_len..], len_str.len, 7, 0x00) catch break :blk null;
                            if (qp_len + len_str.len > qpack_buf.len) break :blk null;
                            @memcpy(qpack_buf[qp_len .. qp_len + len_str.len], len_str);
                            qp_len += len_str.len;

                            appendQpackLiteralNameVal(&qpack_buf, &qp_len, "cache-control", "max-age=0") catch break :blk null;
                            appendQpackLiteralNameVal(&qpack_buf, &qp_len, "access-control-allow-origin", "*") catch break :blk null;

                            var pos: usize = 0;
                            pos += writeVarInt(hdr_buf[pos..], 0x01) catch break :blk null;
                            pos += writeVarInt(hdr_buf[pos..], qp_len) catch break :blk null;
                            if (pos + qp_len > hdr_buf.len) break :blk null;
                            @memcpy(hdr_buf[pos .. pos + qp_len], qpack_buf[0..qp_len]);
                            pos += qp_len;

                            pos += writeVarInt(hdr_buf[pos..], 0x00) catch break :blk null;
                            pos += writeVarInt(hdr_buf[pos..], resp_slice.len) catch break :blk null;
                            break :blk hdr_buf[0..pos];
                        };
                        if (hdr_ok) |hdr| {
                            st.write_buf.ensureUnusedCapacity(self.allocator, hdr.len + resp_slice.len) catch {
                                self.closeAndRemoveStream(cs, st);
                                return;
                            };
                            st.write_buf.appendSliceAssumeCapacity(hdr);
                            st.write_buf.appendSliceAssumeCapacity(resp_slice);
                            st.write_ready = true;
                            st.created_ms = timer.nowMs();
                            return;
                        }
                    }
                }
                if (!self.queueStreamError(st, 503)) {
                    self.closeAndRemoveStream(cs, st);
                }
            },
        }
    }

    fn handleCompletedJobs(self: *QuicServer) void {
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

        self.scratch_batch.clearRetainingCapacity();
        if (event_loop.swapCompletedBatch(*QuicQueryJob, self.allocator, &self.completed_lock, &self.completed_jobs, &self.submitted_jobs, &self.scratch_batch)) {
            var processed: usize = 0;
            defer {
                for (self.scratch_batch.items[processed..]) |rem| self.freeQueryJob(rem);
                self.scratch_batch.clearRetainingCapacity();
            }
            for (self.scratch_batch.items) |job| {
                processed += 1;
                self.finishCompletedJob(job);
            }
            return;
        }

        while (true) {
            const job_opt: ?*QuicQueryJob = blk: {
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

    fn quicSniCallback(ssl: ?*c.SSL, ad: ?*c_int, arg: ?*anyopaque) callconv(.c) c_int {
        if (ssl == null or arg == null) return c.SSL_TLSEXT_ERR_NOACK;
        const server: *QuicServer = @ptrCast(@alignCast(arg.?));
        const sni_c = c.SSL_get_servername(ssl.?, c.TLSEXT_NAMETYPE_host_name);

        if (sni_c) |name_ptr| {
            const sni = std.mem.span(name_ptr);
            for (server.sni_entries.items) |entry| {
                if (entry.matches(sni)) {
                    _ = c.SSL_set_SSL_CTX(ssl.?, entry.ctx);
                    if (c.SSL_CTX_get0_certificate(entry.ctx)) |cert| {
                        _ = c.SSL_use_certificate(ssl.?, cert);
                    }
                    if (c.SSL_CTX_get0_privatekey(entry.ctx)) |pkey| {
                        _ = c.SSL_use_PrivateKey(ssl.?, pkey);
                    }
                    var chain_ptr: ?*anyopaque = null;
                    if (c.SSL_CTX_ctrl(entry.ctx, c.SSL_CTRL_GET_CHAIN_CERTS, 0, @ptrCast(&chain_ptr)) == 1 and chain_ptr != null) {
                        _ = c.SSL_ctrl(ssl.?, c.SSL_CTRL_CHAIN, 1, chain_ptr);
                    } else {
                        _ = c.SSL_ctrl(ssl.?, c.SSL_CTRL_CHAIN, 0, null);
                    }
                    return c.SSL_TLSEXT_ERR_OK;
                }
            }
            if (tls_server.matchesDomainList(server.default_domains.items, sni)) {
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
};

const DisabledQuicServer = struct {
    pub fn init(
        _: std.mem.Allocator,
        _: SocketAddr,
        _: ?[]const u8,
        _: bool,
        _: usize,
        _: u32,
        _: tls_server.TlsServerConfig,
        _: QuicAlpnMode,
        _: QueryHandlerFn,
        _: *anyopaque,
    ) !*QuicServer {
        return error.QuicDisabled;
    }
    pub fn initWithCapacity(
        _: std.mem.Allocator,
        _: SocketAddr,
        _: ?[]const u8,
        _: bool,
        _: usize,
        _: u32,
        _: usize,
        _: tls_server.TlsServerConfig,
        _: QuicAlpnMode,
        _: QueryHandlerFn,
        _: *anyopaque,
    ) !*QuicServer {
        return error.QuicDisabled;
    }
    pub fn initWithPools(
        _: std.mem.Allocator,
        _: SocketAddr,
        _: ?[]const u8,
        _: bool,
        _: usize,
        _: u32,
        _: usize,
        _: tls_server.TlsServerConfig,
        _: QuicAlpnMode,
        _: ?udp.SharedPools,
        _: QueryHandlerFn,
        _: *anyopaque,
    ) !*QuicServer {
        return error.QuicDisabled;
    }
    pub fn deinit(_: *QuicServer) void {}
};

pub const QuicServer = if (!enable_server_quic)
    DisabledQuicServer
else if (is_wolfssl)
    quic_server_ngtcp2.QuicServer
else
    OpenSslQuicServer;

fn quicDoqAlpnSelectCb(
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
        if (std.mem.eql(u8, proto, "doq")) {
            out.* = proto.ptr;
            outlen.* = len;
            return c.SSL_TLSEXT_ERR_OK;
        }
        i += 1 + len;
    }
    return c.SSL_TLSEXT_ERR_NOACK;
}

fn quicDoH3AlpnSelectCb(
    _: ?*c.SSL,
    out: [*c][*c]const u8,
    outlen: [*c]u8,
    in: [*c]const u8,
    inlen: c_uint,
    _: ?*anyopaque,
) callconv(.c) c_int {
    var fallback_ptr: ?[*]const u8 = null;
    var fallback_len: u8 = 0;
    const drafts = [_][]const u8{ "h3-32", "h3-31", "h3-30", "h3-29" };

    var i: usize = 0;
    while (i < inlen) {
        const len = in[i];
        if (i + 1 + len > inlen) break;
        const proto = in[i + 1 .. i + 1 + len];
        if (std.mem.eql(u8, proto, "h3")) {
            out.* = proto.ptr;
            outlen.* = len;
            return c.SSL_TLSEXT_ERR_OK;
        }
        for (drafts) |d| {
            if (std.mem.eql(u8, proto, d) and fallback_ptr == null) {
                fallback_ptr = proto.ptr;
                fallback_len = len;
            }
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

// --------------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------------

test "DoQ framing: 2-byte length-prefix parse and format" {
    const raw_query = [_]u8{ 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    var stream_buf: [14]u8 = undefined;
    stream_buf[0] = 0;
    stream_buf[1] = @intCast(raw_query.len);
    @memcpy(stream_buf[2..], &raw_query);

    const len = (@as(usize, stream_buf[0]) << 8) | @as(usize, stream_buf[1]);
    try std.testing.expectEqual(@as(usize, 12), len);
    try std.testing.expectEqualSlices(u8, &raw_query, stream_buf[2..]);
}

test "HTTP/3 DoH3 request/response helpers, QPACK fixes, and DATA append" {
    const allocator = std.testing.allocator;

    // 1. Test encodeH3Response 200 OK includes content-length, cache-control, access-control-allow-origin
    const dns_resp = [_]u8{ 0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 };
    var resp_buf: [1024]u8 = undefined;
    const enc200 = try encodeH3Response(&resp_buf, &dns_resp, 200);

    try std.testing.expectEqual(@as(u8, 0x01), enc200[0]); // HEADERS
    const hdr_len_vi = try readVarInt(enc200[1..]);
    const hdr_start = 1 + hdr_len_vi.len;
    const hdr_len: usize = @intCast(hdr_len_vi.val);
    const hdr_block = enc200[hdr_start .. hdr_start + hdr_len];
    try std.testing.expectEqual(@as(u8, 0xD9), hdr_block[2]); // :status 200
    try std.testing.expectEqual(@as(u8, 0xEC), hdr_block[3]); // content-type: application/dns-message
    try std.testing.expect(std.mem.indexOf(u8, hdr_block, "cache-control") != null);
    try std.testing.expect(std.mem.indexOf(u8, hdr_block, "max-age=0") != null);
    try std.testing.expect(std.mem.indexOf(u8, hdr_block, "access-control-allow-origin") != null);
    const data_off = hdr_start + hdr_len;
    try std.testing.expectEqual(@as(u8, 0x00), enc200[data_off]); // DATA frame
    try std.testing.expectEqual(@as(u8, 0x0C), enc200[data_off + 1]);
    try std.testing.expectEqualSlices(u8, &dns_resp, enc200[data_off + 2 .. data_off + 2 + dns_resp.len]);

    // 2. Test encodeH3Response 400 and 503
    var err_buf: [256]u8 = undefined;
    const enc400 = try encodeH3Response(&err_buf, "", 400);
    try std.testing.expectEqual(@as(u8, 0x01), enc400[0]);
    const enc503 = try encodeH3Response(&err_buf, "", 503);
    try std.testing.expectEqual(@as(u8, 0x01), enc503[0]);
    try std.testing.expectEqual(@as(u8, 0xDC), enc503[4]); // :status 503 (QPACK static index 28)

    // 3. Test decodeH3Request GET ?dns=... with URL-encoded '=' (%3D) and literal name RFC 9204 §4.5.6 (0x20)
    const raw_query = [_]u8{ 0xde, 0xad, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    var b64_buf: [64]u8 = undefined;
    const encoded_b64 = std.base64.url_safe_no_pad.Encoder.encode(&b64_buf, &raw_query);

    var path_buf: [128]u8 = undefined;
    const full_path = try std.fmt.bufPrint(&path_buf, "/dns-query?dns={s}%3D%3D", .{encoded_b64});

    var h3_req_buf: [256]u8 = undefined;
    h3_req_buf[0] = 0x01; // HEADERS frame
    const qpack_block_len: u8 = @intCast(2 + 1 + 1 + 1 + full_path.len);
    h3_req_buf[1] = qpack_block_len;
    h3_req_buf[2] = 0x00; // RIC
    h3_req_buf[3] = 0x00; // Base
    h3_req_buf[4] = 0xD1; // :method GET (static index 17)
    h3_req_buf[5] = 0x51; // literal with static name ref 1 (:path)
    h3_req_buf[6] = @intCast(full_path.len);
    @memcpy(h3_req_buf[7 .. 7 + full_path.len], full_path);

    const decoded_query = (try decodeH3Request(allocator, h3_req_buf[0 .. 2 + qpack_block_len], "/dns-query")).?;
    defer allocator.free(decoded_query);
    try std.testing.expectEqualSlices(u8, &raw_query, decoded_query);

    // 4. Test POST with QPACK 0x70 (N=1), 0x20 (3-bit name prefix), 0xEC (content-type), and 2 DATA frames appended
    var post_stream: std.ArrayListUnmanaged(u8) = .empty;
    defer post_stream.deinit(allocator);
    var post_hdrs: std.ArrayListUnmanaged(u8) = .empty;
    defer post_hdrs.deinit(allocator);
    try post_hdrs.appendSlice(allocator, &.{ 0x00, 0x00 }); // RIC=0, Base=0
    try post_hdrs.append(allocator, 0xC0 | 20); // :method POST
    try post_hdrs.appendSlice(allocator, &.{ 0x71, 10 }); // N=1, static ref 1 (:path)
    try post_hdrs.appendSlice(allocator, "/dns-query");
    // Literal name ":scheme" via 0x20 (3-bit prefix int 7 -> 0x27, 0x00) + "https"
    try post_hdrs.appendSlice(allocator, &.{ 0x20 | 0x07, 0x00 });
    try post_hdrs.appendSlice(allocator, ":scheme");
    try post_hdrs.append(allocator, 5);
    try post_hdrs.appendSlice(allocator, "https");
    try post_hdrs.append(allocator, 0xEC); // content-type: application/dns-message

    try post_stream.appendSlice(allocator, &.{ 0x01, @intCast(post_hdrs.items.len) });
    try post_stream.appendSlice(allocator, post_hdrs.items);
    // Split 12-byte query across two DATA frames (6 + 6)
    try post_stream.appendSlice(allocator, &.{ 0x00, 6 });
    try post_stream.appendSlice(allocator, raw_query[0..6]);
    try post_stream.appendSlice(allocator, &.{ 0x00, 6 });
    try post_stream.appendSlice(allocator, raw_query[6..12]);

    const decoded_post = (try decodeH3Request(allocator, post_stream.items, "/dns-query")).?;
    defer allocator.free(decoded_post);
    try std.testing.expectEqualSlices(u8, &raw_query, decoded_post);
}

test "decodeQpackInt rejects shift overflow and readQpackString bounds-checks huge lengths" {
    const allocator = std.testing.allocator;
    // Unterminated huge varint exceeding 63 bits of shift
    const bad = [_]u8{ 0x7F, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01 };
    try std.testing.expectError(error.IntegerOverflow, decodeQpackInt(&bad, 7));

    // String length > 2^32 (no 32-bit intCast panic)
    const huge_str = [_]u8{ 0x7F, 0x80, 0x80, 0x80, 0x80, 0x10 };
    try std.testing.expectError(error.UnexpectedEof, readQpackString(allocator, &huge_str));
    const huge_name = [_]u8{ 0x27, 0x80, 0x80, 0x80, 0x80, 0x10 };
    try std.testing.expectError(error.UnexpectedEof, readQpackNameLiteral(allocator, &huge_name));
}

test "QuicServer control stream encoding and disabled/no-cert checks" {
    var ctrl_buf: [64]u8 = undefined;
    const ctrl = try encodeH3ServerControlStream(&ctrl_buf, 8192);
    try std.testing.expectEqual(@as(u8, 0x00), ctrl[0]); // Uni Control stream
    try std.testing.expectEqual(@as(u8, 0x04), ctrl[1]); // SETTINGS frame

    const allocator = std.testing.allocator;
    const sa = SocketAddr.parse("127.0.0.1:0", 0).?;
    var dummy: u8 = 0;
    const res = QuicServer.init(
        allocator,
        sa,
        null,
        false,
        65536,
        5000,
        .{},
        .DoQ,
        mockHandler,
        &dummy,
    );
    if (!enable_server_quic) {
        try std.testing.expectError(error.QuicDisabled, res);
    } else {
        try std.testing.expectError(error.NoCertificateConfigured, res);
    }
}

fn mockHandler(_: *anyopaque, _: []const u8, _: SocketAddr, _: bool, _: []u8) ?usize {
    return null;
}

test "H3ResourceLimits profiles and DoH3 ALPN draft negotiation" {
    const low = H3ResourceLimits.fromProfile("low", false);
    const bal = H3ResourceLimits.fromProfile(null, false);
    const hi = H3ResourceLimits.fromProfile("high", false);
    const lm = H3ResourceLimits.fromProfile(null, true);

    try std.testing.expectEqual(@as(u64, 16_384), low.max_stream_data);
    try std.testing.expectEqual(@as(u64, 131_072), bal.max_stream_data);
    try std.testing.expectEqual(@as(u64, 262_144), hi.max_stream_data);
    try std.testing.expectEqual(low.max_conn_data, lm.max_conn_data);

    // ALPN wire format: "\x05h3-29\x02h3" -> prefers "h3"
    const offered1 = "\x05h3-29\x02h3";
    var out_ptr: [*c]const u8 = null;
    var out_len: u8 = 0;
    try std.testing.expectEqual(@as(c_int, 0), quicDoH3AlpnSelectCb(null, &out_ptr, &out_len, offered1.ptr, offered1.len, null));
    try std.testing.expectEqualStrings("h3", out_ptr[0..out_len]);

    // Draft fallback: "\x05h3-32" -> accepts "h3-32"
    const offered2 = "\x05h3-32";
    out_ptr = null;
    out_len = 0;
    try std.testing.expectEqual(@as(c_int, 0), quicDoH3AlpnSelectCb(null, &out_ptr, &out_len, offered2.ptr, offered2.len, null));
    try std.testing.expectEqualStrings("h3-32", out_ptr[0..out_len]);
}

test "QuicServer initWithPools and shared pools lifecycle" {
    const allocator = std.testing.allocator;
    const sa = SocketAddr.parse("127.0.0.1:0", 0).?;
    var dummy: u8 = 0;

    const wp = try event_loop.TaskWorkerPool.init(allocator, 2);
    defer wp.deinit();
    var rp = udp.RespBufPool{};
    defer rp.deinit(allocator);

    const pools = udp.SharedPools{
        .worker_pool = wp,
        .resp_pool = &rp,
    };

    const res = QuicServer.initWithPools(
        allocator,
        sa,
        null,
        false,
        65536,
        5000,
        16,
        .{},
        .DoQ,
        pools,
        mockHandler,
        &dummy,
    );
    if (!enable_server_quic) {
        try std.testing.expectError(error.QuicDisabled, res);
    } else {
        try std.testing.expectError(error.NoCertificateConfigured, res);
    }
}
