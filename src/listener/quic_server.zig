//! QUIC DNS Server for PolarDNS (DoQ and DoH3).
//!
//! Provides:
//! - DNS-over-QUIC (DoQ, RFC 9250, ALPN "\x03doq", 2-byte length-delimited streams up to 65535B)
//! - DNS-over-HTTP/3 (DoH3, RFC 9114 / RFC 9204, ALPN "h3"/"h3-29".."h3-32", server control + SETTINGS, QPACK)
//! - Non-blocking QUIC server + bounded TaskWorkerPool
//! - Multi-cert SNI dispatch + strict_sni, cert_pairs[0] fallback, 0-RTT early data, H3ResourceLimits, peer client_addr

const std = @import("std");
const os_compat = @import("../os_compat.zig");
const linux = os_compat.linux;
const posix = os_compat.posix;
const build_options = @import("build_options");
const enable_server_quic: bool = if (@hasDecl(build_options, "enable_server_h3")) build_options.enable_server_h3 else build_options.enable_quic;
const quic_server_ngtcp2 = if (enable_server_quic) @import("quic_server_ngtcp2.zig") else struct {};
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

pub const DisabledQuicServer = struct {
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
    ) !*DisabledQuicServer {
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
    ) !*DisabledQuicServer {
        return error.QuicDisabled;
    }
    pub fn deinit(_: *DisabledQuicServer) void {}
};

pub const QuicServer = if (!enable_server_quic)
    DisabledQuicServer
else
    quic_server_ngtcp2.QuicServer;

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

test "H3ResourceLimits profiles" {
    const low = H3ResourceLimits.fromProfile("low", false);
    const bal = H3ResourceLimits.fromProfile(null, false);
    const hi = H3ResourceLimits.fromProfile("high", false);
    const lm = H3ResourceLimits.fromProfile(null, true);

    try std.testing.expectEqual(@as(u64, 16_384), low.max_stream_data);
    try std.testing.expectEqual(@as(u64, 131_072), bal.max_stream_data);
    try std.testing.expectEqual(@as(u64, 262_144), hi.max_stream_data);
    try std.testing.expectEqual(low.max_conn_data, lm.max_conn_data);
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
