const std = @import("std");
const os_compat = @import("../os_compat.zig");
const build_options = @import("build_options");
const enable_upstream_quic: bool = if (@hasDecl(build_options, "enable_upstream_h3")) build_options.enable_upstream_h3 else build_options.enable_quic;
const utils = @import("../utils.zig");
const net = utils.net;
const transport = @import("transport.zig");
const tls = @import("tls.zig");
const timer = @import("../timer.zig");
const linux = os_compat.linux;
const CancelSignal = @import("udp_mux.zig").CancelSignal;
const quic_client_ngtcp2 = if (enable_upstream_quic) @import("quic_client_ngtcp2.zig") else struct {};

pub const DEFAULT_QUIC_IDLE_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_MAX_CONNS_PER_UPSTREAM: usize = 16;
pub const QUIC_MIN_DNS_RESP_LEN: usize = 12;
pub const QUIC_MAX_DNS_RESP_LEN: usize = 65535;
pub const H3_MAX_UNI_FRAME_LEN: u64 = 65536;

// --------------------------------------------------------------------------------
// Task 1: H3ResourceLimits
// --------------------------------------------------------------------------------

pub const H3ResourceLimits = struct {
    max_conn_data: u64,
    max_stream_data: u64,
    client_max_pending: usize,
    session_cache_limit: usize,
    server_packet_pool_size: usize,
    client_packet_pool_size: usize,
    conn_channel_capacity: usize,
    max_header_list_size: u64,
    retry_token_ttl: u64,
    max_response_size: usize,
    max_udp_payload_size: usize,
    stream_timeout_ms: u64,
    body_buffer_size: usize,
    server_resp_channel_capacity: usize,
    max_active_cids: usize,
    max_ack_delay: u64,

    pub const low: H3ResourceLimits = .{
        .max_conn_data = 262_144, // 256 KB
        .max_stream_data = 16_384, // 16 KB
        .client_max_pending = 64,
        .session_cache_limit = 64,
        .server_packet_pool_size = 32,
        .client_packet_pool_size = 16,
        .conn_channel_capacity = 16,
        .max_header_list_size = 4096,
        .retry_token_ttl = 15,
        .max_response_size = 65535,
        .max_udp_payload_size = 1350,
        .stream_timeout_ms = 5000,
        .body_buffer_size = 1024,
        .server_resp_channel_capacity = 32,
        .max_active_cids = 2,
        .max_ack_delay = 25,
    };

    pub const balanced: H3ResourceLimits = .{
        .max_conn_data = 1_048_576, // 1 MB
        .max_stream_data = 65_536, // 64 KB
        .client_max_pending = 1024,
        .session_cache_limit = 1024,
        .server_packet_pool_size = 128,
        .client_packet_pool_size = 64,
        .conn_channel_capacity = 64,
        .max_header_list_size = 8192,
        .retry_token_ttl = 15,
        .max_response_size = 65535,
        .max_udp_payload_size = 1350,
        .stream_timeout_ms = 5000,
        .body_buffer_size = 4096,
        .server_resp_channel_capacity = 128,
        .max_active_cids = 2,
        .max_ack_delay = 25,
    };

    pub const high: H3ResourceLimits = .{
        .max_conn_data = 8_388_608, // 8 MB
        .max_stream_data = 262_144, // 256 KB
        .client_max_pending = 8192,
        .session_cache_limit = 8192,
        .server_packet_pool_size = 512,
        .client_packet_pool_size = 256,
        .conn_channel_capacity = 256,
        .max_header_list_size = 16384,
        .retry_token_ttl = 30,
        .max_response_size = 65535,
        .max_udp_payload_size = 1350,
        .stream_timeout_ms = 10000,
        .body_buffer_size = 8192,
        .server_resp_channel_capacity = 512,
        .max_active_cids = 4,
        .max_ack_delay = 10,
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
// Task 2: Varint & HTTP/3 + QPACK Static-Table + Huffman Encoder/Decoder
// --------------------------------------------------------------------------------

const tls_server_huff = @import("../listener/tls_server.zig");

/// Decode RFC 7541 Huffman-encoded bytes into `out`.
pub fn decodeHuffmanBuf(bytes: []const u8, out: []u8) ![]const u8 {
    if (comptime @TypeOf(tls_server_huff.HUFFMAN_TREE) == void) {
        return error.Unsupported;
    } else {
        const HUFFMAN_TREE = &tls_server_huff.HUFFMAN_TREE;
        var pos: usize = 0;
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
                    if (pos >= out.len) return error.BufferTooSmall;
                    out[pos] = s;
                    pos += 1;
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
        return out[0..pos];
    }
}

pub fn encodeVarInt(val: u64, buf: []u8) !usize {
    if (val <= 63) {
        if (buf.len < 1) return error.BufferTooSmall;
        buf[0] = @as(u8, @intCast(val));
        return 1;
    } else if (val <= 16383) {
        if (buf.len < 2) return error.BufferTooSmall;
        buf[0] = 0x40 | @as(u8, @intCast(val >> 8));
        buf[1] = @as(u8, @intCast(val & 0xFF));
        return 2;
    } else if (val <= 1073741823) {
        if (buf.len < 4) return error.BufferTooSmall;
        buf[0] = 0x80 | @as(u8, @intCast(val >> 24));
        buf[1] = @as(u8, @intCast((val >> 16) & 0xFF));
        buf[2] = @as(u8, @intCast((val >> 8) & 0xFF));
        buf[3] = @as(u8, @intCast(val & 0xFF));
        return 4;
    } else {
        if (buf.len < 8) return error.BufferTooSmall;
        buf[0] = 0xC0 | @as(u8, @intCast(val >> 56));
        buf[1] = @as(u8, @intCast((val >> 48) & 0xFF));
        buf[2] = @as(u8, @intCast((val >> 40) & 0xFF));
        buf[3] = @as(u8, @intCast((val >> 32) & 0xFF));
        buf[4] = @as(u8, @intCast((val >> 24) & 0xFF));
        buf[5] = @as(u8, @intCast((val >> 16) & 0xFF));
        buf[6] = @as(u8, @intCast((val >> 8) & 0xFF));
        buf[7] = @as(u8, @intCast(val & 0xFF));
        return 8;
    }
}

pub fn decodeVarInt(data: []const u8) !struct { val: u64, len: usize } {
    if (data.len == 0) return error.UnexpectedEof;
    const first = data[0];
    const prefix = first >> 6;
    switch (prefix) {
        0 => return .{ .val = first & 0x3F, .len = 1 },
        1 => {
            if (data.len < 2) return error.UnexpectedEof;
            const val = (@as(u64, first & 0x3F) << 8) | @as(u64, data[1]);
            return .{ .val = val, .len = 2 };
        },
        2 => {
            if (data.len < 4) return error.UnexpectedEof;
            var val: u64 = first & 0x3F;
            val = (val << 8) | data[1];
            val = (val << 8) | data[2];
            val = (val << 8) | data[3];
            return .{ .val = val, .len = 4 };
        },
        3 => {
            if (data.len < 8) return error.UnexpectedEof;
            var val: u64 = first & 0x3F;
            for (data[1..8]) |b| {
                val = (val << 8) | b;
            }
            return .{ .val = val, .len = 8 };
        },
        else => unreachable,
    }
}

pub fn encodePrefixInt(val: usize, n: u4, prefix_bits: u8, buf: []u8) !usize {
    const max_prefix = (@as(usize, 1) << @intCast(n)) - 1;
    if (buf.len == 0) return error.BufferTooSmall;
    if (val < max_prefix) {
        buf[0] = prefix_bits | @as(u8, @intCast(val));
        return 1;
    }
    buf[0] = prefix_bits | @as(u8, @intCast(max_prefix));
    var rem = val - max_prefix;
    var idx: usize = 1;
    while (rem >= 128) {
        if (idx >= buf.len) return error.BufferTooSmall;
        buf[idx] = @as(u8, @intCast(rem % 128)) | 0x80;
        rem /= 128;
        idx += 1;
    }
    if (idx >= buf.len) return error.BufferTooSmall;
    buf[idx] = @as(u8, @intCast(rem));
    return idx + 1;
}

pub fn decodePrefixInt(data: []const u8, n: u4) !struct { val: usize, len: usize } {
    if (data.len == 0) return error.UnexpectedEof;
    const max_prefix = (@as(usize, 1) << @intCast(n)) - 1;
    const prefix_val = data[0] & @as(u8, @intCast(max_prefix));
    if (prefix_val < max_prefix) {
        return .{ .val = prefix_val, .len = 1 };
    }
    var val: usize = max_prefix;
    var m: usize = 0;
    var idx: usize = 1;
    while (idx < data.len) : (idx += 1) {
        if (m >= @bitSizeOf(usize)) return error.IntegerOverflow;
        const b = data[idx];
        const limb: usize = b & 0x7F;
        const shift: std.math.Log2Int(usize) = @intCast(m);
        const shifted = limb << shift;
        if ((shifted >> shift) != limb) return error.IntegerOverflow;
        val = std.math.add(usize, val, shifted) catch return error.IntegerOverflow;
        m += 7;
        if ((b & 0x80) == 0) {
            return .{ .val = val, .len = idx + 1 };
        }
    }
    return error.UnexpectedEof;
}

pub const ParsedH3Url = struct {
    host: []const u8,
    port: u16,
    path: []const u8,
};

pub fn parseH3Url(raw_url: []const u8) !ParsedH3Url {
    var s = raw_url;
    if (std.mem.startsWith(u8, s, "h3://")) {
        s = s["h3://".len..];
    } else if (std.mem.startsWith(u8, s, "https://")) {
        s = s["https://".len..];
    } else {
        return error.UnsupportedScheme;
    }

    var host_port: []const u8 = undefined;
    var path: []const u8 = "/dns-query";

    if (std.mem.indexOfScalar(u8, s, '/')) |slash_idx| {
        host_port = s[0..slash_idx];
        const p = s[slash_idx..];
        if (p.len > 0) path = p;
    } else {
        host_port = s;
    }

    var host: []const u8 = host_port;
    var port: u16 = 443;

    if (std.mem.startsWith(u8, host_port, "[")) {
        const close_bracket = std.mem.indexOfScalar(u8, host_port, ']') orelse return error.InvalidUrl;
        host = host_port[1..close_bracket];
        if (host_port.len > close_bracket + 1) {
            if (host_port[close_bracket + 1] != ':') return error.InvalidUrl;
            port = utils.parsePort(host_port[close_bracket + 2 ..]) orelse return error.InvalidUrl;
        }
    } else if (std.mem.indexOfScalar(u8, host_port, ':')) |colon_idx| {
        host = host_port[0..colon_idx];
        port = utils.parsePort(host_port[colon_idx + 1 ..]) orelse return error.InvalidUrl;
    }
    if (host.len == 0) return error.InvalidUrl;

    return .{
        .host = host,
        .port = port,
        .path = path,
    };
}

fn appendQpackLiteralNameHeader(qpack_buf: []u8, qp_len: *usize, name: []const u8, value: []const u8) !void {
    qp_len.* += try encodePrefixInt(name.len, 3, 0x20, qpack_buf[qp_len.*..]);
    if (qp_len.* + name.len > qpack_buf.len) return error.BufferTooSmall;
    @memcpy(qpack_buf[qp_len.* .. qp_len.* + name.len], name);
    qp_len.* += name.len;

    qp_len.* += try encodePrefixInt(value.len, 7, 0x00, qpack_buf[qp_len.*..]);
    if (qp_len.* + value.len > qpack_buf.len) return error.BufferTooSmall;
    @memcpy(qpack_buf[qp_len.* .. qp_len.* + value.len], value);
    qp_len.* += value.len;
}

/// Encode HTTP/3 DoH POST request into `buf` with optional `user_agent` header.
pub fn encodeH3DohRequestWithOptions(
    buf: []u8,
    authority: []const u8,
    path: []const u8,
    dns_wire: []const u8,
    user_agent: ?[]const u8,
) ![]const u8 {
    var qpack_buf: [2048]u8 = undefined;
    qpack_buf[0] = 0x00; // Required Insert Count = 0
    qpack_buf[1] = 0x00; // Base = 0
    var qp_len: usize = 2;

    // :method POST (static idx 20)
    qpack_buf[qp_len] = 0xC0 | 20;
    qp_len += 1;

    // :scheme https (static idx 23)
    qpack_buf[qp_len] = 0xC0 | 23;
    qp_len += 1;

    // :authority literal w/ static name ref 0
    qp_len += try encodePrefixInt(0, 4, 0x50, qpack_buf[qp_len..]);
    qp_len += try encodePrefixInt(authority.len, 7, 0x00, qpack_buf[qp_len..]);
    if (qp_len + authority.len > qpack_buf.len) return error.BufferTooSmall;
    @memcpy(qpack_buf[qp_len .. qp_len + authority.len], authority);
    qp_len += authority.len;

    // :path idx 1 or literal w/ static name ref 1
    if (std.mem.eql(u8, path, "/") or path.len == 0) {
        qpack_buf[qp_len] = 0xC0 | 1;
        qp_len += 1;
    } else {
        qp_len += try encodePrefixInt(1, 4, 0x50, qpack_buf[qp_len..]);
        qp_len += try encodePrefixInt(path.len, 7, 0x00, qpack_buf[qp_len..]);
        if (qp_len + path.len > qpack_buf.len) return error.BufferTooSmall;
        @memcpy(qpack_buf[qp_len .. qp_len + path.len], path);
        qp_len += path.len;
    }

    // content-type: application/dns-message (static idx 44)
    qpack_buf[qp_len] = 0xC0 | 44;
    qp_len += 1;

    // content-length: <decimal len>
    var len_str_buf: [24]u8 = undefined;
    const len_str = std.fmt.bufPrint(&len_str_buf, "{d}", .{dns_wire.len}) catch return error.BufferTooSmall;
    try appendQpackLiteralNameHeader(&qpack_buf, &qp_len, "content-length", len_str);

    // accept: application/dns-message
    try appendQpackLiteralNameHeader(&qpack_buf, &qp_len, "accept", "application/dns-message");

    // user-agent
    const ua = user_agent orelse "PolarDNS/1.0";
    if (ua.len > 0) {
        try appendQpackLiteralNameHeader(&qpack_buf, &qp_len, "user-agent", ua);
    }

    var out_idx: usize = 0;
    // HEADERS frame (0x01)
    out_idx += try encodeVarInt(0x01, buf[out_idx..]);
    out_idx += try encodeVarInt(qp_len, buf[out_idx..]);
    if (out_idx + qp_len > buf.len) return error.BufferTooSmall;
    @memcpy(buf[out_idx .. out_idx + qp_len], qpack_buf[0..qp_len]);
    out_idx += qp_len;

    // DATA frame (0x00)
    out_idx += try encodeVarInt(0x00, buf[out_idx..]);
    out_idx += try encodeVarInt(dns_wire.len, buf[out_idx..]);
    if (out_idx + dns_wire.len > buf.len) return error.BufferTooSmall;
    @memcpy(buf[out_idx .. out_idx + dns_wire.len], dns_wire);
    out_idx += dns_wire.len;

    return buf[0..out_idx];
}

/// Encode HTTP/3 DoH POST request into buf according to RFC 9114 and RFC 9204.
pub fn encodeH3DohRequest(
    buf: []u8,
    authority: []const u8,
    path: []const u8,
    dns_wire: []const u8,
) ![]const u8 {
    return encodeH3DohRequestWithOptions(buf, authority, path, dns_wire, null);
}

fn skipQpackStr(data: []const u8, prefix_bits: u4) !usize {
    if (data.len == 0) return error.UnexpectedEof;
    const len_res = try decodePrefixInt(data, prefix_bits);
    if (len_res.val > data.len - len_res.len) return error.UnexpectedEof;
    return len_res.len + len_res.val;
}

fn decodeQpackStrBuf(data: []const u8, prefix_bits: u4, has_h_in_byte0: bool, out: []u8) !struct { str: []const u8, len: usize } {
    if (data.len == 0) return error.UnexpectedEof;
    const is_huff = if (has_h_in_byte0) (data[0] & 0x80) != 0 else false;
    const len_res = try decodePrefixInt(data, prefix_bits);
    if (len_res.val > data.len - len_res.len) return error.UnexpectedEof;
    const raw = data[len_res.len .. len_res.len + len_res.val];
    if (is_huff) {
        const dec = try decodeHuffmanBuf(raw, out);
        return .{ .str = dec, .len = len_res.len + len_res.val };
    }
    if (raw.len > out.len) return error.BufferTooSmall;
    @memcpy(out[0..raw.len], raw);
    return .{ .str = out[0..raw.len], .len = len_res.len + len_res.val };
}

pub fn isValidDnsContentType(val: []const u8) bool {
    const prefix = "application/dns-message";
    if (val.len < prefix.len) return false;
    if (!std.ascii.eqlIgnoreCase(val[0..prefix.len], prefix)) return false;
    if (val.len == prefix.len) return true;
    const next = val[prefix.len];
    return next == ';' or next == ' ' or next == '\t';
}

pub fn verifyH3ResponseHeaders(payload: []const u8) bool {
    if (payload.len < 2) return false;
    var idx: usize = 0;
    const req_ic = decodePrefixInt(payload[idx..], 8) catch return false;
    idx += req_ic.len;
    if (req_ic.val != 0 or idx >= payload.len) return false;
    const base_dec = decodePrefixInt(payload[idx..], 7) catch return false;
    idx += base_dec.len;

    var status_200 = false;
    var saw_status = false;
    var content_type_valid = true;

    while (idx < payload.len) {
        const b = payload[idx];
        var val_buf: [512]u8 = undefined;
        var name_buf: [512]u8 = undefined;

        if ((b & 0x80) != 0) {
            // Indexed Field Line: 1 T Index(6+)
            const is_static = (b & 0x40) != 0;
            const res = decodePrefixInt(payload[idx..], 6) catch return false;
            idx += res.len;
            if (!is_static) return false;
            if (res.val == 25) {
                saw_status = true;
                status_200 = true;
            } else if ((res.val >= 24 and res.val <= 28) or (res.val >= 63 and res.val <= 71)) {
                saw_status = true;
                status_200 = false;
            } else if (res.val == 44) {
                content_type_valid = true;
            } else if (res.val >= 45 and res.val <= 54) {
                content_type_valid = false;
            }
        } else if ((b & 0xC0) == 0x40) {
            // Literal Field Line With Name Reference: 0 1 N T NameIndex(4+)
            const is_static = (b & 0x10) != 0;
            const name_res = decodePrefixInt(payload[idx..], 4) catch return false;
            idx += name_res.len;

            const is_status = is_static and ((name_res.val >= 24 and name_res.val <= 28) or (name_res.val >= 63 and name_res.val <= 71));
            const is_ct = is_static and (name_res.val >= 44 and name_res.val <= 54);
            if (is_status or is_ct) {
                const val_res = decodeQpackStrBuf(payload[idx..], 7, true, &val_buf) catch return false;
                idx += val_res.len;
                if (is_status) {
                    saw_status = true;
                    status_200 = std.mem.eql(u8, val_res.str, "200");
                } else {
                    content_type_valid = isValidDnsContentType(val_res.str);
                }
            } else {
                const skipped = skipQpackStr(payload[idx..], 7) catch return false;
                idx += skipped;
            }
        } else if ((b & 0xE0) == 0x20) {
            // Literal Field Line With Literal Name: 0 0 1 N H NameLen(3+)
            const name_huff = (b & 0x08) != 0;
            const name_len_res = decodePrefixInt(payload[idx..], 3) catch return false;
            idx += name_len_res.len;
            if (name_len_res.val > payload.len - idx) return false;
            const raw_name = payload[idx .. idx + name_len_res.val];
            idx += name_len_res.val;

            var name_too_long = false;
            const name_str: []const u8 = if (name_huff)
                decodeHuffmanBuf(raw_name, &name_buf) catch |err| blk: {
                    if (err == error.BufferTooSmall) {
                        name_too_long = true;
                        break :blk "";
                    }
                    return false;
                }
            else
                raw_name;

            const is_status = !name_too_long and std.ascii.eqlIgnoreCase(name_str, ":status");
            const is_ct = !name_too_long and !is_status and std.ascii.eqlIgnoreCase(name_str, "content-type");
            if (is_status or is_ct) {
                const val_res = decodeQpackStrBuf(payload[idx..], 7, true, &val_buf) catch return false;
                idx += val_res.len;
                if (is_status) {
                    saw_status = true;
                    status_200 = std.mem.eql(u8, val_res.str, "200");
                } else {
                    content_type_valid = isValidDnsContentType(val_res.str);
                }
            } else {
                const skipped = skipQpackStr(payload[idx..], 7) catch return false;
                idx += skipped;
            }
        } else if ((b & 0xF0) == 0x00) {
            // Literal Field Line With Post-Base Name Reference: 0 0 0 0 N NameIndex(3+)
            const name_res = decodePrefixInt(payload[idx..], 3) catch return false;
            idx += name_res.len;
            const skipped = skipQpackStr(payload[idx..], 7) catch return false;
            idx += skipped;
        } else {
            return false;
        }
    }

    return saw_status and status_200 and content_type_valid;
}

/// Decode HTTP/3 DoH response payload from stream_data into out_buf according to RFC 9114.
pub fn decodeH3DohResponse(stream_data: []const u8, out_buf: []u8) !?[]const u8 {
    var offset: usize = 0;
    var status_ok = false;
    var status_checked = false;
    var written: usize = 0;
    var has_data_frame = false;

    while (offset < stream_data.len) {
        const type_dec = decodeVarInt(stream_data[offset..]) catch return null;
        const after_type = offset + type_dec.len;
        if (after_type >= stream_data.len) return null;

        const len_dec = decodeVarInt(stream_data[after_type..]) catch return null;
        const payload_start = after_type + len_dec.len;
        const frame_len = std.math.cast(usize, len_dec.val) orelse return error.FrameTooLarge;
        const payload_end = std.math.add(usize, payload_start, frame_len) catch return error.FrameTooLarge;

        if (payload_end > stream_data.len) {
            return null;
        }

        const payload = stream_data[payload_start..payload_end];
        offset = payload_end;

        switch (type_dec.val) {
            0x01 => { // HEADERS
                if (!has_data_frame) {
                    status_ok = verifyH3ResponseHeaders(payload);
                    status_checked = true;
                }
            },
            0x00 => { // DATA
                has_data_frame = true;
                if (written + frame_len > out_buf.len) return error.BufferTooSmall;
                @memcpy(out_buf[written .. written + frame_len], payload);
                written += frame_len;
            },
            else => {
                // Ignore unknown / SETTINGS / GREASE frames
            },
        }
    }

    if (!status_checked) return null;
    if (!status_ok) return error.HttpStatusNotOk;
    if (!has_data_frame) return null;

    return out_buf[0..written];
}

pub fn decodeH3DohResponseAlloc(allocator: std.mem.Allocator, stream_data: []const u8) !?[]u8 {
    var offset: usize = 0;
    var status_ok = false;
    var status_checked = false;
    var total_data_len: usize = 0;
    var has_data_frame = false;

    // Pass 1: verify headers and compute exact total_data_len
    while (offset < stream_data.len) {
        const type_dec = decodeVarInt(stream_data[offset..]) catch return null;
        const after_type = offset + type_dec.len;
        if (after_type >= stream_data.len) return null;

        const len_dec = decodeVarInt(stream_data[after_type..]) catch return null;
        const payload_start = after_type + len_dec.len;
        const frame_len = std.math.cast(usize, len_dec.val) orelse return error.FrameTooLarge;
        const payload_end = std.math.add(usize, payload_start, frame_len) catch return error.FrameTooLarge;
        if (payload_end > stream_data.len) return null;

        const payload = stream_data[payload_start..payload_end];
        offset = payload_end;

        switch (type_dec.val) {
            0x01 => { // HEADERS
                if (!has_data_frame) {
                    status_ok = verifyH3ResponseHeaders(payload);
                    status_checked = true;
                }
            },
            0x00 => { // DATA
                has_data_frame = true;
                total_data_len += frame_len;
            },
            else => {},
        }
    }

    if (!status_checked or !status_ok or !has_data_frame) return null;
    if (total_data_len < QUIC_MIN_DNS_RESP_LEN or total_data_len > QUIC_MAX_DNS_RESP_LEN) return null;

    var out = try allocator.alloc(u8, total_data_len);
    errdefer allocator.free(out);

    // Pass 2: copy DATA payloads directly
    offset = 0;
    var written: usize = 0;
    while (offset < stream_data.len) {
        const type_dec = decodeVarInt(stream_data[offset..]) catch break;
        const after_type = offset + type_dec.len;
        const len_dec = decodeVarInt(stream_data[after_type..]) catch break;
        const payload_start = after_type + len_dec.len;
        const frame_len = @as(usize, @intCast(len_dec.val));
        const payload_end = payload_start + frame_len;
        if (payload_end > stream_data.len) break;

        if (type_dec.val == 0x00) {
            @memcpy(out[written .. written + frame_len], stream_data[payload_start..payload_end]);
            written += frame_len;
        }
        offset = payload_end;
    }
    return out;
}

// --------------------------------------------------------------------------------
// Task 3: QuicClientPool & QUIC Transport
// --------------------------------------------------------------------------------

fn getIpPort(addr: net.IpAddress) u16 {
    return switch (addr) {
        .ip4 => |ip4| ip4.port,
        .ip6 => |ip6| ip6.port,
    };
}

fn resolveHostToIp(host: []const u8, port: u16) ?net.IpAddress {
    if (net.IpAddress.parse(host, port)) |addr| {
        return addr;
    } else |_| {}

    if (std.ascii.eqlIgnoreCase(host, "localhost")) {
        return net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };
    }

    return null;
}

fn formatSessionKey(
    buf: []u8,
    hostname: []const u8,
    port: u16,
    is_h3: bool,
    opts: transport.UpstreamOptions,
) ![]const u8 {
    const h3_u8: u8 = if (is_h3) 1 else 0;
    const verify_u8: u8 = if (opts.cert_verify) 1 else 0;
    const ca_str = if (opts.cert_verify) (opts.ca_certs orelse "sys") else "none";
    return std.fmt.bufPrint(buf, "{s}:{d}|h3={d}|v={d}|ca={s}", .{
        hostname, port, h3_u8, verify_u8, ca_str,
    });
}

fn formatQuicConnKey(
    buf: []u8,
    addr_opt: ?net.IpAddress,
    hostname: []const u8,
    port: u16,
    opts: transport.UpstreamOptions,
    is_h3: bool,
) ![]const u8 {
    var ip_buf: [80]u8 = undefined;
    const target_str = if (addr_opt) |addr| switch (addr) {
        .ip4 => |ip4| std.fmt.bufPrint(&ip_buf, "{d}.{d}.{d}.{d}:{d}", .{
            ip4.bytes[0], ip4.bytes[1], ip4.bytes[2], ip4.bytes[3], ip4.port,
        }),
        .ip6 => |ip6| if (ip6.interface.index != 0)
            std.fmt.bufPrint(&ip_buf, "[{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}%{d}]:{d}", .{
                ip6.bytes[0],  ip6.bytes[1],  ip6.bytes[2],  ip6.bytes[3],
                ip6.bytes[4],  ip6.bytes[5],  ip6.bytes[6],  ip6.bytes[7],
                ip6.bytes[8],  ip6.bytes[9],  ip6.bytes[10], ip6.bytes[11],
                ip6.bytes[12], ip6.bytes[13], ip6.bytes[14], ip6.bytes[15],
                ip6.interface.index,
                ip6.port,
            })
        else
            std.fmt.bufPrint(&ip_buf, "[{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}]:{d}", .{
                ip6.bytes[0],  ip6.bytes[1],  ip6.bytes[2],  ip6.bytes[3],
                ip6.bytes[4],  ip6.bytes[5],  ip6.bytes[6],  ip6.bytes[7],
                ip6.bytes[8],  ip6.bytes[9],  ip6.bytes[10], ip6.bytes[11],
                ip6.bytes[12], ip6.bytes[13], ip6.bytes[14], ip6.bytes[15],
                ip6.port,
            }),
    } catch return error.BufferTooSmall else try std.fmt.bufPrint(&ip_buf, "auto:{d}", .{port});

    const h3_u8: u8 = if (is_h3) 1 else 0;
    const verify_u8: u8 = if (opts.cert_verify) 1 else 0;
    const ca_str = if (opts.cert_verify) (opts.ca_certs orelse "sys") else "none";
    if (opts.mark) |m| {
        return std.fmt.bufPrint(buf, "{d}|{s}|{s}|mark={d}|v={d}|ca={s}", .{
            h3_u8, target_str, hostname, m, verify_u8, ca_str,
        });
    }
    return std.fmt.bufPrint(buf, "{d}|{s}|{s}|v={d}|ca={s}", .{
        h3_u8, target_str, hostname, verify_u8, ca_str,
    });
}

/// Process buffered bytes on a server-initiated HTTP/3 unidirectional stream.
/// Detects control stream (type 0x00) and parses GOAWAY (frame 0x07), returning its stream ID if received.
fn processH3ServerUniBuffer(
    stream_type: *?u64,
    buf: *std.ArrayList(u8),
) ?u64 {
    if (stream_type.* == null) {
        const st = decodeVarInt(buf.items) catch return null;
        stream_type.* = st.val;
        const rem = buf.items.len - st.len;
        if (rem > 0) {
            std.mem.copyForwards(u8, buf.items[0..rem], buf.items[st.len..]);
        }
        buf.items.len = rem;
    }

    if (stream_type.*.? != 0x00) {
        buf.clearRetainingCapacity();
        return null;
    }

    var goaway_id: ?u64 = null;
    while (buf.items.len > 0) {
        const ftype = decodeVarInt(buf.items) catch break;
        const after_type = ftype.len;
        if (after_type >= buf.items.len) break;
        const flen = decodeVarInt(buf.items[after_type..]) catch break;
        const payload_start = after_type + flen.len;
        const frame_len = std.math.cast(usize, flen.val) orelse {
            buf.clearRetainingCapacity();
            break;
        };
        if (frame_len > H3_MAX_UNI_FRAME_LEN) {
            buf.clearRetainingCapacity();
            break;
        }
        if (buf.items.len < payload_start + frame_len) break;

        const payload = buf.items[payload_start .. payload_start + frame_len];
        if (ftype.val == 0x07) { // GOAWAY
            if (decodeVarInt(payload)) |gid| {
                goaway_id = gid.val;
            } else |_| {}
        }

        const consumed = payload_start + frame_len;
        const rem = buf.items.len - consumed;
        if (rem > 0) {
            std.mem.copyForwards(u8, buf.items[0..rem], buf.items[consumed..]);
        }
        buf.items.len = rem;
    }
    return goaway_id;
}

fn formatH3Authority(buf: []u8, host: []const u8, port: u16) ![]const u8 {
    const is_v6 = (std.mem.indexOfScalar(u8, host, ':') != null and !std.mem.startsWith(u8, host, "["));
    if (port == 443) {
        if (is_v6) {
            return std.fmt.bufPrint(buf, "[{s}]", .{host});
        }
        return host;
    }
    if (is_v6) {
        return std.fmt.bufPrint(buf, "[{s}]:{d}", .{ host, port });
    }
    return std.fmt.bufPrint(buf, "{s}:{d}", .{ host, port });
}

pub const HostResolverFn = *const fn (ctx: ?*anyopaque, host: []const u8, port: u16, bootstrap: ?[]const u8, timeout_ms: u64) ?net.IpAddress;

pub const DisabledQuicClientPool = struct {
    allocator: std.mem.Allocator,

    pub fn init(_: std.mem.Allocator) !*DisabledQuicClientPool {
        return error.QuicDisabled;
    }
    pub fn initWithOptions(_: std.mem.Allocator, _: H3ResourceLimits, _: usize, _: u64) !*DisabledQuicClientPool {
        return error.QuicDisabled;
    }
    pub fn setHostResolver(self: *DisabledQuicClientPool, ctx: ?*anyopaque, resolver_fn: ?HostResolverFn) void {
        _ = self;
        _ = ctx;
        _ = resolver_fn;
    }
    pub fn deinit(_: *DisabledQuicClientPool) void {}
    pub fn pruneIdle(_: *DisabledQuicClientPool, _: u64) void {}
    pub fn resolveDoq(
        _: *DisabledQuicClientPool,
        _: std.mem.Allocator,
        _: []const u8,
        _: net.IpAddress,
        _: []const u8,
        _: transport.UpstreamOptions,
        _: u64,
    ) !?[]u8 {
        return error.QuicDisabled;
    }
    pub fn resolveDoqMeasured(
        _: *DisabledQuicClientPool,
        _: std.mem.Allocator,
        _: []const u8,
        _: net.IpAddress,
        _: []const u8,
        _: transport.UpstreamOptions,
        _: u64,
        _: ?*u32,
    ) !?[]u8 {
        return error.QuicDisabled;
    }
    pub fn resolveDoqMeasuredCancel(
        _: *DisabledQuicClientPool,
        _: std.mem.Allocator,
        _: []const u8,
        _: net.IpAddress,
        _: []const u8,
        _: transport.UpstreamOptions,
        _: u64,
        _: ?*u32,
        _: ?CancelSignal,
    ) !?[]u8 {
        return error.QuicDisabled;
    }
    pub fn resolveDoh3(
        _: *DisabledQuicClientPool,
        _: std.mem.Allocator,
        _: []const u8,
        _: []const u8,
        _: ?net.IpAddress,
        _: transport.UpstreamOptions,
        _: u64,
    ) !?[]u8 {
        return error.QuicDisabled;
    }
    pub fn resolveDoh3Measured(
        _: *DisabledQuicClientPool,
        _: std.mem.Allocator,
        _: []const u8,
        _: []const u8,
        _: ?net.IpAddress,
        _: transport.UpstreamOptions,
        _: u64,
        _: ?*u32,
    ) !?[]u8 {
        return error.QuicDisabled;
    }
    pub fn resolveDoh3MeasuredCancel(
        _: *DisabledQuicClientPool,
        _: std.mem.Allocator,
        _: []const u8,
        _: []const u8,
        _: ?net.IpAddress,
        _: transport.UpstreamOptions,
        _: u64,
        _: ?*u32,
        _: ?CancelSignal,
    ) !?[]u8 {
        return error.QuicDisabled;
    }
};

pub const QuicClientPool = if (!enable_upstream_quic)
    DisabledQuicClientPool
else
    quic_client_ngtcp2.QuicClientPool;

/// Resolve DNS query via DNS-over-QUIC (DoQ, RFC 9250).
pub fn resolveViaDoq(
    allocator: std.mem.Allocator,
    query_bytes: []const u8,
    addr: net.IpAddress,
    hostname: []const u8,
    opts: transport.UpstreamOptions,
    timeout_ms: u64,
) !?[]u8 {
    return resolveViaDoqCancel(allocator, query_bytes, addr, hostname, opts, timeout_ms, null);
}

pub fn resolveViaDoqCancel(
    allocator: std.mem.Allocator,
    query_bytes: []const u8,
    addr: net.IpAddress,
    hostname: []const u8,
    opts: transport.UpstreamOptions,
    timeout_ms: u64,
    cancel: ?CancelSignal,
) !?[]u8 {
    if (!enable_upstream_quic) {
        return error.QuicDisabled;
    }
    return quic_client_ngtcp2.resolveViaDoqCancel(allocator, query_bytes, addr, hostname, opts, timeout_ms, cancel);
}

/// Resolve DNS query via DNS-over-HTTP/3 (DoH3, RFC 9114).
pub fn resolveViaDoh3(
    allocator: std.mem.Allocator,
    query_bytes: []const u8,
    url: []const u8,
    opts: transport.UpstreamOptions,
    timeout_ms: u64,
) !?[]u8 {
    return resolveViaDoh3Cancel(allocator, query_bytes, url, opts, timeout_ms, null);
}

pub fn resolveViaDoh3Cancel(
    allocator: std.mem.Allocator,
    query_bytes: []const u8,
    url: []const u8,
    opts: transport.UpstreamOptions,
    timeout_ms: u64,
    cancel: ?CancelSignal,
) !?[]u8 {
    if (!enable_upstream_quic) {
        return error.QuicDisabled;
    }
    return quic_client_ngtcp2.resolveViaDoh3Cancel(allocator, query_bytes, url, opts, timeout_ms, cancel);
}

// --------------------------------------------------------------------------------
// Task 4: Unit Tests
// --------------------------------------------------------------------------------

test "quic_client: H3ResourceLimits profiles" {
    const low = H3ResourceLimits.low;
    const balanced = H3ResourceLimits.balanced;
    const high = H3ResourceLimits.high;

    try std.testing.expectEqual(@as(u64, 262_144), low.max_conn_data);
    try std.testing.expectEqual(@as(usize, 64), low.session_cache_limit);
    try std.testing.expectEqual(@as(u64, 1_048_576), balanced.max_conn_data);
    try std.testing.expectEqual(@as(usize, 1024), balanced.session_cache_limit);
    try std.testing.expectEqual(@as(u64, 8_388_608), high.max_conn_data);
    try std.testing.expectEqual(@as(usize, 8192), high.session_cache_limit);

    try std.testing.expectEqual(low, H3ResourceLimits.fromProfile("low", false));
    try std.testing.expectEqual(high, H3ResourceLimits.fromProfile("high", false));
    try std.testing.expectEqual(balanced, H3ResourceLimits.fromProfile("balanced", false));
    try std.testing.expectEqual(low, H3ResourceLimits.fromProfile(null, true));
    try std.testing.expectEqual(balanced, H3ResourceLimits.fromProfile(null, false));
    try std.testing.expectEqual(balanced, H3ResourceLimits.fromProfile("unknown", false));
}

test "quic_client: varint and prefix int encoding/decoding" {
    var vbuf: [16]u8 = undefined;
    const l1 = try encodeVarInt(0, &vbuf);
    try std.testing.expectEqual(@as(usize, 1), l1);
    const d1 = try decodeVarInt(vbuf[0..l1]);
    try std.testing.expectEqual(@as(u64, 0), d1.val);

    const l2 = try encodeVarInt(16383, &vbuf);
    try std.testing.expectEqual(@as(usize, 2), l2);
    const d2 = try decodeVarInt(vbuf[0..l2]);
    try std.testing.expectEqual(@as(u64, 16383), d2.val);

    const l3 = try encodeVarInt(1073741823, &vbuf);
    try std.testing.expectEqual(@as(usize, 4), l3);
    const d3 = try decodeVarInt(vbuf[0..l3]);
    try std.testing.expectEqual(@as(u64, 1073741823), d3.val);

    var pbuf: [16]u8 = undefined;
    const pl1 = try encodePrefixInt(10, 4, 0x50, &pbuf);
    try std.testing.expectEqual(@as(usize, 1), pl1);
    const pd1 = try decodePrefixInt(pbuf[0..pl1], 4);
    try std.testing.expectEqual(@as(usize, 10), pd1.val);

    const pl2 = try encodePrefixInt(52, 4, 0x50, &pbuf);
    try std.testing.expectEqual(@as(usize, 2), pl2);
    const pd2 = try decodePrefixInt(pbuf[0..pl2], 4);
    try std.testing.expectEqual(@as(usize, 52), pd2.val);
}

test "quic_client: parseH3Url" {
    const url1 = try parseH3Url("h3://dns.google/dns-query");
    try std.testing.expectEqualStrings("dns.google", url1.host);
    try std.testing.expectEqual(@as(u16, 443), url1.port);
    try std.testing.expectEqualStrings("/dns-query", url1.path);

    const url2 = try parseH3Url("h3://1.1.1.1:8443/custom-path");
    try std.testing.expectEqualStrings("1.1.1.1", url2.host);
    try std.testing.expectEqual(@as(u16, 8443), url2.port);
    try std.testing.expectEqualStrings("/custom-path", url2.path);

    const url3 = try parseH3Url("https://[2001:db8::1]:853/dns-query");
    try std.testing.expectEqualStrings("2001:db8::1", url3.host);
    try std.testing.expectEqual(@as(u16, 853), url3.port);
    try std.testing.expectEqualStrings("/dns-query", url3.path);
}

test "quic_client: encodeH3DohRequest and decodeH3DohResponse round-trip" {
    var req_buf: [2048]u8 = undefined;
    const dns_query = &[_]u8{ 0x12, 0x34, 0x01, 0x00 } ++ "test-dns-payload";
    const encoded = try encodeH3DohRequestWithOptions(&req_buf, "dns.google:8443", "/dns-query", dns_query, "TestAgent/1.0");
    try std.testing.expect(encoded.len > 0);
    try std.testing.expectEqual(@as(u8, 0x01), encoded[0]); // HEADERS frame

    // Simulate response with status 200 (0xD9) + content-type application/dns-message (0xEC)
    const dns_resp = &[_]u8{ 0x12, 0x34, 0x81, 0x80 } ++ "response-payload-data";
    var resp_buf: [256]u8 = undefined;
    var resp_len: usize = 0;

    resp_buf[resp_len] = 0x01; // HEADERS frame
    resp_buf[resp_len + 1] = 0x04; // length 4
    resp_buf[resp_len + 2] = 0x00; // ReqInsertCount = 0
    resp_buf[resp_len + 3] = 0x00; // Base = 0
    resp_buf[resp_len + 4] = 0xD9; // :status 200 (static idx 25)
    resp_buf[resp_len + 5] = 0xEC; // content-type: application/dns-message (static idx 44)
    resp_len += 6;

    // DATA frame
    resp_buf[resp_len] = 0x00; // DATA frame
    resp_buf[resp_len + 1] = @intCast(dns_resp.len);
    resp_len += 2;
    @memcpy(resp_buf[resp_len .. resp_len + dns_resp.len], dns_resp);
    resp_len += dns_resp.len;

    var out_buf: [512]u8 = undefined;
    const decoded = (try decodeH3DohResponse(resp_buf[0..resp_len], &out_buf)).?;
    try std.testing.expectEqualStrings(dns_resp, decoded);

    // Incomplete data -> null
    const inc = try decodeH3DohResponse(resp_buf[0 .. resp_len - 5], &out_buf);
    try std.testing.expect(inc == null);

    // Buffer too small -> error.BufferTooSmall
    var tiny_buf: [4]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, decodeH3DohResponse(resp_buf[0..resp_len], &tiny_buf));

    // Response with status 404 -> error.HttpStatusNotOk
    var err_resp_buf: [16]u8 = undefined;
    err_resp_buf[0] = 0x01;
    err_resp_buf[1] = 0x03;
    err_resp_buf[2] = 0x00;
    err_resp_buf[3] = 0x00;
    err_resp_buf[4] = 0xDB; // :status 404 (static idx 27)
    err_resp_buf[5] = 0x00;
    err_resp_buf[6] = 0x01;
    err_resp_buf[7] = 0x00;
    try std.testing.expectError(error.HttpStatusNotOk, decodeH3DohResponse(err_resp_buf[0..8], &out_buf));

    // Response with status 200 + wrong content-type (static idx 46 = application/json) -> error.HttpStatusNotOk
    var bad_ct_buf: [16]u8 = undefined;
    bad_ct_buf[0] = 0x01;
    bad_ct_buf[1] = 0x04;
    bad_ct_buf[2] = 0x00;
    bad_ct_buf[3] = 0x00;
    bad_ct_buf[4] = 0xD9; // :status 200
    bad_ct_buf[5] = 0xC0 | 46; // content-type: application/json
    bad_ct_buf[6] = 0x00;
    bad_ct_buf[7] = 0x01;
    bad_ct_buf[8] = 0x00;
    try std.testing.expectError(error.HttpStatusNotOk, decodeH3DohResponse(bad_ct_buf[0..9], &out_buf));
}

test "quic_client: QPACK literal header + Huffman decode and SessionCache key isolation" {
    // QPACK block with literal ":status" (3-bit prefix len 7 -> 0x27, 0x00) and value "200"
    var hdr_ok: [64]u8 = undefined;
    var p: usize = 0;
    hdr_ok[p] = 0x00;
    hdr_ok[p + 1] = 0x00;
    p += 2;
    p += try encodePrefixInt(7, 3, 0x20, hdr_ok[p..]);
    @memcpy(hdr_ok[p .. p + 7], ":status");
    p += 7;
    hdr_ok[p] = 0x03;
    p += 1;
    @memcpy(hdr_ok[p .. p + 3], "200");
    p += 3;
    try std.testing.expect(verifyH3ResponseHeaders(hdr_ok[0..p]));

    // Huffman decode RFC 7541 example: "www.example.com" -> f1e3 c2e5 f23a 6ba0 ab90 f4ff
    const huff_in = [_]u8{ 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff };
    var huff_out: [64]u8 = undefined;
    const huff_dec = try decodeHuffmanBuf(&huff_in, &huff_out);
    try std.testing.expectEqualStrings("www.example.com", huff_dec);

    // Verify formatSessionKey isolates verify/ca/h3
    var b1: [256]u8 = undefined;
    var b2: [256]u8 = undefined;
    var b3: [256]u8 = undefined;
    const k1 = try formatSessionKey(&b1, "dns.google", 443, true, .{ .cert_verify = false });
    const k2 = try formatSessionKey(&b2, "dns.google", 443, true, .{ .cert_verify = true });
    const k3 = try formatSessionKey(&b3, "dns.google", 443, false, .{ .cert_verify = true });
    try std.testing.expect(!std.mem.eql(u8, k1, k2));
    try std.testing.expect(!std.mem.eql(u8, k2, k3));

    // Verify formatH3Authority preserves non-443 ports and IPv6 brackets
    var ab1: [64]u8 = undefined;
    var ab2: [64]u8 = undefined;
    try std.testing.expectEqualStrings("dns.google:8443", try formatH3Authority(&ab1, "dns.google", 8443));
    try std.testing.expectEqualStrings("[2001:db8::1]:8443", try formatH3Authority(&ab2, "2001:db8::1", 8443));
}

test "quic_client: disabled behavior" {
    if (!enable_upstream_quic) {
        const allocator = std.testing.allocator;
        try std.testing.expectError(error.QuicDisabled, QuicClientPool.init(allocator));
        const dummy_addr = net.IpAddress{ .ip4 = .{ .bytes = .{ 1, 1, 1, 1 }, .port = 853 } };
        try std.testing.expectError(error.QuicDisabled, resolveViaDoq(allocator, "dummy", dummy_addr, "localhost", .{}, 100));
        try std.testing.expectError(error.QuicDisabled, resolveViaDoh3(allocator, "dummy", "h3://localhost", .{}, 100));

        var dummy_pool = QuicClientPool{ .allocator = allocator };
        dummy_pool.pruneIdle(100);
        dummy_pool.deinit();
        try std.testing.expectError(error.QuicDisabled, dummy_pool.resolveDoq(allocator, "dummy", dummy_addr, "localhost", .{}, 100));
        try std.testing.expectError(error.QuicDisabled, dummy_pool.resolveDoh3(allocator, "dummy", "h3://localhost", null, .{}, 100));
    }
}

test "quic_client: pool enabled init/deinit/prune" {
    if (enable_upstream_quic) {
        const allocator = std.testing.allocator;
        const pool = try QuicClientPool.initWithOptions(allocator, H3ResourceLimits.low, 4, 15000);
        pool.pruneIdle(1000);
        pool.deinit();
    }
}

test "quic_client: formatQuicConnKey distinguishes IPv6 scope_id and auto host key" {
    const a1 = net.IpAddress{ .ip6 = .{
        .bytes = .{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        .port = 853,
        .flow = 0,
        .interface = .{ .index = 2 },
    } };
    const a2 = net.IpAddress{ .ip6 = .{
        .bytes = .{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        .port = 853,
        .flow = 0,
        .interface = .{ .index = 3 },
    } };
    var b1: [256]u8 = undefined;
    var b2: [256]u8 = undefined;
    var b3: [256]u8 = undefined;
    const k1 = try formatQuicConnKey(&b1, a1, "fe80::1", 853, .{}, false);
    const k2 = try formatQuicConnKey(&b2, a2, "fe80::1", 853, .{}, false);
    const k_auto = try formatQuicConnKey(&b3, null, "dns.google", 443, .{}, true);
    try std.testing.expect(!std.mem.eql(u8, k1, k2));
    try std.testing.expect(std.mem.indexOf(u8, k_auto, "auto:443|dns.google") != null);
}

test "quic_client: processH3ServerUniBuffer parses control stream GOAWAY" {
    const allocator = std.testing.allocator;
    var stype: ?u64 = null;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(allocator);

    // Control stream type 0x00 + SETTINGS(type=0x04, len=2, id=1 val=0) + GOAWAY(type=0x07, len=1, stream_id=4)
    try buf.appendSlice(allocator, &[_]u8{
        0x00, // Control stream
        0x04, 0x02, 0x01, 0x00, // SETTINGS
        0x07, 0x01, 0x04, // GOAWAY(stream_id=4)
    });
    const gid = processH3ServerUniBuffer(&stype, &buf);
    try std.testing.expectEqual(@as(?u64, 0), stype);
    try std.testing.expectEqual(@as(?u64, 4), gid);
    try std.testing.expectEqual(@as(usize, 0), buf.items.len);
}

test "quic_client: parseH3Url strict errors" {
    try std.testing.expectError(error.UnsupportedScheme, parseH3Url("ftp://dns.google/dns-query"));
    try std.testing.expectError(error.InvalidUrl, parseH3Url("h3://[2001:db8::1:853/dns-query"));
    try std.testing.expectError(error.InvalidUrl, parseH3Url("h3://dns.google:999999/dns-query"));
}

test "quic_client: decodeH3DohResponseAlloc single allocation" {
    const allocator = std.testing.allocator;
    // Simulate H3 response: HEADERS with :status 200, DATA with DNS payload
    const dns_resp = &[_]u8{ 0x12, 0x34, 0x81, 0x80 } ++ "single-alloc-test-payload";
    var resp_buf: [256]u8 = undefined;
    var resp_len: usize = 0;

    resp_buf[resp_len] = 0x01; // HEADERS frame
    resp_buf[resp_len + 1] = 0x04; // length 4
    resp_buf[resp_len + 2] = 0x00; // ReqInsertCount = 0
    resp_buf[resp_len + 3] = 0x00; // Base = 0
    resp_buf[resp_len + 4] = 0xD9; // :status 200
    resp_buf[resp_len + 5] = 0xEC; // content-type application/dns-message
    resp_len += 6;

    resp_buf[resp_len] = 0x00; // DATA frame
    resp_buf[resp_len + 1] = @intCast(dns_resp.len);
    resp_len += 2;
    @memcpy(resp_buf[resp_len .. resp_len + dns_resp.len], dns_resp);
    resp_len += dns_resp.len;

    const decoded = (try decodeH3DohResponseAlloc(allocator, resp_buf[0..resp_len])).?;
    defer allocator.free(decoded);
    try std.testing.expectEqualStrings(dns_resp, decoded);
}

test "quic_client: CancelSignal immediate abort" {
    const cancel_atomic = std.atomic.Value(bool).init(true);
    const dl_atomic = os_compat.Atomic64(i64).init(1000);
    const cancel_sig = CancelSignal{
        .cancelled = &cancel_atomic,
        .deadline_ms = &dl_atomic,
    };
    try std.testing.expect(cancel_sig.isCancelled());

    if (!enable_upstream_quic) {
        const allocator = std.testing.allocator;
        try std.testing.expectError(error.QuicDisabled, resolveViaDoqCancel(allocator, "dummy", net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 853 } }, "localhost", .{}, 50, cancel_sig));
    }
}
