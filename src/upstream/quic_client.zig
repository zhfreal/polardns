const std = @import("std");
const build_options = @import("build_options");
const utils = @import("../utils.zig");
const net = utils.net;
const transport = @import("transport.zig");
const tls = @import("tls.zig");
const timer = @import("../timer.zig");
const linux = std.os.linux;

// --------------------------------------------------------------------------------
// OpenSSL C Externs (verified against OpenSSL 3.5 ssl.h and quic.h)
// --------------------------------------------------------------------------------

const c = if (build_options.enable_quic) struct {
    pub const SSL_CTX = opaque {};
    pub const SSL = opaque {};
    pub const SSL_METHOD = opaque {};
    pub const SSL_SESSION = opaque {};
    pub const X509_VERIFY_PARAM = opaque {};

    pub const timeval = extern struct {
        tv_sec: c_long,
        tv_usec: c_long,
    };

    pub const SSL_CONN_CLOSE_INFO = extern struct {
        error_code: u64,
        frame_type: u64,
        reason: ?[*]const u8,
        reason_len: usize,
        flags: u32,
    };

    pub const SSL_STREAM_RESET_ARGS = extern struct {
        quic_error_code: u64,
    };

    pub const SSL_VERIFY_NONE: c_int = 0;
    pub const SSL_VERIFY_PEER: c_int = 1;

    pub const SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55;
    pub const TLSEXT_NAMETYPE_host_name: c_long = 0;

    pub const SSL_ERROR_NONE: c_int = 0;
    pub const SSL_ERROR_SSL: c_int = 1;
    pub const SSL_ERROR_WANT_READ: c_int = 2;
    pub const SSL_ERROR_WANT_WRITE: c_int = 3;
    pub const SSL_ERROR_SYSCALL: c_int = 5;
    pub const SSL_ERROR_ZERO_RETURN: c_int = 6;

    pub const SSL_STREAM_FLAG_UNI: u64 = 1;
    pub const SSL_ACCEPT_STREAM_NO_BLOCK: u64 = 1 << 0;
    pub const SSL_INCOMING_STREAM_POLICY_ACCEPT: c_int = 1;

    pub const SSL_DEFAULT_STREAM_MODE_NONE: u32 = 0;

    pub const SSL_STREAM_STATE_FINISHED: c_int = 3;
    pub const SSL_STREAM_STATE_RESET_REMOTE: c_int = 5;
    pub const SSL_STREAM_STATE_CONN_CLOSED: c_int = 6;

    pub const SSL_VALUE_CLASS_FEATURE_REQUEST: u32 = 1;
    pub const SSL_VALUE_QUIC_IDLE_TIMEOUT: u32 = 5;

    pub extern "c" fn OSSL_QUIC_client_method() ?*const SSL_METHOD;
    pub extern "c" fn SSL_CTX_new(meth: ?*const SSL_METHOD) ?*SSL_CTX;
    pub extern "c" fn SSL_CTX_free(ctx: *SSL_CTX) void;
    pub extern "c" fn SSL_CTX_set_verify(ctx: *SSL_CTX, mode: c_int, callback: ?*const anyopaque) void;
    pub extern "c" fn SSL_CTX_set_default_verify_paths(ctx: *SSL_CTX) c_int;
    pub extern "c" fn SSL_CTX_load_verify_locations(ctx: *SSL_CTX, CAfile: ?[*:0]const u8, CApath: ?[*:0]const u8) c_int;
    pub extern "c" fn SSL_CTX_set_alpn_protos(ctx: *SSL_CTX, protos: [*]const u8, protos_len: c_uint) c_int;
    pub extern "c" fn SSL_CTX_set_max_early_data(ctx: *SSL_CTX, max_early_data: u32) c_int;

    pub extern "c" fn SSL_new(ctx: *SSL_CTX) ?*SSL;
    pub extern "c" fn SSL_free(ssl: *SSL) void;
    pub extern "c" fn SSL_set_fd(ssl: *SSL, fd: c_int) c_int;
    pub extern "c" fn SSL_set_blocking_mode(ssl: *SSL, blocking: c_int) c_int;
    pub extern "c" fn SSL_ctrl(ssl: *SSL, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long;
    pub extern "c" fn SSL_connect(ssl: *SSL) c_int;
    pub extern "c" fn SSL_new_stream(s: *SSL, flags: u64) ?*SSL;
    pub extern "c" fn SSL_accept_stream(s: *SSL, flags: u64) ?*SSL;
    pub extern "c" fn SSL_set_incoming_stream_policy(s: *SSL, policy: c_int, aec: u64) c_int;
    pub extern "c" fn SSL_write(ssl: *SSL, buf: [*]const u8, num: c_int) c_int;
    pub extern "c" fn SSL_stream_conclude(ssl: *SSL, flags: u64) c_int;
    pub extern "c" fn SSL_stream_reset(ssl: *SSL, args: ?*const SSL_STREAM_RESET_ARGS, args_len: usize) c_int;
    pub extern "c" fn SSL_read(ssl: *SSL, buf: [*]u8, num: c_int) c_int;
    pub extern "c" fn SSL_handle_events(s: *SSL) c_int;
    pub extern "c" fn SSL_get_event_timeout(s: *SSL, tv: *timeval, is_infinite: *c_int) c_int;
    pub extern "c" fn SSL_get_stream_read_state(ssl: *SSL) c_int;
    pub extern "c" fn SSL_get_conn_close_info(ssl: *SSL, info: *SSL_CONN_CLOSE_INFO, info_len: usize) c_int;
    pub extern "c" fn SSL_set_value_uint(s: *SSL, class_: u32, id: u32, v: u64) c_int;
    pub extern "c" fn SSL_set1_host(s: *SSL, hostname: [*:0]const u8) c_int;
    pub extern "c" fn SSL_get0_param(ssl: *SSL) ?*X509_VERIFY_PARAM;
    pub extern "c" fn X509_VERIFY_PARAM_set1_ip_asc(param: *X509_VERIFY_PARAM, ipasc: [*:0]const u8) c_int;
    pub extern "c" fn SSL_get1_session(ssl: *SSL) ?*SSL_SESSION;
    pub extern "c" fn SSL_set_session(to: *SSL, session: ?*SSL_SESSION) c_int;
    pub extern "c" fn SSL_set_max_early_data(s: *SSL, max_early_data: u32) c_int;
    pub extern "c" fn SSL_SESSION_get_max_early_data(s: *const SSL_SESSION) u32;
    pub extern "c" fn SSL_SESSION_free(sess: *SSL_SESSION) void;
    pub extern "c" fn SSL_get_error(ssl: *SSL, ret: c_int) c_int;
    pub extern "c" fn SSL_net_read_desired(s: *SSL) c_int;
    pub extern "c" fn SSL_net_write_desired(s: *SSL) c_int;
    pub extern "c" fn SSL_set_default_stream_mode(s: *SSL, mode: u32) c_int;
    pub extern "c" fn SSL_shutdown(ssl: *SSL) c_int;
} else struct {
    pub const SSL_CTX = struct {};
    pub const SSL = struct {};
    pub const SSL_SESSION = struct {};
    pub fn SSL_CTX_free(_: *SSL_CTX) void {}
    pub fn SSL_SESSION_free(_: ?*SSL_SESSION) void {}
};

pub const DEFAULT_QUIC_IDLE_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_MAX_CONNS_PER_UPSTREAM: usize = 16;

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

const HUFFMAN_CODES: [256]u32 = [256]u32{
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

const HUFFMAN_CODE_LENS: [256]u8 = [256]u8{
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

const HuffmanNode = struct {
    left: u16 = 0,
    right: u16 = 0,
    sym: ?u8 = null,
};

fn buildHuffmanTree() [1024]HuffmanNode {
    @setEvalBranchQuota(500000);
    var tree: [1024]HuffmanNode = @splat(.{});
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

const HUFFMAN_TREE = buildHuffmanTree();

/// Decode RFC 7541 Huffman-encoded bytes into `out`.
pub fn decodeHuffmanBuf(bytes: []const u8, out: []u8) ![]const u8 {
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
        if (std.mem.indexOfScalar(u8, host_port, ']')) |close_bracket| {
            host = host_port[1..close_bracket];
            if (host_port.len > close_bracket + 1 and host_port[close_bracket + 1] == ':') {
                port = std.fmt.parseInt(u16, host_port[close_bracket + 2 ..], 10) catch 443;
            }
        }
    } else if (std.mem.indexOfScalar(u8, host_port, ':')) |colon_idx| {
        host = host_port[0..colon_idx];
        port = std.fmt.parseInt(u16, host_port[colon_idx + 1 ..], 10) catch 443;
    }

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

fn decodeQpackStrBuf(data: []const u8, prefix_bits: u4, has_h_in_byte0: bool, out: []u8) !struct { str: []const u8, len: usize } {
    if (data.len == 0) return error.UnexpectedEof;
    const is_huff = if (has_h_in_byte0) (data[0] & 0x80) != 0 else false;
    const len_res = try decodePrefixInt(data, prefix_bits);
    if (data.len < len_res.len + len_res.val) return error.UnexpectedEof;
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
            } else if (res.val >= 24 and res.val <= 28) {
                saw_status = true;
                status_200 = false;
            } else if (res.val == 44) {
                content_type_valid = true;
            } else if ((res.val >= 45 and res.val <= 54) or (res.val >= 63 and res.val <= 71)) {
                content_type_valid = false;
            }
        } else if ((b & 0xC0) == 0x40) {
            // Literal Field Line With Name Reference: 0 1 N T NameIndex(4+)
            const is_static = (b & 0x10) != 0;
            const name_res = decodePrefixInt(payload[idx..], 4) catch return false;
            idx += name_res.len;
            const val_res = decodeQpackStrBuf(payload[idx..], 7, true, &val_buf) catch return false;
            idx += val_res.len;

            if (is_static) {
                if (name_res.val >= 24 and name_res.val <= 28) {
                    saw_status = true;
                    status_200 = std.mem.eql(u8, val_res.str, "200");
                } else if (name_res.val >= 44 and name_res.val <= 54) {
                    content_type_valid = isValidDnsContentType(val_res.str);
                }
            }
        } else if ((b & 0xE0) == 0x20) {
            // Literal Field Line With Literal Name: 0 0 1 N H NameLen(3+)
            const name_huff = (b & 0x08) != 0;
            const name_len_res = decodePrefixInt(payload[idx..], 3) catch return false;
            idx += name_len_res.len;
            if (idx + name_len_res.val > payload.len) return false;
            const raw_name = payload[idx .. idx + name_len_res.val];
            idx += name_len_res.val;

            const name_str = if (name_huff)
                decodeHuffmanBuf(raw_name, &name_buf) catch return false
            else
                raw_name;

            const val_res = decodeQpackStrBuf(payload[idx..], 7, true, &val_buf) catch return false;
            idx += val_res.len;

            if (std.ascii.eqlIgnoreCase(name_str, ":status")) {
                saw_status = true;
                status_200 = std.mem.eql(u8, val_res.str, "200");
            } else if (std.ascii.eqlIgnoreCase(name_str, "content-type")) {
                content_type_valid = isValidDnsContentType(val_res.str);
            }
        } else if ((b & 0xF0) == 0x00) {
            // Literal Field Line With Post-Base Name Reference: 0 0 0 0 N NameIndex(3+)
            const name_res = decodePrefixInt(payload[idx..], 3) catch return false;
            idx += name_res.len;
            const val_res = decodeQpackStrBuf(payload[idx..], 7, true, &val_buf) catch return false;
            idx += val_res.len;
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
                status_ok = verifyH3ResponseHeaders(payload);
                status_checked = true;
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

// --------------------------------------------------------------------------------
// Task 3: QuicClientPool & Multiplexed OpenSSL 3.5 QUIC Transport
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

    var host_z: [256:0]u8 = undefined;
    if (host.len >= host_z.len) return null;
    @memcpy(host_z[0..host.len], host);
    host_z[host.len] = 0;

    var hints: std.posix.addrinfo = std.mem.zeroes(std.posix.addrinfo);
    hints.family = std.posix.AF.UNSPEC;
    hints.socktype = std.posix.SOCK.DGRAM;

    var res: ?*std.posix.addrinfo = null;
    const rc = std.c.getaddrinfo(&host_z, null, &hints, &res);
    if (@intFromEnum(rc) != 0 or res == null) return null;
    defer std.c.freeaddrinfo(res.?);

    var cur = res;
    while (cur) |info| : (cur = info.next) {
        if (info.addr) |sa| {
            if (utils.fromSockaddr(sa)) |parsed_addr| {
                var final_addr = parsed_addr;
                switch (final_addr) {
                    .ip4 => |*ip4| ip4.port = port,
                    .ip6 => |*ip6| ip6.port = port,
                }
                return final_addr;
            }
        }
    }
    return null;
}

fn waitForActivity(conn: *c.SSL, fd: std.posix.system.fd_t, timeout_ms: u64) bool {
    var pfd = [_]std.posix.pollfd{
        .{
            .fd = fd,
            .events = 0,
            .revents = 0,
        },
    };
    if (c.SSL_net_read_desired(conn) != 0) {
        pfd[0].events |= std.posix.POLL.IN;
    }
    if (c.SSL_net_write_desired(conn) != 0) {
        pfd[0].events |= std.posix.POLL.OUT;
    }
    if (pfd[0].events == 0) {
        pfd[0].events = std.posix.POLL.IN;
    }

    var wait_ms: i32 = @intCast(@min(timeout_ms, 500));
    var tv: c.timeval = undefined;
    var is_infinite: c_int = 0;
    if (c.SSL_get_event_timeout(conn, &tv, &is_infinite) == 1 and is_infinite == 0) {
        const sec = @max(0, tv.tv_sec);
        const usec = @max(0, tv.tv_usec);
        const event_ms: u64 = @as(u64, @intCast(sec)) * 1000 + @as(u64, @intCast(@divTrunc(usec, 1000)));
        wait_ms = @intCast(@min(@as(u64, @intCast(wait_ms)), event_ms));
    }
    wait_ms = @max(1, wait_ms);

    _ = std.posix.poll(&pfd, wait_ms) catch |err| {
        if (err != error.Interrupted) return false;
    };
    _ = c.SSL_handle_events(conn);
    return true;
}

const SessionEntry = struct {
    key: []u8,
    session: *c.SSL_SESSION,
    last_used: i64,
};

const SessionCache = struct {
    entries: std.ArrayList(SessionEntry),
    capacity: usize,

    pub fn init(allocator: std.mem.Allocator, capacity: usize) SessionCache {
        _ = allocator;
        return .{
            .entries = .empty,
            .capacity = capacity,
        };
    }

    pub fn deinit(self: *SessionCache, allocator: std.mem.Allocator) void {
        for (self.entries.items) |entry| {
            c.SSL_SESSION_free(entry.session);
            allocator.free(entry.key);
        }
        self.entries.deinit(allocator);
    }

    pub fn get(self: *SessionCache, key: []const u8) ?*c.SSL_SESSION {
        for (self.entries.items) |*entry| {
            if (std.mem.eql(u8, entry.key, key)) {
                entry.last_used = timer.nowMs();
                return entry.session;
            }
        }
        return null;
    }

    pub fn put(self: *SessionCache, allocator: std.mem.Allocator, key: []const u8, session: *c.SSL_SESSION) !void {
        const now = timer.nowMs();
        for (self.entries.items) |*entry| {
            if (std.mem.eql(u8, entry.key, key)) {
                c.SSL_SESSION_free(entry.session);
                entry.session = session;
                entry.last_used = now;
                return;
            }
        }

        if (self.entries.items.len >= self.capacity and self.entries.items.len > 0) {
            var oldest_idx: usize = 0;
            var oldest_time = self.entries.items[0].last_used;
            for (self.entries.items[1..], 1..) |entry, i| {
                if (entry.last_used < oldest_time) {
                    oldest_time = entry.last_used;
                    oldest_idx = i;
                }
            }
            const old = self.entries.swapRemove(oldest_idx);
            c.SSL_SESSION_free(old.session);
            allocator.free(old.key);
        }

        const key_copy = try allocator.dupe(u8, key);
        errdefer allocator.free(key_copy);
        try self.entries.append(allocator, .{
            .key = key_copy,
            .session = session,
            .last_used = now,
        });
    }

    pub fn pruneIdle(self: *SessionCache, allocator: std.mem.Allocator, max_age_ms: u64) void {
        const now = timer.nowMs();
        const age_i64: i64 = @intCast(max_age_ms);
        var i: usize = 0;
        while (i < self.entries.items.len) {
            if (now - self.entries.items[i].last_used >= age_i64) {
                const old = self.entries.swapRemove(i);
                c.SSL_SESSION_free(old.session);
                allocator.free(old.key);
            } else {
                i += 1;
            }
        }
    }
};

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
    addr: net.IpAddress,
    hostname: []const u8,
    opts: transport.UpstreamOptions,
    is_h3: bool,
) ![]const u8 {
    var ip_buf: [64]u8 = undefined;
    const ip_str = switch (addr) {
        .ip4 => |ip4| std.fmt.bufPrint(&ip_buf, "{d}.{d}.{d}.{d}:{d}", .{
            ip4.bytes[0], ip4.bytes[1], ip4.bytes[2], ip4.bytes[3], ip4.port,
        }),
        .ip6 => |ip6| std.fmt.bufPrint(&ip_buf, "[{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}]:{d}", .{
            ip6.bytes[0],  ip6.bytes[1],  ip6.bytes[2],  ip6.bytes[3],
            ip6.bytes[4],  ip6.bytes[5],  ip6.bytes[6],  ip6.bytes[7],
            ip6.bytes[8],  ip6.bytes[9],  ip6.bytes[10], ip6.bytes[11],
            ip6.bytes[12], ip6.bytes[13], ip6.bytes[14], ip6.bytes[15],
            ip6.port,
        }),
    } catch return error.BufferTooSmall;

    const h3_u8: u8 = if (is_h3) 1 else 0;
    const verify_u8: u8 = if (opts.cert_verify) 1 else 0;
    const ca_str = if (opts.cert_verify) (opts.ca_certs orelse "sys") else "none";
    if (opts.mark) |m| {
        return std.fmt.bufPrint(buf, "{d}|{s}|{s}|mark={d}|v={d}|ca={s}", .{
            h3_u8, ip_str, hostname, m, verify_u8, ca_str,
        });
    }
    return std.fmt.bufPrint(buf, "{d}|{s}|{s}|v={d}|ca={s}", .{
        h3_u8, ip_str, hostname, verify_u8, ca_str,
    });
}

fn formatH3Authority(buf: []u8, host: []const u8, port: u16) ![]const u8 {
    if (port == 443) return host;
    const is_v6 = (std.mem.indexOfScalar(u8, host, ':') != null and !std.mem.startsWith(u8, host, "["));
    if (is_v6) {
        return std.fmt.bufPrint(buf, "[{s}]:{d}", .{ host, port });
    }
    return std.fmt.bufPrint(buf, "{s}:{d}", .{ host, port });
}

const QuicStreamError = error{
    ConnectionClosed,
    StreamOpenFailed,
    HttpStatusNotOk,
    ResponseTooLarge,
};

const StreamReq = if (build_options.enable_quic) struct {
    allocator: std.mem.Allocator,
    req_bytes: []u8,
    is_h3: bool,
    has_txid: bool,
    txid: [2]u8,
    max_resp_size: usize,
    deadline_ms: i64,
    done_fd: std.posix.system.fd_t,
    done: std.atomic.Value(bool) = .init(false),
    resp_bytes: ?[]u8 = null,
    resp_err: ?anyerror = null,
    ref_count: std.atomic.Value(usize) = .init(2),

    pub fn init(
        allocator: std.mem.Allocator,
        req_bytes: []const u8,
        is_h3: bool,
        expected_txid: ?[2]u8,
        max_resp_size: usize,
        deadline_ms: i64,
    ) !*StreamReq {
        const ev_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (std.posix.errno(ev_rc) != .SUCCESS) return error.EventFdCreateFailed;
        const done_fd: std.posix.system.fd_t = @intCast(ev_rc);
        errdefer _ = std.posix.system.close(done_fd);

        const req_copy = try allocator.dupe(u8, req_bytes);
        errdefer allocator.free(req_copy);

        const self = try allocator.create(StreamReq);
        self.* = .{
            .allocator = allocator,
            .req_bytes = req_copy,
            .is_h3 = is_h3,
            .has_txid = expected_txid != null,
            .txid = expected_txid orelse .{ 0, 0 },
            .max_resp_size = max_resp_size,
            .deadline_ms = deadline_ms,
            .done_fd = done_fd,
        };
        return self;
    }

    pub fn finish(self: *StreamReq, resp: ?[]u8, err_opt: ?anyerror) void {
        self.resp_bytes = resp;
        self.resp_err = err_opt;
        self.done.store(true, .release);
        const wake: u64 = 1;
        _ = std.posix.system.write(self.done_fd, std.mem.asBytes(&wake).ptr, 8);
    }

    pub fn release(self: *StreamReq) void {
        if (self.ref_count.fetchSub(1, .acq_rel) == 1) {
            _ = std.posix.system.close(self.done_fd);
            self.allocator.free(self.req_bytes);
            if (self.resp_bytes) |r| self.allocator.free(r);
            self.allocator.destroy(self);
        }
    }
} else struct {};

const ActiveStream = if (build_options.enable_quic) struct {
    req: *StreamReq,
    stream: *c.SSL,
    write_pos: usize = 0,
    concluded: bool = false,
    accum: std.ArrayList(u8) = .empty,

    fn deinitAndFreeStream(self: *ActiveStream, allocator: std.mem.Allocator) void {
        c.SSL_free(self.stream);
        self.accum.deinit(allocator);
    }
} else struct {};

const QuicConn = if (build_options.enable_quic) struct {
    allocator: std.mem.Allocator,
    key: []u8,
    ssl: *c.SSL,
    ctrl_stream: ?*c.SSL,
    fd: std.posix.system.fd_t,
    wake_fd: std.posix.system.fd_t,
    is_h3: bool,
    max_pending: usize,
    last_active_ms: std.atomic.Value(i64),
    dead: std.atomic.Value(bool) = .init(false),
    shutdown_req: std.atomic.Value(bool) = .init(false),
    pending_count: std.atomic.Value(usize) = .init(0),
    ref_count: std.atomic.Value(usize) = .init(1),
    req_lock: timer.SpinLock = .{},
    incoming_reqs: std.ArrayList(*StreamReq) = .empty,
    driver_thread: ?std.Thread = null,

    fn activeCount(self: *const QuicConn) usize {
        return self.pending_count.load(.acquire);
    }

    fn isDead(self: *const QuicConn) bool {
        return self.dead.load(.acquire);
    }

    fn acquireRef(self: *QuicConn) void {
        _ = self.ref_count.fetchAdd(1, .acq_rel);
    }

    fn releaseRef(self: *QuicConn) void {
        _ = self.ref_count.fetchSub(1, .acq_rel);
    }

    fn wakeDriver(self: *QuicConn) void {
        const wake: u64 = 1;
        _ = std.posix.system.write(self.wake_fd, std.mem.asBytes(&wake).ptr, 8);
    }

    fn drainWakeFd(self: *QuicConn) void {
        var val: u64 = 0;
        while (true) {
            const rc = std.posix.system.read(self.wake_fd, std.mem.asBytes(&val).ptr, 8);
            if (rc <= 0) break;
        }
    }

    fn enqueueReq(self: *QuicConn, req: *StreamReq) bool {
        self.req_lock.lock();
        defer self.req_lock.unlock();

        if (self.dead.load(.acquire) or self.shutdown_req.load(.acquire)) {
            return false;
        }
        if (self.pending_count.load(.acquire) >= self.max_pending) {
            return false;
        }
        self.incoming_reqs.append(self.allocator, req) catch return false;
        _ = self.pending_count.fetchAdd(1, .acq_rel);
        self.wakeDriver();
        return true;
    }

    fn executeRequest(
        self: *QuicConn,
        req_bytes: []const u8,
        expected_txid: ?[2]u8,
        max_resp_size: usize,
        deadline_ms: i64,
    ) !?[]u8 {
        const req = try StreamReq.init(
            self.allocator,
            req_bytes,
            self.is_h3,
            expected_txid,
            max_resp_size,
            deadline_ms,
        );
        defer req.release();

        if (!self.enqueueReq(req)) {
            if (self.isDead()) return error.ConnectionClosed;
            return error.ConnectionLimitReached;
        }

        while (true) {
            if (req.done.load(.acquire)) break;
            const rem = deadline_ms - timer.nowMs();
            if (rem <= 0) break;

            var pfd = [_]std.posix.pollfd{
                .{ .fd = req.done_fd, .events = std.posix.POLL.IN, .revents = 0 },
            };
            const p_res = std.posix.poll(&pfd, @intCast(@min(rem, std.math.maxInt(i32)))) catch |err| {
                if (err == error.Interrupted) continue;
                break;
            };
            if (p_res == 0) break;
        }

        if (!req.done.load(.acquire)) return null;
        if (req.resp_err) |e| return e;
        const out = req.resp_bytes;
        req.resp_bytes = null;
        return out;
    }

    fn validateDecodedDns(req: *const StreamReq, data: []const u8) bool {
        if (data.len < 12) return false;
        if (req.has_txid) {
            if (data[0] != req.txid[0] or data[1] != req.txid[1]) return false;
        }
        return true;
    }

    fn finishActiveStream(
        self: *QuicConn,
        active_streams: *std.ArrayList(ActiveStream),
        idx: usize,
        resp: ?[]u8,
        err_opt: ?anyerror,
        reset_stream: bool,
    ) void {
        var st = active_streams.swapRemove(idx);
        if (reset_stream) {
            const args = c.SSL_STREAM_RESET_ARGS{ .quic_error_code = 0 };
            _ = c.SSL_stream_reset(st.stream, &args, @sizeOf(c.SSL_STREAM_RESET_ARGS));
        }
        st.req.finish(resp, err_opt);
        st.req.release();
        _ = self.pending_count.fetchSub(1, .acq_rel);
        st.deinitAndFreeStream(self.allocator);
        self.last_active_ms.store(timer.nowMs(), .release);
    }

    fn driverLoop(self: *QuicConn) void {
        var active_streams: std.ArrayList(ActiveStream) = .empty;
        var uni_streams: std.ArrayList(*c.SSL) = .empty;
        defer {
            self.dead.store(true, .release);
            for (active_streams.items) |*st| {
                st.req.finish(null, error.ConnectionClosed);
                st.req.release();
                st.deinitAndFreeStream(self.allocator);
                _ = self.pending_count.fetchSub(1, .acq_rel);
            }
            active_streams.deinit(self.allocator);

            for (uni_streams.items) |us| {
                c.SSL_free(us);
            }
            uni_streams.deinit(self.allocator);

            self.req_lock.lock();
            for (self.incoming_reqs.items) |req| {
                req.finish(null, error.ConnectionClosed);
                req.release();
                _ = self.pending_count.fetchSub(1, .acq_rel);
            }
            self.incoming_reqs.deinit(self.allocator);
            self.req_lock.unlock();
        }

        var read_chunk: [4096]u8 = undefined;
        var uni_discard: [1024]u8 = undefined;

        while (!self.shutdown_req.load(.acquire)) {
            self.drainWakeFd();

            // 1. Accept queued StreamReqs and open QUIC bidi streams
            while (true) {
                var next_req: ?*StreamReq = null;
                self.req_lock.lock();
                if (self.incoming_reqs.items.len > 0) {
                    next_req = self.incoming_reqs.orderedRemove(0);
                }
                self.req_lock.unlock();

                const req = next_req orelse break;
                if (timer.nowMs() >= req.deadline_ms) {
                    req.finish(null, null);
                    req.release();
                    _ = self.pending_count.fetchSub(1, .acq_rel);
                    continue;
                }
                const stream = c.SSL_new_stream(self.ssl, 0) orelse {
                    var close_info: c.SSL_CONN_CLOSE_INFO = std.mem.zeroes(c.SSL_CONN_CLOSE_INFO);
                    const is_closed = (c.SSL_get_conn_close_info(self.ssl, &close_info, @sizeOf(c.SSL_CONN_CLOSE_INFO)) == 1);
                    if (is_closed) self.dead.store(true, .release);
                    req.finish(null, if (is_closed) error.ConnectionClosed else error.StreamOpenFailed);
                    req.release();
                    _ = self.pending_count.fetchSub(1, .acq_rel);
                    continue;
                };
                active_streams.append(self.allocator, .{
                    .req = req,
                    .stream = stream,
                }) catch {
                    c.SSL_free(stream);
                    req.finish(null, error.OutOfMemory);
                    req.release();
                    _ = self.pending_count.fetchSub(1, .acq_rel);
                };
            }

            // 2. Drive QUIC event engine
            _ = c.SSL_handle_events(self.ssl);

            // 3. Accept and drain server-initiated unidirectional streams (H3 control/QPACK)
            while (c.SSL_accept_stream(self.ssl, c.SSL_ACCEPT_STREAM_NO_BLOCK)) |in_stream| {
                uni_streams.append(self.allocator, in_stream) catch {
                    c.SSL_free(in_stream);
                    break;
                };
            }
            var ui: usize = 0;
            while (ui < uni_streams.items.len) {
                const us = uni_streams.items[ui];
                var remove_uni = false;
                while (true) {
                    const ur = c.SSL_read(us, &uni_discard, @intCast(uni_discard.len));
                    if (ur > 0) continue;
                    const uerr = c.SSL_get_error(us, ur);
                    if (uerr == c.SSL_ERROR_ZERO_RETURN or
                        c.SSL_get_stream_read_state(us) == c.SSL_STREAM_STATE_FINISHED or
                        (uerr != c.SSL_ERROR_WANT_READ and uerr != c.SSL_ERROR_WANT_WRITE))
                    {
                        remove_uni = true;
                    }
                    break;
                }
                if (remove_uni) {
                    c.SSL_free(us);
                    _ = uni_streams.swapRemove(ui);
                } else {
                    ui += 1;
                }
            }

            // 4. Advance active request streams
            const now = timer.nowMs();
            var si: usize = 0;
            while (si < active_streams.items.len) {
                var st = &active_streams.items[si];
                if (now >= st.req.deadline_ms) {
                    self.finishActiveStream(&active_streams, si, null, null, true);
                    continue;
                }

                // Write request payload
                var stream_failed = false;
                while (st.write_pos < st.req.req_bytes.len) {
                    const rem_len = st.req.req_bytes.len - st.write_pos;
                    const chunk_len: c_int = @intCast(@min(rem_len, 16384));
                    const w_ret = c.SSL_write(st.stream, st.req.req_bytes[st.write_pos..].ptr, chunk_len);
                    if (w_ret > 0) {
                        st.write_pos += @intCast(w_ret);
                    } else {
                        const w_err = c.SSL_get_error(st.stream, w_ret);
                        if (w_err != c.SSL_ERROR_WANT_WRITE and w_err != c.SSL_ERROR_WANT_READ) {
                            stream_failed = true;
                        }
                        break;
                    }
                }
                if (stream_failed) {
                    self.finishActiveStream(&active_streams, si, null, error.ConnectionClosed, true);
                    continue;
                }
                if (st.write_pos == st.req.req_bytes.len and !st.concluded) {
                    _ = c.SSL_stream_conclude(st.stream, 0);
                    st.concluded = true;
                }

                // Read response payload
                var finished = false;
                var resp_out: ?[]u8 = null;
                var err_out: ?anyerror = null;
                var need_reset = false;
                const max_accum = st.req.max_resp_size + 4096;

                while (true) {
                    const r_ret = c.SSL_read(st.stream, &read_chunk, @intCast(read_chunk.len));
                    if (r_ret > 0) {
                        const n: usize = @intCast(r_ret);
                        if (st.accum.items.len + n > max_accum) {
                            finished = true;
                            err_out = error.ResponseTooLarge;
                            need_reset = true;
                            break;
                        }
                        st.accum.appendSlice(self.allocator, read_chunk[0..n]) catch {
                            finished = true;
                            err_out = error.OutOfMemory;
                            need_reset = true;
                            break;
                        };
                        if (!st.req.is_h3 and st.accum.items.len >= 2) {
                            const expected_len = (@as(usize, st.accum.items[0]) << 8) | @as(usize, st.accum.items[1]);
                            if (expected_len < 12 or expected_len > st.req.max_resp_size) {
                                finished = true;
                                err_out = null;
                                need_reset = true;
                                break;
                            }
                            if (st.accum.items.len >= 2 + expected_len) {
                                const payload = st.accum.items[2 .. 2 + expected_len];
                                finished = true;
                                if (validateDecodedDns(st.req, payload)) {
                                    resp_out = self.allocator.dupe(u8, payload) catch null;
                                }
                                break;
                            }
                        }
                    } else {
                        const r_err = c.SSL_get_error(st.stream, r_ret);
                        const rstate = c.SSL_get_stream_read_state(st.stream);
                        if (r_err == c.SSL_ERROR_ZERO_RETURN or rstate == c.SSL_STREAM_STATE_FINISHED) {
                            finished = true;
                            if (!st.req.is_h3) {
                                if (st.accum.items.len >= 14) {
                                    const expected_len = (@as(usize, st.accum.items[0]) << 8) | @as(usize, st.accum.items[1]);
                                    if (expected_len >= 12 and expected_len <= st.req.max_resp_size and st.accum.items.len >= 2 + expected_len) {
                                        const payload = st.accum.items[2 .. 2 + expected_len];
                                        if (validateDecodedDns(st.req, payload)) {
                                            resp_out = self.allocator.dupe(u8, payload) catch null;
                                        }
                                    }
                                }
                            } else {
                                if (self.allocator.alloc(u8, st.req.max_resp_size)) |h3_out| {
                                    defer self.allocator.free(h3_out);
                                    if (decodeH3DohResponse(st.accum.items, h3_out)) |maybe_dns| {
                                        if (maybe_dns) |dns_payload| {
                                            if (validateDecodedDns(st.req, dns_payload)) {
                                                resp_out = self.allocator.dupe(u8, dns_payload) catch null;
                                            }
                                        }
                                    } else |e| {
                                        err_out = e;
                                    }
                                } else |e| {
                                    err_out = e;
                                }
                            }
                        } else if (rstate == c.SSL_STREAM_STATE_RESET_REMOTE or rstate == c.SSL_STREAM_STATE_CONN_CLOSED) {
                            finished = true;
                            err_out = error.ConnectionClosed;
                        } else if (r_err != c.SSL_ERROR_WANT_READ and r_err != c.SSL_ERROR_WANT_WRITE) {
                            finished = true;
                            err_out = error.ConnectionClosed;
                        }
                        break;
                    }
                }

                if (finished) {
                    self.finishActiveStream(&active_streams, si, resp_out, err_out, need_reset);
                } else {
                    si += 1;
                }
            }

            // 5. Check connection close info from QUIC stack
            var close_info: c.SSL_CONN_CLOSE_INFO = std.mem.zeroes(c.SSL_CONN_CLOSE_INFO);
            if (c.SSL_get_conn_close_info(self.ssl, &close_info, @sizeOf(c.SSL_CONN_CLOSE_INFO)) == 1) {
                self.dead.store(true, .release);
                break;
            }

            // 6. Compute poll wait interval and wait on UDP socket + wake_fd
            var wait_ms: i32 = if (active_streams.items.len > 0) 50 else 500;
            if (active_streams.items.len > 0) {
                const poll_now = timer.nowMs();
                for (active_streams.items) |st| {
                    const rem = st.req.deadline_ms - poll_now;
                    if (rem <= 1) {
                        wait_ms = 1;
                        break;
                    }
                    wait_ms = @min(wait_ms, @as(i32, @intCast(@min(rem, 50))));
                }
            }

            var tv: c.timeval = undefined;
            var is_infinite: c_int = 0;
            if (c.SSL_get_event_timeout(self.ssl, &tv, &is_infinite) == 1 and is_infinite == 0) {
                const sec = @max(0, tv.tv_sec);
                const usec = @max(0, tv.tv_usec);
                const ev_ms: i64 = @as(i64, sec) * 1000 + @divTrunc(usec, 1000);
                if (ev_ms <= 0) {
                    continue;
                }
                wait_ms = @min(wait_ms, @as(i32, @intCast(@min(ev_ms, 500))));
            }
            wait_ms = @max(1, wait_ms);

            var quic_events: i16 = 0;
            if (c.SSL_net_read_desired(self.ssl) != 0) quic_events |= std.posix.POLL.IN;
            if (c.SSL_net_write_desired(self.ssl) != 0) quic_events |= std.posix.POLL.OUT;
            if (quic_events == 0) quic_events = std.posix.POLL.IN;

            var pfds = [_]std.posix.pollfd{
                .{ .fd = self.fd, .events = quic_events, .revents = 0 },
                .{ .fd = self.wake_fd, .events = std.posix.POLL.IN, .revents = 0 },
            };
            _ = std.posix.poll(&pfds, wait_ms) catch |err| {
                if (err != error.Interrupted) break;
            };
        }
    }

    fn shutdownAndDestroy(self: *QuicConn) void {
        self.shutdown_req.store(true, .release);
        self.wakeDriver();
        if (self.driver_thread) |t| {
            t.join();
            self.driver_thread = null;
        }
        if (self.ctrl_stream) |cs| {
            c.SSL_free(cs);
            self.ctrl_stream = null;
        }
        _ = c.SSL_shutdown(self.ssl);
        _ = c.SSL_handle_events(self.ssl);
        c.SSL_free(self.ssl);
        _ = std.posix.system.close(self.fd);
        _ = std.posix.system.close(self.wake_fd);
        self.allocator.free(self.key);
        self.allocator.destroy(self);
    }
} else struct {};

pub const QuicClientPool = if (build_options.enable_quic) struct {
    allocator: std.mem.Allocator,
    conns: std.ArrayList(*QuicConn),
    session_cache: SessionCache,
    ssl_ctxs: std.StringHashMapUnmanaged(*c.SSL_CTX),
    lock: timer.SpinLock = .{},
    limits: H3ResourceLimits,
    max_conns_per_upstream: usize = DEFAULT_MAX_CONNS_PER_UPSTREAM,
    quic_idle_timeout_ms: u64 = DEFAULT_QUIC_IDLE_TIMEOUT_MS,

    pub fn init(allocator: std.mem.Allocator) !*QuicClientPool {
        return initWithLimits(allocator, H3ResourceLimits.balanced);
    }

    pub fn initWithLimits(allocator: std.mem.Allocator, limits: H3ResourceLimits) !*QuicClientPool {
        return initWithOptions(allocator, limits, DEFAULT_MAX_CONNS_PER_UPSTREAM, DEFAULT_QUIC_IDLE_TIMEOUT_MS);
    }

    pub fn initWithOptions(
        allocator: std.mem.Allocator,
        limits: H3ResourceLimits,
        max_conns_per_upstream: usize,
        quic_idle_timeout_ms: u64,
    ) !*QuicClientPool {
        const self = try allocator.create(QuicClientPool);
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .conns = .empty,
            .session_cache = SessionCache.init(allocator, limits.session_cache_limit),
            .ssl_ctxs = .empty,
            .lock = .{},
            .limits = limits,
            .max_conns_per_upstream = if (max_conns_per_upstream > 0) max_conns_per_upstream else DEFAULT_MAX_CONNS_PER_UPSTREAM,
            .quic_idle_timeout_ms = if (quic_idle_timeout_ms > 0) quic_idle_timeout_ms else DEFAULT_QUIC_IDLE_TIMEOUT_MS,
        };
        return self;
    }

    pub fn deinit(self: *QuicClientPool) void {
        self.lock.lock();
        var conns_to_close = self.conns;
        self.conns = .empty;
        self.lock.unlock();

        for (conns_to_close.items) |conn| {
            conn.shutdownAndDestroy();
        }
        conns_to_close.deinit(self.allocator);

        self.lock.lock();
        self.session_cache.deinit(self.allocator);
        var ctx_it = self.ssl_ctxs.iterator();
        while (ctx_it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            c.SSL_CTX_free(entry.value_ptr.*);
        }
        self.ssl_ctxs.deinit(self.allocator);
        self.lock.unlock();

        self.allocator.destroy(self);
    }

    pub fn pruneIdle(self: *QuicClientPool, idle_timeout_ms: u64) void {
        const effective_timeout = if (idle_timeout_ms > 0) idle_timeout_ms else self.quic_idle_timeout_ms;
        var to_destroy: std.ArrayList(*QuicConn) = .empty;
        defer to_destroy.deinit(self.allocator);

        self.lock.lock();
        const now = timer.nowMs();
        var i: usize = 0;
        while (i < self.conns.items.len) {
            const conn = self.conns.items[i];
            const refs = conn.ref_count.load(.acquire);
            const active = conn.activeCount();
            const is_idle = now - conn.last_active_ms.load(.acquire) >= @as(i64, @intCast(effective_timeout));
            if (refs <= 1 and active == 0 and (conn.isDead() or is_idle)) {
                _ = self.conns.swapRemove(i);
                to_destroy.append(self.allocator, conn) catch {
                    // Best-effort if OOM: re-insert so we don't leak
                    self.conns.append(self.allocator, conn) catch {};
                    i += 1;
                    continue;
                };
            } else {
                i += 1;
            }
        }
        self.session_cache.pruneIdle(self.allocator, effective_timeout *| 10);
        self.lock.unlock();

        for (to_destroy.items) |conn| {
            conn.shutdownAndDestroy();
        }
    }

    fn getOrCreateSslCtx(
        self: *QuicClientPool,
        cert_verify: bool,
        ca_certs: ?[]const u8,
        is_h3: bool,
    ) !*c.SSL_CTX {
        var key_buf: [1100]u8 = undefined;
        const h3_u8: u8 = if (is_h3) 1 else 0;
        const ctx_key = if (!cert_verify)
            try std.fmt.bufPrint(&key_buf, "h3={d}|noverify", .{h3_u8})
        else if (ca_certs) |ca|
            try std.fmt.bufPrint(&key_buf, "h3={d}|ca:{s}", .{ h3_u8, ca })
        else
            try std.fmt.bufPrint(&key_buf, "h3={d}|sys", .{h3_u8});

        self.lock.lock();
        if (self.ssl_ctxs.get(ctx_key)) |existing| {
            self.lock.unlock();
            return existing;
        }
        self.lock.unlock();

        const meth = c.OSSL_QUIC_client_method() orelse return error.SslInitFailed;
        const ctx = c.SSL_CTX_new(meth) orelse return error.SslInitFailed;
        errdefer c.SSL_CTX_free(ctx);

        _ = c.SSL_CTX_set_max_early_data(ctx, 0xffffffff);
        const alpn = if (is_h3) "\x02h3" else "\x03doq";
        _ = c.SSL_CTX_set_alpn_protos(ctx, alpn.ptr, @intCast(alpn.len));

        if (cert_verify) {
            c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER, null);
            if (ca_certs) |ca_path| {
                var ca_buf: [1024:0]u8 = undefined;
                if (ca_path.len == 0 or ca_path.len >= ca_buf.len) return error.InvalidCaCerts;
                @memcpy(ca_buf[0..ca_path.len], ca_path);
                ca_buf[ca_path.len] = 0;
                if (c.SSL_CTX_load_verify_locations(ctx, &ca_buf, null) != 1) {
                    return error.CaCertLoadFailed;
                }
            } else {
                if (c.SSL_CTX_set_default_verify_paths(ctx) != 1) {
                    return error.CaCertLoadFailed;
                }
            }
        } else {
            c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_NONE, null);
        }

        const key_copy = try self.allocator.dupe(u8, ctx_key);
        errdefer self.allocator.free(key_copy);

        self.lock.lock();
        defer self.lock.unlock();
        if (self.ssl_ctxs.get(ctx_key)) |existing| {
            c.SSL_CTX_free(ctx);
            self.allocator.free(key_copy);
            return existing;
        }
        try self.ssl_ctxs.put(self.allocator, key_copy, ctx);
        return ctx;
    }

    fn writeH3ClientSettings(self: *QuicClientPool, ssl: *c.SSL, fd: std.posix.system.fd_t, deadline_ms: i64) !?*c.SSL {
        const ctrl_stream = c.SSL_new_stream(ssl, c.SSL_STREAM_FLAG_UNI) orelse return error.StreamOpenFailed;
        errdefer c.SSL_free(ctrl_stream);

        var settings_payload: [64]u8 = undefined;
        var sp_len: usize = 0;
        // SETTINGS_QPACK_MAX_TABLE_CAPACITY (0x01) = 0
        sp_len += try encodeVarInt(0x01, settings_payload[sp_len..]);
        sp_len += try encodeVarInt(0, settings_payload[sp_len..]);
        // SETTINGS_MAX_FIELD_SECTION_SIZE (0x06) = limits.max_header_list_size
        sp_len += try encodeVarInt(0x06, settings_payload[sp_len..]);
        sp_len += try encodeVarInt(self.limits.max_header_list_size, settings_payload[sp_len..]);
        // SETTINGS_QPACK_BLOCKED_STREAMS (0x07) = 0
        sp_len += try encodeVarInt(0x07, settings_payload[sp_len..]);
        sp_len += try encodeVarInt(0, settings_payload[sp_len..]);

        var frame_buf: [80]u8 = undefined;
        var f_len: usize = 0;
        f_len += try encodeVarInt(0x00, frame_buf[f_len..]); // Control stream type
        f_len += try encodeVarInt(0x04, frame_buf[f_len..]); // SETTINGS frame type
        f_len += try encodeVarInt(sp_len, frame_buf[f_len..]);
        @memcpy(frame_buf[f_len .. f_len + sp_len], settings_payload[0..sp_len]);
        f_len += sp_len;

        var ctrl_written: usize = 0;
        while (ctrl_written < f_len) {
            const w_ret = c.SSL_write(ctrl_stream, frame_buf[ctrl_written..].ptr, @intCast(f_len - ctrl_written));
            if (w_ret > 0) {
                ctrl_written += @intCast(w_ret);
            } else {
                const err = c.SSL_get_error(ctrl_stream, w_ret);
                if (err == c.SSL_ERROR_WANT_READ or err == c.SSL_ERROR_WANT_WRITE) {
                    const rem = deadline_ms - timer.nowMs();
                    if (rem <= 0) return error.TimedOut;
                    if (!waitForActivity(ssl, fd, @intCast(rem))) return error.TimedOut;
                } else {
                    return error.ConnectionClosed;
                }
            }
        }
        return ctrl_stream;
    }

    fn createAndStartConn(
        self: *QuicClientPool,
        key: []const u8,
        addr: net.IpAddress,
        hostname: []const u8,
        opts: transport.UpstreamOptions,
        is_h3: bool,
        deadline_ms: i64,
    ) !?*QuicConn {
        const ctx = try self.getOrCreateSslCtx(opts.cert_verify, opts.ca_certs, is_h3);

        const is_ipv6 = (addr == .ip6);
        const family: u32 = if (is_ipv6) std.posix.AF.INET6 else std.posix.AF.INET;
        const sock_rc = std.posix.system.socket(family, std.posix.SOCK.DGRAM | std.posix.SOCK.NONBLOCK, 0);
        if (std.posix.errno(sock_rc) != .SUCCESS) return null;
        const fd: std.posix.system.fd_t = @intCast(sock_rc);
        errdefer _ = std.posix.system.close(fd);

        utils.configureOutboundSocket(fd, is_ipv6, opts.mark, null) catch return null;
        const sa_res = utils.toSockaddr(addr);
        const conn_rc = std.posix.system.connect(fd, &sa_res.sa.any, sa_res.len);
        if (std.posix.errno(conn_rc) != .SUCCESS) return null;

        const ev_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (std.posix.errno(ev_rc) != .SUCCESS) return null;
        const wake_fd: std.posix.system.fd_t = @intCast(ev_rc);
        errdefer _ = std.posix.system.close(wake_fd);

        const ssl = c.SSL_new(ctx) orelse return null;
        errdefer c.SSL_free(ssl);

        if (c.SSL_set_fd(ssl, fd) != 1) return null;
        if (c.SSL_set_blocking_mode(ssl, 0) != 1) return null;
        _ = c.SSL_set_default_stream_mode(ssl, c.SSL_DEFAULT_STREAM_MODE_NONE);
        _ = c.SSL_set_incoming_stream_policy(ssl, c.SSL_INCOMING_STREAM_POLICY_ACCEPT, 0);
        _ = c.SSL_set_value_uint(ssl, c.SSL_VALUE_CLASS_FEATURE_REQUEST, c.SSL_VALUE_QUIC_IDLE_TIMEOUT, self.quic_idle_timeout_ms);

        // Configure SNI, Punycode, and hostname/IP SAN verification
        const is_hostname_ip = hostname.len == 0 or (net.IpAddress.parse(hostname, 0) != error.InvalidIpAddress);
        var ascii_host_z: [256:0]u8 = undefined;
        var has_dns_name = false;
        if (!is_hostname_ip) {
            const ascii = tls.toAsciiHostnameBuf(hostname, &ascii_host_z) catch return null;
            if (ascii.len == 0 or ascii.len >= ascii_host_z.len) return null;
            ascii_host_z[ascii.len] = 0;
            has_dns_name = true;
            _ = c.SSL_ctrl(ssl, c.SSL_CTRL_SET_TLSEXT_HOSTNAME, c.TLSEXT_NAMETYPE_host_name, @ptrCast(&ascii_host_z));
        }

        if (opts.cert_verify) {
            if (has_dns_name) {
                if (c.SSL_set1_host(ssl, &ascii_host_z) != 1) return null;
            } else {
                var ip_z: [64:0]u8 = undefined;
                if (hostname.len > 0) {
                    if (hostname.len >= ip_z.len) return null;
                    @memcpy(ip_z[0..hostname.len], hostname);
                    ip_z[hostname.len] = 0;
                } else {
                    _ = tls.formatIpOnlyZ(addr, &ip_z) catch return null;
                }
                const param = c.SSL_get0_param(ssl) orelse return null;
                if (c.X509_VERIFY_PARAM_set1_ip_asc(param, &ip_z) != 1) return null;
            }
        }

        // Session resumption / 0-RTT preparation keyed by (hostname, port, is_h3, cert_verify, ca_certs)
        var sess_key_buf: [1300]u8 = undefined;
        const sess_key = formatSessionKey(&sess_key_buf, hostname, getIpPort(addr), is_h3, opts) catch null;
        if (sess_key) |sk| {
            self.lock.lock();
            if (self.session_cache.get(sk)) |cached_sess| {
                _ = c.SSL_set_session(ssl, cached_sess);
                if (c.SSL_SESSION_get_max_early_data(cached_sess) > 0) {
                    _ = c.SSL_set_max_early_data(ssl, 0xffffffff);
                }
            }
            self.lock.unlock();
        }

        while (true) {
            const ret = c.SSL_connect(ssl);
            if (ret == 1) break;
            const err = c.SSL_get_error(ssl, ret);
            if (err == c.SSL_ERROR_WANT_READ or err == c.SSL_ERROR_WANT_WRITE) {
                const rem = deadline_ms - timer.nowMs();
                if (rem <= 0) return null;
                if (!waitForActivity(ssl, fd, @intCast(rem))) return null;
            } else {
                return null;
            }
        }

        if (sess_key) |sk| {
            if (c.SSL_get1_session(ssl)) |new_sess| {
                self.lock.lock();
                self.session_cache.put(self.allocator, sk, new_sess) catch {
                    c.SSL_SESSION_free(new_sess);
                };
                self.lock.unlock();
            }
        }

        var ctrl_stream: ?*c.SSL = null;
        if (is_h3) {
            ctrl_stream = self.writeH3ClientSettings(ssl, fd, deadline_ms) catch return null;
        }
        errdefer if (ctrl_stream) |cs| c.SSL_free(cs);

        const key_dup = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(key_dup);

        const conn = try self.allocator.create(QuicConn);
        errdefer self.allocator.destroy(conn);
        conn.* = .{
            .allocator = self.allocator,
            .key = key_dup,
            .ssl = ssl,
            .ctrl_stream = ctrl_stream,
            .fd = fd,
            .wake_fd = wake_fd,
            .is_h3 = is_h3,
            .max_pending = self.limits.client_max_pending,
            .last_active_ms = .init(timer.nowMs()),
            .ref_count = .init(2), // 1 for pool, 1 for caller
        };

        conn.driver_thread = std.Thread.spawn(.{}, QuicConn.driverLoop, .{conn}) catch |err| {
            return err;
        };

        self.lock.lock();
        defer self.lock.unlock();
        if (self.conns.append(self.allocator, conn)) |_| {
            return conn;
        } else |err| {
            self.lock.unlock();
            conn.shutdownAndDestroy();
            self.lock.lock();
            return err;
        }
    }

    fn getOrCreateConn(
        self: *QuicClientPool,
        key: []const u8,
        addr: net.IpAddress,
        hostname: []const u8,
        opts: transport.UpstreamOptions,
        is_h3: bool,
        deadline_ms: i64,
    ) !?*QuicConn {
        self.lock.lock();
        var conns_for_key: usize = 0;
        for (self.conns.items) |conn| {
            if (std.mem.eql(u8, conn.key, key)) {
                conns_for_key += 1;
                if (!conn.isDead() and conn.activeCount() < self.limits.client_max_pending) {
                    conn.acquireRef();
                    conn.last_active_ms.store(timer.nowMs(), .release);
                    self.lock.unlock();
                    return conn;
                }
            }
        }
        if (conns_for_key >= self.max_conns_per_upstream) {
            self.lock.unlock();
            return error.ConnectionLimitReached;
        }
        self.lock.unlock();

        return try self.createAndStartConn(key, addr, hostname, opts, is_h3, deadline_ms);
    }

    fn retireDeadConn(self: *QuicClientPool, target: *QuicConn) void {
        target.dead.store(true, .release);
        var destroy_now = false;
        self.lock.lock();
        var idx: usize = 0;
        while (idx < self.conns.items.len) : (idx += 1) {
            if (self.conns.items[idx] == target) {
                if (target.ref_count.load(.acquire) <= 1) {
                    _ = self.conns.swapRemove(idx);
                    destroy_now = true;
                }
                break;
            }
        }
        self.lock.unlock();
        if (destroy_now) {
            target.shutdownAndDestroy();
        }
    }

    fn sendWithRetry(
        self: *QuicClientPool,
        key: []const u8,
        addr: net.IpAddress,
        hostname: []const u8,
        opts: transport.UpstreamOptions,
        is_h3: bool,
        req_bytes: []const u8,
        expected_txid: ?[2]u8,
        deadline_ms: i64,
    ) !?[]u8 {
        const max_resp = @min(self.limits.max_response_size, 65535);
        var attempt: usize = 0;
        while (attempt < 2) : (attempt += 1) {
            if (timer.nowMs() >= deadline_ms) return null;
            const conn = (try self.getOrCreateConn(key, addr, hostname, opts, is_h3, deadline_ms)) orelse return null;

            const res = conn.executeRequest(req_bytes, expected_txid, max_resp, deadline_ms);
            if (res) |resp| {
                conn.releaseRef();
                return resp;
            } else |err| {
                conn.releaseRef();
                if (err == error.ConnectionClosed or err == error.StreamOpenFailed) {
                    self.retireDeadConn(conn);
                    if (attempt == 0 and timer.nowMs() < deadline_ms) continue;
                    return null;
                }
                if (err == error.HttpStatusNotOk) return null;
                return err;
            }
        }
        return null;
    }

    pub fn resolveDoq(
        self: *QuicClientPool,
        allocator: std.mem.Allocator,
        query_bytes: []const u8,
        addr: net.IpAddress,
        hostname: []const u8,
        opts: transport.UpstreamOptions,
        timeout_ms: u64,
    ) !?[]u8 {
        if (query_bytes.len < 2 or query_bytes.len > 65535) return null;
        const deadline_ms = timer.nowMs() + @as(i64, @intCast(@min(timeout_ms, std.math.maxInt(i32))));

        var key_buf: [1400]u8 = undefined;
        const key = try formatQuicConnKey(&key_buf, addr, hostname, opts, false);

        var req_buf = try allocator.alloc(u8, 2 + query_bytes.len);
        defer allocator.free(req_buf);
        req_buf[0] = @truncate(query_bytes.len >> 8);
        req_buf[1] = @truncate(query_bytes.len & 0xFF);
        @memcpy(req_buf[2..], query_bytes);

        const txid: [2]u8 = .{ query_bytes[0], query_bytes[1] };
        const pool_resp = (try self.sendWithRetry(key, addr, hostname, opts, false, req_buf, txid, deadline_ms)) orelse return null;
        if (allocator.ptr == self.allocator.ptr and allocator.vtable == self.allocator.vtable) {
            return pool_resp;
        }
        defer self.allocator.free(pool_resp);
        return try allocator.dupe(u8, pool_resp);
    }

    pub fn resolveDoh3(
        self: *QuicClientPool,
        allocator: std.mem.Allocator,
        query_bytes: []const u8,
        url: []const u8,
        resolved_ip: ?net.IpAddress,
        opts: transport.UpstreamOptions,
        timeout_ms: u64,
    ) !?[]u8 {
        if (query_bytes.len < 2 or query_bytes.len > 65535) return null;
        const parsed = parseH3Url(url) catch return null;
        const target_addr = resolved_ip orelse resolveHostToIp(parsed.host, parsed.port) orelse return null;
        const deadline_ms = timer.nowMs() + @as(i64, @intCast(@min(timeout_ms, std.math.maxInt(i32))));

        var key_buf: [1400]u8 = undefined;
        const key = try formatQuicConnKey(&key_buf, target_addr, parsed.host, opts, true);

        var auth_buf: [300]u8 = undefined;
        const authority = formatH3Authority(&auth_buf, parsed.host, parsed.port) catch parsed.host;

        var req_stack_buf: [4096]u8 = undefined;
        var dyn_req_buf: ?[]u8 = null;
        defer if (dyn_req_buf) |b| allocator.free(b);

        const est_req_len = query_bytes.len + authority.len + parsed.path.len + 256;
        const enc_buf = if (est_req_len <= req_stack_buf.len)
            &req_stack_buf
        else blk: {
            const allocated = try allocator.alloc(u8, est_req_len);
            dyn_req_buf = allocated;
            break :blk allocated;
        };

        const req_bytes = encodeH3DohRequestWithOptions(enc_buf, authority, parsed.path, query_bytes, opts.user_agent) catch return null;
        const txid: [2]u8 = .{ query_bytes[0], query_bytes[1] };

        const pool_resp = (try self.sendWithRetry(key, target_addr, parsed.host, opts, true, req_bytes, txid, deadline_ms)) orelse return null;
        if (allocator.ptr == self.allocator.ptr and allocator.vtable == self.allocator.vtable) {
            return pool_resp;
        }
        defer self.allocator.free(pool_resp);
        return try allocator.dupe(u8, pool_resp);
    }
} else struct {
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) !*QuicClientPool {
        _ = allocator;
        return error.QuicDisabled;
    }

    pub fn initWithLimits(allocator: std.mem.Allocator, limits: H3ResourceLimits) !*QuicClientPool {
        _ = allocator;
        _ = limits;
        return error.QuicDisabled;
    }

    pub fn initWithOptions(
        allocator: std.mem.Allocator,
        limits: H3ResourceLimits,
        max_conns_per_upstream: usize,
        quic_idle_timeout_ms: u64,
    ) !*QuicClientPool {
        _ = allocator;
        _ = limits;
        _ = max_conns_per_upstream;
        _ = quic_idle_timeout_ms;
        return error.QuicDisabled;
    }

    pub fn deinit(self: *QuicClientPool) void {
        _ = self;
    }

    pub fn pruneIdle(self: *QuicClientPool, idle_timeout_ms: u64) void {
        _ = self;
        _ = idle_timeout_ms;
    }

    pub fn resolveDoq(
        self: *QuicClientPool,
        allocator: std.mem.Allocator,
        query_bytes: []const u8,
        addr: net.IpAddress,
        hostname: []const u8,
        opts: transport.UpstreamOptions,
        timeout_ms: u64,
    ) !?[]u8 {
        _ = self;
        _ = allocator;
        _ = query_bytes;
        _ = addr;
        _ = hostname;
        _ = opts;
        _ = timeout_ms;
        return error.QuicDisabled;
    }

    pub fn resolveDoh3(
        self: *QuicClientPool,
        allocator: std.mem.Allocator,
        query_bytes: []const u8,
        url: []const u8,
        resolved_ip: ?net.IpAddress,
        opts: transport.UpstreamOptions,
        timeout_ms: u64,
    ) !?[]u8 {
        _ = self;
        _ = allocator;
        _ = query_bytes;
        _ = url;
        _ = resolved_ip;
        _ = opts;
        _ = timeout_ms;
        return error.QuicDisabled;
    }
};

/// Resolve DNS query via DNS-over-QUIC (DoQ, RFC 9250).
pub fn resolveViaDoq(
    allocator: std.mem.Allocator,
    query_bytes: []const u8,
    addr: net.IpAddress,
    hostname: []const u8,
    opts: transport.UpstreamOptions,
    timeout_ms: u64,
) !?[]u8 {
    if (!build_options.enable_quic) {
        return error.QuicDisabled;
    }
    const pool = try QuicClientPool.init(allocator);
    defer pool.deinit();
    return pool.resolveDoq(allocator, query_bytes, addr, hostname, opts, timeout_ms);
}

/// Resolve DNS query via DNS-over-HTTP/3 (DoH3, RFC 9114).
pub fn resolveViaDoh3(
    allocator: std.mem.Allocator,
    query_bytes: []const u8,
    url: []const u8,
    opts: transport.UpstreamOptions,
    timeout_ms: u64,
) !?[]u8 {
    if (!build_options.enable_quic) {
        return error.QuicDisabled;
    }
    const pool = try QuicClientPool.init(allocator);
    defer pool.deinit();
    return pool.resolveDoh3(allocator, query_bytes, url, null, opts, timeout_ms);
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
    if (!build_options.enable_quic) {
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
    if (build_options.enable_quic) {
        const allocator = std.testing.allocator;
        const pool = try QuicClientPool.initWithOptions(allocator, H3ResourceLimits.low, 4, 15000);
        pool.pruneIdle(1000);
        pool.deinit();
    }
}
