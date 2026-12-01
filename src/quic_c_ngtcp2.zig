//! C bindings for wolfSSL, ngtcp2, and nghttp3.

const std = @import("std");
const os_compat = @import("os_compat.zig");
const posix = os_compat.posix;

pub const WOLFSSL_CTX = opaque {};
pub const WOLFSSL = opaque {};
pub const WOLFSSL_METHOD = opaque {};

pub const WOLFSSL_SUCCESS: c_int = 1;
pub const WOLFSSL_FAILURE: c_int = 0;
pub const SSL_VERIFY_NONE: c_int = 0;
pub const SSL_VERIFY_PEER: c_int = 1;
pub const SSL_FILETYPE_PEM: c_int = 1;

pub const ngtcp2_conn = opaque {};
pub const nghttp3_conn = opaque {};

pub const NGTCP2_PROTO_VER_V1: u32 = 0x00000001;
pub const NGTCP2_MAX_CIDLEN: usize = 20;
pub const NGTCP2_MIN_INITIAL_DCIDLEN: usize = 8;
pub const NGTCP2_SECONDS: u64 = 1_000_000_000;
pub const NGTCP2_MILLISECONDS: u64 = 1_000_000;

pub const NGTCP2_ERR_DONE: c_int = -207;
pub const NGTCP2_ERR_STREAM_DATA_BLOCKED: c_int = -208;
pub const NGTCP2_ERR_STREAM_SHUT_WR: c_int = -219;
pub const NGTCP2_ERR_STREAM_NOT_FOUND: c_int = -220;
pub const NGTCP2_ERR_WRITE_MORE: c_int = -230;

pub const NGTCP2_WRITE_STREAM_FLAG_NONE: u32 = 0;
pub const NGTCP2_WRITE_STREAM_FLAG_MORE: u32 = 1;
pub const NGTCP2_WRITE_STREAM_FLAG_FIN: u32 = 2;

pub const NGHTTP3_ERR_DONE: c_int = -101;
pub const NGHTTP3_DATA_FLAG_NONE: u32 = 0;
pub const NGHTTP3_DATA_FLAG_EOF: u32 = 1;

pub const ngtcp2_cid = extern struct {
    datalen: usize,
    data: [NGTCP2_MAX_CIDLEN]u8,
};

pub const ngtcp2_addr = extern struct {
    addr: ?*posix.sockaddr,
    addrlen: posix.socklen_t,
};

pub const ngtcp2_path = extern struct {
    local: ngtcp2_addr,
    remote: ngtcp2_addr,
    user_data: ?*anyopaque = null,
};

pub const ngtcp2_pkt_info = extern struct {
    ecn: u8,
};

pub const ngtcp2_vec = extern struct {
    base: ?[*]u8,
    len: usize,
};

pub const ngtcp2_settings = extern struct {
    opaque_data: [256]u8 align(@alignOf(usize)) = @splat(0),
};

pub const ngtcp2_transport_params = extern struct {
    opaque_data: [512]u8 align(@alignOf(usize)) = @splat(0),
};

pub const ngtcp2_crypto_conn_ref = extern struct {
    get_conn: ?*const fn (ref: *ngtcp2_crypto_conn_ref) callconv(.c) ?*ngtcp2_conn,
    user_data: ?*anyopaque = null,
};

pub const ngtcp2_recv_stream_data = ?*const fn (
    conn: *ngtcp2_conn,
    flags: u32,
    stream_id: i64,
    offset: u64,
    data: [*]const u8,
    datalen: usize,
    user_data: ?*anyopaque,
    stream_user_data: ?*anyopaque,
) callconv(.c) c_int;

pub const ngtcp2_acked_stream_data_offset = ?*const fn (
    conn: *ngtcp2_conn,
    stream_id: i64,
    offset: u64,
    datalen: u64,
    user_data: ?*anyopaque,
    stream_user_data: ?*anyopaque,
) callconv(.c) c_int;

pub const ngtcp2_stream_close = ?*const fn (
    conn: *ngtcp2_conn,
    flags: u32,
    stream_id: i64,
    app_error_code: u64,
    user_data: ?*anyopaque,
    stream_user_data: ?*anyopaque,
) callconv(.c) c_int;

pub const ngtcp2_stream_open = ?*const fn (
    conn: *ngtcp2_conn,
    stream_id: i64,
    user_data: ?*anyopaque,
) callconv(.c) c_int;

pub const ngtcp2_extend_max_streams = ?*const fn (
    conn: *ngtcp2_conn,
    max_streams: u64,
    user_data: ?*anyopaque,
) callconv(.c) c_int;

pub const ngtcp2_handshake_completed = ?*const fn (
    conn: *ngtcp2_conn,
    user_data: ?*anyopaque,
) callconv(.c) c_int;

pub const ngtcp2_callbacks = extern struct {
    opaque_data: [512]u8 align(@alignOf(usize)) = @splat(0),
};

// nghttp3 types
pub const nghttp3_ssize = isize;

pub const nghttp3_vec = extern struct {
    base: ?[*]u8,
    len: usize,
};

pub const nghttp3_nv = extern struct {
    name: ?[*]u8,
    value: ?[*]u8,
    namelen: usize,
    valuelen: usize,
    flags: u8 = 0,
};

pub const nghttp3_data_reader = extern struct {
    read_data: ?*const fn (
        conn: *nghttp3_conn,
        stream_id: i64,
        vec: [*]nghttp3_vec,
        veccnt: usize,
        pflags: *u32,
        user_data: ?*anyopaque,
        stream_user_data: ?*anyopaque,
    ) callconv(.c) nghttp3_ssize,
};

pub const nghttp3_recv_data = ?*const fn (
    conn: *nghttp3_conn,
    stream_id: i64,
    data: [*]const u8,
    datalen: usize,
    user_data: ?*anyopaque,
    stream_user_data: ?*anyopaque,
) callconv(.c) c_int;

pub const nghttp3_recv_header = ?*const fn (
    conn: *nghttp3_conn,
    stream_id: i64,
    token: i32,
    name: ?*anyopaque,
    value: ?*anyopaque,
    flags: u8,
    user_data: ?*anyopaque,
    stream_user_data: ?*anyopaque,
) callconv(.c) c_int;

pub const nghttp3_end_stream = ?*const fn (
    conn: *nghttp3_conn,
    stream_id: i64,
    user_data: ?*anyopaque,
    stream_user_data: ?*anyopaque,
) callconv(.c) c_int;

pub const nghttp3_stop_sending = ?*const fn (
    conn: *nghttp3_conn,
    stream_id: i64,
    app_error_code: u64,
    user_data: ?*anyopaque,
    stream_user_data: ?*anyopaque,
) callconv(.c) c_int;

pub const nghttp3_reset_stream = ?*const fn (
    conn: *nghttp3_conn,
    stream_id: i64,
    app_error_code: u64,
    user_data: ?*anyopaque,
    stream_user_data: ?*anyopaque,
) callconv(.c) c_int;

pub const nghttp3_callbacks = extern struct {
    acked_stream_data: ?*anyopaque = null,
    stream_close: ?*anyopaque = null,
    recv_data: nghttp3_recv_data = null,
    deferred_consume: ?*anyopaque = null,
    begin_headers: ?*anyopaque = null,
    recv_header: nghttp3_recv_header = null,
    end_headers: ?*anyopaque = null,
    begin_trailers: ?*anyopaque = null,
    recv_trailer: ?*anyopaque = null,
    end_trailers: ?*anyopaque = null,
    stop_sending: nghttp3_stop_sending = null,
    end_stream: nghttp3_end_stream = null,
    reset_stream: nghttp3_reset_stream = null,
    shutdown: ?*anyopaque = null,
    recv_settings: ?*anyopaque = null,
    begin_push_promise: ?*anyopaque = null,
    recv_push_promise: ?*anyopaque = null,
    end_push_promise: ?*anyopaque = null,
    cancel_push: ?*anyopaque = null,
    send_stop_sending: ?*anyopaque = null,
    push_stream: ?*anyopaque = null,
};

pub const nghttp3_settings = extern struct {
    opaque_data: [128]u8 align(@alignOf(usize)) = @splat(0),
};

// --------------------------------------------------------------------------------
// Extern C functions
// --------------------------------------------------------------------------------

// wolfSSL
pub extern "c" fn wolfSSL_Init() c_int;
pub extern "c" fn wolfSSL_Cleanup() void;
pub extern "c" fn wolfTLSv1_3_client_method() ?*const WOLFSSL_METHOD;
pub extern "c" fn wolfTLSv1_3_server_method() ?*const WOLFSSL_METHOD;
pub extern "c" fn wolfSSL_CTX_new(meth: ?*const WOLFSSL_METHOD) ?*WOLFSSL_CTX;
pub extern "c" fn wolfSSL_CTX_up_ref(ctx: *WOLFSSL_CTX) c_int;
pub extern "c" fn wolfSSL_CTX_free(ctx: *WOLFSSL_CTX) void;
pub extern "c" fn wolfSSL_new(ctx: *WOLFSSL_CTX) ?*WOLFSSL;
pub extern "c" fn wolfSSL_free(ssl: *WOLFSSL) void;
pub extern "c" fn wolfSSL_set_app_data(ssl: *WOLFSSL, arg: ?*anyopaque) c_int;
pub extern "c" fn wolfSSL_get_app_data(ssl: *const WOLFSSL) ?*anyopaque;
pub extern "c" fn wolfSSL_set_connect_state(ssl: *WOLFSSL) void;
pub extern "c" fn wolfSSL_set_accept_state(ssl: *WOLFSSL) void;
pub extern "c" fn wolfSSL_set1_host(ssl: *WOLFSSL, name: [*:0]const u8) c_int;
pub extern "c" fn wolfSSL_UseSNI(ssl: *WOLFSSL, type_: u8, data: ?*const anyopaque, size: u16) c_int;
pub extern "c" fn wolfSSL_CTX_use_certificate_chain_file(ctx: *WOLFSSL_CTX, file: [*:0]const u8) c_int;
pub extern "c" fn wolfSSL_CTX_use_PrivateKey_file(ctx: *WOLFSSL_CTX, file: [*:0]const u8, format: c_int) c_int;
pub extern "c" fn wolfSSL_CTX_check_private_key(ctx: *WOLFSSL_CTX) c_int;
pub extern "c" fn wolfSSL_CTX_set_alpn_protos(ctx: *WOLFSSL_CTX, protos: [*]const u8, protos_len: c_uint) c_int;
pub extern "c" fn wolfSSL_CTX_load_verify_locations(ctx: *WOLFSSL_CTX, file: ?[*:0]const u8, path: ?[*:0]const u8) c_int;
pub extern "c" fn wolfSSL_CTX_set_default_verify_paths(ctx: *WOLFSSL_CTX) c_int;
pub extern "c" fn wolfSSL_CTX_set_verify(ctx: *WOLFSSL_CTX, mode: c_int, cb: ?*const anyopaque) void;
pub extern "c" fn wolfSSL_get_error(ssl: *const WOLFSSL, ret: c_int) c_int;
pub extern "c" fn wolfSSL_RAND_bytes(dest: [*]u8, len: c_int) c_int;

// ngtcp2_crypto_wolfssl helpers
pub extern "c" fn ngtcp2_crypto_wolfssl_configure_client_context(ctx: *WOLFSSL_CTX) c_int;
pub extern "c" fn ngtcp2_crypto_wolfssl_configure_server_context(ctx: *WOLFSSL_CTX) c_int;

// polardns_quic C bridge
pub extern "c" fn polardns_ngtcp2_default_settings(settings: *ngtcp2_settings) void;
pub extern "c" fn polardns_ngtcp2_default_transport_params(params: *ngtcp2_transport_params) void;

pub extern "c" fn polardns_ngtcp2_init_client_callbacks(
    cb: *ngtcp2_callbacks,
    recv_stream_data: ngtcp2_recv_stream_data,
    acked_stream_data_offset: ngtcp2_acked_stream_data_offset,
    stream_close: ngtcp2_stream_close,
    extend_max_local_streams_bidi: ngtcp2_extend_max_streams,
    handshake_completed: ngtcp2_handshake_completed,
) void;

pub extern "c" fn polardns_ngtcp2_init_server_callbacks(
    cb: *ngtcp2_callbacks,
    recv_stream_data: ngtcp2_recv_stream_data,
    acked_stream_data_offset: ngtcp2_acked_stream_data_offset,
    stream_close: ngtcp2_stream_close,
    stream_open: ngtcp2_stream_open,
    handshake_completed: ngtcp2_handshake_completed,
) void;

pub extern "c" fn polardns_ngtcp2_client_new(
    pconn: **ngtcp2_conn,
    dcid: *const ngtcp2_cid,
    scid: *const ngtcp2_cid,
    path: *const ngtcp2_path,
    version: u32,
    callbacks: *const ngtcp2_callbacks,
    settings: *const ngtcp2_settings,
    params: *const ngtcp2_transport_params,
    user_data: ?*anyopaque,
) c_int;

pub extern "c" fn polardns_ngtcp2_server_new(
    pconn: **ngtcp2_conn,
    dcid: *const ngtcp2_cid,
    scid: *const ngtcp2_cid,
    path: *const ngtcp2_path,
    version: u32,
    callbacks: *const ngtcp2_callbacks,
    settings: *const ngtcp2_settings,
    params: *const ngtcp2_transport_params,
    user_data: ?*anyopaque,
) c_int;

// ngtcp2 core functions
pub extern "c" fn ngtcp2_conn_del(conn: *ngtcp2_conn) void;
pub extern "c" fn ngtcp2_conn_set_tls_native_handle(conn: *ngtcp2_conn, tls: ?*anyopaque) void;
pub extern "c" fn ngtcp2_conn_get_tls_native_handle(conn: *ngtcp2_conn) ?*anyopaque;
pub extern "c" fn ngtcp2_conn_read_pkt(conn: *ngtcp2_conn, path: *const ngtcp2_path, pi: *const ngtcp2_pkt_info, pkt: [*]const u8, pktlen: usize, ts: u64) c_int;
pub extern "c" fn ngtcp2_conn_write_pkt(conn: *ngtcp2_conn, path: *ngtcp2_path, pi: *ngtcp2_pkt_info, dest: [*]u8, destlen: usize, ts: u64) isize;
pub extern "c" fn ngtcp2_conn_writev_stream(
    conn: *ngtcp2_conn,
    path: *ngtcp2_path,
    pi: *ngtcp2_pkt_info,
    dest: [*]u8,
    destlen: usize,
    pdatalen: *isize,
    flags: u32,
    stream_id: i64,
    datav: [*]const ngtcp2_vec,
    datavcnt: usize,
    ts: u64,
) isize;
pub extern "c" fn ngtcp2_conn_write_connection_close(
    conn: *ngtcp2_conn,
    path: *ngtcp2_path,
    pi: *ngtcp2_pkt_info,
    dest: [*]u8,
    destlen: usize,
    ccerr: *const anyopaque,
    ts: u64,
) isize;
pub extern "c" fn ngtcp2_conn_get_expiry(conn: *ngtcp2_conn) u64;
pub extern "c" fn ngtcp2_conn_handle_expiry(conn: *ngtcp2_conn, ts: u64) c_int;
pub extern "c" fn ngtcp2_conn_open_bidi_stream(conn: *ngtcp2_conn, stream_id: *i64, stream_user_data: ?*anyopaque) c_int;
pub extern "c" fn ngtcp2_conn_open_uni_stream(conn: *ngtcp2_conn, stream_id: *i64, stream_user_data: ?*anyopaque) c_int;
pub extern "c" fn ngtcp2_conn_set_stream_user_data(conn: *ngtcp2_conn, stream_id: i64, stream_user_data: ?*anyopaque) c_int;
pub extern "c" fn ngtcp2_conn_get_stream_user_data(conn: *ngtcp2_conn, stream_id: i64) ?*anyopaque;
pub extern "c" fn ngtcp2_conn_extend_max_stream_offset(conn: *ngtcp2_conn, stream_id: i64, datalen: usize) c_int;
pub extern "c" fn ngtcp2_conn_extend_max_offset(conn: *ngtcp2_conn, datalen: usize) void;
pub extern "c" fn ngtcp2_conn_get_handshake_completed(conn: *ngtcp2_conn) c_int;
pub extern "c" fn ngtcp2_conn_in_closing_period(conn: *ngtcp2_conn) c_int;
pub extern "c" fn ngtcp2_conn_in_draining_period(conn: *ngtcp2_conn) c_int;
pub const ngtcp2_conn_is_in_closing_period = ngtcp2_conn_in_closing_period;
pub const ngtcp2_conn_is_in_draining_period = ngtcp2_conn_in_draining_period;
pub extern "c" fn ngtcp2_strerror(liberr: c_int) [*:0]const u8;

// nghttp3 functions
pub extern "c" fn polardns_nghttp3_default_settings(settings: *nghttp3_settings) void;
pub extern "c" fn polardns_nghttp3_client_new(
    pconn: **nghttp3_conn,
    callbacks: *const nghttp3_callbacks,
    settings: *const nghttp3_settings,
    user_data: ?*anyopaque,
) c_int;
pub extern "c" fn polardns_nghttp3_server_new(
    pconn: **nghttp3_conn,
    callbacks: *const nghttp3_callbacks,
    settings: *const nghttp3_settings,
    user_data: ?*anyopaque,
) c_int;
pub extern "c" fn nghttp3_conn_del(conn: *nghttp3_conn) void;
pub extern "c" fn nghttp3_conn_bind_control_stream(conn: *nghttp3_conn, stream_id: i64) c_int;
pub extern "c" fn nghttp3_conn_bind_qpack_streams(conn: *nghttp3_conn, qenc_stream_id: i64, qdec_stream_id: i64) c_int;
pub extern "c" fn nghttp3_conn_read_stream(conn: *nghttp3_conn, stream_id: i64, src: [*]const u8, srclen: usize, fin: c_int) nghttp3_ssize;
pub extern "c" fn nghttp3_conn_writev_stream(conn: *nghttp3_conn, pstream_id: *i64, pfin: *c_int, vec: [*]nghttp3_vec, veccnt: usize) nghttp3_ssize;
pub extern "c" fn nghttp3_conn_add_ack_offset(conn: *nghttp3_conn, stream_id: i64, n: usize) c_int;
pub extern "c" fn nghttp3_conn_submit_request(
    conn: *nghttp3_conn,
    stream_id: i64,
    nva: [*]const nghttp3_nv,
    nvlen: usize,
    dr: ?*const nghttp3_data_reader,
    stream_user_data: ?*anyopaque,
) c_int;
pub extern "c" fn nghttp3_conn_submit_response(
    conn: *nghttp3_conn,
    stream_id: i64,
    nva: [*]const nghttp3_nv,
    nvlen: usize,
    dr: ?*const nghttp3_data_reader,
) c_int;
pub extern "c" fn nghttp3_conn_close_stream(conn: *nghttp3_conn, stream_id: i64, app_error_code: u64) c_int;
pub extern "c" fn nghttp3_strerror(liberr: c_int) [*:0]const u8;

pub const CallbackSniRecv = ?*const fn (ssl: ?*WOLFSSL, ret: ?*c_int, exArg: ?*anyopaque) callconv(.c) c_int;

pub extern "c" fn polardns_quic_client_ctx_new(
    is_doh3: c_int,
    insecure_skip_verify: c_int,
    ca_certs: ?[*:0]const u8,
) ?*WOLFSSL_CTX;

pub extern "c" fn polardns_quic_client_ctx_free(ctx: ?*WOLFSSL_CTX) void;

pub extern "c" fn polardns_quic_client_doq(
    shared_ctx: ?*WOLFSSL_CTX,
    remote_addr: *const posix.sockaddr,
    remote_addrlen: posix.socklen_t,
    hostname: ?[*:0]const u8,
    insecure_skip_verify: c_int,
    ca_certs: ?[*:0]const u8,
    query: [*]const u8,
    query_len: usize,
    resp_buf: [*]u8,
    resp_buf_cap: usize,
    out_resp_len: *usize,
    timeout_ms: u64,
    cancel_flag: ?*const volatile u8,
    cancel_fd: c_int,
    out_rtt_ms: ?*u32,
) c_int;

pub extern "c" fn polardns_quic_client_doh3(
    shared_ctx: ?*WOLFSSL_CTX,
    remote_addr: *const posix.sockaddr,
    remote_addrlen: posix.socklen_t,
    hostname: ?[*:0]const u8,
    port: u16,
    path: ?[*:0]const u8,
    user_agent: ?[*:0]const u8,
    insecure_skip_verify: c_int,
    ca_certs: ?[*:0]const u8,
    query: [*]const u8,
    query_len: usize,
    resp_buf: [*]u8,
    resp_buf_cap: usize,
    out_resp_len: *usize,
    timeout_ms: u64,
    cancel_flag: ?*const volatile u8,
    cancel_fd: c_int,
    out_rtt_ms: ?*u32,
) c_int;

pub extern "c" fn polardns_quic_server_ctx_new(
    is_doh3: c_int,
    user_arg: ?*anyopaque,
    sni_cb: CallbackSniRecv,
) ?*WOLFSSL_CTX;

pub extern "c" fn polardns_quic_server_load_cert(
    ctx: *WOLFSSL_CTX,
    cert_file: [*:0]const u8,
    key_file: [*:0]const u8,
) c_int;

pub extern "c" fn polardns_quic_server_set_sni_arg(
    ctx: *WOLFSSL_CTX,
    user_arg: ?*anyopaque,
) void;

pub const polardns_quic_server_t = opaque {};

pub const polardns_quic_server_query_cb = ?*const fn (
    conn_id: u64,
    stream_id: i64,
    query: [*]const u8,
    query_len: usize,
    peer_addr: *const posix.sockaddr,
    peer_addrlen: posix.socklen_t,
    user_data: ?*anyopaque,
) callconv(.c) void;

pub extern "c" fn polardns_quic_server_new(
    fd: c_int,
    is_doh3: c_int,
    default_ctx: *WOLFSSL_CTX,
    idle_timeout_ms: u32,
    query_cb: polardns_quic_server_query_cb,
    user_data: ?*anyopaque,
) ?*polardns_quic_server_t;

pub extern "c" fn polardns_quic_server_free(server: *polardns_quic_server_t) void;

pub extern "c" fn polardns_quic_server_process_datagram(
    server: *polardns_quic_server_t,
    data: [*]const u8,
    datalen: usize,
    peer_addr: *const posix.sockaddr,
    peer_addrlen: posix.socklen_t,
) c_int;

pub extern "c" fn polardns_quic_server_send_response(
    server: *polardns_quic_server_t,
    conn_id: u64,
    stream_id: i64,
    resp: [*]const u8,
    resp_len: usize,
) c_int;

pub extern "c" fn polardns_quic_server_drive(
    server: *polardns_quic_server_t,
    out_timeout_ms: *c_int,
) c_int;

pub extern "c" fn polardns_quic_server_set_max_conns(
    server: *polardns_quic_server_t,
    max_conns: usize,
) void;

pub extern "c" fn polardns_quic_server_set_limits(
    server: *polardns_quic_server_t,
    max_conn_window: u64,
    max_stream_window: u64,
    max_streams_bidi: u64,
    max_header_list_size: u64,
) void;

pub extern "c" fn polardns_quic_server_set_doh_path(
    server: *polardns_quic_server_t,
    doh_path: [*:0]const u8,
) void;

pub extern "c" fn polardns_quic_server_reset_stream(
    server: *polardns_quic_server_t,
    conn_id: u64,
    stream_id: i64,
) c_int;

pub extern "c" fn wolfSSL_get_servername(ssl: *WOLFSSL, @"type": u8) ?[*:0]const u8;
pub extern "c" fn wolfSSL_set_SSL_CTX(ssl: *WOLFSSL, ctx: *WOLFSSL_CTX) ?*WOLFSSL_CTX;

pub fn getTimestampNs() u64 {
    var tp: os_compat.posix.timespec = undefined;
    _ = os_compat.posix.clock_gettime(os_compat.posix.CLOCK.MONOTONIC, &tp) catch {
        return @intCast(@max(0, std.time.nanoTimestamp()));
    };
    const s: u64 = @intCast(@max(0, tp.sec));
    const ns: u64 = @intCast(@max(0, tp.nsec));
    return s * 1_000_000_000 + ns;
}
