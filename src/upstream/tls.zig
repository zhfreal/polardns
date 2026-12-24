const std = @import("std");
pub const DNS_MIN_QUERY_LEN: usize = 2;
pub const DNS_MIN_RESP_LEN: usize = 12;
pub const DNS_MAX_MSG_LEN: usize = 65535;
const os_compat = @import("../os_compat.zig");
const build_options = @import("build_options");
const utils = @import("../utils.zig");
const timer = @import("../timer.zig");
const connection_pool = @import("connection_pool.zig");
const udp_mux = @import("udp_mux.zig");
const net = utils.net;
const transport = @import("transport.zig");

pub const CancelSignal = udp_mux.CancelSignal;

const enable_upstream_quic: bool = if (@hasDecl(build_options, "enable_upstream_h3")) build_options.enable_upstream_h3 else build_options.enable_quic;
const enable_tls_or_quic: bool = build_options.enable_tls or enable_upstream_quic;

const is_wolfssl: bool = true;

const x509_c = if (os_compat.is_windows and enable_tls_or_quic) struct {
    pub const X509 = opaque {};
    pub const X509_STORE = opaque {};
    pub extern "c" fn wolfSSL_CTX_get_cert_store(ctx: *const anyopaque) ?*X509_STORE;
    pub extern "c" fn wolfSSL_X509_STORE_add_cert(xs: *X509_STORE, x: *X509) c_int;
    pub extern "c" fn wolfSSL_d2i_X509(px: ?*?*X509, der_in: *[*]const u8, len: c_long) ?*X509;
    pub extern "c" fn wolfSSL_X509_free(a: ?*X509) void;
    pub extern "c" fn wolfSSL_ERR_clear_error() void;

    pub const SSL_CTX_get_cert_store = wolfSSL_CTX_get_cert_store;
    pub const X509_STORE_add_cert = wolfSSL_X509_STORE_add_cert;
    pub const d2i_X509 = wolfSSL_d2i_X509;
    pub const X509_free = wolfSSL_X509_free;
    pub const ERR_clear_error = wolfSSL_ERR_clear_error;
} else struct {};

/// Load Windows Trusted Root CAs ("ROOT" store) into a TLS `SSL_CTX`.
pub fn loadWindowsRootCerts(ssl_ctx_raw: *anyopaque) bool {
    if (comptime (os_compat.is_windows and enable_tls_or_quic)) {
        const crypt32 = std.os.windows.crypt32;
        const store = x509_c.SSL_CTX_get_cert_store(ssl_ctx_raw) orelse return false;
        const root_name = std.unicode.utf8ToUtf16LeStringLiteral("ROOT");
        const win_store = crypt32.CertOpenSystemStoreW(.NULL, root_name) orelse return false;
        defer _ = crypt32.CertCloseStore(win_store, .{});

        var loaded: usize = 0;
        var cert_ctx: ?*crypt32.CERT_CONTEXT = null;
        while (crypt32.CertEnumCertificatesInStore(win_store, cert_ctx)) |cur| {
            cert_ctx = cur;
            if (cur.dwCertEncodingType.CERT != .ASN or cur.cbCertEncoded == 0) continue;
            var der_ptr: [*]const u8 = cur.pbCertEncoded;
            const x509 = x509_c.d2i_X509(null, &der_ptr, @intCast(cur.cbCertEncoded)) orelse {
                x509_c.ERR_clear_error();
                continue;
            };
            defer x509_c.X509_free(x509);
            if (x509_c.X509_STORE_add_cert(store, x509) == 1) {
                loaded += 1;
            } else {
                x509_c.ERR_clear_error();
            }
        }
        return loaded > 0;
    } else {
        return false;
    }
}

pub const c = if (!build_options.enable_tls) struct {
    pub const SSL = struct {};
    pub const SSL_CTX = struct {};
    pub const SSL_SESSION = struct {};
    pub const TLS1_3_VERSION: c_int = 0x0304;
    pub fn SSL_shutdown(_: *SSL) c_int {
        return 0;
    }
    pub fn SSL_free(_: *SSL) void {}
    pub fn SSL_CTX_up_ref(_: *SSL_CTX) c_int {
        return 0;
    }
    pub fn SSL_CTX_free(_: *SSL_CTX) void {}
    pub fn SSL_SESSION_up_ref(_: *SSL_SESSION) c_int {
        return 0;
    }
    pub fn SSL_SESSION_dup(_: *SSL_SESSION) ?*SSL_SESSION {
        return null;
    }
    pub fn SSL_SESSION_get_timeout(_: *const SSL_SESSION) c_long {
        return 0;
    }
    pub fn SSL_SESSION_is_resumable(_: *const SSL_SESSION) c_int {
        return 0;
    }
    pub fn SSL_SESSION_free(_: ?*SSL_SESSION) void {}
    pub fn SSL_version(_: *SSL) c_int {
        return 0;
    }
    pub fn SSL_session_reused(_: *SSL) c_int {
        return 0;
    }
    pub fn ERR_clear_error() void {}
} else struct {
    pub const SSL_CTX = opaque {};
    pub const SSL = opaque {};
    pub const SSL_METHOD = opaque {};
    pub const SSL_SESSION = opaque {};
    pub const X509_VERIFY_PARAM = opaque {};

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

    pub const SSL_CTRL_SET_SESS_CACHE_MODE: c_int = 44;
    pub const SSL_SESS_CACHE_CLIENT: c_long = 0x0001;
    pub const TLS1_3_VERSION: c_int = 0x0304;
    pub const CallbackSessionTicket = *const fn (?*SSL, ?[*]const u8, c_int, ?*anyopaque) callconv(.c) c_int;

    pub extern "c" fn wolfSSL_Init() c_int;
    pub extern "c" fn wolfTLS_client_method() ?*const SSL_METHOD;
    pub extern "c" fn wolfSSL_CTX_new(meth: ?*const SSL_METHOD) ?*SSL_CTX;
    pub extern "c" fn wolfSSL_CTX_up_ref(ctx: *SSL_CTX) c_int;
    pub extern "c" fn wolfSSL_CTX_free(ctx: *SSL_CTX) void;
    pub extern "c" fn wolfSSL_CTX_set_verify(ctx: *SSL_CTX, mode: c_int, callback: ?*const anyopaque) void;
    pub extern "c" fn wolfSSL_CTX_load_verify_locations(ctx: *SSL_CTX, CAfile: ?[*:0]const u8, CApath: ?[*:0]const u8) c_int;
    pub extern "c" fn wolfSSL_CTX_set_default_verify_paths(ctx: *SSL_CTX) c_int;
    pub extern "c" fn wolfSSL_CTX_set_alpn_protos(ctx: *SSL_CTX, protos: [*]const u8, protos_len: c_uint) c_int;
    pub extern "c" fn wolfSSL_CTX_set_min_proto_version(ctx: *SSL_CTX, version: c_int) c_int;
    pub extern "c" fn wolfSSL_CTX_set_session_cache_mode(ctx: *SSL_CTX, mode: c_long) c_long;
    pub extern "c" fn wolfSSL_UseSNI(ssl: *SSL, @"type": u8, data: ?*const anyopaque, size: u16) c_int;

    pub extern "c" fn wolfSSL_new(ctx: *SSL_CTX) ?*SSL;
    pub extern "c" fn wolfSSL_free(ssl: *SSL) void;
    pub extern "c" fn wolfSSL_set_fd(ssl: *SSL, fd: c_int) c_int;
    pub extern "c" fn wolfSSL_set_alpn_protos(ssl: *SSL, protos: [*]const u8, protos_len: c_uint) c_int;
    pub extern "c" fn wolfSSL_connect(ssl: *SSL) c_int;
    pub extern "c" fn wolfSSL_write(ssl: *SSL, buf: [*]const u8, num: c_int) c_int;
    pub extern "c" fn wolfSSL_read(ssl: *SSL, buf: [*]u8, num: c_int) c_int;
    pub extern "c" fn wolfSSL_shutdown(ssl: *SSL) c_int;
    pub extern "c" fn wolfSSL_get_error(ssl: *SSL, ret: c_int) c_int;
    pub extern "c" fn wolfSSL_set1_host(s: *SSL, hostname: [*:0]const u8) c_int;
    pub extern "c" fn wolfSSL_get0_param(ssl: *SSL) ?*X509_VERIFY_PARAM;
    pub extern "c" fn wolfSSL_X509_VERIFY_PARAM_set1_ip_asc(param: *X509_VERIFY_PARAM, ipasc: [*:0]const u8) c_int;
    pub extern "c" fn wolfSSL_get0_alpn_selected(ssl: *const SSL, data: *?[*]const u8, len: *c_uint) void;

    pub extern "c" fn wolfSSL_get1_session(ssl: *SSL) ?*SSL_SESSION;
    pub extern "c" fn wolfSSL_set_session(to: *SSL, session: ?*SSL_SESSION) c_int;
    pub extern "c" fn wolfSSL_SESSION_up_ref(ses: *SSL_SESSION) c_int;
    pub extern "c" fn wolfSSL_SESSION_dup(ses: *SSL_SESSION) ?*SSL_SESSION;
    pub extern "c" fn wolfSSL_SESSION_get_timeout(ses: *const SSL_SESSION) c_long;
    pub extern "c" fn wolfSSL_SESSION_is_resumable(ses: *const SSL_SESSION) c_int;
    pub extern "c" fn wolfSSL_SESSION_free(ses: ?*SSL_SESSION) void;
    pub extern "c" fn wolfSSL_version(ssl: *SSL) c_int;
    pub extern "c" fn wolfSSL_session_reused(ssl: *SSL) c_int;
    pub extern "c" fn wolfSSL_set_SessionTicket_cb(ssl: *SSL, cb: ?CallbackSessionTicket, ctx: ?*anyopaque) c_int;
    pub extern "c" fn wolfSSL_get_app_data(ssl: *const SSL) ?*anyopaque;
    pub extern "c" fn wolfSSL_set_app_data(ssl: *SSL, arg: ?*anyopaque) c_int;
    pub extern "c" fn wolfSSL_set_verify(s: *SSL, mode: c_int, callback: ?*const anyopaque) void;
    pub extern "c" fn wolfSSL_ERR_clear_error() void;

    pub const TLS_client_method = wolfTLS_client_method;
    pub const SSL_CTX_new = wolfSSL_CTX_new;
    pub const SSL_CTX_up_ref = wolfSSL_CTX_up_ref;
    pub const SSL_CTX_free = wolfSSL_CTX_free;
    pub const SSL_CTX_set_verify = wolfSSL_CTX_set_verify;
    pub const SSL_CTX_load_verify_locations = wolfSSL_CTX_load_verify_locations;
    pub const SSL_CTX_set_default_verify_paths = wolfSSL_CTX_set_default_verify_paths;
    pub const SSL_CTX_set_alpn_protos = wolfSSL_CTX_set_alpn_protos;
    pub const SSL_new = wolfSSL_new;
    pub const SSL_free = wolfSSL_free;
    pub const SSL_set_fd = wolfSSL_set_fd;
    pub const SSL_set_alpn_protos = wolfSSL_set_alpn_protos;

    pub fn SSL_CTX_ctrl(ctx: *SSL_CTX, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long {
        _ = parg;
        if (cmd == 123) { // SSL_CTRL_SET_MIN_PROTO_VERSION
            return wolfSSL_CTX_set_min_proto_version(ctx, @intCast(larg));
        }
        if (cmd == SSL_CTRL_SET_SESS_CACHE_MODE) {
            return wolfSSL_CTX_set_session_cache_mode(ctx, larg);
        }
        return 1;
    }

    pub fn SSL_ctrl(ssl: *SSL, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long {
        _ = larg;
        if (cmd == SSL_CTRL_SET_TLSEXT_HOSTNAME) {
            if (parg) |ptr| {
                const name_z: [*:0]const u8 = @ptrCast(ptr);
                const len = std.mem.len(name_z);
                if (len == 0 or len > std.math.maxInt(u16)) return 0;
                return wolfSSL_UseSNI(ssl, 0, ptr, @intCast(len));
            }
            return 0;
        }
        return 1;
    }
    pub const SSL_connect = wolfSSL_connect;
    pub const SSL_write = wolfSSL_write;
    pub const SSL_read = wolfSSL_read;
    pub const SSL_shutdown = wolfSSL_shutdown;
    pub const SSL_get_error = wolfSSL_get_error;
    pub const SSL_set1_host = wolfSSL_set1_host;
    pub const SSL_get0_param = wolfSSL_get0_param;
    pub const X509_VERIFY_PARAM_set1_ip_asc = wolfSSL_X509_VERIFY_PARAM_set1_ip_asc;
    pub const SSL_get0_alpn_selected = wolfSSL_get0_alpn_selected;

    pub const SSL_get1_session = wolfSSL_get1_session;
    pub const SSL_set_session = wolfSSL_set_session;
    pub const SSL_SESSION_up_ref = wolfSSL_SESSION_up_ref;
    pub const SSL_SESSION_dup = wolfSSL_SESSION_dup;
    pub const SSL_SESSION_get_timeout = wolfSSL_SESSION_get_timeout;
    pub const SSL_SESSION_is_resumable = wolfSSL_SESSION_is_resumable;
    pub const SSL_SESSION_free = wolfSSL_SESSION_free;
    pub const SSL_version = wolfSSL_version;
    pub const SSL_session_reused = wolfSSL_session_reused;
    pub const SSL_set_SessionTicket_cb = wolfSSL_set_SessionTicket_cb;
    pub const SSL_get_app_data = wolfSSL_get_app_data;
    pub const SSL_set_app_data = wolfSSL_set_app_data;
    pub const SSL_set_verify = wolfSSL_set_verify;
    pub const ERR_clear_error = wolfSSL_ERR_clear_error;

    pub fn SSL_CTX_set_session_cache_mode(ctx: *SSL_CTX, mode: c_long) c_long {
        return wolfSSL_CTX_set_session_cache_mode(ctx, mode);
    }
};

pub const ClonedSession = struct {
    session: *c.SSL_SESSION,
    expires_ms: i64,
    ticket_gen: usize,
};

const DEFAULT_SESSION_TTL_S: i64 = 300;
const MAX_SESSION_TTL_S: i64 = 86_400;
const SESSION_EXPIRY_MARGIN_MS: i64 = 5_000;

fn onSessionTicketReceived(
    ssl_opt: ?*c.SSL,
    _: ?[*]const u8,
    ticket_len: c_int,
    _: ?*anyopaque,
) callconv(.c) c_int {
    if (build_options.enable_tls) {
        if (ssl_opt) |ssl| {
            if (ticket_len > 0) {
                const prev = @intFromPtr(c.SSL_get_app_data(ssl));
                const next = prev +% 1;
                _ = c.SSL_set_app_data(ssl, @ptrFromInt(if (next == 0) 1 else next));
            }
        }
    }
    return 0;
}

/// Install a per-SSL ticket receipt counter on `ssl` (stored in wolfSSL app_data slot 0).
/// Must be called before `SSL_connect` on client SSL objects that participate in session caching.
pub fn installSessionTicketTracker(ssl: *c.SSL) void {
    if (!build_options.enable_tls) return;
    _ = c.SSL_set_app_data(ssl, null);
    _ = c.SSL_set_SessionTicket_cb(ssl, &onSessionTicketReceived, null);
}

pub fn getSessionTicketGen(ssl: *const c.SSL) usize {
    if (!build_options.enable_tls) return 0;
    return @intFromPtr(c.SSL_get_app_data(ssl));
}

/// Compute monotonic expiration timestamp (ms) for a wolfSSL session.
pub fn computeSessionExpiresMs(sess: *const c.SSL_SESSION, now_ms: i64) i64 {
    if (!build_options.enable_tls) return now_ms;
    const raw_timeout = c.SSL_SESSION_get_timeout(sess);
    const ttl_s: i64 = if (raw_timeout > 0)
        @min(@as(i64, @intCast(raw_timeout)), MAX_SESSION_TTL_S)
    else
        DEFAULT_SESSION_TTL_S;
    const ttl_ms = ttl_s * 1000;
    const margin = if (ttl_ms > SESSION_EXPIRY_MARGIN_MS * 2) SESSION_EXPIRY_MARGIN_MS else 0;
    return now_ms + (ttl_ms - margin);
}

/// Apply a detached duplicate of `cached_session` onto `ssl` so the cached object is never
/// mutated in place by wolfSSL (`wolfSSL_SetSession` shares heap sessions by refcount).
pub fn applyDetachedSession(ssl: *c.SSL, cached_session: *c.SSL_SESSION) bool {
    if (!build_options.enable_tls) return false;
    const dup = c.SSL_SESSION_dup(cached_session) orelse {
        c.ERR_clear_error();
        return false;
    };
    defer c.SSL_SESSION_free(dup);
    if (c.SSL_set_session(ssl, dup) != 1) {
        c.ERR_clear_error();
        return false;
    }
    return true;
}

/// Extract a detached, immutable `SSL_SESSION` suitable for caching if and only if `ssl`
/// holds a fresh, consistent session since `last_ticket_gen` / `cached_initial`:
/// - TLS 1.3: ONLY when `SetTicket` has fired on this connection (`ticket_gen > 0` and
///   `ticket_gen != last_ticket_gen`), preventing wolfSSL's in-place `DeriveResumptionSecret`
///   overwrite from pairing an old ticket with a new connection's `masterSecret`.
/// - TLS 1.2: once after handshake (`!cached_initial`) or whenever a new ticket arrives.
pub fn extractFreshCacheableSession(
    ssl: *c.SSL,
    last_ticket_gen: usize,
    cached_initial: bool,
) ?ClonedSession {
    if (!build_options.enable_tls) return null;
    const ticket_gen = getSessionTicketGen(ssl);
    const is_tls13 = (c.SSL_version(ssl) == c.TLS1_3_VERSION);
    if (is_tls13) {
        if (ticket_gen == 0 or ticket_gen == last_ticket_gen) return null;
    } else {
        if (ticket_gen == 0 or ticket_gen == last_ticket_gen) {
            if (cached_initial or c.SSL_session_reused(ssl) == 1) return null;
        }
    }

    const sess = c.SSL_get1_session(ssl) orelse return null;
    defer c.SSL_SESSION_free(sess);
    if (c.SSL_SESSION_is_resumable(sess) != 1) return null;

    const dup = c.SSL_SESSION_dup(sess) orelse {
        c.ERR_clear_error();
        return null;
    };
    return .{
        .session = dup,
        .expires_ms = computeSessionExpiresMs(dup, timer.nowMs()),
        .ticket_gen = ticket_gen,
    };
}

fn punycodeAdapt(delta_in: u32, numpoints: u32, first_time: bool) u32 {
    var delta: u32 = if (first_time) delta_in / 700 else delta_in / 2;
    delta += delta / numpoints;
    var k: u32 = 0;
    while (delta > ((36 - 1) * 26) / 2) {
        delta /= (36 - 1);
        k += 36;
    }
    return k + (((36 - 1 + 1) * delta) / (delta + 38));
}

fn punycodeDigit(d: u32) u8 {
    return if (d < 26) @intCast('a' + d) else @intCast('0' + (d - 26));
}

fn encodePunycodeLabel(label: []const u8, out: []u8) ![]const u8 {
    var has_non_ascii = false;
    for (label) |b| {
        if (b >= 0x80) {
            has_non_ascii = true;
            break;
        }
    }
    if (!has_non_ascii) {
        if (label.len > out.len) return error.BufferTooSmall;
        @memcpy(out[0..label.len], label);
        return out[0..label.len];
    }

    var cps: [256]u21 = undefined;
    var cp_len: usize = 0;
    var view = std.unicode.Utf8View.init(label) catch return error.InvalidHostname;
    var it = view.iterator();
    while (it.nextCodepoint()) |cp| {
        if (cp_len >= cps.len) return error.BufferTooSmall;
        cps[cp_len] = cp;
        cp_len += 1;
    }

    if (out.len < 4) return error.BufferTooSmall;
    @memcpy(out[0..4], "xn--");
    var pos: usize = 4;

    var basic_count: u32 = 0;
    for (cps[0..cp_len]) |cp| {
        if (cp < 0x80) {
            if (pos >= out.len) return error.BufferTooSmall;
            out[pos] = @intCast(if (cp >= 'A' and cp <= 'Z') cp + 32 else cp);
            pos += 1;
            basic_count += 1;
        }
    }

    if (basic_count > 0) {
        if (pos >= out.len) return error.BufferTooSmall;
        out[pos] = '-';
        pos += 1;
    }

    var n: u32 = 128;
    var delta: u32 = 0;
    var bias: u32 = 72;
    var handled: u32 = basic_count;

    while (handled < cp_len) {
        var m: u32 = std.math.maxInt(u32);
        for (cps[0..cp_len]) |cp| {
            const cval: u32 = cp;
            if (cval >= n and cval < m) m = cval;
        }

        const diff = m - n;
        const inc = std.math.mul(u32, diff, handled + 1) catch return error.InvalidHostname;
        delta = std.math.add(u32, delta, inc) catch return error.InvalidHostname;
        n = m;

        for (cps[0..cp_len]) |cp| {
            const cval: u32 = cp;
            if (cval < n) {
                delta = std.math.add(u32, delta, 1) catch return error.InvalidHostname;
            } else if (cval == n) {
                var q = delta;
                var k: u32 = 36;
                while (true) {
                    const t: u32 = if (k <= bias) 1 else if (k >= bias + 26) 26 else (k - bias);
                    if (q < t) break;
                    if (pos >= out.len) return error.BufferTooSmall;
                    out[pos] = punycodeDigit(t + ((q - t) % (36 - t)));
                    pos += 1;
                    q = (q - t) / (36 - t);
                    k += 36;
                }
                if (pos >= out.len) return error.BufferTooSmall;
                out[pos] = punycodeDigit(q);
                pos += 1;
                bias = punycodeAdapt(delta, handled + 1, handled == basic_count);
                delta = 0;
                handled += 1;
            }
        }
        delta += 1;
        n += 1;
    }

    return out[0..pos];
}

/// Convert an IDNA hostname into ASCII Punycode into `out`.
pub fn toAsciiHostnameBuf(hostname: []const u8, out: []u8) ![]const u8 {
    for (hostname) |ch| {
        if (ch < 0x20 or ch == 0x7F) return error.InvalidHostname;
    }
    var pos: usize = 0;
    var iter = std.mem.splitScalar(u8, hostname, '.');
    var first = true;
    while (iter.next()) |label| {
        if (!first) {
            if (pos >= out.len) return error.BufferTooSmall;
            out[pos] = '.';
            pos += 1;
        }
        first = false;
        const encoded = try encodePunycodeLabel(label, out[pos..]);
        pos += encoded.len;
    }
    return out[0..pos];
}

/// Create an isolated client SSL_CTX matching `cert_verify` and `ca_certs`.
/// When `ca_certs` is provided, ONLY that CA file is loaded (no fallback to system store).
var wolfssl_client_init_state = std.atomic.Value(u8).init(0); // 0=uninit, 1=initing, 2=done

pub fn ensureWolfsslInit() void {
    if (!build_options.enable_tls) return;
    if (wolfssl_client_init_state.load(.acquire) == 2) return;
    if (wolfssl_client_init_state.cmpxchgStrong(0, 1, .acq_rel, .acquire) == null) {
        _ = c.wolfSSL_Init();
        wolfssl_client_init_state.store(2, .release);
    } else {
        while (wolfssl_client_init_state.load(.acquire) != 2) {
            std.atomic.spinLoopHint();
        }
    }
}

pub fn createClientSslCtx(cert_verify: bool, ca_certs: ?[]const u8, alpn_wire: ?[]const u8) !*c.SSL_CTX {
    if (!build_options.enable_tls) return error.TlsDisabled;

    ensureWolfsslInit();

    c.ERR_clear_error();
    const meth = c.TLS_client_method() orelse {
        c.ERR_clear_error();
        return error.SslInitFailed;
    };
    const ctx = c.SSL_CTX_new(meth) orelse {
        c.ERR_clear_error();
        return error.SslInitFailed;
    };
    errdefer c.SSL_CTX_free(ctx);

    const SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123;
    const TLS1_2_VERSION: c_long = 0x0303;
    const TLS1_3_VERSION: c_long = 0x0304;
    const enable_tls12: bool = if (@hasDecl(build_options, "enable_tls12")) build_options.enable_tls12 else build_options.enable_tls;
    const min_proto_ver: c_long = if (enable_tls12) TLS1_2_VERSION else TLS1_3_VERSION;
    _ = c.SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, min_proto_ver, null);

    _ = c.SSL_CTX_set_session_cache_mode(ctx, c.SSL_SESS_CACHE_CLIENT);

    if (alpn_wire) |protos| {
        if (protos.len > 0) {
            if (c.SSL_CTX_set_alpn_protos(ctx, protos.ptr, @intCast(protos.len)) != 0) {
                c.ERR_clear_error();
                return error.SslInitFailed;
            }
        }
    }

    if (cert_verify) {
        c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER, null);
        if (ca_certs) |ca_path| {
            var ca_buf: [4096:0]u8 = undefined;
            if (ca_path.len == 0 or ca_path.len >= ca_buf.len) return error.InvalidCaCerts;
            @memcpy(ca_buf[0..ca_path.len], ca_path);
            ca_buf[ca_path.len] = 0;
            if (c.SSL_CTX_load_verify_locations(ctx, &ca_buf, null) != 1) {
                c.ERR_clear_error();
                return error.CaCertLoadFailed;
            }
        } else if (comptime os_compat.is_windows) {
            const win_ok = loadWindowsRootCerts(@ptrCast(ctx));
            const def_ok = c.SSL_CTX_set_default_verify_paths(ctx) == 1;
            c.ERR_clear_error();
            if (!win_ok and !def_ok) {
                return error.CaCertLoadFailed;
            }
        } else {
            if (c.SSL_CTX_set_default_verify_paths(ctx) != 1) {
                c.ERR_clear_error();
                return error.CaCertLoadFailed;
            }
        }
    } else {
        c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_NONE, null);
    }

    return ctx;
}

/// Format an IP address (without port) into a NUL-terminated buffer.
pub fn formatIpOnlyZ(addr: net.IpAddress, out: *[64:0]u8) ![:0]const u8 {
    const s = switch (addr) {
        .ip4 => |ip4| std.fmt.bufPrint(out, "{d}.{d}.{d}.{d}", .{
            ip4.bytes[0], ip4.bytes[1], ip4.bytes[2], ip4.bytes[3],
        }),
        .ip6 => |ip6| std.fmt.bufPrint(out, "{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}", .{
            ip6.bytes[0],  ip6.bytes[1],  ip6.bytes[2],  ip6.bytes[3],
            ip6.bytes[4],  ip6.bytes[5],  ip6.bytes[6],  ip6.bytes[7],
            ip6.bytes[8],  ip6.bytes[9],  ip6.bytes[10], ip6.bytes[11],
            ip6.bytes[12], ip6.bytes[13], ip6.bytes[14], ip6.bytes[15],
        }),
    } catch return error.BufferTooSmall;
    out[s.len] = 0;
    return out[0..s.len :0];
}

/// Configure TLS peer verification, SNI, and hostname/IP SAN matching on `ssl`.
pub fn configureSslVerification(
    ssl: *c.SSL,
    hostname: []const u8,
    addr: net.IpAddress,
    cert_verify: bool,
) bool {
    if (!build_options.enable_tls) return false;

    const norm_host = if (hostname.len > 1 and hostname[hostname.len - 1] == '.')
        hostname[0 .. hostname.len - 1]
    else
        hostname;
    const clean_host = if (norm_host.len >= 2 and norm_host[0] == '[' and norm_host[norm_host.len - 1] == ']')
        norm_host[1 .. norm_host.len - 1]
    else
        norm_host;
    const parsed_ip: ?net.IpAddress = if (clean_host.len > 0)
        (net.IpAddress.parse(clean_host, 0) catch null)
    else
        null;
    const is_hostname_ip = (clean_host.len == 0) or (parsed_ip != null);

    var ascii_host_z: [256:0]u8 = undefined;
    var has_dns_name = false;
    if (!is_hostname_ip) {
        const ascii = toAsciiHostnameBuf(clean_host, &ascii_host_z) catch return false;
        if (ascii.len == 0 or ascii.len >= ascii_host_z.len) return false;
        ascii_host_z[ascii.len] = 0;
        has_dns_name = true;
        if (c.SSL_ctrl(ssl, c.SSL_CTRL_SET_TLSEXT_HOSTNAME, c.TLSEXT_NAMETYPE_host_name, @ptrCast(&ascii_host_z)) != 1) {
            c.ERR_clear_error();
            return false;
        }
    }

    if (!cert_verify) {
        c.SSL_set_verify(ssl, c.SSL_VERIFY_NONE, null);
        return true;
    }

    c.SSL_set_verify(ssl, c.SSL_VERIFY_PEER, null);
    if (has_dns_name) {
        if (c.SSL_set1_host(ssl, &ascii_host_z) != 1) {
            c.ERR_clear_error();
            return false;
        }
        return true;
    }

    var ip_z: [64:0]u8 = undefined;
    const ip_to_verify = parsed_ip orelse addr;
    _ = formatIpOnlyZ(ip_to_verify, &ip_z) catch return false;
    const param = c.SSL_get0_param(ssl) orelse {
        c.ERR_clear_error();
        return false;
    };
    if (c.X509_VERIFY_PARAM_set1_ip_asc(param, &ip_z) != 1) {
        c.ERR_clear_error();
        return false;
    }
    return true;
}

const PollOutcome = enum {
    ready,
    timed_out_or_failed,
    cancelled,
};

fn pollSocketDeadlineCancel(
    fd: os_compat.posix.system.fd_t,
    events: i16,
    deadline_ms: i64,
    cancel: ?CancelSignal,
) PollOutcome {
    while (true) {
        if (cancel) |cs| {
            if (cs.isCancelled()) return .cancelled;
        }
        const eff_dl = if (cancel) |cs| cs.effectiveDeadline(deadline_ms) else deadline_ms;
        const rem = eff_dl - timer.nowMs();
        if (rem <= 0) return .timed_out_or_failed;
        const rem_ms: i32 = if (cancel != null)
            @intCast(@min(rem, 150))
        else
            @intCast(@min(rem, std.math.maxInt(i32)));

        var pfd0: os_compat.posix.pollfd = undefined;
        if (cancel) |cs| {
            if (cs.cancel_fd >= 0) {
                var pfds = [_]os_compat.posix.pollfd{
                    .{ .fd = fd, .events = events, .revents = 0 },
                    .{ .fd = cs.cancel_fd, .events = os_compat.posix.POLL.IN, .revents = 0 },
                };
                const rc = os_compat.posix.poll(&pfds, rem_ms) catch |err| {
                    if (err == error.Interrupted) continue;
                    return .timed_out_or_failed;
                };
                if (cs.isCancelled()) return .cancelled;
                if (pfds[1].revents & (os_compat.posix.POLL.IN | os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP | os_compat.posix.POLL.NVAL) != 0) {
                    return .cancelled;
                }
                if (rc == 0) {
                    if (timer.nowMs() >= eff_dl) return .timed_out_or_failed;
                    continue;
                }
                pfd0 = pfds[0];
            } else {
                var pfds = [_]os_compat.posix.pollfd{
                    .{ .fd = fd, .events = events, .revents = 0 },
                };
                const rc = os_compat.posix.poll(&pfds, rem_ms) catch |err| {
                    if (err == error.Interrupted) continue;
                    return .timed_out_or_failed;
                };
                if (rc == 0) {
                    if (timer.nowMs() >= eff_dl) return .timed_out_or_failed;
                    continue;
                }
                pfd0 = pfds[0];
            }
        } else {
            var pfds = [_]os_compat.posix.pollfd{
                .{ .fd = fd, .events = events, .revents = 0 },
            };
            const rc = os_compat.posix.poll(&pfds, rem_ms) catch |err| {
                if (err == error.Interrupted) continue;
                return .timed_out_or_failed;
            };
            if (rc == 0) return .timed_out_or_failed;
            pfd0 = pfds[0];
        }

        if (pfd0.revents & (os_compat.posix.POLL.ERR | os_compat.posix.POLL.NVAL) != 0) {
            return .timed_out_or_failed;
        }
        if ((pfd0.revents & os_compat.posix.POLL.HUP != 0) and
            ((events & os_compat.posix.POLL.OUT != 0) or (pfd0.revents & os_compat.posix.POLL.IN == 0)))
        {
            return .timed_out_or_failed;
        }
        return .ready;
    }
}

fn connectAndHandshakeDot(
    ssl_ctx: *c.SSL_CTX,
    addr: net.IpAddress,
    hostname: []const u8,
    opts: transport.UpstreamOptions,
    cached_session: ?*c.SSL_SESSION,
    deadline_ms: i64,
    cancel: ?CancelSignal,
    out_resumed_handshake_failed: ?*bool,
    out_session_apply_failed: ?*bool,
) !?struct { fd: os_compat.posix.system.fd_t, ssl: *c.SSL } {
    if (cancel) |cs| {
        if (cs.isCancelled()) return error.Cancelled;
    }
    const is_ipv6 = (addr == .ip6);
    const family: u32 = if (is_ipv6) os_compat.posix.AF.INET6 else os_compat.posix.AF.INET;
    const sock_rc = os_compat.posix.system.socket(family, os_compat.posix.SOCK.STREAM | os_compat.posix.SOCK.CLOEXEC, 0);
    if (os_compat.posix.errno(sock_rc) != .SUCCESS) return null;
    const fd: os_compat.posix.system.fd_t = @intCast(sock_rc);
    var fd_handed_off = false;
    defer if (!fd_handed_off) {
        _ = os_compat.posix.system.close(fd);
    };

    try connection_pool.configureTcpSocket(fd, is_ipv6, opts.mark, true);

    const sa_res = utils.toSockaddr(addr);
    const conn_rc = os_compat.posix.system.connect(fd, &sa_res.sa.any, sa_res.len);
    const conn_err = os_compat.posix.errno(conn_rc);
    if (conn_err != .SUCCESS and conn_err != .ISCONN) {
        if (conn_err == .INPROGRESS or conn_err == .AGAIN or conn_err == .INTR or conn_err == .ALREADY) {
            switch (pollSocketDeadlineCancel(fd, os_compat.posix.POLL.OUT, deadline_ms, cancel)) {
                .ready => {},
                .cancelled => return error.Cancelled,
                .timed_out_or_failed => return null,
            }
            var sock_err: c_int = 0;
            var opt_len: os_compat.posix.socklen_t = @sizeOf(c_int);
            const opt_rc = os_compat.posix.system.getsockopt(fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.ERROR, &sock_err, &opt_len);
            if (os_compat.posix.errno(opt_rc) != .SUCCESS or sock_err != 0) return null;
        } else {
            return null;
        }
    }

    const ssl = c.SSL_new(ssl_ctx) orelse {
        c.ERR_clear_error();
        return null;
    };
    var ssl_handed_off = false;
    var handshake_done = false;
    defer if (!ssl_handed_off) {
        if (handshake_done) {
            _ = c.SSL_shutdown(ssl);
        }
        c.SSL_free(ssl);
        c.ERR_clear_error();
    };

    const ssl_fd = os_compat.nativeSocketForSsl(fd);
    if (ssl_fd < 0 or c.SSL_set_fd(ssl, ssl_fd) != 1) {
        c.ERR_clear_error();
        return null;
    }
    if (!configureSslVerification(ssl, hostname, addr, opts.cert_verify)) return null;

    installSessionTicketTracker(ssl);

    var applied_cached_session = false;
    if (cached_session) |sess| {
        applied_cached_session = applyDetachedSession(ssl, sess);
        if (!applied_cached_session) {
            if (out_session_apply_failed) |p| p.* = true;
        }
    }

    while (true) {
        if (cancel) |cs| {
            if (cs.isCancelled()) return error.Cancelled;
        }
        c.ERR_clear_error();
        const ret = c.SSL_connect(ssl);
        if (ret == 1) {
            handshake_done = true;
            break;
        }
        const err = c.SSL_get_error(ssl, ret);
        if (err == c.SSL_ERROR_WANT_READ or err == c.SSL_ERROR_WANT_WRITE) {
            const ev: i16 = if (err == c.SSL_ERROR_WANT_READ) os_compat.posix.POLL.IN else os_compat.posix.POLL.OUT;
            switch (pollSocketDeadlineCancel(fd, ev, deadline_ms, cancel)) {
                .ready => {},
                .cancelled => return error.Cancelled,
                .timed_out_or_failed => {
                    const eff_dl = if (cancel) |cs| cs.effectiveDeadline(deadline_ms) else deadline_ms;
                    if (applied_cached_session and timer.nowMs() < eff_dl) {
                        if (out_resumed_handshake_failed) |p| p.* = true;
                    }
                    return null;
                },
            }
        } else {
            c.ERR_clear_error();
            if (applied_cached_session) {
                if (out_resumed_handshake_failed) |p| p.* = true;
            }
            return null;
        }
    }

    ssl_handed_off = true;
    fd_handed_off = true;
    return .{ .fd = fd, .ssl = ssl };
}

pub const TlsClient = if (build_options.enable_tls) struct {
    ssl: *c.SSL,
    ctx: *c.SSL_CTX,
    fd: os_compat.posix.system.fd_t,

    pub fn init(allocator: std.mem.Allocator, addr: net.IpAddress, hostname: []const u8, opts: transport.UpstreamOptions) !TlsClient {
        _ = allocator;
        const ctx = try createClientSslCtx(opts.cert_verify, opts.ca_certs, "\x03dot");
        errdefer c.SSL_CTX_free(ctx);

        const deadline_ms = timer.nowMs() + 5000;
        const conn = (try connectAndHandshakeDot(ctx, addr, hostname, opts, null, deadline_ms, null, null, null)) orelse {
            return error.TlsHandshakeFailed;
        };
        return .{
            .ssl = conn.ssl,
            .ctx = ctx,
            .fd = conn.fd,
        };
    }

    pub fn deinit(self: *TlsClient) void {
        _ = c.SSL_shutdown(self.ssl);
        c.SSL_free(self.ssl);
        c.SSL_CTX_free(self.ctx);
        c.ERR_clear_error();
        _ = os_compat.posix.system.close(self.fd);
    }
} else struct {
    fd: os_compat.posix.system.fd_t = -1,

    pub fn init(allocator: std.mem.Allocator, addr: net.IpAddress, hostname: []const u8, opts: transport.UpstreamOptions) !TlsClient {
        _ = allocator;
        _ = addr;
        _ = hostname;
        _ = opts;
        return error.TlsDisabled;
    }

    pub fn deinit(self: *TlsClient) void {
        _ = self;
    }
};

/// Send 2-byte length framed DNS query and read 2-byte length framed response over an established TLS connection.
fn exchangeDotCancel(
    ssl: *c.SSL,
    fd: os_compat.posix.system.fd_t,
    query_bytes: []const u8,
    deadline_ms: i64,
    allocator: std.mem.Allocator,
    cancel: ?CancelSignal,
    dead_fatal: ?*bool,
) !?[]u8 {
    if (cancel) |cs| {
        if (cs.isCancelled()) return error.Cancelled;
    }
    var stack_buf: [1280]u8 = undefined;
    var heap_buf: ?[]u8 = null;
    defer if (heap_buf) |hb| allocator.free(hb);

    const write_buf: []u8 = if (2 + query_bytes.len <= stack_buf.len)
        stack_buf[0 .. 2 + query_bytes.len]
    else blk: {
        const hb = try allocator.alloc(u8, 2 + query_bytes.len);
        heap_buf = hb;
        break :blk hb;
    };
    write_buf[0] = @truncate(query_bytes.len >> 8);
    write_buf[1] = @truncate(query_bytes.len & 0xFF);
    @memcpy(write_buf[2..], query_bytes);

    var written: usize = 0;
    while (written < write_buf.len) {
        if (cancel) |cs| {
            if (cs.isCancelled()) return error.Cancelled;
        }
        c.ERR_clear_error();
        const w_ret = c.SSL_write(ssl, write_buf[written..].ptr, @intCast(write_buf.len - written));
        if (w_ret > 0) {
            written += @intCast(w_ret);
        } else {
            const err = c.SSL_get_error(ssl, w_ret);
            if (err == c.SSL_ERROR_WANT_WRITE or err == c.SSL_ERROR_WANT_READ) {
                const ev: i16 = if (err == c.SSL_ERROR_WANT_READ) os_compat.posix.POLL.IN else os_compat.posix.POLL.OUT;
                switch (pollSocketDeadlineCancel(fd, ev, deadline_ms, cancel)) {
                    .ready => {},
                    .cancelled => return error.Cancelled,
                    .timed_out_or_failed => return null,
                }
            } else {
                if (err == c.SSL_ERROR_SSL or err == c.SSL_ERROR_SYSCALL or err == c.SSL_ERROR_ZERO_RETURN) {
                    if (dead_fatal) |df| df.* = true;
                }
                c.ERR_clear_error();
                return null;
            }
        }
    }

    var len_buf: [2]u8 = undefined;
    var len_read: usize = 0;
    while (len_read < 2) {
        if (cancel) |cs| {
            if (cs.isCancelled()) return error.Cancelled;
        }
        c.ERR_clear_error();
        const r_ret = c.SSL_read(ssl, len_buf[len_read..].ptr, @intCast(2 - len_read));
        if (r_ret > 0) {
            len_read += @intCast(r_ret);
        } else {
            const err = c.SSL_get_error(ssl, r_ret);
            if (err == c.SSL_ERROR_WANT_READ or err == c.SSL_ERROR_WANT_WRITE) {
                const ev: i16 = if (err == c.SSL_ERROR_WANT_READ) os_compat.posix.POLL.IN else os_compat.posix.POLL.OUT;
                switch (pollSocketDeadlineCancel(fd, ev, deadline_ms, cancel)) {
                    .ready => {},
                    .cancelled => return error.Cancelled,
                    .timed_out_or_failed => return null,
                }
            } else {
                if (err == c.SSL_ERROR_SSL or err == c.SSL_ERROR_SYSCALL or err == c.SSL_ERROR_ZERO_RETURN) {
                    if (dead_fatal) |df| df.* = true;
                }
                c.ERR_clear_error();
                return null;
            }
        }
    }

    const resp_len = (@as(usize, len_buf[0]) << 8) | @as(usize, len_buf[1]);
    if (resp_len < DNS_MIN_RESP_LEN or resp_len > DNS_MAX_MSG_LEN) return null;

    var resp_buf = try allocator.alloc(u8, resp_len);
    var resp_ok = false;
    defer if (!resp_ok) allocator.free(resp_buf);

    var resp_read: usize = 0;
    while (resp_read < resp_len) {
        if (cancel) |cs| {
            if (cs.isCancelled()) return error.Cancelled;
        }
        c.ERR_clear_error();
        const r_ret = c.SSL_read(ssl, resp_buf[resp_read..].ptr, @intCast(resp_len - resp_read));
        if (r_ret > 0) {
            resp_read += @intCast(r_ret);
        } else {
            const err = c.SSL_get_error(ssl, r_ret);
            if (err == c.SSL_ERROR_WANT_READ or err == c.SSL_ERROR_WANT_WRITE) {
                const ev: i16 = if (err == c.SSL_ERROR_WANT_READ) os_compat.posix.POLL.IN else os_compat.posix.POLL.OUT;
                switch (pollSocketDeadlineCancel(fd, ev, deadline_ms, cancel)) {
                    .ready => {},
                    .cancelled => return error.Cancelled,
                    .timed_out_or_failed => return null,
                }
            } else {
                if (err == c.SSL_ERROR_SSL or err == c.SSL_ERROR_SYSCALL or err == c.SSL_ERROR_ZERO_RETURN) {
                    if (dead_fatal) |df| df.* = true;
                }
                c.ERR_clear_error();
                return null;
            }
        }
    }

    if (!transport.validateUpstreamResponse(query_bytes, resp_buf)) return null;
    resp_ok = true;
    return resp_buf;
}

/// Resolve DNS query via DNS-over-TLS (DoT, RFC 7858) using non-blocking TLS transport.
pub fn resolveViaDot(
    allocator: std.mem.Allocator,
    query_bytes: []const u8,
    addr: net.IpAddress,
    hostname: []const u8,
    opts: transport.UpstreamOptions,
    timeout_ms: u64,
) !?[]u8 {
    if (!build_options.enable_tls) {
        return error.TlsDisabled;
    }
    if (query_bytes.len < DNS_MIN_QUERY_LEN or query_bytes.len > DNS_MAX_MSG_LEN) return null;

    const ssl_ctx = try createClientSslCtx(opts.cert_verify, opts.ca_certs, "\x03dot");
    defer c.SSL_CTX_free(ssl_ctx);

    const deadline_ms = timer.nowMs() + @as(i64, @intCast(@min(timeout_ms, std.math.maxInt(i32))));
    const conn = (try connectAndHandshakeDot(ssl_ctx, addr, hostname, opts, null, deadline_ms, null, null, null)) orelse return null;
    var dead_fatal = false;
    defer {
        if (!dead_fatal) {
            _ = c.SSL_shutdown(conn.ssl);
        }
        c.SSL_free(conn.ssl);
        c.ERR_clear_error();
        _ = os_compat.posix.system.close(conn.fd);
    }

    return exchangeDotCancel(conn.ssl, conn.fd, query_bytes, deadline_ms, allocator, null, &dead_fatal);
}

/// Represents an active pooled TLS connection.
pub const DotConn = struct {
    fd: os_compat.posix.system.fd_t,
    ssl: *c.SSL,
    last_used_ms: i64,
    last_cached_ticket_gen: usize = 0,
    cached_initial_session: bool = false,
    dead_fatal: bool = false,

    pub fn isDead(self: DotConn) bool {
        var pfd = [_]os_compat.posix.pollfd{
            .{
                .fd = self.fd,
                .events = os_compat.posix.POLL.IN | os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP,
                .revents = 0,
            },
        };
        const poll_res = os_compat.posix.poll(&pfd, 0) catch return true;
        if (poll_res > 0) {
            if (pfd[0].revents & (os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP | os_compat.posix.POLL.NVAL) != 0) {
                return true;
            }
            if (pfd[0].revents & os_compat.posix.POLL.IN != 0) {
                var buf: [1]u8 = undefined;
                const rc = os_compat.posix.system.recv(
                    self.fd,
                    &buf,
                    1,
                    os_compat.posix.MSG.PEEK | os_compat.posix.MSG.DONTWAIT,
                );
                const err = os_compat.posix.errno(rc);
                if (err == .AGAIN or err == .INTR) return false;
                if (err != .SUCCESS) return true;
                if (rc == 0) return true;
                // rc > 0 may be TLS 1.3 NewSessionTicket or other post-handshake control records; do not kill healthy conn.
            }
        }
        return false;
    }

    pub fn close(self: DotConn) void {
        if (!self.dead_fatal) {
            _ = c.SSL_shutdown(self.ssl);
        }
        c.SSL_free(self.ssl);
        c.ERR_clear_error();
        _ = os_compat.posix.system.close(self.fd);
    }
};

/// Per-upstream pool holding idle TLS connections, active lease count, and cached TLS session ticket.
pub const SingleDotPool = struct {
    conns: std.ArrayList(DotConn),
    cached_session: ?*c.SSL_SESSION = null,
    cached_session_expires_ms: i64 = 0,
    active_leases: usize = 0,
    last_used_ms: i64 = 0,

    pub fn deinit(self: *SingleDotPool, allocator: std.mem.Allocator) void {
        for (self.conns.items) |conn| {
            conn.close();
        }
        self.conns.deinit(allocator);
        if (self.cached_session) |sess| {
            c.SSL_SESSION_free(sess);
            self.cached_session = null;
        }
        self.cached_session_expires_ms = 0;
    }
};

fn formatCtxKey(buf: []u8, cert_verify: bool, ca_certs: ?[]const u8) ![]const u8 {
    if (!cert_verify) return "noverify";
    if (ca_certs) |ca| {
        return std.fmt.bufPrint(buf, "ca:{s}", .{ca});
    }
    return "sys";
}

fn formatKey(buf: []u8, addr: net.IpAddress, hostname: []const u8, opts: transport.UpstreamOptions) ![]const u8 {
    var ip_buf: [80]u8 = undefined;
    const ip_str = switch (addr) {
        .ip4 => |ip4| std.fmt.bufPrint(&ip_buf, "{d}.{d}.{d}.{d}:{d}", .{
            ip4.bytes[0], ip4.bytes[1], ip4.bytes[2], ip4.bytes[3], ip4.port,
        }),
        .ip6 => |ip6| if (ip6.interface.index != 0)
            std.fmt.bufPrint(&ip_buf, "[{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}%{d}]:{d}", .{
                ip6.bytes[0],        ip6.bytes[1],  ip6.bytes[2],  ip6.bytes[3],
                ip6.bytes[4],        ip6.bytes[5],  ip6.bytes[6],  ip6.bytes[7],
                ip6.bytes[8],        ip6.bytes[9],  ip6.bytes[10], ip6.bytes[11],
                ip6.bytes[12],       ip6.bytes[13], ip6.bytes[14], ip6.bytes[15],
                ip6.interface.index, ip6.port,
            })
        else
            std.fmt.bufPrint(&ip_buf, "[{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}]:{d}", .{
                ip6.bytes[0],  ip6.bytes[1],  ip6.bytes[2],  ip6.bytes[3],
                ip6.bytes[4],  ip6.bytes[5],  ip6.bytes[6],  ip6.bytes[7],
                ip6.bytes[8],  ip6.bytes[9],  ip6.bytes[10], ip6.bytes[11],
                ip6.bytes[12], ip6.bytes[13], ip6.bytes[14], ip6.bytes[15],
                ip6.port,
            }),
    } catch return error.BufferTooSmall;

    const ca_str = if (opts.cert_verify) (opts.ca_certs orelse "sys") else "none";
    const verify_u8: u8 = if (opts.cert_verify) 1 else 0;

    if (opts.mark) |m| {
        return std.fmt.bufPrint(buf, "{s}|{s}|mark={d}|v={d}|ca={s}", .{ ip_str, hostname, m, verify_u8, ca_str });
    } else {
        return std.fmt.bufPrint(buf, "{s}|{s}|v={d}|ca={s}", .{ ip_str, hostname, verify_u8, ca_str });
    }
}

/// Thread-safe DoT connection and TLS session ticket pool.
pub const DotConnectionPool = if (build_options.enable_tls) struct {
    allocator: std.mem.Allocator,
    max_conns_per_upstream: usize,
    idle_timeout_ms: u64,
    ssl_ctxs: std.StringHashMapUnmanaged(*c.SSL_CTX),
    pools: std.StringHashMapUnmanaged(*SingleDotPool),
    lock: timer.SpinLock,
    closing: bool = false,
    active_pruners: usize = 0,

    pub fn init(allocator: std.mem.Allocator, max_conns_per_upstream: usize, idle_timeout_ms: u64) DotConnectionPool {
        return .{
            .allocator = allocator,
            .max_conns_per_upstream = if (max_conns_per_upstream > 0) max_conns_per_upstream else 16,
            .idle_timeout_ms = if (idle_timeout_ms > 0) idle_timeout_ms else 10000,
            .ssl_ctxs = .empty,
            .pools = .empty,
            .lock = .{},
            .closing = false,
            .active_pruners = 0,
        };
    }

    pub fn deinit(self: *DotConnectionPool) void {
        self.lock.lock();
        self.closing = true;
        while (self.active_pruners > 0) {
            self.lock.unlock();
            std.Thread.yield() catch {};
            self.lock.lock();
        }
        var pools = self.pools;
        var ssl_ctxs = self.ssl_ctxs;
        self.pools = .empty;
        self.ssl_ctxs = .empty;
        self.lock.unlock();

        var it = pools.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            entry.value_ptr.*.deinit(self.allocator);
            self.allocator.destroy(entry.value_ptr.*);
        }
        pools.deinit(self.allocator);

        var ctx_it = ssl_ctxs.iterator();
        while (ctx_it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            c.SSL_CTX_free(entry.value_ptr.*);
        }
        ssl_ctxs.deinit(self.allocator);
    }

    fn getOrCreateCtx(self: *DotConnectionPool, cert_verify: bool, ca_certs: ?[]const u8) !*c.SSL_CTX {
        var key_buf: [2200]u8 = undefined;
        const ctx_key = try formatCtxKey(&key_buf, cert_verify, ca_certs);

        self.lock.lock();
        if (self.closing) {
            self.lock.unlock();
            return error.PoolClosing;
        }
        if (self.ssl_ctxs.get(ctx_key)) |existing| {
            const up_rc = c.SSL_CTX_up_ref(existing);
            self.lock.unlock();
            if (up_rc <= 0) {
                c.ERR_clear_error();
                return error.SslInitFailed;
            }
            return existing;
        }
        self.lock.unlock();

        const new_ctx = try createClientSslCtx(cert_verify, ca_certs, "\x03dot");
        errdefer c.SSL_CTX_free(new_ctx);

        const key_dupe = try self.allocator.dupe(u8, ctx_key);
        errdefer self.allocator.free(key_dupe);

        self.lock.lock();
        defer self.lock.unlock();
        if (self.closing) {
            return error.PoolClosing;
        }
        if (self.ssl_ctxs.get(ctx_key)) |existing| {
            if (c.SSL_CTX_up_ref(existing) <= 0) {
                c.ERR_clear_error();
                return error.SslInitFailed;
            }
            c.SSL_CTX_free(new_ctx);
            self.allocator.free(key_dupe);
            return existing;
        }
        if (c.SSL_CTX_up_ref(new_ctx) <= 0) {
            c.ERR_clear_error();
            return error.SslInitFailed;
        }
        errdefer c.SSL_CTX_free(new_ctx);
        try self.ssl_ctxs.put(self.allocator, key_dupe, new_ctx);
        return new_ctx;
    }

    pub fn pruneIdle(self: *DotConnectionPool) usize {
        const Candidate = struct {
            pool: *SingleDotPool,
            conn: DotConn,
        };
        const EvictedPool = struct {
            key: []const u8,
            pool: *SingleDotPool,
        };
        var candidates: std.ArrayList(Candidate) = .empty;
        defer candidates.deinit(self.allocator);

        const idle_limit_ms: i64 = @intCast(self.idle_timeout_ms);
        const liveness_check_ms: i64 = @min(@as(i64, 5000), @max(@as(i64, 1000), @divTrunc(idle_limit_ms, 2)));
        const empty_pool_ttl_ms: i64 = @max(idle_limit_ms * 6, 60_000);
        const scan_now = timer.nowMs();

        var evicted_pools: std.ArrayList(EvictedPool) = .empty;
        defer {
            for (evicted_pools.items) |ep| {
                self.allocator.free(ep.key);
                ep.pool.deinit(self.allocator);
                self.allocator.destroy(ep.pool);
            }
            evicted_pools.deinit(self.allocator);
        }

        var pruner_active = false;
        defer if (pruner_active) {
            self.lock.lock();
            if (self.active_pruners > 0) self.active_pruners -= 1;
            self.lock.unlock();
        };

        {
            self.lock.lock();
            defer self.lock.unlock();
            if (self.closing) return 0;
            self.active_pruners += 1;
            pruner_active = true;

            var it = self.pools.iterator();
            while (it.next()) |entry| {
                const pool = entry.value_ptr.*;
                var idx: usize = 0;
                var removed_any = false;
                while (idx < pool.conns.items.len) {
                    const age = scan_now - pool.conns.items[idx].last_used_ms;
                    if (age > idle_limit_ms or age >= liveness_check_ms) {
                        const conn = pool.conns.swapRemove(idx);
                        removed_any = true;
                        candidates.append(self.allocator, .{ .pool = pool, .conn = conn }) catch {
                            pool.conns.append(self.allocator, conn) catch {};
                            break;
                        };
                    } else {
                        idx += 1;
                    }
                }
                if (removed_any) {
                    pool.conns.shrinkAndFree(self.allocator, pool.conns.items.len);
                }
            }
            if (candidates.items.len == 0) {
                if (self.active_pruners == 1) {
                    var pit = self.pools.iterator();
                    while (pit.next()) |entry| {
                        const pool = entry.value_ptr.*;
                        if (pool.conns.items.len == 0 and pool.active_leases == 0 and
                            (scan_now - pool.last_used_ms >= empty_pool_ttl_ms))
                        {
                            evicted_pools.append(self.allocator, .{
                                .key = entry.key_ptr.*,
                                .pool = pool,
                            }) catch break;
                        }
                    }
                    for (evicted_pools.items) |ep| {
                        _ = self.pools.remove(ep.key);
                    }
                }
                self.active_pruners -= 1;
                pruner_active = false;
                return 0;
            }
        }

        const now = timer.nowMs();
        var pruned: usize = 0;
        var survivors: std.ArrayList(Candidate) = .empty;
        defer survivors.deinit(self.allocator);

        for (candidates.items) |item| {
            const is_expired = (now - item.conn.last_used_ms > idle_limit_ms);
            if (is_expired or item.conn.isDead()) {
                item.conn.close();
                pruned += 1;
            } else {
                survivors.append(self.allocator, item) catch {
                    item.conn.close();
                    pruned += 1;
                };
            }
        }

        var excess: std.ArrayList(DotConn) = .empty;
        defer excess.deinit(self.allocator);

        {
            self.lock.lock();
            defer {
                if (pruner_active) {
                    if (self.active_pruners > 0) self.active_pruners -= 1;
                    pruner_active = false;
                }
                self.lock.unlock();
            }
            if (self.closing) {
                for (survivors.items) |item| {
                    excess.append(self.allocator, item.conn) catch item.conn.close();
                }
            } else {
                for (survivors.items) |item| {
                    if (item.pool.active_leases + item.pool.conns.items.len < self.max_conns_per_upstream) {
                        item.pool.conns.append(self.allocator, item.conn) catch {
                            excess.append(self.allocator, item.conn) catch item.conn.close();
                        };
                    } else {
                        excess.append(self.allocator, item.conn) catch item.conn.close();
                    }
                }
                if (self.active_pruners == 1) {
                    var pit = self.pools.iterator();
                    while (pit.next()) |entry| {
                        const pool = entry.value_ptr.*;
                        if (pool.conns.items.len == 0 and pool.active_leases == 0 and
                            (now - pool.last_used_ms >= empty_pool_ttl_ms))
                        {
                            evicted_pools.append(self.allocator, .{
                                .key = entry.key_ptr.*,
                                .pool = pool,
                            }) catch break;
                        }
                    }
                    for (evicted_pools.items) |ep| {
                        _ = self.pools.remove(ep.key);
                    }
                }
            }
        }

        for (excess.items) |conn| {
            conn.close();
            pruned += 1;
        }
        return pruned;
    }

    fn getOrCreatePoolLocked(self: *DotConnectionPool, key: []const u8) !*SingleDotPool {
        if (self.pools.getPtr(key)) |pool_ptr| {
            return pool_ptr.*;
        }
        const key_dupe = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(key_dupe);
        const new_pool = try self.allocator.create(SingleDotPool);
        errdefer self.allocator.destroy(new_pool);
        new_pool.* = .{
            .conns = .empty,
            .cached_session = null,
            .cached_session_expires_ms = 0,
            .active_leases = 0,
            .last_used_ms = timer.nowMs(),
        };
        try self.pools.put(self.allocator, key_dupe, new_pool);
        return new_pool;
    }

    const BorrowResult = union(enum) {
        reused: DotConn,
        create_slot: void,
        limit_reached: void,
    };

    fn acquireOrReserve(self: *DotConnectionPool, key: []const u8) !BorrowResult {
        var holding_slot = false;
        while (true) {
            const popped: ?DotConn = blk: {
                self.lock.lock();
                defer self.lock.unlock();

                if (self.closing) {
                    if (holding_slot) {
                        if (self.pools.getPtr(key)) |pool_ptr| {
                            if (pool_ptr.*.active_leases > 0) pool_ptr.*.active_leases -= 1;
                        }
                    }
                    return error.PoolClosing;
                }

                const pool = self.getOrCreatePoolLocked(key) catch |err| {
                    if (holding_slot) {
                        if (self.pools.getPtr(key)) |pool_ptr| {
                            if (pool_ptr.*.active_leases > 0) pool_ptr.*.active_leases -= 1;
                        }
                    }
                    return err;
                };
                pool.last_used_ms = timer.nowMs();
                if (pool.conns.items.len > 0) {
                    if (!holding_slot) {
                        if (pool.active_leases >= self.max_conns_per_upstream) return .limit_reached;
                        pool.active_leases += 1;
                        holding_slot = true;
                    }
                    break :blk pool.conns.pop();
                } else {
                    if (!holding_slot) {
                        if (pool.active_leases >= self.max_conns_per_upstream) return .limit_reached;
                        pool.active_leases += 1;
                    }
                    return .create_slot;
                }
            };

            if (popped) |conn| {
                if (!conn.isDead()) {
                    return .{ .reused = conn };
                }
                conn.close();
            }
        }
    }

    fn releaseSlot(self: *DotConnectionPool, key: []const u8) void {
        self.lock.lock();
        defer self.lock.unlock();
        if (self.pools.getPtr(key)) |pool_ptr| {
            const pool = pool_ptr.*;
            if (pool.active_leases > 0) pool.active_leases -= 1;
            pool.last_used_ms = timer.nowMs();
        }
    }

    fn returnConn(self: *DotConnectionPool, key: []const u8, conn: DotConn) void {
        const now = timer.nowMs();
        const dead = (conn.fd < 0);
        var should_close = dead;
        var updated = conn;

        var new_cloned: ?ClonedSession = null;
        if (!dead) {
            new_cloned = extractFreshCacheableSession(
                conn.ssl,
                updated.last_cached_ticket_gen,
                updated.cached_initial_session,
            );
        }

        var old_pool_sess_to_free: ?*c.SSL_SESSION = null;
        lock_blk: {
            self.lock.lock();
            defer self.lock.unlock();

            if (self.closing) {
                should_close = true;
                break :lock_blk;
            }

            const pool = self.getOrCreatePoolLocked(key) catch {
                should_close = true;
                break :lock_blk;
            };
            if (pool.active_leases > 0) pool.active_leases -= 1;
            pool.last_used_ms = now;

            if (new_cloned) |cloned| {
                old_pool_sess_to_free = pool.cached_session;
                pool.cached_session = cloned.session;
                pool.cached_session_expires_ms = cloned.expires_ms;
                updated.last_cached_ticket_gen = cloned.ticket_gen;
                updated.cached_initial_session = true;
                new_cloned = null;
            }

            if (!dead) {
                if (pool.active_leases + pool.conns.items.len < self.max_conns_per_upstream) {
                    updated.last_used_ms = now;
                    pool.conns.append(self.allocator, updated) catch {
                        should_close = true;
                    };
                } else {
                    should_close = true;
                }
            }
        }
        if (old_pool_sess_to_free) |old| {
            c.SSL_SESSION_free(old);
        }
        if (new_cloned) |cloned| {
            c.SSL_SESSION_free(cloned.session);
        }
        if (should_close) {
            updated.close();
        }
    }

    fn discardConn(self: *DotConnectionPool, key: []const u8, conn: DotConn) void {
        conn.close();
        self.releaseSlot(key);
    }

    fn getCachedSession(self: *DotConnectionPool, key: []const u8) ?*c.SSL_SESSION {
        const now = timer.nowMs();
        var expired_to_free: ?*c.SSL_SESSION = null;
        const result: ?*c.SSL_SESSION = blk: {
            self.lock.lock();
            defer self.lock.unlock();

            if (self.pools.getPtr(key)) |pool_ptr| {
                const pool = pool_ptr.*;
                if (pool.cached_session) |sess| {
                    if (pool.cached_session_expires_ms > 0 and now >= pool.cached_session_expires_ms) {
                        expired_to_free = sess;
                        pool.cached_session = null;
                        pool.cached_session_expires_ms = 0;
                        break :blk null;
                    }
                    if (c.SSL_SESSION_up_ref(sess) == 1) {
                        break :blk sess;
                    }
                }
            }
            break :blk null;
        };
        if (expired_to_free) |old| {
            c.SSL_SESSION_free(old);
        }
        return result;
    }

    fn invalidateCachedSession(self: *DotConnectionPool, key: []const u8, failed_sess: *c.SSL_SESSION) void {
        var old_to_free: ?*c.SSL_SESSION = null;
        {
            self.lock.lock();
            defer self.lock.unlock();

            if (self.pools.getPtr(key)) |pool_ptr| {
                const pool = pool_ptr.*;
                if (pool.cached_session == failed_sess) {
                    old_to_free = pool.cached_session;
                    pool.cached_session = null;
                    pool.cached_session_expires_ms = 0;
                }
            }
        }
        if (old_to_free) |old| {
            c.SSL_SESSION_free(old);
        }
    }

    fn cacheSession(self: *DotConnectionPool, key: []const u8, session: *c.SSL_SESSION, expires_ms: i64) void {
        var old_to_free: ?*c.SSL_SESSION = null;
        var reject_session = false;
        {
            self.lock.lock();
            defer self.lock.unlock();

            if (self.closing) {
                reject_session = true;
            } else if (self.getOrCreatePoolLocked(key)) |pool| {
                pool.last_used_ms = timer.nowMs();
                old_to_free = pool.cached_session;
                pool.cached_session = session;
                pool.cached_session_expires_ms = expires_ms;
            } else |_| {
                reject_session = true;
            }
        }
        if (reject_session) {
            c.SSL_SESSION_free(session);
        }
        if (old_to_free) |old| {
            c.SSL_SESSION_free(old);
        }
    }

    fn connectFresh(
        self: *DotConnectionPool,
        addr: net.IpAddress,
        hostname: []const u8,
        opts: transport.UpstreamOptions,
        deadline_ms: i64,
        key: []const u8,
        ssl_ctx: *c.SSL_CTX,
        cancel: ?CancelSignal,
    ) !?DotConn {
        const cached_sess = self.getCachedSession(key);
        defer if (cached_sess) |s| c.SSL_SESSION_free(s);

        var resumed_failed = false;
        var session_apply_failed = false;
        var conn_opt = try connectAndHandshakeDot(ssl_ctx, addr, hostname, opts, cached_sess, deadline_ms, cancel, &resumed_failed, &session_apply_failed);
        if (cached_sess) |cs| {
            if (session_apply_failed) {
                self.invalidateCachedSession(key, cs);
            }
        }
        if (conn_opt == null and cached_sess != null and resumed_failed) {
            // Evict rejected/corrupt cached ticket and fall back to a clean full handshake.
            self.invalidateCachedSession(key, cached_sess.?);
            const eff_deadline = if (cancel) |cs| cs.effectiveDeadline(deadline_ms) else deadline_ms;
            const is_cancelled = if (cancel) |cs| cs.isCancelled() else false;
            if (!is_cancelled and timer.nowMs() < eff_deadline) {
                conn_opt = try connectAndHandshakeDot(ssl_ctx, addr, hostname, opts, null, deadline_ms, cancel, null, null);
            }
        }
        const conn = conn_opt orelse return null;

        var last_ticket_gen: usize = 0;
        var cached_initial = false;
        if (extractFreshCacheableSession(conn.ssl, 0, false)) |cloned| {
            last_ticket_gen = cloned.ticket_gen;
            cached_initial = true;
            self.cacheSession(key, cloned.session, cloned.expires_ms);
        }

        return DotConn{
            .fd = conn.fd,
            .ssl = conn.ssl,
            .last_used_ms = timer.nowMs(),
            .last_cached_ticket_gen = last_ticket_gen,
            .cached_initial_session = cached_initial,
        };
    }

    pub fn resolve(
        self: *DotConnectionPool,
        allocator: std.mem.Allocator,
        query_bytes: []const u8,
        addr: net.IpAddress,
        hostname: []const u8,
        opts: transport.UpstreamOptions,
        timeout_ms: u64,
    ) !?[]u8 {
        return self.resolveMeasuredCancel(allocator, query_bytes, addr, hostname, opts, timeout_ms, null, null);
    }

    pub fn resolveMeasured(
        self: *DotConnectionPool,
        allocator: std.mem.Allocator,
        query_bytes: []const u8,
        addr: net.IpAddress,
        hostname: []const u8,
        opts: transport.UpstreamOptions,
        timeout_ms: u64,
        out_exchange_rtt_ms: ?*u32,
    ) !?[]u8 {
        return self.resolveMeasuredCancel(allocator, query_bytes, addr, hostname, opts, timeout_ms, out_exchange_rtt_ms, null);
    }

    pub fn resolveMeasuredCancel(
        self: *DotConnectionPool,
        allocator: std.mem.Allocator,
        query_bytes: []const u8,
        addr: net.IpAddress,
        hostname: []const u8,
        opts: transport.UpstreamOptions,
        timeout_ms: u64,
        out_exchange_rtt_ms: ?*u32,
        cancel: ?CancelSignal,
    ) !?[]u8 {
        if (cancel) |cs| {
            if (cs.isCancelled()) return error.Cancelled;
        }
        if (query_bytes.len < DNS_MIN_QUERY_LEN or query_bytes.len > DNS_MAX_MSG_LEN) return null;

        var key_buf: [2200]u8 = undefined;
        const key = try formatKey(&key_buf, addr, hostname, opts);
        const ssl_ctx = try self.getOrCreateCtx(opts.cert_verify, opts.ca_certs);
        defer c.SSL_CTX_free(ssl_ctx);
        const deadline_ms = timer.nowMs() + @as(i64, @intCast(@min(timeout_ms, std.math.maxInt(i32))));

        switch (try self.acquireOrReserve(key)) {
            .reused => |conn| {
                var mut_conn = conn;
                const ex0 = timer.nowMs();
                if (exchangeDotCancel(mut_conn.ssl, mut_conn.fd, query_bytes, deadline_ms, allocator, cancel, &mut_conn.dead_fatal) catch |err| {
                    self.discardConn(key, mut_conn);
                    if (err == error.Cancelled) return error.Cancelled;
                    return null;
                }) |resp| {
                    if (out_exchange_rtt_ms) |p| p.* = @intCast(@max(1, timer.nowMs() - ex0));
                    self.returnConn(key, mut_conn);
                    return resp;
                }
                // Stale pooled connection failed; close it and retry once on a fresh connection using our slot
                mut_conn.close();
                if (cancel) |cs| {
                    if (cs.isCancelled()) {
                        self.releaseSlot(key);
                        return error.Cancelled;
                    }
                    if (timer.nowMs() >= cs.effectiveDeadline(deadline_ms)) {
                        self.releaseSlot(key);
                        return null;
                    }
                } else if (timer.nowMs() >= deadline_ms) {
                    self.releaseSlot(key);
                    return null;
                }
                var fresh = (self.connectFresh(addr, hostname, opts, deadline_ms, key, ssl_ctx, cancel) catch |err| {
                    self.releaseSlot(key);
                    return err;
                }) orelse {
                    self.releaseSlot(key);
                    return null;
                };
                const ex1 = timer.nowMs();
                if (exchangeDotCancel(fresh.ssl, fresh.fd, query_bytes, deadline_ms, allocator, cancel, &fresh.dead_fatal) catch |err| {
                    self.discardConn(key, fresh);
                    if (err == error.Cancelled) return error.Cancelled;
                    return null;
                }) |resp| {
                    if (out_exchange_rtt_ms) |p| p.* = @intCast(@max(1, timer.nowMs() - ex1));
                    self.returnConn(key, fresh);
                    return resp;
                }
                self.discardConn(key, fresh);
                return null;
            },
            .limit_reached => return error.ConnectionLimitReached,
            .create_slot => {
                var fresh = (self.connectFresh(addr, hostname, opts, deadline_ms, key, ssl_ctx, cancel) catch |err| {
                    self.releaseSlot(key);
                    return err;
                }) orelse {
                    self.releaseSlot(key);
                    return null;
                };
                const ex1 = timer.nowMs();
                if (exchangeDotCancel(fresh.ssl, fresh.fd, query_bytes, deadline_ms, allocator, cancel, &fresh.dead_fatal) catch |err| {
                    self.discardConn(key, fresh);
                    if (err == error.Cancelled) return error.Cancelled;
                    return null;
                }) |resp| {
                    if (out_exchange_rtt_ms) |p| p.* = @intCast(@max(1, timer.nowMs() - ex1));
                    self.returnConn(key, fresh);
                    return resp;
                }
                self.discardConn(key, fresh);
                return null;
            },
        }
    }
} else struct {
    max_conns_per_upstream: usize = 0,
    idle_timeout_ms: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, max_conns_per_upstream: usize, idle_timeout_ms: u64) DotConnectionPool {
        _ = allocator;
        return .{
            .max_conns_per_upstream = max_conns_per_upstream,
            .idle_timeout_ms = idle_timeout_ms,
        };
    }

    pub fn deinit(self: *DotConnectionPool) void {
        _ = self;
    }

    pub fn pruneIdle(self: *DotConnectionPool) usize {
        _ = self;
        return 0;
    }

    pub fn resolve(
        self: *DotConnectionPool,
        allocator: std.mem.Allocator,
        query_bytes: []const u8,
        addr: net.IpAddress,
        hostname: []const u8,
        opts: transport.UpstreamOptions,
        timeout_ms: u64,
    ) !?[]u8 {
        return self.resolveMeasuredCancel(allocator, query_bytes, addr, hostname, opts, timeout_ms, null, null);
    }

    pub fn resolveMeasured(
        self: *DotConnectionPool,
        allocator: std.mem.Allocator,
        query_bytes: []const u8,
        addr: net.IpAddress,
        hostname: []const u8,
        opts: transport.UpstreamOptions,
        timeout_ms: u64,
        out_exchange_rtt_ms: ?*u32,
    ) !?[]u8 {
        return self.resolveMeasuredCancel(allocator, query_bytes, addr, hostname, opts, timeout_ms, out_exchange_rtt_ms, null);
    }

    pub fn resolveMeasuredCancel(
        self: *DotConnectionPool,
        allocator: std.mem.Allocator,
        query_bytes: []const u8,
        addr: net.IpAddress,
        hostname: []const u8,
        opts: transport.UpstreamOptions,
        timeout_ms: u64,
        out_exchange_rtt_ms: ?*u32,
        cancel: ?CancelSignal,
    ) !?[]u8 {
        _ = self;
        _ = allocator;
        _ = query_bytes;
        _ = addr;
        _ = hostname;
        _ = opts;
        _ = timeout_ms;
        _ = out_exchange_rtt_ms;
        _ = cancel;
        return error.TlsDisabled;
    }
};

test "tls: resolveViaDot returns TlsDisabled when TLS feature disabled" {
    if (!build_options.enable_tls) {
        const allocator = std.testing.allocator;
        const dummy_addr = net.IpAddress{ .ip4 = .{ .bytes = .{ 1, 1, 1, 1 }, .port = 853 } };
        const dummy_query = [_]u8{ 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
        try std.testing.expectError(error.TlsDisabled, resolveViaDot(allocator, &dummy_query, dummy_addr, "1.1.1.1", .{}, 100));
    }
}

test "tls: DotConnectionPool init, pruneIdle, and clean deinit" {
    const allocator = std.testing.allocator;
    var pool = DotConnectionPool.init(allocator, 8, 5000);
    defer pool.deinit();

    const pruned = pool.pruneIdle();
    try std.testing.expectEqual(@as(usize, 0), pruned);

    if (!build_options.enable_tls) {
        const dummy_addr = net.IpAddress{ .ip4 = .{ .bytes = .{ 1, 1, 1, 1 }, .port = 853 } };
        const dummy_query = [_]u8{ 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
        try std.testing.expectError(error.TlsDisabled, pool.resolve(allocator, &dummy_query, dummy_addr, "1.1.1.1", .{}, 100));
    }
}

test "tls: formatKey isolates cert_verify and ca_certs" {
    const addr = net.IpAddress{ .ip4 = .{ .bytes = .{ 1, 1, 1, 1 }, .port = 853 } };
    var b1: [256]u8 = undefined;
    var b2: [256]u8 = undefined;
    var b3: [256]u8 = undefined;
    const k_noverify = try formatKey(&b1, addr, "one.one.one.one", .{ .cert_verify = false });
    const k_sys = try formatKey(&b2, addr, "one.one.one.one", .{ .cert_verify = true });
    const k_ca = try formatKey(&b3, addr, "one.one.one.one", .{ .cert_verify = true, .ca_certs = "/tmp/ca.pem" });

    try std.testing.expect(!std.mem.eql(u8, k_noverify, k_sys));
    try std.testing.expect(!std.mem.eql(u8, k_sys, k_ca));
}

test "tls: toAsciiHostnameBuf encodes IDNA Punycode labels" {
    var buf1: [256]u8 = undefined;
    const ascii = try toAsciiHostnameBuf("dns.google", &buf1);
    try std.testing.expectEqualStrings("dns.google", ascii);

    var buf2: [256]u8 = undefined;
    // bücher.example -> xn--bcher-kva.example
    const idn = try toAsciiHostnameBuf("b\xc3\xbccher.example", &buf2);
    try std.testing.expectEqualStrings("xn--bcher-kva.example", idn);
}

test "tls: createClientSslCtx rejects invalid custom CA path when enable_tls" {
    if (build_options.enable_tls) {
        try std.testing.expectError(error.CaCertLoadFailed, createClientSslCtx(true, "/nonexistent/ca.pem", "\x03dot"));
    }
}

test "tls: formatKey distinguishes IPv6 scope_id" {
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
    const k1 = try formatKey(&b1, a1, "fe80::1", .{});
    const k2 = try formatKey(&b2, a2, "fe80::1", .{});
    try std.testing.expect(!std.mem.eql(u8, k1, k2));
}

test "tls: formatKey handles long ca_certs paths above 512 bytes" {
    const addr = net.IpAddress{ .ip4 = .{ .bytes = .{ 1, 1, 1, 1 }, .port = 853 } };
    var long_ca: [900]u8 = undefined;
    @memset(&long_ca, 'a');
    long_ca[0] = '/';
    var key_buf: [2200]u8 = undefined;
    const k = try formatKey(&key_buf, addr, "dns.example.org", .{
        .cert_verify = true,
        .ca_certs = &long_ca,
        .mark = 42,
    });
    try std.testing.expect(k.len > 900);
}

test "tls: DotConnectionPool resolveMeasuredCancel aborts mid-handshake on CancelSignal" {
    const allocator = std.testing.allocator;
    var pool = DotConnectionPool.init(allocator, 4, 5000);
    defer pool.deinit();

    const dummy_query = [_]u8{ 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };

    if (!build_options.enable_tls) {
        const addr = net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 853 } };
        try std.testing.expectError(error.TlsDisabled, pool.resolveMeasuredCancel(allocator, &dummy_query, addr, "127.0.0.1", .{}, 500, null, null));
        return;
    }

    const s_rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.STREAM, 0);
    try std.testing.expect(os_compat.posix.errno(s_rc) == .SUCCESS);
    const server_fd: os_compat.posix.system.fd_t = @intCast(s_rc);
    defer _ = os_compat.posix.system.close(server_fd);

    var sa_in = os_compat.posix.sockaddr.in{
        .family = os_compat.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    const bind_rc = os_compat.posix.system.bind(server_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&sa_in)), @sizeOf(os_compat.posix.sockaddr.in));
    try std.testing.expect(os_compat.posix.errno(bind_rc) == .SUCCESS);
    try std.testing.expect(os_compat.posix.errno(os_compat.posix.system.listen(server_fd, 4)) == .SUCCESS);

    var bound_sa: os_compat.posix.sockaddr.in = undefined;
    var bound_len: os_compat.posix.socklen_t = @sizeOf(os_compat.posix.sockaddr.in);
    _ = os_compat.posix.system.getsockname(server_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&bound_sa)), &bound_len);
    const server_port = std.mem.bigToNative(u16, bound_sa.port);
    const target_addr = net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = server_port } };

    const ev_rc = os_compat.linux.eventfd(0, os_compat.linux.EFD.CLOEXEC | os_compat.linux.EFD.NONBLOCK);
    try std.testing.expect(os_compat.posix.errno(ev_rc) == .SUCCESS);
    const cancel_fd: os_compat.posix.system.fd_t = @intCast(ev_rc);
    defer _ = os_compat.posix.system.close(cancel_fd);

    var cancelled: std.atomic.Value(bool) = .init(false);
    var dl: os_compat.Atomic64(i64) = .init(std.math.maxInt(i64));
    var stop_srv: std.atomic.Value(bool) = .init(false);

    const Canceller = struct {
        fn run(sfd: os_compat.posix.system.fd_t, c_fd: os_compat.posix.system.fd_t, c_flag: *std.atomic.Value(bool), stop_f: *std.atomic.Value(bool)) void {
            var csa: utils.SockAddr = undefined;
            var clen: os_compat.posix.socklen_t = @sizeOf(utils.SockAddr);
            const acc = os_compat.posix.system.accept(sfd, &csa.any, &clen);
            var req = os_compat.posix.timespec{ .sec = 0, .nsec = 25_000_000 };
            _ = os_compat.posix.system.nanosleep(&req, null);
            c_flag.store(true, .release);
            const val: u64 = 1;
            _ = os_compat.posix.system.write(c_fd, std.mem.asBytes(&val), 8);
            while (!stop_f.load(.acquire)) {
                var r2 = os_compat.posix.timespec{ .sec = 0, .nsec = 5_000_000 };
                _ = os_compat.posix.system.nanosleep(&r2, null);
            }
            if (os_compat.posix.errno(acc) == .SUCCESS) {
                _ = os_compat.posix.system.close(@intCast(acc));
            }
        }
    };

    const t = try std.Thread.spawn(.{}, Canceller.run, .{ server_fd, cancel_fd, &cancelled, &stop_srv });
    defer {
        stop_srv.store(true, .release);
        t.join();
    }

    const t0 = timer.nowMs();
    try std.testing.expectError(error.Cancelled, pool.resolveMeasuredCancel(
        allocator,
        &dummy_query,
        target_addr,
        "127.0.0.1",
        .{ .cert_verify = false },
        3000,
        null,
        .{ .cancelled = &cancelled, .deadline_ms = &dl, .cancel_fd = cancel_fd },
    ));
    try std.testing.expect(timer.nowMs() - t0 < 500);
}

test "tls: configureSslVerification handles bracketed IPv6 and sets IP SAN" {
    if (!build_options.enable_tls) return;
    const ctx = try createClientSslCtx(true, null, "\x03dot");
    defer c.SSL_CTX_free(ctx);

    const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(ssl);

    const addr = net.IpAddress{ .ip6 = .{
        .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        .port = 853,
    } };
    const ok = configureSslVerification(ssl, "[::1]", addr, true);
    try std.testing.expect(ok);
}

test "tls: createClientSslCtx configures ALPN dot wire format successfully" {
    if (!build_options.enable_tls) return;
    const ctx = try createClientSslCtx(false, null, "\x03dot");
    defer c.SSL_CTX_free(ctx);
}

test "tls: DotConnectionPool evicts expired session and CAS-invalidates matching pointer" {
    if (!build_options.enable_tls) return;
    const TestC = struct {
        extern "c" fn wolfSSL_SESSION_new() ?*c.SSL_SESSION;
    };
    ensureWolfsslInit();

    const allocator = std.testing.allocator;
    var pool = DotConnectionPool.init(allocator, 4, 5000);
    defer pool.deinit();

    const s1 = TestC.wolfSSL_SESSION_new() orelse return error.OutOfMemory;
    const s2 = TestC.wolfSSL_SESSION_new() orelse {
        c.SSL_SESSION_free(s1);
        return error.OutOfMemory;
    };
    defer c.SSL_SESSION_free(s2);

    // 1. Cache s1 with future expiry -> retrievable
    pool.cacheSession("test-key", s1, timer.nowMs() + 60_000);
    if (pool.getCachedSession("test-key")) |got| {
        try std.testing.expectEqual(s1, got);
        c.SSL_SESSION_free(got);
    } else {
        return error.TestUnexpectedResult;
    }

    // 2. CAS invalidation with non-matching pointer s2 must NOT evict s1
    pool.invalidateCachedSession("test-key", s2);
    if (pool.getCachedSession("test-key")) |got| {
        try std.testing.expectEqual(s1, got);
        c.SSL_SESSION_free(got);
    } else {
        return error.TestUnexpectedResult;
    }

    // 3. CAS invalidation with matching pointer s1 evicts it
    pool.invalidateCachedSession("test-key", s1);
    try std.testing.expect(pool.getCachedSession("test-key") == null);

    // 4. Expired session is evicted on getCachedSession
    const s3 = TestC.wolfSSL_SESSION_new() orelse return error.OutOfMemory;
    pool.cacheSession("test-key", s3, timer.nowMs() - 1);
    try std.testing.expect(pool.getCachedSession("test-key") == null);
}

test "tls: DotConnectionPool TLS 1.3 resumption survives missing NewSessionTicket and recovers after decrypt_error" {
    if (!build_options.enable_tls or os_compat.is_windows) return;

    const SrvC = struct {
        extern "c" fn wolfTLS_server_method() ?*const c.SSL_METHOD;
        extern "c" fn wolfSSL_CTX_use_certificate_buffer(ctx: *c.SSL_CTX, in: [*]const u8, sz: c_long, format: c_int) c_int;
        extern "c" fn wolfSSL_CTX_use_PrivateKey_buffer(ctx: *c.SSL_CTX, in: [*]const u8, sz: c_long, format: c_int) c_int;
        extern "c" fn wolfSSL_CTX_UseSessionTicket(ctx: *c.SSL_CTX) c_int;
        extern "c" fn wolfSSL_CTX_set_num_tickets(ctx: *c.SSL_CTX, num: c_int) c_int;
        extern "c" fn wolfSSL_accept(ssl: *c.SSL) c_int;
        extern "c" fn wolfSSL_no_ticket_TLSv13(ssl: *c.SSL) c_int;
        extern "c" fn wolfSSL_session_reused(ssl: *c.SSL) c_int;
        const SSL_FILETYPE_PEM: c_int = 1;
    };

    ensureWolfsslInit();
    const meth = SrvC.wolfTLS_server_method() orelse return error.SslInitFailed;
    const srv_ctx = c.SSL_CTX_new(meth) orelse return error.SslInitFailed;
    defer c.SSL_CTX_free(srv_ctx);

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
    try std.testing.expectEqual(@as(c_int, 1), SrvC.wolfSSL_CTX_use_certificate_buffer(srv_ctx, test_cert_pem.ptr, @intCast(test_cert_pem.len), SrvC.SSL_FILETYPE_PEM));
    try std.testing.expectEqual(@as(c_int, 1), SrvC.wolfSSL_CTX_use_PrivateKey_buffer(srv_ctx, test_key_pem.ptr, @intCast(test_key_pem.len), SrvC.SSL_FILETYPE_PEM));
    _ = c.SSL_CTX_ctrl(srv_ctx, 123, 0x0304, null); // TLS 1.3 only
    _ = SrvC.wolfSSL_CTX_UseSessionTicket(srv_ctx);
    _ = SrvC.wolfSSL_CTX_set_num_tickets(srv_ctx, 1);

    const s_rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.STREAM, 0);
    try std.testing.expect(os_compat.posix.errno(s_rc) == .SUCCESS);
    const listen_fd: os_compat.posix.system.fd_t = @intCast(s_rc);
    defer _ = os_compat.posix.system.close(listen_fd);

    var sa_in = os_compat.posix.sockaddr.in{
        .family = os_compat.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    try std.testing.expect(os_compat.posix.errno(os_compat.posix.system.bind(listen_fd, @ptrCast(&sa_in), @sizeOf(os_compat.posix.sockaddr.in))) == .SUCCESS);
    try std.testing.expect(os_compat.posix.errno(os_compat.posix.system.listen(listen_fd, 8)) == .SUCCESS);

    var bound_sa: os_compat.posix.sockaddr.in = undefined;
    var bound_len: os_compat.posix.socklen_t = @sizeOf(os_compat.posix.sockaddr.in);
    _ = os_compat.posix.system.getsockname(listen_fd, @ptrCast(&bound_sa), &bound_len);
    const port = std.mem.bigToNative(u16, bound_sa.port);
    const addr = net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };

    var conn2_reused: std.atomic.Value(bool) = .init(false);
    var conn3_reused: std.atomic.Value(bool) = .init(false);
    var conn4_retry_full: std.atomic.Value(bool) = .init(false);

    const Server = struct {
        fn handleDotOnce(ctx: *c.SSL_CTX, lfd: os_compat.posix.system.fd_t, disable_ticket: bool, out_reused: ?*std.atomic.Value(bool)) void {
            const cfd_rc = os_compat.posix.system.accept(lfd, null, null);
            if (os_compat.posix.errno(cfd_rc) != .SUCCESS) return;
            const cfd: os_compat.posix.system.fd_t = @intCast(cfd_rc);
            defer _ = os_compat.posix.system.close(cfd);

            const ssl = c.SSL_new(ctx) orelse return;
            defer c.SSL_free(ssl);
            if (disable_ticket) {
                _ = SrvC.wolfSSL_no_ticket_TLSv13(ssl);
            }
            if (c.SSL_set_fd(ssl, cfd) != 1) return;
            if (SrvC.wolfSSL_accept(ssl) != 1) return;
            if (out_reused) |flag| {
                flag.store(SrvC.wolfSSL_session_reused(ssl) == 1, .release);
            }

            var req: [64]u8 = undefined;
            const n = c.SSL_read(ssl, &req, @intCast(req.len));
            if (n < 14) return;
            var resp = [_]u8{ 0, 12, req[2], req[3], 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0 };
            _ = c.SSL_write(ssl, &resp, @intCast(resp.len));
            _ = c.SSL_shutdown(ssl);
        }

        fn sendDecryptErrorAndClose(lfd: os_compat.posix.system.fd_t) void {
            const cfd_rc = os_compat.posix.system.accept(lfd, null, null);
            if (os_compat.posix.errno(cfd_rc) != .SUCCESS) return;
            const cfd: os_compat.posix.system.fd_t = @intCast(cfd_rc);
            defer _ = os_compat.posix.system.close(cfd);

            var ch_buf: [2048]u8 = undefined;
            _ = os_compat.posix.system.read(cfd, &ch_buf, ch_buf.len);
            // Exact fatal TLS 1.3 decrypt_error alert (0x33) returned by Cloudflare/Google on bad PSK binder.
            const alert = [_]u8{ 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x33 };
            _ = os_compat.posix.system.write(cfd, &alert, alert.len);
        }

        fn run(
            ctx: *c.SSL_CTX,
            lfd: os_compat.posix.system.fd_t,
            c2_reused: *std.atomic.Value(bool),
            c3_reused: *std.atomic.Value(bool),
            c4_full: *std.atomic.Value(bool),
        ) void {
            // Conn 1: full handshake + issues TLS 1.3 NewSessionTicket, then closes.
            handleDotOnce(ctx, lfd, false, null);
            // Conn 2: resumed handshake, suppresses NewSessionTicket (previously poisoned cached_session!).
            handleDotOnce(ctx, lfd, true, c2_reused);
            // Conn 3: resumed handshake again; must succeed without decrypt_error!
            handleDotOnce(ctx, lfd, true, c3_reused);
            // Conn 4a: inject fatal decrypt_error alert on resumed ClientHello.
            sendDecryptErrorAndClose(lfd);
            // Conn 4b: automatic retry must perform a clean full handshake (not resumed).
            var retry_reused: std.atomic.Value(bool) = .init(true);
            handleDotOnce(ctx, lfd, false, &retry_reused);
            c4_full.store(!retry_reused.load(.acquire), .release);
        }
    };

    const srv_thread = try std.Thread.spawn(.{}, Server.run, .{ srv_ctx, listen_fd, &conn2_reused, &conn3_reused, &conn4_retry_full });
    var srv_joined = false;
    defer if (!srv_joined) srv_thread.join();

    const allocator = std.testing.allocator;
    // idle_timeout_ms=10 so we can flush idle conns between calls via pruneIdle / server close.
    var pool = DotConnectionPool.init(allocator, 4, 5000);
    defer pool.deinit();

    const opts = transport.UpstreamOptions{ .cert_verify = false };
    const tx_ids = [_][2]u8{ .{ 0x11, 0x11 }, .{ 0x22, 0x22 }, .{ 0x33, 0x33 }, .{ 0x44, 0x44 } };
    for (tx_ids) |id| {
        const q = [_]u8{ id[0], id[1], 1, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        const resp = (try pool.resolve(allocator, &q, addr, "localhost", opts, 3000)) orelse return error.TestUnexpectedResult;
        defer allocator.free(resp);
        try std.testing.expectEqual(id[0], resp[0]);
        try std.testing.expectEqual(id[1], resp[1]);
        // Give the peer's FIN a brief moment to arrive so the next query opens a fresh TLS connection.
        var req = os_compat.posix.timespec{ .sec = 0, .nsec = 15_000_000 };
        _ = os_compat.posix.system.nanosleep(&req, null);
    }

    srv_thread.join();
    srv_joined = true;

    try std.testing.expect(conn2_reused.load(.acquire));
    try std.testing.expect(conn3_reused.load(.acquire));
    try std.testing.expect(conn4_retry_full.load(.acquire));
}
