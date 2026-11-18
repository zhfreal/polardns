const std = @import("std");
const os_compat = @import("../os_compat.zig");
const build_options = @import("build_options");
const utils = @import("../utils.zig");
const timer = @import("../timer.zig");
const connection_pool = @import("connection_pool.zig");
const net = utils.net;
const transport = @import("transport.zig");

pub const c = if (build_options.enable_tls) struct {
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

    pub extern "c" fn TLS_client_method() ?*const SSL_METHOD;
    pub extern "c" fn SSL_CTX_new(meth: ?*const SSL_METHOD) ?*SSL_CTX;
    pub extern "c" fn SSL_CTX_free(ctx: *SSL_CTX) void;
    pub extern "c" fn SSL_CTX_set_verify(ctx: *SSL_CTX, mode: c_int, callback: ?*const anyopaque) void;
    pub extern "c" fn SSL_CTX_load_verify_locations(ctx: *SSL_CTX, CAfile: ?[*:0]const u8, CApath: ?[*:0]const u8) c_int;
    pub extern "c" fn SSL_CTX_set_default_verify_paths(ctx: *SSL_CTX) c_int;
    pub extern "c" fn SSL_CTX_set_alpn_protos(ctx: *SSL_CTX, protos: [*]const u8, protos_len: c_uint) c_int;
    pub extern "c" fn SSL_CTX_ctrl(ctx: *SSL_CTX, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long;

    pub extern "c" fn SSL_new(ctx: *SSL_CTX) ?*SSL;
    pub extern "c" fn SSL_free(ssl: *SSL) void;
    pub extern "c" fn SSL_set_fd(ssl: *SSL, fd: c_int) c_int;
    pub extern "c" fn SSL_set_alpn_protos(ssl: *SSL, protos: [*]const u8, protos_len: c_uint) c_int;
    pub extern "c" fn SSL_ctrl(ssl: *SSL, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long;
    pub extern "c" fn SSL_connect(ssl: *SSL) c_int;
    pub extern "c" fn SSL_write(ssl: *SSL, buf: [*]const u8, num: c_int) c_int;
    pub extern "c" fn SSL_read(ssl: *SSL, buf: [*]u8, num: c_int) c_int;
    pub extern "c" fn SSL_shutdown(ssl: *SSL) c_int;
    pub extern "c" fn SSL_get_error(ssl: *SSL, ret: c_int) c_int;
    pub extern "c" fn SSL_set1_host(s: *SSL, hostname: [*:0]const u8) c_int;
    pub extern "c" fn SSL_get0_param(ssl: *SSL) ?*X509_VERIFY_PARAM;
    pub extern "c" fn X509_VERIFY_PARAM_set1_ip_asc(param: *X509_VERIFY_PARAM, ipasc: [*:0]const u8) c_int;
    pub extern "c" fn SSL_get0_alpn_selected(ssl: *const SSL, data: *?[*]const u8, len: *c_uint) void;

    pub extern "c" fn SSL_get1_session(ssl: *SSL) ?*SSL_SESSION;
    pub extern "c" fn SSL_set_session(to: *SSL, session: ?*SSL_SESSION) c_int;
    pub extern "c" fn SSL_SESSION_up_ref(ses: *SSL_SESSION) c_int;
    pub extern "c" fn SSL_SESSION_free(ses: ?*SSL_SESSION) void;
    pub extern "c" fn SSL_set_verify(s: *SSL, mode: c_int, callback: ?*const anyopaque) void;

    pub fn SSL_CTX_set_session_cache_mode(ctx: *SSL_CTX, mode: c_long) c_long {
        return SSL_CTX_ctrl(ctx, SSL_CTRL_SET_SESS_CACHE_MODE, mode, null);
    }
} else struct {
    pub const SSL = struct {};
    pub const SSL_CTX = struct {};
    pub const SSL_SESSION = struct {};
    pub fn SSL_free(_: *SSL) void {}
    pub fn SSL_CTX_free(_: *SSL_CTX) void {}
    pub fn SSL_SESSION_up_ref(_: *SSL_SESSION) c_int {
        return 0;
    }
    pub fn SSL_SESSION_free(_: ?*SSL_SESSION) void {}
};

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
            out[pos] = @intCast(cp);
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

/// Create an isolated OpenSSL client SSL_CTX matching `cert_verify` and `ca_certs`.
/// When `ca_certs` is provided, ONLY that CA file is loaded (no fallback to system store).
pub fn createClientSslCtx(cert_verify: bool, ca_certs: ?[]const u8, alpn_wire: ?[]const u8) !*c.SSL_CTX {
    if (!build_options.enable_tls) return error.TlsDisabled;

    const meth = c.TLS_client_method() orelse return error.SslInitFailed;
    const ctx = c.SSL_CTX_new(meth) orelse return error.SslInitFailed;
    errdefer c.SSL_CTX_free(ctx);

    _ = c.SSL_CTX_set_session_cache_mode(ctx, c.SSL_SESS_CACHE_CLIENT);

    if (alpn_wire) |protos| {
        if (protos.len > 0) {
            _ = c.SSL_CTX_set_alpn_protos(ctx, protos.ptr, @intCast(protos.len));
        }
    }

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

/// Configure OpenSSL peer verification, SNI, and hostname/IP SAN matching on `ssl`.
pub fn configureSslVerification(
    ssl: *c.SSL,
    hostname: []const u8,
    addr: net.IpAddress,
    cert_verify: bool,
) bool {
    if (!build_options.enable_tls) return false;

    const is_hostname_ip = hostname.len == 0 or if (net.IpAddress.parse(hostname, 0)) |_| true else |_| false;

    var ascii_host_z: [256:0]u8 = undefined;
    var has_dns_name = false;
    if (!is_hostname_ip) {
        const ascii = toAsciiHostnameBuf(hostname, &ascii_host_z) catch return false;
        if (ascii.len == 0 or ascii.len >= ascii_host_z.len) return false;
        ascii_host_z[ascii.len] = 0;
        has_dns_name = true;
        _ = c.SSL_ctrl(ssl, c.SSL_CTRL_SET_TLSEXT_HOSTNAME, c.TLSEXT_NAMETYPE_host_name, @ptrCast(&ascii_host_z));
    }

    if (!cert_verify) {
        c.SSL_set_verify(ssl, c.SSL_VERIFY_NONE, null);
        return true;
    }

    c.SSL_set_verify(ssl, c.SSL_VERIFY_PEER, null);
    if (has_dns_name) {
        return c.SSL_set1_host(ssl, &ascii_host_z) == 1;
    }

    var ip_z: [64:0]u8 = undefined;
    if (hostname.len > 0) {
        if (hostname.len >= ip_z.len) return false;
        @memcpy(ip_z[0..hostname.len], hostname);
        ip_z[hostname.len] = 0;
    } else {
        _ = formatIpOnlyZ(addr, &ip_z) catch return false;
    }
    const param = c.SSL_get0_param(ssl) orelse return false;
    return c.X509_VERIFY_PARAM_set1_ip_asc(param, &ip_z) == 1;
}

fn pollSocketDeadline(fd: os_compat.posix.system.fd_t, events: i16, deadline_ms: i64) bool {
    while (true) {
        const rem = deadline_ms - timer.nowMs();
        if (rem <= 0) return false;
        var pfd = [_]os_compat.posix.pollfd{
            .{ .fd = fd, .events = events, .revents = 0 },
        };
        const p_res = os_compat.posix.poll(&pfd, @intCast(@min(rem, std.math.maxInt(i32)))) catch |err| {
            if (err == error.Interrupted) continue;
            return false;
        };
        if (p_res == 0) return false;
        if (pfd[0].revents & os_compat.posix.POLL.ERR != 0) return false;
        if ((pfd[0].revents & os_compat.posix.POLL.HUP != 0) and
            ((events & os_compat.posix.POLL.OUT != 0) or (pfd[0].revents & os_compat.posix.POLL.IN == 0)))
        {
            return false;
        }
        return true;
    }
}

fn connectAndHandshakeDot(
    ssl_ctx: *c.SSL_CTX,
    addr: net.IpAddress,
    hostname: []const u8,
    opts: transport.UpstreamOptions,
    cached_session: ?*c.SSL_SESSION,
    deadline_ms: i64,
) !?struct { fd: os_compat.posix.system.fd_t, ssl: *c.SSL } {
    const is_ipv6 = (addr == .ip6);
    const family: u32 = if (is_ipv6) os_compat.posix.AF.INET6 else os_compat.posix.AF.INET;
    const sock_rc = os_compat.posix.system.socket(family, os_compat.posix.SOCK.STREAM, 0);
    if (os_compat.posix.errno(sock_rc) != .SUCCESS) return null;
    const fd: os_compat.posix.system.fd_t = @intCast(sock_rc);
    var fd_handed_off = false;
    defer if (!fd_handed_off) {
        _ = os_compat.posix.system.close(fd);
    };

    try connection_pool.configureTcpSocket(fd, is_ipv6, opts.mark, true);

    const sa_res = utils.toSockaddr(addr);
    var conn_err: os_compat.posix.E = .SUCCESS;
    while (true) {
        const conn_rc = os_compat.posix.system.connect(fd, &sa_res.sa.any, sa_res.len);
        conn_err = os_compat.posix.errno(conn_rc);
        if (conn_err == .INTR) {
            if (timer.nowMs() >= deadline_ms) return null;
            continue;
        }
        break;
    }
    if (conn_err != .SUCCESS) {
        if (conn_err == .INPROGRESS or conn_err == .AGAIN) {
            if (!pollSocketDeadline(fd, os_compat.posix.POLL.OUT, deadline_ms)) return null;
            var sock_err: c_int = 0;
            var opt_len: os_compat.posix.socklen_t = @sizeOf(c_int);
            const opt_rc = os_compat.posix.system.getsockopt(fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.ERROR, &sock_err, &opt_len);
            if (os_compat.posix.errno(opt_rc) != .SUCCESS or sock_err != 0) return null;
        } else {
            return null;
        }
    }

    const ssl = c.SSL_new(ssl_ctx) orelse return null;
    var ssl_handed_off = false;
    defer if (!ssl_handed_off) {
        _ = c.SSL_shutdown(ssl);
        c.SSL_free(ssl);
    };

    if (c.SSL_set_fd(ssl, fd) != 1) return null;
    if (!configureSslVerification(ssl, hostname, addr, opts.cert_verify)) return null;

    if (cached_session) |sess| {
        _ = c.SSL_set_session(ssl, sess);
    }

    while (true) {
        const ret = c.SSL_connect(ssl);
        if (ret == 1) break;
        const err = c.SSL_get_error(ssl, ret);
        if (err == c.SSL_ERROR_WANT_READ or err == c.SSL_ERROR_WANT_WRITE) {
            const ev: i16 = if (err == c.SSL_ERROR_WANT_READ) os_compat.posix.POLL.IN else os_compat.posix.POLL.OUT;
            if (!pollSocketDeadline(fd, ev, deadline_ms)) return null;
        } else {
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
        const conn = (try connectAndHandshakeDot(ctx, addr, hostname, opts, null, deadline_ms)) orelse {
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
fn exchangeDot(
    ssl: *c.SSL,
    fd: os_compat.posix.system.fd_t,
    query_bytes: []const u8,
    deadline_ms: i64,
    allocator: std.mem.Allocator,
) !?[]u8 {
    var stack_buf: [514]u8 = undefined;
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
        const w_ret = c.SSL_write(ssl, write_buf[written..].ptr, @intCast(write_buf.len - written));
        if (w_ret > 0) {
            written += @intCast(w_ret);
        } else {
            const err = c.SSL_get_error(ssl, w_ret);
            if (err == c.SSL_ERROR_WANT_WRITE or err == c.SSL_ERROR_WANT_READ) {
                const ev: i16 = if (err == c.SSL_ERROR_WANT_READ) os_compat.posix.POLL.IN else os_compat.posix.POLL.OUT;
                if (!pollSocketDeadline(fd, ev, deadline_ms)) return null;
            } else {
                return null;
            }
        }
    }

    var len_buf: [2]u8 = undefined;
    var len_read: usize = 0;
    while (len_read < 2) {
        const r_ret = c.SSL_read(ssl, len_buf[len_read..].ptr, @intCast(2 - len_read));
        if (r_ret > 0) {
            len_read += @intCast(r_ret);
        } else {
            const err = c.SSL_get_error(ssl, r_ret);
            if (err == c.SSL_ERROR_WANT_READ or err == c.SSL_ERROR_WANT_WRITE) {
                const ev: i16 = if (err == c.SSL_ERROR_WANT_READ) os_compat.posix.POLL.IN else os_compat.posix.POLL.OUT;
                if (!pollSocketDeadline(fd, ev, deadline_ms)) return null;
            } else {
                return null;
            }
        }
    }

    const resp_len = (@as(usize, len_buf[0]) << 8) | @as(usize, len_buf[1]);
    if (resp_len < 12 or resp_len > 65535) return null;

    var resp_buf = try allocator.alloc(u8, resp_len);
    var resp_ok = false;
    defer if (!resp_ok) allocator.free(resp_buf);

    var resp_read: usize = 0;
    while (resp_read < resp_len) {
        const r_ret = c.SSL_read(ssl, resp_buf[resp_read..].ptr, @intCast(resp_len - resp_read));
        if (r_ret > 0) {
            resp_read += @intCast(r_ret);
        } else {
            const err = c.SSL_get_error(ssl, r_ret);
            if (err == c.SSL_ERROR_WANT_READ or err == c.SSL_ERROR_WANT_WRITE) {
                const ev: i16 = if (err == c.SSL_ERROR_WANT_READ) os_compat.posix.POLL.IN else os_compat.posix.POLL.OUT;
                if (!pollSocketDeadline(fd, ev, deadline_ms)) return null;
            } else {
                return null;
            }
        }
    }

    resp_ok = true;
    return resp_buf;
}

/// Resolve DNS query via DNS-over-TLS (DoT, RFC 7858) using non-blocking OpenSSL transport.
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
    if (query_bytes.len < 2 or query_bytes.len > 65535) return null;

    const ssl_ctx = try createClientSslCtx(opts.cert_verify, opts.ca_certs, "\x03dot");
    defer c.SSL_CTX_free(ssl_ctx);

    const deadline_ms = timer.nowMs() + @as(i64, @intCast(@min(timeout_ms, std.math.maxInt(i32))));
    const conn = (try connectAndHandshakeDot(ssl_ctx, addr, hostname, opts, null, deadline_ms)) orelse return null;
    defer {
        _ = c.SSL_shutdown(conn.ssl);
        c.SSL_free(conn.ssl);
        _ = os_compat.posix.system.close(conn.fd);
    }

    return exchangeDot(conn.ssl, conn.fd, query_bytes, deadline_ms, allocator);
}

/// Represents an active pooled TLS connection.
pub const DotConn = struct {
    fd: os_compat.posix.system.fd_t,
    ssl: *c.SSL,
    last_used_ms: i64,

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
            if (pfd[0].revents & (os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP) != 0) {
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
                if (err == .AGAIN) return false;
                if (err != .SUCCESS) return true;
                if (rc == 0) return true;
                // rc > 0 may be TLS 1.3 NewSessionTicket or other post-handshake control records; do not kill healthy conn.
            }
        }
        return false;
    }

    pub fn close(self: DotConn) void {
        _ = c.SSL_shutdown(self.ssl);
        c.SSL_free(self.ssl);
        _ = os_compat.posix.system.close(self.fd);
    }
};

/// Per-upstream pool holding idle TLS connections, active lease count, and cached TLS session ticket.
pub const SingleDotPool = struct {
    conns: std.ArrayList(DotConn),
    cached_session: ?*c.SSL_SESSION = null,
    active_leases: usize = 0,

    pub fn deinit(self: *SingleDotPool, allocator: std.mem.Allocator) void {
        for (self.conns.items) |conn| {
            conn.close();
        }
        self.conns.deinit(allocator);
        if (self.cached_session) |sess| {
            c.SSL_SESSION_free(sess);
            self.cached_session = null;
        }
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

    pub fn init(allocator: std.mem.Allocator, max_conns_per_upstream: usize, idle_timeout_ms: u64) DotConnectionPool {
        return .{
            .allocator = allocator,
            .max_conns_per_upstream = if (max_conns_per_upstream > 0) max_conns_per_upstream else 16,
            .idle_timeout_ms = if (idle_timeout_ms > 0) idle_timeout_ms else 10000,
            .ssl_ctxs = .empty,
            .pools = .empty,
            .lock = .{},
        };
    }

    pub fn deinit(self: *DotConnectionPool) void {
        self.lock.lock();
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
        var key_buf: [1100]u8 = undefined;
        const ctx_key = try formatCtxKey(&key_buf, cert_verify, ca_certs);

        self.lock.lock();
        if (self.ssl_ctxs.get(ctx_key)) |existing| {
            self.lock.unlock();
            return existing;
        }
        self.lock.unlock();

        const new_ctx = try createClientSslCtx(cert_verify, ca_certs, "\x03dot");
        errdefer c.SSL_CTX_free(new_ctx);

        const key_dupe = try self.allocator.dupe(u8, ctx_key);
        errdefer self.allocator.free(key_dupe);

        self.lock.lock();
        defer self.lock.unlock();
        if (self.ssl_ctxs.get(ctx_key)) |existing| {
            c.SSL_CTX_free(new_ctx);
            self.allocator.free(key_dupe);
            return existing;
        }
        try self.ssl_ctxs.put(self.allocator, key_dupe, new_ctx);
        return new_ctx;
    }

    pub fn pruneIdle(self: *DotConnectionPool) usize {
        const Candidate = struct {
            pool: *SingleDotPool,
            conn: DotConn,
        };
        var candidates: std.ArrayList(Candidate) = .empty;
        defer candidates.deinit(self.allocator);

        {
            self.lock.lock();
            defer self.lock.unlock();
            var it = self.pools.iterator();
            while (it.next()) |entry| {
                const pool = entry.value_ptr.*;
                while (pool.conns.pop()) |conn| {
                    candidates.append(self.allocator, .{ .pool = pool, .conn = conn }) catch {
                        pool.conns.append(self.allocator, conn) catch {};
                        break;
                    };
                }
            }
        }

        const now = timer.nowMs();
        var pruned: usize = 0;
        var survivors: std.ArrayList(Candidate) = .empty;
        defer survivors.deinit(self.allocator);

        for (candidates.items) |item| {
            const is_expired = (now - item.conn.last_used_ms > @as(i64, @intCast(self.idle_timeout_ms)));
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
            defer self.lock.unlock();
            for (survivors.items) |item| {
                if (item.pool.active_leases + item.pool.conns.items.len < self.max_conns_per_upstream) {
                    item.pool.conns.append(self.allocator, item.conn) catch {
                        excess.append(self.allocator, item.conn) catch item.conn.close();
                    };
                } else {
                    excess.append(self.allocator, item.conn) catch item.conn.close();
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
        new_pool.* = .{ .conns = .empty, .cached_session = null, .active_leases = 0 };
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

                const pool = self.getOrCreatePoolLocked(key) catch |err| {
                    if (holding_slot) {
                        if (self.pools.getPtr(key)) |pool_ptr| {
                            if (pool_ptr.*.active_leases > 0) pool_ptr.*.active_leases -= 1;
                        }
                    }
                    return err;
                };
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
        }
    }

    fn returnConn(self: *DotConnectionPool, key: []const u8, conn: DotConn) void {
        const now = timer.nowMs();
        const dead = conn.isDead();
        var should_close = dead;

        {
            self.lock.lock();
            defer self.lock.unlock();

            const pool = self.getOrCreatePoolLocked(key) catch {
                should_close = true;
                return;
            };
            if (pool.active_leases > 0) pool.active_leases -= 1;

            if (!dead) {
                if (pool.active_leases + pool.conns.items.len < self.max_conns_per_upstream) {
                    var updated = conn;
                    updated.last_used_ms = now;
                    pool.conns.append(self.allocator, updated) catch {
                        should_close = true;
                    };
                } else {
                    should_close = true;
                }
            }
        }
        if (should_close) {
            conn.close();
        }
    }

    fn discardConn(self: *DotConnectionPool, key: []const u8, conn: DotConn) void {
        conn.close();
        self.releaseSlot(key);
    }

    fn getCachedSession(self: *DotConnectionPool, key: []const u8) ?*c.SSL_SESSION {
        self.lock.lock();
        defer self.lock.unlock();

        if (self.pools.getPtr(key)) |pool_ptr| {
            if (pool_ptr.*.cached_session) |sess| {
                if (c.SSL_SESSION_up_ref(sess) == 1) {
                    return sess;
                }
            }
        }
        return null;
    }

    fn cacheSession(self: *DotConnectionPool, key: []const u8, session: *c.SSL_SESSION) void {
        self.lock.lock();
        defer self.lock.unlock();

        const pool = self.getOrCreatePoolLocked(key) catch {
            c.SSL_SESSION_free(session);
            return;
        };

        if (pool.cached_session) |old| {
            c.SSL_SESSION_free(old);
        }
        pool.cached_session = session;
    }

    fn connectFresh(
        self: *DotConnectionPool,
        addr: net.IpAddress,
        hostname: []const u8,
        opts: transport.UpstreamOptions,
        deadline_ms: i64,
        key: []const u8,
        ssl_ctx: *c.SSL_CTX,
    ) !?DotConn {
        const cached_sess = self.getCachedSession(key);
        defer if (cached_sess) |s| c.SSL_SESSION_free(s);
        const conn = (try connectAndHandshakeDot(ssl_ctx, addr, hostname, opts, cached_sess, deadline_ms)) orelse return null;

        if (c.SSL_get1_session(conn.ssl)) |new_sess| {
            self.cacheSession(key, new_sess);
        }

        return DotConn{
            .fd = conn.fd,
            .ssl = conn.ssl,
            .last_used_ms = timer.nowMs(),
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
        return self.resolveMeasured(allocator, query_bytes, addr, hostname, opts, timeout_ms, null);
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
        if (query_bytes.len < 2 or query_bytes.len > 65535) return null;

        var key_buf: [1400]u8 = undefined;
        const key = try formatKey(&key_buf, addr, hostname, opts);
        const ssl_ctx = try self.getOrCreateCtx(opts.cert_verify, opts.ca_certs);
        const deadline_ms = timer.nowMs() + @as(i64, @intCast(@min(timeout_ms, std.math.maxInt(i32))));

        switch (try self.acquireOrReserve(key)) {
            .reused => |conn| {
                const ex0 = timer.nowMs();
                if (exchangeDot(conn.ssl, conn.fd, query_bytes, deadline_ms, allocator) catch null) |resp| {
                    if (out_exchange_rtt_ms) |p| p.* = @intCast(@max(1, timer.nowMs() - ex0));
                    self.returnConn(key, conn);
                    return resp;
                }
                // Stale pooled connection failed; close it and retry once on a fresh connection using our slot
                conn.close();
                if (timer.nowMs() >= deadline_ms) {
                    self.releaseSlot(key);
                    return null;
                }
                const fresh = (self.connectFresh(addr, hostname, opts, deadline_ms, key, ssl_ctx) catch |err| {
                    self.releaseSlot(key);
                    return err;
                }) orelse {
                    self.releaseSlot(key);
                    return null;
                };
                const ex1 = timer.nowMs();
                if (exchangeDot(fresh.ssl, fresh.fd, query_bytes, deadline_ms, allocator) catch null) |resp| {
                    if (out_exchange_rtt_ms) |p| p.* = @intCast(@max(1, timer.nowMs() - ex1));
                    self.returnConn(key, fresh);
                    return resp;
                }
                self.discardConn(key, fresh);
                return null;
            },
            .limit_reached => return error.ConnectionLimitReached,
            .create_slot => {
                const fresh = (self.connectFresh(addr, hostname, opts, deadline_ms, key, ssl_ctx) catch |err| {
                    self.releaseSlot(key);
                    return err;
                }) orelse {
                    self.releaseSlot(key);
                    return null;
                };
                const ex1 = timer.nowMs();
                if (exchangeDot(fresh.ssl, fresh.fd, query_bytes, deadline_ms, allocator) catch null) |resp| {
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
        return self.resolveMeasured(allocator, query_bytes, addr, hostname, opts, timeout_ms, null);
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
        _ = self;
        _ = allocator;
        _ = query_bytes;
        _ = addr;
        _ = hostname;
        _ = opts;
        _ = timeout_ms;
        _ = out_exchange_rtt_ms;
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
