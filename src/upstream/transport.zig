//! Transport layer and protocol definitions for PolarDNS upstreams.

const std = @import("std");
const os_compat = @import("../os_compat.zig");
const build_options = @import("build_options");
const utils = @import("../utils.zig");
const timer = @import("../timer.zig");
const dns = @import("../dns.zig");
const udp_mux = @import("udp_mux.zig");
const connection_pool = @import("connection_pool.zig");
const tls = @import("tls.zig");
const quic_client = @import("quic_client.zig");
const net = utils.net;
const linux = os_compat.linux;

pub const DEFAULT_DNS_PORT: u16 = 53;
pub const DEFAULT_DOT_PORT: u16 = 853;
pub const DEFAULT_DOQ_PORT: u16 = 853;
pub const DEFAULT_DOH_PORT: u16 = 443;
pub const DEFAULT_HTTP_PORT: u16 = 80;
pub const MAX_DOH_RESPONSE_SIZE: usize = 65535;
pub const DEFAULT_MAX_DOH_CONNS_PER_HOST: usize = 16;
pub const DEFAULT_DOH_IDLE_TIMEOUT_MS: u64 = 15000;

pub const UpstreamOptions = struct {
    ca_certs: ?[]const u8 = null,
    mark: ?u32 = null,
    bootstrap: ?[]const u8 = null,
    cert_verify: bool = false,
    cert_verify_set: bool = false,
    user_agent: ?[]const u8 = null,
};

pub const UpstreamProtocol = union(enum) {
    udp: struct { addr: net.IpAddress, opts: UpstreamOptions },
    tcp: struct { addr: net.IpAddress, opts: UpstreamOptions },
    udp_and_tcp: struct { addr: net.IpAddress, opts: UpstreamOptions },
    dot: struct {
        addr: ?net.IpAddress,
        hostname: []const u8,
        port: u16,
        opts: UpstreamOptions,
    },
    doh: struct {
        url: []const u8,
        opts: UpstreamOptions,
    },
    doh_h3: struct {
        url: []const u8,
        opts: UpstreamOptions,
    },
    doq: struct {
        addr: ?net.IpAddress,
        hostname: []const u8,
        port: u16,
        opts: UpstreamOptions,
    },

    pub fn options(self: UpstreamProtocol) UpstreamOptions {
        return switch (self) {
            .udp => |u| u.opts,
            .tcp => |t| t.opts,
            .udp_and_tcp => |ut| ut.opts,
            .dot => |d| d.opts,
            .doh => |h| h.opts,
            .doh_h3 => |h3| h3.opts,
            .doq => |q| q.opts,
        };
    }

    /// Check if DNS response has the Truncated (TC) bit set in its header.
    pub fn isTruncated(resp: []const u8) bool {
        if (resp.len < 12) return false;
        return (resp[2] & 0x02) != 0;
    }

    /// Check if DNS response has a valid non-truncated header with QR=1, RCODE 0 or 3, and no EDNS extended RCODE error.
    pub fn isGoodResponse(resp: []const u8) bool {
        const view = dns.DnsView.parse(resp) orelse return false;
        return view.isCacheable();
    }

    /// Check if DNS response has a valid DNS header with QR=1 (usable as fallback e.g. SERVFAIL/TC=1).
    pub fn isAcceptableResponse(resp: []const u8) bool {
        if (resp.len < 12) return false;
        return (resp[2] & 0x80) != 0;
    }

    fn formatIpEndpoint(buf: []u8, prefix: []const u8, addr: net.IpAddress) ![]const u8 {
        switch (addr) {
            .ip4 => |ip4| return std.fmt.bufPrint(buf, "{s}{d}.{d}.{d}.{d}:{d}", .{
                prefix, ip4.bytes[0], ip4.bytes[1], ip4.bytes[2], ip4.bytes[3], ip4.port,
            }),
            .ip6 => |ip6| {
                const b = ip6.bytes;
                if (ip6.interface.index != 0) {
                    return std.fmt.bufPrint(buf, "{s}[{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}%{d}]:{d}", .{
                        prefix,
                        b[0],
                        b[1],
                        b[2],
                        b[3],
                        b[4],
                        b[5],
                        b[6],
                        b[7],
                        b[8],
                        b[9],
                        b[10],
                        b[11],
                        b[12],
                        b[13],
                        b[14],
                        b[15],
                        ip6.interface.index,
                        ip6.port,
                    });
                }
                return std.fmt.bufPrint(buf, "{s}[{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}]:{d}", .{
                    prefix,
                    b[0],
                    b[1],
                    b[2],
                    b[3],
                    b[4],
                    b[5],
                    b[6],
                    b[7],
                    b[8],
                    b[9],
                    b[10],
                    b[11],
                    b[12],
                    b[13],
                    b[14],
                    b[15],
                    ip6.port,
                });
            },
        }
    }

    /// Format upstream identifier into buffer for logging and tracking.
    pub fn format(self: UpstreamProtocol, buf: []u8) ![]const u8 {
        const base = switch (self) {
            .udp => |u| try formatIpEndpoint(buf, "udp://", u.addr),
            .tcp => |t| try formatIpEndpoint(buf, "tcp://", t.addr),
            .udp_and_tcp => |ut| try formatIpEndpoint(buf, "udp+tcp://", ut.addr),
            .dot => |d| try std.fmt.bufPrint(buf, "tls://{s}:{d}", .{ d.hostname, d.port }),
            .doh => |h| try std.fmt.bufPrint(buf, "doh:{s}", .{h.url}),
            .doh_h3 => |h3| try std.fmt.bufPrint(buf, "h3:{s}", .{h3.url}),
            .doq => |q| try std.fmt.bufPrint(buf, "doq://{s}:{d}", .{ q.hostname, q.port }),
        };
        const opts = self.options();
        var len = base.len;
        if (opts.mark) |m| {
            const suffix = try std.fmt.bufPrint(buf[len..], "#mark={d}", .{m});
            len += suffix.len;
        }
        if (opts.bootstrap) |bs| {
            const suffix = try std.fmt.bufPrint(buf[len..], "#bootstrap={s}", .{bs});
            len += suffix.len;
        }
        return buf[0..len];
    }
};

/// Validate that an upstream response matches query length, QR=1, TXID, and question QNAME/QTYPE.
pub fn validateUpstreamResponse(query: []const u8, resp: []const u8) bool {
    if (query.len < 2 or resp.len < 12) return false;
    if ((resp[2] & 0x80) == 0) return false;
    if (resp[0] != query[0] or resp[1] != query[1]) return false;

    var q_buf: [256]u8 = undefined;
    if (dns.parser.parseQuestion(query, &q_buf)) |q_info| {
        const qdcount = (@as(u16, resp[4]) << 8) | resp[5];
        if (qdcount == 0) return false;
        var r_buf: [256]u8 = undefined;
        const r_info = dns.parser.parseQuestion(resp, &r_buf) orelse return false;
        if (r_info.qtype != q_info.qtype) return false;
        if (!std.ascii.eqlIgnoreCase(r_info.qname, q_info.qname)) return false;
    }
    return true;
}

/// Strictly parse options appended after '#' or '|'. Returns null on unknown keys or invalid values.
pub fn parseUpstreamOptionsStrict(raw_opts: []const u8) ?UpstreamOptions {
    var opts = UpstreamOptions{};
    var it = std.mem.tokenizeAny(u8, raw_opts, ",;|#");
    while (it.next()) |item| {
        const trimmed = std.mem.trim(u8, item, " \t\r\n");
        if (trimmed.len == 0) continue;

        if (std.mem.indexOfScalar(u8, trimmed, '=')) |eq_pos| {
            const key = std.mem.trim(u8, trimmed[0..eq_pos], " \t");
            const val = std.mem.trim(u8, trimmed[eq_pos + 1 ..], " \t");
            if (std.mem.eql(u8, key, "mark")) {
                opts.mark = std.fmt.parseInt(u32, val, 10) catch return null;
            } else if (std.mem.eql(u8, key, "ca") or std.mem.eql(u8, key, "ca_certs")) {
                if (val.len == 0) return null;
                opts.ca_certs = val;
            } else if (std.mem.eql(u8, key, "bootstrap")) {
                if (val.len == 0) return null;
                opts.bootstrap = val;
            } else if (std.mem.eql(u8, key, "cert_verify") or std.mem.eql(u8, key, "verify_cert")) {
                if (std.mem.eql(u8, val, "true") or std.mem.eql(u8, val, "1")) {
                    opts.cert_verify = true;
                    opts.cert_verify_set = true;
                } else if (std.mem.eql(u8, val, "false") or std.mem.eql(u8, val, "0")) {
                    opts.cert_verify = false;
                    opts.cert_verify_set = true;
                } else {
                    return null;
                }
            } else if (std.mem.eql(u8, key, "user_agent") or std.mem.eql(u8, key, "ua")) {
                if (val.len == 0) return null;
                opts.user_agent = val;
            } else {
                return null;
            }
        } else {
            if (std.mem.eql(u8, trimmed, "cert_verify") or std.mem.eql(u8, trimmed, "verify_cert")) {
                opts.cert_verify = true;
                opts.cert_verify_set = true;
            } else if (std.mem.eql(u8, trimmed, "insecure") or std.mem.eql(u8, trimmed, "no_verify") or std.mem.eql(u8, trimmed, "skip_cert_verify")) {
                opts.cert_verify = false;
                opts.cert_verify_set = true;
            } else {
                return null;
            }
        }
    }
    return opts;
}

/// Parse options appended after '#' or '|' in upstream string (e.g. "#mark=100,ca=/path/to/ca.pem" or "|mark=50;ca=/foo").
pub fn parseUpstreamOptions(raw_opts: []const u8) UpstreamOptions {
    return parseUpstreamOptionsStrict(raw_opts) orelse UpstreamOptions{};
}

fn isKnownBareOption(tok: []const u8) bool {
    const t = std.mem.trim(u8, tok, " \t\r\n");
    return std.mem.eql(u8, t, "cert_verify") or
        std.mem.eql(u8, t, "verify_cert") or
        std.mem.eql(u8, t, "insecure") or
        std.mem.eql(u8, t, "no_verify") or
        std.mem.eql(u8, t, "skip_cert_verify");
}

fn parseTlsOrQuicTarget(rest: []const u8, default_port: u16, port_override: ?u16) ?struct {
    host: []const u8,
    port: u16,
    ip_opt: ?net.IpAddress,
} {
    if (rest.len == 0) return null;

    var host: []const u8 = rest;
    var port: u16 = default_port;

    if (rest[0] == '[') {
        const close = std.mem.indexOfScalar(u8, rest, ']') orelse return null;
        host = rest[1..close];
        if (rest.len > close + 1) {
            if (rest[close + 1] != ':') return null;
            port = utils.parsePort(rest[close + 2 ..]) orelse return null;
        }
    } else if (std.mem.indexOfScalar(u8, rest, ':') != std.mem.lastIndexOfScalar(u8, rest, ':')) {
        // Unbracketed IPv6 literal (e.g. ::1 or 2001:db8::1)
        _ = net.IpAddress.parse(rest, default_port) catch return null;
        host = rest;
    } else if (std.mem.indexOfScalar(u8, rest, ':')) |colon| {
        host = rest[0..colon];
        port = utils.parsePort(rest[colon + 1 ..]) orelse return null;
    }

    if (port_override) |po| {
        port = po;
    }
    if (host.len == 0) return null;

    const ip_opt = net.IpAddress.parse(host, port) catch null;
    return .{
        .host = host,
        .port = port,
        .ip_opt = ip_opt,
    };
}

/// Parse a string into an UpstreamProtocol.
pub fn parseUpstream(input: []const u8) ?UpstreamProtocol {
    if (input.len == 0) return null;

    var s = std.mem.trim(u8, input, " \t\r\n");
    var opts = UpstreamOptions{};

    // Split '|' options first
    if (std.mem.indexOfScalar(u8, s, '|')) |pipe_pos| {
        opts = parseUpstreamOptionsStrict(s[pipe_pos + 1 ..]) orelse return null;
        s = std.mem.trim(u8, s[0..pipe_pos], " \t\r\n");
    }

    // Handle '#' either as port separator (e.g. 8.8.8.8#5353) or as options delimiter (e.g. 8.8.8.8#mark=100)
    var hash_port: ?u16 = null;
    if (std.mem.indexOfScalar(u8, s, '#')) |hash_pos| {
        const after_hash = std.mem.trim(u8, s[hash_pos + 1 ..], " \t\r\n");
        const is_opts = (std.mem.indexOfAny(u8, after_hash, "=,;|") != null) or isKnownBareOption(after_hash);
        if (!is_opts) {
            if (utils.parsePort(after_hash)) |p| {
                hash_port = p;
                s = std.mem.trim(u8, s[0..hash_pos], " \t\r\n");
            } else {
                // Unknown bare token after '#': reject cleanly via strict options parser
                return null;
            }
        } else {
            const hash_opts = parseUpstreamOptionsStrict(after_hash) orelse return null;
            if (opts.mark == null) opts.mark = hash_opts.mark;
            if (opts.ca_certs == null) opts.ca_certs = hash_opts.ca_certs;
            if (opts.bootstrap == null) opts.bootstrap = hash_opts.bootstrap;
            if (opts.user_agent == null) opts.user_agent = hash_opts.user_agent;
            if (hash_opts.cert_verify_set and !opts.cert_verify_set) {
                opts.cert_verify = hash_opts.cert_verify;
                opts.cert_verify_set = true;
            }
            s = std.mem.trim(u8, s[0..hash_pos], " \t\r\n");
        }
    }

    if (s.len == 0) return null;

    // DoH URL
    if (std.mem.startsWith(u8, s, "https://") or std.mem.startsWith(u8, s, "http://")) {
        return .{
            .doh = .{
                .url = s,
                .opts = opts,
            },
        };
    }

    // DoH H3 URL
    if (std.mem.startsWith(u8, s, "h3://")) {
        return .{
            .doh_h3 = .{
                .url = s,
                .opts = opts,
            },
        };
    }

    // DoT URL
    if (std.mem.startsWith(u8, s, "tls://")) {
        const parsed = parseTlsOrQuicTarget(s[6..], DEFAULT_DOT_PORT, hash_port) orelse return null;
        return .{
            .dot = .{
                .addr = parsed.ip_opt,
                .hostname = parsed.host,
                .port = parsed.port,
                .opts = opts,
            },
        };
    }

    // DoQ URL
    if (std.mem.startsWith(u8, s, "quic://") or std.mem.startsWith(u8, s, "doq://")) {
        const prefix_len: usize = if (std.mem.startsWith(u8, s, "quic://")) 7 else 6;
        const parsed = parseTlsOrQuicTarget(s[prefix_len..], DEFAULT_DOQ_PORT, hash_port) orelse return null;
        return .{
            .doq = .{
                .addr = parsed.ip_opt,
                .hostname = parsed.host,
                .port = parsed.port,
                .opts = opts,
            },
        };
    }

    // TCP URL
    if (std.mem.startsWith(u8, s, "tcp://")) {
        const rest = s[6..];
        const addr = parseHostPortWithOverride(rest, DEFAULT_DNS_PORT, hash_port) orelse return null;
        return .{
            .tcp = .{
                .addr = addr,
                .opts = opts,
            },
        };
    }

    // UDP+TCP URL
    if (std.mem.startsWith(u8, s, "udp+tcp://")) {
        const rest = s[10..];
        const addr = parseHostPortWithOverride(rest, DEFAULT_DNS_PORT, hash_port) orelse return null;
        return .{
            .udp_and_tcp = .{
                .addr = addr,
                .opts = opts,
            },
        };
    }

    // Explicit UDP URL
    if (std.mem.startsWith(u8, s, "udp://")) {
        const rest = s[6..];
        const addr = parseHostPortWithOverride(rest, DEFAULT_DNS_PORT, hash_port) orelse return null;
        return .{
            .udp = .{
                .addr = addr,
                .opts = opts,
            },
        };
    }

    // Default IP literal or IP:port / IP#port -> UDP+TCP
    const addr = parseHostPortWithOverride(s, DEFAULT_DNS_PORT, hash_port) orelse return null;
    return .{
        .udp_and_tcp = .{
            .addr = addr,
            .opts = opts,
        },
    };
}

fn parseHostPortWithOverride(s: []const u8, default_port: u16, port_override: ?u16) ?net.IpAddress {
    var addr = parseHostPort(s, default_port) orelse return null;
    if (port_override) |po| {
        switch (addr) {
            .ip4 => |*v4| v4.port = po,
            .ip6 => |*v6| v6.port = po,
        }
    }
    return addr;
}

fn parseHostPort(s: []const u8, default_port: u16) ?net.IpAddress {
    if (s.len == 0) return null;

    // IPv6 bracket notation [::1]:53 or [::1]
    if (s[0] == '[') {
        const close = std.mem.indexOfScalar(u8, s, ']') orelse return null;
        const host = s[1..close];
        var port = default_port;
        if (s.len > close + 1) {
            if (s[close + 1] != ':') return null;
            port = utils.parsePort(s[close + 2 ..]) orelse return null;
        }
        return net.IpAddress.parse(host, port) catch null;
    }

    // Plain IPv6 without brackets (e.g. ::1, 2001:db8::1)
    if (std.mem.indexOfScalar(u8, s, ':') != std.mem.lastIndexOfScalar(u8, s, ':')) {
        return net.IpAddress.parse(s, default_port) catch null;
    }

    // IPv4 with port or plain IPv4
    if (std.mem.indexOfScalar(u8, s, ':')) |colon| {
        const host = s[0..colon];
        const port = utils.parsePort(s[colon + 1 ..]) orelse return null;
        return net.IpAddress.parse(host, port) catch null;
    }

    return net.IpAddress.parse(s, default_port) catch null;
}

/// Send UDP DNS query to destination.
/// If `mux` is provided, reuses the multiplexer directly; pass `mux = null` when a per-upstream mark override is required.
pub fn resolveViaUdp(
    query: []const u8,
    addr: net.IpAddress,
    mux: ?*udp_mux.UdpMultiplexer,
    mark: ?u32,
    timeout_ms: u64,
    allocator: std.mem.Allocator,
) !?[]u8 {
    if (query.len < 2) return null;

    if (mux) |m| {
        return m.sendQuery(addr, query, timeout_ms, allocator);
    }

    const is_ipv6 = (addr == .ip6);
    const family: u32 = if (is_ipv6) os_compat.posix.AF.INET6 else os_compat.posix.AF.INET;

    const sock_rc = os_compat.posix.system.socket(family, os_compat.posix.SOCK.DGRAM, 0);
    if (os_compat.posix.errno(sock_rc) != .SUCCESS) return null;
    const fd: os_compat.posix.system.fd_t = @intCast(sock_rc);
    defer _ = os_compat.posix.system.close(fd);

    try utils.configureOutboundSocket(fd, is_ipv6, mark, null);

    const sa_res = utils.toSockaddr(addr);
    const conn_rc = os_compat.posix.system.connect(fd, &sa_res.sa.any, sa_res.len);
    if (os_compat.posix.errno(conn_rc) != .SUCCESS) return null;

    const send_rc = os_compat.posix.system.sendto(fd, query.ptr, query.len, 0, null, 0);
    if (os_compat.posix.errno(send_rc) != .SUCCESS) return null;

    const deadline_ms = timer.nowMs() + @as(i64, @intCast(@min(timeout_ms, std.math.maxInt(i32))));
    var buf: [udp_mux.MAX_UDP_PAYLOAD_SIZE]u8 = undefined;

    while (true) {
        const rem = deadline_ms - timer.nowMs();
        if (rem <= 0) return null;

        var pfd = [_]os_compat.posix.pollfd{
            .{ .fd = fd, .events = os_compat.posix.POLL.IN, .revents = 0 },
        };
        const poll_res = os_compat.posix.poll(&pfd, @intCast(@min(rem, std.math.maxInt(i32)))) catch |err| {
            if (err == error.Interrupted) continue;
            return null;
        };
        if (poll_res == 0) return null;
        if (pfd[0].revents & (os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP) != 0) return null;

        const recv_rc = os_compat.posix.system.recvfrom(fd, &buf, buf.len, 0, null, null);
        const r_err = os_compat.posix.errno(recv_rc);
        if (r_err == .AGAIN or r_err == .INTR) continue;
        if (r_err != .SUCCESS or recv_rc <= 0) return null;

        const len: usize = @intCast(recv_rc);
        if (!validateUpstreamResponse(query, buf[0..len])) continue;
        return try allocator.dupe(u8, buf[0..len]);
    }
}

fn pollFdDeadline(fd: os_compat.posix.system.fd_t, events: i16, deadline_ms: i64) bool {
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
        if ((events & os_compat.posix.POLL.OUT != 0) and (pfd[0].revents & os_compat.posix.POLL.HUP != 0)) return false;
        return true;
    }
}

fn exchangeTcpOnConn(
    fd: os_compat.posix.system.fd_t,
    write_buf: []const u8,
    deadline_ms: i64,
    query: []const u8,
    allocator: std.mem.Allocator,
) !?[]u8 {
    var total_written: usize = 0;
    while (total_written < write_buf.len) {
        if (!pollFdDeadline(fd, os_compat.posix.POLL.OUT, deadline_ms)) return null;
        const rc = os_compat.posix.system.sendto(
            fd,
            write_buf[total_written..].ptr,
            write_buf.len - total_written,
            linux.MSG.NOSIGNAL,
            null,
            0,
        );
        const err = os_compat.posix.errno(rc);
        if (err == .AGAIN or err == .INTR) continue;
        if (err != .SUCCESS or rc <= 0) return null;
        total_written += @intCast(rc);
    }

    var len_buf: [2]u8 = undefined;
    var len_read: usize = 0;
    while (len_read < 2) {
        if (!pollFdDeadline(fd, os_compat.posix.POLL.IN, deadline_ms)) return null;
        const rc = os_compat.posix.system.recvfrom(fd, len_buf[len_read..].ptr, 2 - len_read, 0, null, null);
        const err = os_compat.posix.errno(rc);
        if (err == .AGAIN or err == .INTR) continue;
        if (err != .SUCCESS or rc <= 0) return null;
        len_read += @intCast(rc);
    }

    const resp_len = (@as(usize, len_buf[0]) << 8) | @as(usize, len_buf[1]);
    if (resp_len < 12 or resp_len > 65535) return null;

    var resp_buf = try allocator.alloc(u8, resp_len);
    var resp_ok = false;
    defer if (!resp_ok) allocator.free(resp_buf);

    var resp_read: usize = 0;
    while (resp_read < resp_len) {
        if (!pollFdDeadline(fd, os_compat.posix.POLL.IN, deadline_ms)) return null;
        const rc = os_compat.posix.system.recvfrom(fd, resp_buf[resp_read..].ptr, resp_len - resp_read, 0, null, null);
        const err = os_compat.posix.errno(rc);
        if (err == .AGAIN or err == .INTR) continue;
        if (err != .SUCCESS or rc <= 0) return null;
        resp_read += @intCast(rc);
    }

    if (!validateUpstreamResponse(query, resp_buf)) return null;
    resp_ok = true;
    return resp_buf;
}

/// Send TCP DNS query with 2-byte framing prefix, deadline enforcement, and stale connection retry.
pub fn resolveViaTcp(
    query: []const u8,
    addr: net.IpAddress,
    pool: ?*connection_pool.ConnectionPool,
    mark: ?u32,
    timeout_ms: u64,
    allocator: std.mem.Allocator,
) !?[]u8 {
    return resolveViaTcpMeasured(query, addr, pool, mark, timeout_ms, allocator, null);
}

pub fn resolveViaTcpMeasured(
    query: []const u8,
    addr: net.IpAddress,
    pool: ?*connection_pool.ConnectionPool,
    mark: ?u32,
    timeout_ms: u64,
    allocator: std.mem.Allocator,
    out_exchange_rtt_ms: ?*u32,
) !?[]u8 {
    if (query.len < 2 or query.len > 65535) return null;

    var stack_buf: [514]u8 = undefined;
    var heap_buf: ?[]u8 = null;
    defer if (heap_buf) |hb| allocator.free(hb);

    const write_buf: []u8 = if (2 + query.len <= stack_buf.len)
        stack_buf[0 .. 2 + query.len]
    else blk: {
        const hb = try allocator.alloc(u8, 2 + query.len);
        heap_buf = hb;
        break :blk hb;
    };
    write_buf[0] = @truncate(query.len >> 8);
    write_buf[1] = @truncate(query.len & 0xFF);
    @memcpy(write_buf[2..], query);

    const deadline_ms = timer.nowMs() + @as(i64, @intCast(@min(timeout_ms, std.math.maxInt(i32))));

    if (pool) |p| {
        var attempt: usize = 0;
        while (attempt < 2) : (attempt += 1) {
            const rem = deadline_ms - timer.nowMs();
            if (rem <= 0) return null;

            const conn = p.lease(addr, mark, @intCast(rem)) catch return null;
            const ex_start = timer.nowMs();
            const resp = exchangeTcpOnConn(conn.fd, write_buf, deadline_ms, query, allocator) catch null;
            if (resp) |r| {
                if (out_exchange_rtt_ms) |rtt_ptr| {
                    rtt_ptr.* = @intCast(@max(1, timer.nowMs() - ex_start));
                }
                p.release(addr, mark, conn);
                return r;
            }
            p.discard(addr, mark, conn);
        }
        return null;
    }

    const conn = connection_pool.connectNonBlocking(addr, mark, timeout_ms) catch return null;
    defer conn.close();
    const ex_start = timer.nowMs();
    const resp = try exchangeTcpOnConn(conn.fd, write_buf, deadline_ms, query, allocator);
    if (resp != null) {
        if (out_exchange_rtt_ms) |rtt_ptr| {
            rtt_ptr.* = @intCast(@max(1, timer.nowMs() - ex_start));
        }
    }
    return resp;
}

// --------------------------------------------------------------------------------
// DoH Transport: URL, Proxy (HTTP CONNECT / SOCKS5), HTTP/1.1 & HTTP/2 Client
// --------------------------------------------------------------------------------

const ParsedDohUrl = struct {
    is_https: bool,
    host: []const u8,
    port: u16,
    path: []const u8,
    authority_buf: [320]u8 = undefined,
    authority_len: usize = 0,

    fn authority(self: *const ParsedDohUrl) []const u8 {
        return self.authority_buf[0..self.authority_len];
    }
};

fn parseDohUrl(raw_url: []const u8) !ParsedDohUrl {
    var is_https = true;
    var rest: []const u8 = undefined;
    if (std.mem.startsWith(u8, raw_url, "https://")) {
        is_https = true;
        rest = raw_url["https://".len..];
    } else if (std.mem.startsWith(u8, raw_url, "http://")) {
        is_https = false;
        rest = raw_url["http://".len..];
    } else {
        return error.UnsupportedScheme;
    }

    var host_port: []const u8 = rest;
    var path: []const u8 = "/dns-query";
    if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
        host_port = rest[0..slash];
        path = if (rest[slash..].len > 0) rest[slash..] else "/";
    }

    var host: []const u8 = host_port;
    var port: u16 = if (is_https) DEFAULT_DOH_PORT else DEFAULT_HTTP_PORT;
    if (std.mem.startsWith(u8, host_port, "[")) {
        const close = std.mem.indexOfScalar(u8, host_port, ']') orelse return error.InvalidUrl;
        host = host_port[1..close];
        if (host_port.len > close + 1) {
            if (host_port[close + 1] != ':') return error.InvalidUrl;
            port = utils.parsePort(host_port[close + 2 ..]) orelse return error.InvalidUrl;
        }
    } else if (std.mem.indexOfScalar(u8, host_port, ':')) |colon| {
        host = host_port[0..colon];
        port = utils.parsePort(host_port[colon + 1 ..]) orelse return error.InvalidUrl;
    }
    if (host.len == 0) return error.InvalidUrl;

    var res = ParsedDohUrl{
        .is_https = is_https,
        .host = host,
        .port = port,
        .path = path,
    };
    const default_p = if (is_https) DEFAULT_DOH_PORT else DEFAULT_HTTP_PORT;
    const auth = if (port == default_p and std.mem.indexOfScalar(u8, host, ':') == null)
        host
    else if (std.mem.indexOfScalar(u8, host, ':') != null)
        try std.fmt.bufPrint(&res.authority_buf, "[{s}]:{d}", .{ host, port })
    else
        try std.fmt.bufPrint(&res.authority_buf, "{s}:{d}", .{ host, port });
    if (auth.ptr != &res.authority_buf) {
        if (auth.len > res.authority_buf.len) return error.BufferTooSmall;
        @memcpy(res.authority_buf[0..auth.len], auth);
    }
    res.authority_len = auth.len;
    return res;
}

const ProxyKind = enum {
    http_connect,
    socks5,
    socks5h,
};

const ProxySpec = struct {
    kind: ProxyKind,
    host: []const u8,
    port: u16,
    user: ?[]const u8 = null,
    pass: ?[]const u8 = null,
};

fn getEnvNonEmpty(name: [:0]const u8) ?[]const u8 {
    const raw = std.c.getenv(name.ptr) orelse return null;
    const s = std.mem.trim(u8, std.mem.span(raw), " \t\r\n");
    if (s.len == 0) return null;
    return s;
}

fn hostMatchesNoProxy(host: []const u8, no_proxy_list: []const u8) bool {
    var it = std.mem.splitScalar(u8, no_proxy_list, ',');
    while (it.next()) |item_raw| {
        const item = std.mem.trim(u8, item_raw, " \t\r\n");
        if (item.len == 0) continue;
        if (std.mem.eql(u8, item, "*")) return true;
        if (std.ascii.eqlIgnoreCase(host, item)) return true;
        if (item[0] == '.' and host.len > item.len and std.ascii.endsWithIgnoreCase(host, item)) return true;
        if (host.len > item.len and host[host.len - item.len - 1] == '.' and std.ascii.endsWithIgnoreCase(host, item)) return true;
    }
    return false;
}

fn selectProxyForTarget(is_https: bool, host: []const u8) ?ProxySpec {
    if (getEnvNonEmpty("NO_PROXY") orelse getEnvNonEmpty("no_proxy")) |np| {
        if (hostMatchesNoProxy(host, np)) return null;
    }

    const raw = if (is_https)
        (getEnvNonEmpty("HTTPS_PROXY") orelse getEnvNonEmpty("https_proxy") orelse getEnvNonEmpty("ALL_PROXY") orelse getEnvNonEmpty("all_proxy"))
    else
        (getEnvNonEmpty("HTTP_PROXY") orelse getEnvNonEmpty("http_proxy") orelse getEnvNonEmpty("ALL_PROXY") orelse getEnvNonEmpty("all_proxy"));

    const s = raw orelse return null;
    return parseProxySpec(s);
}

fn parseProxySpec(raw: []const u8) ?ProxySpec {
    var kind: ProxyKind = .http_connect;
    var rest = raw;
    var default_port: u16 = 8080;

    if (std.mem.startsWith(u8, rest, "http://")) {
        kind = .http_connect;
        rest = rest["http://".len..];
    } else if (std.mem.startsWith(u8, rest, "socks5h://")) {
        kind = .socks5h;
        rest = rest["socks5h://".len..];
        default_port = 1080;
    } else if (std.mem.startsWith(u8, rest, "socks5://")) {
        kind = .socks5;
        rest = rest["socks5://".len..];
        default_port = 1080;
    }

    if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
        rest = rest[0..slash];
    }

    var user: ?[]const u8 = null;
    var pass: ?[]const u8 = null;
    if (std.mem.lastIndexOfScalar(u8, rest, '@')) |at| {
        const cred = rest[0..at];
        rest = rest[at + 1 ..];
        if (std.mem.indexOfScalar(u8, cred, ':')) |colon| {
            user = cred[0..colon];
            pass = cred[colon + 1 ..];
        } else {
            user = cred;
        }
    }

    var host: []const u8 = rest;
    var port: u16 = default_port;
    if (std.mem.startsWith(u8, rest, "[")) {
        const close = std.mem.indexOfScalar(u8, rest, ']') orelse return null;
        host = rest[1..close];
        if (rest.len > close + 1 and rest[close + 1] == ':') {
            port = utils.parsePort(rest[close + 2 ..]) orelse return null;
        }
    } else if (std.mem.indexOfScalar(u8, rest, ':')) |colon| {
        host = rest[0..colon];
        port = utils.parsePort(rest[colon + 1 ..]) orelse return null;
    }
    if (host.len == 0) return null;

    return .{
        .kind = kind,
        .host = host,
        .port = port,
        .user = user,
        .pass = pass,
    };
}

fn resolveConnectIp(host: []const u8, port: u16) ?net.IpAddress {
    if (net.IpAddress.parse(host, port)) |addr| {
        return addr;
    } else |_| {}

    if (std.ascii.eqlIgnoreCase(host, "localhost")) {
        return net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };
    }

    return null;
}

const IoStream = struct {
    fd: os_compat.posix.system.fd_t,
    ssl: ?*tls.c.SSL = null,

    fn writeAll(self: *const IoStream, data: []const u8, deadline_ms: i64) bool {
        var off: usize = 0;
        while (off < data.len) {
            if (build_options.enable_tls and self.ssl != null) {
                const ssl = self.ssl.?;
                const chunk: c_int = @intCast(@min(data.len - off, 16384));
                const ret = tls.c.SSL_write(ssl, data[off..].ptr, chunk);
                if (ret > 0) {
                    off += @intCast(ret);
                } else {
                    const err = tls.c.SSL_get_error(ssl, ret);
                    if (err == tls.c.SSL_ERROR_WANT_WRITE or err == tls.c.SSL_ERROR_WANT_READ) {
                        const ev: i16 = if (err == tls.c.SSL_ERROR_WANT_READ) os_compat.posix.POLL.IN else os_compat.posix.POLL.OUT;
                        if (!pollFdDeadline(self.fd, ev, deadline_ms)) return false;
                    } else {
                        return false;
                    }
                }
            } else {
                if (!pollFdDeadline(self.fd, os_compat.posix.POLL.OUT, deadline_ms)) return false;
                const rc = os_compat.posix.system.sendto(self.fd, data[off..].ptr, data.len - off, linux.MSG.NOSIGNAL, null, 0);
                const err = os_compat.posix.errno(rc);
                if (err == .AGAIN or err == .INTR) continue;
                if (err != .SUCCESS or rc <= 0) return false;
                off += @intCast(rc);
            }
        }
        return true;
    }

    fn readSome(self: *const IoStream, buf: []u8, deadline_ms: i64) ?usize {
        while (true) {
            if (build_options.enable_tls and self.ssl != null) {
                const ssl = self.ssl.?;
                const r = tls.c.SSL_read(ssl, buf.ptr, @intCast(buf.len));
                if (r > 0) return @intCast(r);
                const err = tls.c.SSL_get_error(ssl, r);
                if (err == tls.c.SSL_ERROR_ZERO_RETURN) return 0;
                if (err == tls.c.SSL_ERROR_WANT_READ or err == tls.c.SSL_ERROR_WANT_WRITE) {
                    const ev: i16 = if (err == tls.c.SSL_ERROR_WANT_READ) os_compat.posix.POLL.IN else os_compat.posix.POLL.OUT;
                    if (!pollFdDeadline(self.fd, ev, deadline_ms)) return null;
                    continue;
                }
                return null;
            } else {
                if (!pollFdDeadline(self.fd, os_compat.posix.POLL.IN, deadline_ms)) return null;
                const rc = os_compat.posix.system.recvfrom(self.fd, buf.ptr, buf.len, 0, null, null);
                const err = os_compat.posix.errno(rc);
                if (err == .AGAIN or err == .INTR) continue;
                if (err != .SUCCESS) return null;
                return @intCast(rc);
            }
        }
    }

    fn readExact(self: *const IoStream, buf: []u8, deadline_ms: i64) bool {
        var off: usize = 0;
        while (off < buf.len) {
            const n = self.readSome(buf[off..], deadline_ms) orelse return false;
            if (n == 0) return false;
            off += n;
        }
        return true;
    }

    fn isDead(self: *const IoStream, is_h2: bool) bool {
        var pfd = [_]os_compat.posix.pollfd{
            .{ .fd = self.fd, .events = os_compat.posix.POLL.IN | os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP, .revents = 0 },
        };
        const res = os_compat.posix.poll(&pfd, 0) catch return true;
        if (res > 0) {
            if (pfd[0].revents & (os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP) != 0) return true;
            if (pfd[0].revents & os_compat.posix.POLL.IN != 0) {
                var peek_b: [1]u8 = undefined;
                const rc = os_compat.posix.system.recv(self.fd, &peek_b, 1, os_compat.posix.MSG.PEEK | os_compat.posix.MSG.DONTWAIT);
                const err = os_compat.posix.errno(rc);
                if (err == .AGAIN) return false;
                if (err != .SUCCESS or rc == 0) return true;
                // On HTTP/1.1, stray unread bytes on an idle connection indicate desync/pipelined junk
                if (!is_h2 and rc > 0) return true;
            }
        }
        return false;
    }
};

fn isHttpStatus200(status_line: []const u8) bool {
    if (!std.mem.startsWith(u8, status_line, "HTTP/1.")) return false;
    const sp = std.mem.indexOfScalar(u8, status_line, ' ') orelse return false;
    const after = status_line[sp + 1 ..];
    if (after.len < 3) return false;
    if (!std.mem.eql(u8, after[0..3], "200")) return false;
    return after.len == 3 or after[3] == ' ';
}

fn tunnelHttpConnect(io: *const IoStream, spec: ProxySpec, target_authority: []const u8, deadline_ms: i64) bool {
    var req_buf: [1024]u8 = undefined;
    var len: usize = 0;
    const head = std.fmt.bufPrint(&req_buf, "CONNECT {s} HTTP/1.1\r\nHost: {s}\r\n", .{ target_authority, target_authority }) catch return false;
    len = head.len;

    if (spec.user) |u| {
        const p = spec.pass orelse "";
        var cred_buf: [256]u8 = undefined;
        var b64_buf: [512]u8 = undefined;
        const cred = std.fmt.bufPrint(&cred_buf, "{s}:{s}", .{ u, p }) catch return false;
        const b64 = std.base64.standard.Encoder.encode(&b64_buf, cred);
        const auth_hdr = std.fmt.bufPrint(req_buf[len..], "Proxy-Authorization: Basic {s}\r\n", .{b64}) catch return false;
        len += auth_hdr.len;
    }
    if (len + 2 > req_buf.len) return false;
    @memcpy(req_buf[len .. len + 2], "\r\n");
    len += 2;

    if (!io.writeAll(req_buf[0..len], deadline_ms)) return false;

    var resp_buf: [2048]u8 = undefined;
    var rlen: usize = 0;
    while (rlen < resp_buf.len) {
        const n = io.readSome(resp_buf[rlen..], deadline_ms) orelse return false;
        if (n == 0) return false;
        rlen += n;
        if (std.mem.indexOf(u8, resp_buf[0..rlen], "\r\n\r\n")) |_| {
            const first_line_end = std.mem.indexOf(u8, resp_buf[0..rlen], "\r\n") orelse return false;
            const status_line = resp_buf[0..first_line_end];
            return isHttpStatus200(status_line);
        }
    }
    return false;
}

fn tunnelSocks5(
    io: *const IoStream,
    spec: ProxySpec,
    target_host: []const u8,
    target_port: u16,
    resolved_ip: ?net.IpAddress,
    deadline_ms: i64,
) bool {
    const has_auth = (spec.user != null);
    var greet: [4]u8 = .{ 0x05, if (has_auth) 2 else 1, 0x00, 0x02 };
    const greet_len: usize = if (has_auth) 4 else 3;
    if (!io.writeAll(greet[0..greet_len], deadline_ms)) return false;

    var g_resp: [2]u8 = undefined;
    if (!io.readExact(&g_resp, deadline_ms)) return false;
    if (g_resp[0] != 0x05) return false;

    if (g_resp[1] == 0x02) {
        if (!has_auth) return false;
        const u = spec.user.?;
        const p = spec.pass orelse "";
        if (u.len > 255 or p.len > 255) return false;
        var auth_buf: [515]u8 = undefined;
        auth_buf[0] = 0x01;
        auth_buf[1] = @intCast(u.len);
        @memcpy(auth_buf[2 .. 2 + u.len], u);
        auth_buf[2 + u.len] = @intCast(p.len);
        @memcpy(auth_buf[3 + u.len .. 3 + u.len + p.len], p);
        if (!io.writeAll(auth_buf[0 .. 3 + u.len + p.len], deadline_ms)) return false;
        var auth_resp: [2]u8 = undefined;
        if (!io.readExact(&auth_resp, deadline_ms)) return false;
        if (auth_resp[1] != 0x00) return false;
    } else if (g_resp[1] != 0x00) {
        return false;
    }

    var req_buf: [270]u8 = undefined;
    req_buf[0] = 0x05;
    req_buf[1] = 0x01; // CONNECT
    req_buf[2] = 0x00;
    var idx: usize = 3;

    if (spec.kind != .socks5h) {
        const ip_opt = resolved_ip orelse (net.IpAddress.parse(target_host, target_port) catch null);
        if (ip_opt) |ip_addr| {
            switch (ip_addr) {
                .ip4 => |v4| {
                    req_buf[idx] = 0x01;
                    idx += 1;
                    @memcpy(req_buf[idx .. idx + 4], &v4.bytes);
                    idx += 4;
                },
                .ip6 => |v6| {
                    req_buf[idx] = 0x04;
                    idx += 1;
                    @memcpy(req_buf[idx .. idx + 16], &v6.bytes);
                    idx += 16;
                },
            }
        } else {
            if (target_host.len > 255) return false;
            req_buf[idx] = 0x03;
            req_buf[idx + 1] = @intCast(target_host.len);
            idx += 2;
            @memcpy(req_buf[idx .. idx + target_host.len], target_host);
            idx += target_host.len;
        }
    } else {
        if (target_host.len > 255) return false;
        req_buf[idx] = 0x03;
        req_buf[idx + 1] = @intCast(target_host.len);
        idx += 2;
        @memcpy(req_buf[idx .. idx + target_host.len], target_host);
        idx += target_host.len;
    }

    req_buf[idx] = @truncate(target_port >> 8);
    req_buf[idx + 1] = @truncate(target_port & 0xFF);
    idx += 2;
    if (!io.writeAll(req_buf[0..idx], deadline_ms)) return false;

    var rep_head: [4]u8 = undefined;
    if (!io.readExact(&rep_head, deadline_ms)) return false;
    if (rep_head[0] != 0x05 or rep_head[1] != 0x00) return false;

    var discard: [258]u8 = undefined;
    switch (rep_head[3]) {
        0x01 => if (!io.readExact(discard[0..6], deadline_ms)) return false,
        0x04 => if (!io.readExact(discard[0..18], deadline_ms)) return false,
        0x03 => {
            var dlen: [1]u8 = undefined;
            if (!io.readExact(&dlen, deadline_ms)) return false;
            const rem_len = @as(usize, dlen[0]) + 2;
            if (!io.readExact(discard[0..rem_len], deadline_ms)) return false;
        },
        else => return false,
    }
    return true;
}

fn sendH2Frame(io: *const IoStream, frame_type: u8, flags: u8, stream_id: u31, payload: []const u8, deadline_ms: i64) bool {
    var hdr: [9]u8 = undefined;
    hdr[0] = @truncate(payload.len >> 16);
    hdr[1] = @truncate(payload.len >> 8);
    hdr[2] = @truncate(payload.len);
    hdr[3] = frame_type;
    hdr[4] = flags;
    const sid: u32 = @intCast(stream_id);
    hdr[5] = @truncate(sid >> 24);
    hdr[6] = @truncate(sid >> 16);
    hdr[7] = @truncate(sid >> 8);
    hdr[8] = @truncate(sid);
    if (!io.writeAll(&hdr, deadline_ms)) return false;
    if (payload.len > 0) {
        if (!io.writeAll(payload, deadline_ms)) return false;
    }
    return true;
}

fn readH2Frame(
    io: *const IoStream,
    allocator: std.mem.Allocator,
    deadline_ms: i64,
    out_buf: *std.ArrayList(u8),
) !?struct { frame_type: u8, flags: u8, stream_id: u31, payload_len: usize } {
    var hdr: [9]u8 = undefined;
    if (!io.readExact(&hdr, deadline_ms)) return null;
    const plen: usize = (@as(usize, hdr[0]) << 16) | (@as(usize, hdr[1]) << 8) | hdr[2];
    if (plen > 1024 * 1024) return error.FrameTooLarge;
    out_buf.clearRetainingCapacity();
    if (plen > 0) {
        try out_buf.resize(allocator, plen);
        if (!io.readExact(out_buf.items[0..plen], deadline_ms)) return null;
    }
    const sid: u31 = @intCast(((@as(u32, hdr[5] & 0x7F) << 24) | (@as(u32, hdr[6]) << 16) | (@as(u32, hdr[7]) << 8) | hdr[8]));
    return .{
        .frame_type = hdr[3],
        .flags = hdr[4],
        .stream_id = sid,
        .payload_len = plen,
    };
}

fn hpackDecodeString(data: []const u8, out: []u8) !struct { str: []const u8, len: usize } {
    if (data.len == 0) return error.UnexpectedEof;
    const is_huff = (data[0] & 0x80) != 0;
    const len_res = try quic_client.decodePrefixInt(data, 7);
    if (data.len < len_res.len + len_res.val) return error.UnexpectedEof;
    const raw = data[len_res.len .. len_res.len + len_res.val];
    if (is_huff) {
        const dec = try quic_client.decodeHuffmanBuf(raw, out);
        return .{ .str = dec, .len = len_res.len + len_res.val };
    }
    if (raw.len > out.len) return error.BufferTooSmall;
    @memcpy(out[0..raw.len], raw);
    return .{ .str = out[0..raw.len], .len = len_res.len + len_res.val };
}

fn verifyH2HeadersBlock(block: []const u8) bool {
    var idx: usize = 0;
    var saw_status = false;
    var status_200 = false;
    var ct_valid = true;

    while (idx < block.len) {
        const b = block[idx];
        var name_buf: [512]u8 = undefined;
        var val_buf: [512]u8 = undefined;

        if ((b & 0x80) != 0) {
            // Indexed Header Field
            const res = quic_client.decodePrefixInt(block[idx..], 7) catch return false;
            idx += res.len;
            if (res.val == 8) {
                saw_status = true;
                status_200 = true;
            } else if (res.val >= 9 and res.val <= 14) {
                saw_status = true;
                status_200 = false;
            }
        } else if ((b & 0xC0) == 0x40 or (b & 0xF0) == 0x00 or (b & 0xF0) == 0x10) {
            const pbits: u4 = if ((b & 0xC0) == 0x40) 6 else 4;
            const nres = quic_client.decodePrefixInt(block[idx..], pbits) catch return false;
            idx += nres.len;

            var name_str: []const u8 = "";
            if (nres.val == 0) {
                const ns = hpackDecodeString(block[idx..], &name_buf) catch return false;
                idx += ns.len;
                name_str = ns.str;
            } else if (nres.val >= 8 and nres.val <= 14) {
                name_str = ":status";
            } else if (nres.val == 31) {
                name_str = "content-type";
            }

            const vs = hpackDecodeString(block[idx..], &val_buf) catch return false;
            idx += vs.len;

            if (std.ascii.eqlIgnoreCase(name_str, ":status")) {
                saw_status = true;
                status_200 = std.mem.eql(u8, vs.str, "200");
            } else if (std.ascii.eqlIgnoreCase(name_str, "content-type")) {
                ct_valid = quic_client.isValidDnsContentType(vs.str);
            }
        } else if ((b & 0xE0) == 0x20) {
            // Dynamic Table Size Update
            const sres = quic_client.decodePrefixInt(block[idx..], 5) catch return false;
            idx += sres.len;
        } else {
            return false;
        }
    }

    return saw_status and status_200 and ct_valid;
}

fn encodeH2RequestHeaders(
    buf: []u8,
    is_https: bool,
    authority: []const u8,
    path: []const u8,
    body_len: usize,
    user_agent: ?[]const u8,
) ![]const u8 {
    var pos: usize = 0;
    // :method POST (static 3 -> 0x83)
    buf[pos] = 0x83;
    pos += 1;
    // :scheme https (7 -> 0x87) or http (6 -> 0x86)
    buf[pos] = if (is_https) 0x87 else 0x86;
    pos += 1;
    // :path
    if (std.mem.eql(u8, path, "/")) {
        buf[pos] = 0x84;
        pos += 1;
    } else {
        buf[pos] = 0x04;
        pos += 1;
        pos += try quic_client.encodePrefixInt(path.len, 7, 0x00, buf[pos..]);
        if (pos + path.len > buf.len) return error.BufferTooSmall;
        @memcpy(buf[pos .. pos + path.len], path);
        pos += path.len;
    }
    // :authority (name idx 1)
    buf[pos] = 0x01;
    pos += 1;
    pos += try quic_client.encodePrefixInt(authority.len, 7, 0x00, buf[pos..]);
    if (pos + authority.len > buf.len) return error.BufferTooSmall;
    @memcpy(buf[pos .. pos + authority.len], authority);
    pos += authority.len;

    // content-type (name idx 31)
    const ct_val = "application/dns-message";
    pos += try quic_client.encodePrefixInt(31, 4, 0x00, buf[pos..]);
    pos += try quic_client.encodePrefixInt(ct_val.len, 7, 0x00, buf[pos..]);
    if (pos + ct_val.len > buf.len) return error.BufferTooSmall;
    @memcpy(buf[pos .. pos + ct_val.len], ct_val);
    pos += ct_val.len;

    // accept (name idx 19)
    pos += try quic_client.encodePrefixInt(19, 4, 0x00, buf[pos..]);
    pos += try quic_client.encodePrefixInt(ct_val.len, 7, 0x00, buf[pos..]);
    if (pos + ct_val.len > buf.len) return error.BufferTooSmall;
    @memcpy(buf[pos .. pos + ct_val.len], ct_val);
    pos += ct_val.len;

    // content-length (name idx 28)
    var cl_buf: [24]u8 = undefined;
    const cl_str = std.fmt.bufPrint(&cl_buf, "{d}", .{body_len}) catch return error.BufferTooSmall;
    pos += try quic_client.encodePrefixInt(28, 4, 0x00, buf[pos..]);
    pos += try quic_client.encodePrefixInt(cl_str.len, 7, 0x00, buf[pos..]);
    if (pos + cl_str.len > buf.len) return error.BufferTooSmall;
    @memcpy(buf[pos .. pos + cl_str.len], cl_str);
    pos += cl_str.len;

    // user-agent (name idx 58)
    const ua = user_agent orelse "PolarDNS/1.0";
    if (ua.len > 0) {
        pos += try quic_client.encodePrefixInt(58, 4, 0x00, buf[pos..]);
        pos += try quic_client.encodePrefixInt(ua.len, 7, 0x00, buf[pos..]);
        if (pos + ua.len > buf.len) return error.BufferTooSmall;
        @memcpy(buf[pos .. pos + ua.len], ua);
        pos += ua.len;
    }

    return buf[0..pos];
}

const DohConn = struct {
    io: IoStream,
    is_h2: bool = false,
    h2_initialized: bool = false,
    h2_conn_consumed: u32 = 0,
    next_stream_id: u31 = 1,
    last_used_ms: i64 = 0,
    keep_alive_ok: bool = true,
    dead: bool = false,

    fn close(self: *DohConn) void {
        if (build_options.enable_tls) {
            if (self.io.ssl) |ssl| {
                _ = tls.c.SSL_shutdown(ssl);
                tls.c.SSL_free(ssl);
                self.io.ssl = null;
            }
        }
        _ = os_compat.posix.system.close(self.io.fd);
        self.dead = true;
    }

    fn exchangeH2(
        self: *DohConn,
        allocator: std.mem.Allocator,
        url: *const ParsedDohUrl,
        query: []const u8,
        opts: UpstreamOptions,
        deadline_ms: i64,
    ) !?[]u8 {
        if (!self.h2_initialized) {
            const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
            if (!self.io.writeAll(preface, deadline_ms)) {
                self.dead = true;
                return null;
            }
            // SETTINGS: HEADER_TABLE_SIZE=0, ENABLE_PUSH=0, INITIAL_WINDOW_SIZE=65535
            const settings = [_]u8{
                0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x04, 0x00, 0x00, 0xFF, 0xFF,
            };
            if (!sendH2Frame(&self.io, 0x04, 0x00, 0, &settings, deadline_ms)) {
                self.dead = true;
                return null;
            }
            self.h2_initialized = true;
        }

        const stream_id = self.next_stream_id;
        if (self.next_stream_id >= std.math.maxInt(u31) - 2) {
            self.keep_alive_ok = false;
        } else {
            self.next_stream_id += 2;
        }

        var hdr_buf: [2048]u8 = undefined;
        const hpack_headers = encodeH2RequestHeaders(&hdr_buf, url.is_https, url.authority(), url.path, query.len, opts.user_agent) catch return null;
        if (!sendH2Frame(&self.io, 0x01, 0x04, stream_id, hpack_headers, deadline_ms)) {
            self.dead = true;
            return null;
        }
        if (!sendH2Frame(&self.io, 0x00, 0x01, stream_id, query, deadline_ms)) {
            self.dead = true;
            return null;
        }

        var frame_buf: std.ArrayList(u8) = .empty;
        defer frame_buf.deinit(allocator);
        var header_accum: std.ArrayList(u8) = .empty;
        defer header_accum.deinit(allocator);
        var body_accum: std.ArrayList(u8) = .empty;
        defer body_accum.deinit(allocator);

        var waiting_continuation = false;
        var headers_ok = false;
        var headers_checked = false;
        var stream_consumed: u32 = 0;

        while (true) {
            const frame = (readH2Frame(&self.io, allocator, deadline_ms, &frame_buf) catch {
                self.dead = true;
                return null;
            }) orelse {
                self.dead = true;
                return null;
            };
            const payload = frame_buf.items[0..frame.payload_len];

            switch (frame.frame_type) {
                0x04 => { // SETTINGS
                    if ((frame.flags & 0x01) == 0) {
                        _ = sendH2Frame(&self.io, 0x04, 0x01, 0, &.{}, deadline_ms);
                    }
                },
                0x06 => { // PING
                    if ((frame.flags & 0x01) == 0 and payload.len == 8) {
                        _ = sendH2Frame(&self.io, 0x06, 0x01, 0, payload, deadline_ms);
                    }
                },
                0x07 => { // GOAWAY
                    self.keep_alive_ok = false;
                    self.dead = true;
                    if (payload.len < 8) return null;
                    const last_stream_id: u31 = @intCast(((@as(u32, payload[0] & 0x7F) << 24) |
                        (@as(u32, payload[1]) << 16) |
                        (@as(u32, payload[2]) << 8) |
                        payload[3]));
                    if (last_stream_id < stream_id) return null;
                },
                0x08 => {}, // WINDOW_UPDATE
                0x03 => { // RST_STREAM
                    if (frame.stream_id == stream_id) return null;
                },
                0x01 => { // HEADERS
                    if (frame.stream_id != stream_id) continue;
                    var slice = payload;
                    var pad_len: usize = 0;
                    if ((frame.flags & 0x08) != 0) {
                        if (slice.len < 1) return null;
                        pad_len = slice[0];
                        slice = slice[1..];
                    }
                    if ((frame.flags & 0x20) != 0) {
                        if (slice.len < 5) return null;
                        slice = slice[5..];
                    }
                    if (pad_len > slice.len) return null;
                    slice = slice[0 .. slice.len - pad_len];
                    if (header_accum.items.len + slice.len > 16384) return null;
                    try header_accum.appendSlice(allocator, slice);
                    if ((frame.flags & 0x04) != 0) {
                        headers_ok = verifyH2HeadersBlock(header_accum.items);
                        headers_checked = true;
                        header_accum.clearRetainingCapacity();
                        if (!headers_ok) return null;
                    } else {
                        waiting_continuation = true;
                    }
                    if ((frame.flags & 0x01) != 0) break;
                },
                0x09 => { // CONTINUATION
                    if (frame.stream_id != stream_id or !waiting_continuation) continue;
                    if (header_accum.items.len + payload.len > 16384) return null;
                    try header_accum.appendSlice(allocator, payload);
                    if ((frame.flags & 0x04) != 0) {
                        waiting_continuation = false;
                        headers_ok = verifyH2HeadersBlock(header_accum.items);
                        headers_checked = true;
                        header_accum.clearRetainingCapacity();
                        if (!headers_ok) return null;
                    }
                },
                0x00 => { // DATA
                    if (frame.payload_len > 0) {
                        const inc: u32 = @intCast(@min(frame.payload_len, std.math.maxInt(u31)));
                        self.h2_conn_consumed +|= inc;
                        if (self.h2_conn_consumed >= 32768) {
                            var wu: [4]u8 = undefined;
                            std.mem.writeInt(u32, &wu, self.h2_conn_consumed & 0x7FFF_FFFF, .big);
                            if (!sendH2Frame(&self.io, 0x08, 0x00, 0, &wu, deadline_ms)) {
                                self.dead = true;
                                return null;
                            }
                            self.h2_conn_consumed = 0;
                        }
                    }

                    if (frame.stream_id != stream_id) continue;
                    var slice = payload;
                    if ((frame.flags & 0x08) != 0) {
                        if (slice.len < 1) return null;
                        const pad_len: usize = slice[0];
                        if (1 + pad_len > slice.len) return null;
                        slice = slice[1 .. slice.len - pad_len];
                    }
                    if (body_accum.items.len + slice.len > MAX_DOH_RESPONSE_SIZE) {
                        self.dead = true;
                        return null;
                    }
                    try body_accum.appendSlice(allocator, slice);

                    if ((frame.flags & 0x01) == 0 and frame.payload_len > 0) {
                        const s_inc: u32 = @intCast(@min(frame.payload_len, std.math.maxInt(u31)));
                        stream_consumed +|= s_inc;
                        if (stream_consumed >= 32768) {
                            var swu: [4]u8 = undefined;
                            std.mem.writeInt(u32, &swu, stream_consumed & 0x7FFF_FFFF, .big);
                            if (!sendH2Frame(&self.io, 0x08, 0x00, stream_id, &swu, deadline_ms)) {
                                self.dead = true;
                                return null;
                            }
                            stream_consumed = 0;
                        }
                    }

                    if ((frame.flags & 0x01) != 0) break;
                },
                else => {},
            }
        }

        if (!headers_checked or !headers_ok) return null;
        if (!validateUpstreamResponse(query, body_accum.items)) return null;
        return try body_accum.toOwnedSlice(allocator);
    }

    fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
        if (needle.len == 0) return true;
        if (haystack.len < needle.len) return false;
        var i: usize = 0;
        while (i + needle.len <= haystack.len) : (i += 1) {
            if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
        }
        return false;
    }

    fn exchangeH1(
        self: *DohConn,
        allocator: std.mem.Allocator,
        url: *const ParsedDohUrl,
        query: []const u8,
        opts: UpstreamOptions,
        deadline_ms: i64,
    ) !?[]u8 {
        var hdr_buf: [2048]u8 = undefined;
        const ua = opts.user_agent orelse "PolarDNS/1.0";
        const hdr = std.fmt.bufPrint(
            &hdr_buf,
            "POST {s} HTTP/1.1\r\nHost: {s}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {d}\r\nUser-Agent: {s}\r\nConnection: keep-alive\r\n\r\n",
            .{ url.path, url.authority(), query.len, ua },
        ) catch return null;

        var stack_req: [4096]u8 = undefined;
        var heap_req: ?[]u8 = null;
        defer if (heap_req) |hr| allocator.free(hr);
        const full_req = if (hdr.len + query.len <= stack_req.len) blk: {
            @memcpy(stack_req[0..hdr.len], hdr);
            @memcpy(stack_req[hdr.len .. hdr.len + query.len], query);
            break :blk stack_req[0 .. hdr.len + query.len];
        } else blk: {
            const hr = try allocator.alloc(u8, hdr.len + query.len);
            heap_req = hr;
            @memcpy(hr[0..hdr.len], hdr);
            @memcpy(hr[hdr.len..], query);
            break :blk hr;
        };

        if (!self.io.writeAll(full_req, deadline_ms)) {
            self.dead = true;
            return null;
        }

        var raw: std.ArrayList(u8) = .empty;
        defer raw.deinit(allocator);
        var chunk: [4096]u8 = undefined;

        var hdr_end_pos: ?usize = null;
        while (hdr_end_pos == null) {
            const n = self.io.readSome(&chunk, deadline_ms) orelse {
                self.dead = true;
                return null;
            };
            if (n == 0) {
                self.dead = true;
                return null;
            }
            if (raw.items.len + n > 16384 + MAX_DOH_RESPONSE_SIZE) {
                self.dead = true;
                return null;
            }
            try raw.appendSlice(allocator, chunk[0..n]);
            if (std.mem.indexOf(u8, raw.items, "\r\n\r\n")) |p| {
                hdr_end_pos = p;
                break;
            }
        }

        const hend = hdr_end_pos.?;
        const hdr_bytes = raw.items[0..hend];
        const body_start = hend + 4;

        // Parse status line
        const line_end = std.mem.indexOf(u8, hdr_bytes, "\r\n") orelse hend;
        const status_line = hdr_bytes[0..line_end];
        if (!isHttpStatus200(status_line)) return null;

        // Parse headers
        var content_length: ?usize = null;
        var is_chunked = false;
        var ct_valid = true;
        var connection_close = false;

        var h_it = std.mem.splitSequence(u8, hdr_bytes[line_end..], "\r\n");
        while (h_it.next()) |line| {
            const trimmed = std.mem.trim(u8, line, " \t");
            if (trimmed.len == 0) continue;
            const colon = std.mem.indexOfScalar(u8, trimmed, ':') orelse continue;
            const hname = std.mem.trim(u8, trimmed[0..colon], " \t");
            const hval = std.mem.trim(u8, trimmed[colon + 1 ..], " \t");
            if (std.ascii.eqlIgnoreCase(hname, "content-type")) {
                ct_valid = quic_client.isValidDnsContentType(hval);
            } else if (std.ascii.eqlIgnoreCase(hname, "content-length")) {
                content_length = std.fmt.parseInt(usize, hval, 10) catch {
                    self.dead = true;
                    return null;
                };
            } else if (std.ascii.eqlIgnoreCase(hname, "transfer-encoding")) {
                if (containsIgnoreCase(hval, "chunked")) {
                    is_chunked = true;
                }
            } else if (std.ascii.eqlIgnoreCase(hname, "connection")) {
                if (containsIgnoreCase(hval, "close")) {
                    connection_close = true;
                }
            }
        }
        if (connection_close) self.keep_alive_ok = false;
        if (!ct_valid) return null;

        if (content_length) |cl| {
            if (cl < 12 or cl > MAX_DOH_RESPONSE_SIZE) return null;
            while (raw.items.len - body_start < cl) {
                const n = self.io.readSome(&chunk, deadline_ms) orelse {
                    self.dead = true;
                    return null;
                };
                if (n == 0) {
                    self.dead = true;
                    return null;
                }
                if (raw.items.len - body_start + n > MAX_DOH_RESPONSE_SIZE + 4096) {
                    self.dead = true;
                    return null;
                }
                try raw.appendSlice(allocator, chunk[0..n]);
            }
            const body = raw.items[body_start .. body_start + cl];
            if (!validateUpstreamResponse(query, body)) return null;
            return try allocator.dupe(u8, body);
        }

        if (is_chunked) {
            var pos = body_start;
            var decoded: std.ArrayList(u8) = .empty;
            defer decoded.deinit(allocator);
            while (true) {
                while (std.mem.indexOf(u8, raw.items[pos..], "\r\n") == null) {
                    const n = self.io.readSome(&chunk, deadline_ms) orelse {
                        self.dead = true;
                        return null;
                    };
                    if (n == 0) {
                        self.dead = true;
                        return null;
                    }
                    if (raw.items.len + n > MAX_DOH_RESPONSE_SIZE + 8192) {
                        self.dead = true;
                        return null;
                    }
                    try raw.appendSlice(allocator, chunk[0..n]);
                }
                const crlf_rel = std.mem.indexOf(u8, raw.items[pos..], "\r\n").?;
                var size_slice = raw.items[pos .. pos + crlf_rel];
                if (std.mem.indexOfScalar(u8, size_slice, ';')) |semi| {
                    size_slice = size_slice[0..semi];
                }
                const chunk_len = std.fmt.parseInt(usize, std.mem.trim(u8, size_slice, " \t"), 16) catch {
                    self.dead = true;
                    return null;
                };
                pos += crlf_rel + 2;
                if (chunk_len == 0) {
                    // Drain optional trailers and final terminating \r\n to keep HTTP/1.1 keep-alive framing clean.
                    var end_found = false;
                    while (true) {
                        const tail = raw.items[pos..];
                        if (std.mem.startsWith(u8, tail, "\r\n")) {
                            pos += 2;
                            end_found = true;
                            break;
                        }
                        if (std.mem.indexOf(u8, tail, "\r\n\r\n")) |t_end| {
                            pos += t_end + 4;
                            end_found = true;
                            break;
                        }
                        const n = self.io.readSome(&chunk, deadline_ms) orelse break;
                        if (n == 0) break;
                        if (raw.items.len + n > MAX_DOH_RESPONSE_SIZE + 8192) break;
                        try raw.appendSlice(allocator, chunk[0..n]);
                    }
                    if (!end_found) {
                        self.keep_alive_ok = false;
                    }
                    break;
                }
                if (decoded.items.len + chunk_len > MAX_DOH_RESPONSE_SIZE) {
                    self.dead = true;
                    return null;
                }
                while (raw.items.len - pos < chunk_len + 2) {
                    const n = self.io.readSome(&chunk, deadline_ms) orelse {
                        self.dead = true;
                        return null;
                    };
                    if (n == 0) {
                        self.dead = true;
                        return null;
                    }
                    if (raw.items.len + n > MAX_DOH_RESPONSE_SIZE + 8192) {
                        self.dead = true;
                        return null;
                    }
                    try raw.appendSlice(allocator, chunk[0..n]);
                }
                try decoded.appendSlice(allocator, raw.items[pos .. pos + chunk_len]);
                pos += chunk_len + 2;
            }
            if (!validateUpstreamResponse(query, decoded.items)) return null;
            return try decoded.toOwnedSlice(allocator);
        }

        // Read until EOF (non-keepalive HTTP/1.1 or HTTP/1.0 response without Content-Length)
        self.keep_alive_ok = false;
        while (true) {
            const n = self.io.readSome(&chunk, deadline_ms) orelse {
                self.dead = true;
                return null;
            };
            if (n == 0) break;
            if ((raw.items.len - body_start) + n > MAX_DOH_RESPONSE_SIZE) {
                self.dead = true;
                return null;
            }
            try raw.appendSlice(allocator, chunk[0..n]);
        }
        const body = raw.items[body_start..];
        if (!validateUpstreamResponse(query, body)) return null;
        return try allocator.dupe(u8, body);
    }
};

const SingleDohPool = struct {
    conns: std.ArrayList(DohConn) = .empty,
    active_leases: usize = 0,

    fn deinit(self: *SingleDohPool, allocator: std.mem.Allocator) void {
        for (self.conns.items) |*conn| {
            conn.close();
        }
        self.conns.deinit(allocator);
    }
};

/// Thread-safe client pool for DNS-over-HTTPS (DoH, RFC 8484) supporting HTTP/1.1, HTTP/2,
/// isolated OpenSSL TLS verification, SO_MARK, bootstrap IPs, and HTTP CONNECT / SOCKS5 proxies.
pub const DohClientPool = struct {
    pub const HostResolverFn = *const fn (ctx: ?*anyopaque, host: []const u8, port: u16, bootstrap: ?[]const u8) ?net.IpAddress;

    lock: timer.SpinLock = .{},
    allocator: std.mem.Allocator,
    max_conns_per_upstream: usize = DEFAULT_MAX_DOH_CONNS_PER_HOST,
    idle_timeout_ms: u64 = DEFAULT_DOH_IDLE_TIMEOUT_MS,
    pools: std.StringHashMapUnmanaged(*SingleDohPool) = .empty,
    ssl_ctxs: std.StringHashMapUnmanaged(*tls.c.SSL_CTX) = .empty,
    host_resolver_ctx: ?*anyopaque = null,
    host_resolver_fn: ?HostResolverFn = null,

    pub fn init(allocator: std.mem.Allocator) DohClientPool {
        return .{ .allocator = allocator };
    }

    pub fn initWithOptions(allocator: std.mem.Allocator, max_conns: usize, idle_timeout_ms: u64) DohClientPool {
        return .{
            .allocator = allocator,
            .max_conns_per_upstream = if (max_conns > 0) max_conns else DEFAULT_MAX_DOH_CONNS_PER_HOST,
            .idle_timeout_ms = if (idle_timeout_ms > 0) idle_timeout_ms else DEFAULT_DOH_IDLE_TIMEOUT_MS,
        };
    }

    pub fn setHostResolver(self: *DohClientPool, ctx: ?*anyopaque, resolver_fn: ?HostResolverFn) void {
        self.lock.lock();
        defer self.lock.unlock();
        self.host_resolver_ctx = ctx;
        self.host_resolver_fn = resolver_fn;
    }

    pub fn deinit(self: *DohClientPool) void {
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

        if (build_options.enable_tls) {
            var ctx_it = ssl_ctxs.iterator();
            while (ctx_it.next()) |entry| {
                self.allocator.free(entry.key_ptr.*);
                tls.c.SSL_CTX_free(entry.value_ptr.*);
            }
        }
        ssl_ctxs.deinit(self.allocator);
    }

    pub fn pruneIdle(self: *DohClientPool) usize {
        const Candidate = struct {
            pool: *SingleDohPool,
            conn: DohConn,
        };
        var candidates: std.ArrayList(Candidate) = .empty;
        defer candidates.deinit(self.allocator);

        {
            self.lock.lock();
            defer self.lock.unlock();
            var it = self.pools.iterator();
            while (it.next()) |entry| {
                const p = entry.value_ptr.*;
                while (p.conns.pop()) |c| {
                    candidates.append(self.allocator, .{ .pool = p, .conn = c }) catch {
                        p.conns.append(self.allocator, c) catch {};
                        break;
                    };
                }
            }
        }

        const now = timer.nowMs();
        var pruned: usize = 0;
        var survivors: std.ArrayList(Candidate) = .empty;
        defer survivors.deinit(self.allocator);

        for (candidates.items) |*item| {
            const expired = (now - item.conn.last_used_ms > @as(i64, @intCast(self.idle_timeout_ms)));
            if (expired or item.conn.dead or item.conn.io.isDead(item.conn.is_h2)) {
                item.conn.close();
                pruned += 1;
            } else {
                survivors.append(self.allocator, item.*) catch {
                    item.conn.close();
                    pruned += 1;
                };
            }
        }

        var excess: std.ArrayList(DohConn) = .empty;
        defer excess.deinit(self.allocator);

        {
            self.lock.lock();
            defer self.lock.unlock();
            for (survivors.items) |item| {
                if (item.pool.active_leases + item.pool.conns.items.len < self.max_conns_per_upstream) {
                    item.pool.conns.append(self.allocator, item.conn) catch {
                        var c_mut = item.conn;
                        excess.append(self.allocator, c_mut) catch c_mut.close();
                    };
                } else {
                    var c_mut = item.conn;
                    excess.append(self.allocator, c_mut) catch c_mut.close();
                }
            }
        }

        for (excess.items) |*c| {
            c.close();
            pruned += 1;
        }
        return pruned;
    }

    fn getOrCreateSslCtx(self: *DohClientPool, cert_verify: bool, ca_certs: ?[]const u8) !*tls.c.SSL_CTX {
        if (!build_options.enable_tls) return error.TlsDisabled;

        var key_buf: [1100]u8 = undefined;
        const ctx_key = if (!cert_verify)
            "noverify"
        else if (ca_certs) |ca|
            try std.fmt.bufPrint(&key_buf, "ca:{s}", .{ca})
        else
            "sys";

        self.lock.lock();
        if (self.ssl_ctxs.get(ctx_key)) |existing| {
            self.lock.unlock();
            return existing;
        }
        self.lock.unlock();

        // ALPN preference: h2 followed by http/1.1
        const alpn = "\x02h2\x08http/1.1";
        const new_ctx = try tls.createClientSslCtx(cert_verify, ca_certs, alpn);
        errdefer tls.c.SSL_CTX_free(new_ctx);

        const key_dupe = try self.allocator.dupe(u8, ctx_key);
        errdefer self.allocator.free(key_dupe);

        self.lock.lock();
        defer self.lock.unlock();
        if (self.ssl_ctxs.get(ctx_key)) |existing| {
            tls.c.SSL_CTX_free(new_ctx);
            self.allocator.free(key_dupe);
            return existing;
        }
        try self.ssl_ctxs.put(self.allocator, key_dupe, new_ctx);
        return new_ctx;
    }

    fn formatPoolKey(
        buf: []u8,
        url: *const ParsedDohUrl,
        resolved_ip: ?net.IpAddress,
        opts: UpstreamOptions,
        proxy_opt: ?ProxySpec,
    ) ![]const u8 {
        var ip_buf: [80]u8 = undefined;
        const ip_str = if (resolved_ip) |ip_addr| switch (ip_addr) {
            .ip4 => |v4| try std.fmt.bufPrint(&ip_buf, "{d}.{d}.{d}.{d}:{d}", .{ v4.bytes[0], v4.bytes[1], v4.bytes[2], v4.bytes[3], v4.port }),
            .ip6 => |v6| if (v6.interface.index != 0)
                try std.fmt.bufPrint(&ip_buf, "[{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}%{d}]:{d}", .{
                    v6.bytes[0],  v6.bytes[1],  v6.bytes[2],  v6.bytes[3],
                    v6.bytes[4],  v6.bytes[5],  v6.bytes[6],  v6.bytes[7],
                    v6.bytes[8],  v6.bytes[9],  v6.bytes[10], v6.bytes[11],
                    v6.bytes[12], v6.bytes[13], v6.bytes[14], v6.bytes[15],
                    v6.interface.index,
                    v6.port,
                })
            else
                try std.fmt.bufPrint(&ip_buf, "[{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}]:{d}", .{
                    v6.bytes[0],  v6.bytes[1],  v6.bytes[2],  v6.bytes[3],
                    v6.bytes[4],  v6.bytes[5],  v6.bytes[6],  v6.bytes[7],
                    v6.bytes[8],  v6.bytes[9],  v6.bytes[10], v6.bytes[11],
                    v6.bytes[12], v6.bytes[13], v6.bytes[14], v6.bytes[15],
                    v6.port,
                }),
        } else "auto";

        var proxy_buf: [320]u8 = undefined;
        const proxy_str = if (proxy_opt) |p|
            try std.fmt.bufPrint(&proxy_buf, "{d}:{s}:{d}:{s}", .{ @intFromEnum(p.kind), p.host, p.port, p.user orelse "" })
        else
            "none";

        const https_u8: u8 = if (url.is_https) 1 else 0;
        const verify_u8: u8 = if (opts.cert_verify) 1 else 0;
        const ca_str = if (opts.cert_verify) (opts.ca_certs orelse "sys") else "none";
        if (opts.mark) |m| {
            return std.fmt.bufPrint(buf, "{d}|{s}|{d}|{s}|p={s}|m={d}|v={d}|ca={s}", .{
                https_u8, url.host, url.port, ip_str, proxy_str, m, verify_u8, ca_str,
            });
        }
        return std.fmt.bufPrint(buf, "{d}|{s}|{d}|{s}|p={s}|v={d}|ca={s}", .{
            https_u8, url.host, url.port, ip_str, proxy_str, verify_u8, ca_str,
        });
    }

    const AcquireRes = union(enum) {
        reused: DohConn,
        create_slot: void,
        limit_reached: void,
    };

    fn getOrCreatePoolLocked(self: *DohClientPool, key: []const u8) !*SingleDohPool {
        if (self.pools.get(key)) |p| return p;
        const key_dupe = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(key_dupe);
        const p = try self.allocator.create(SingleDohPool);
        errdefer self.allocator.destroy(p);
        p.* = .{};
        try self.pools.put(self.allocator, key_dupe, p);
        return p;
    }

    fn acquireOrReserve(self: *DohClientPool, key: []const u8) !AcquireRes {
        var holding_slot = false;
        while (true) {
            const popped: ?DohConn = blk: {
                self.lock.lock();
                defer self.lock.unlock();

                const p = self.getOrCreatePoolLocked(key) catch |err| {
                    if (holding_slot) {
                        if (self.pools.get(key)) |ep| {
                            if (ep.active_leases > 0) ep.active_leases -= 1;
                        }
                    }
                    return err;
                };
                if (p.conns.items.len > 0) {
                    if (!holding_slot) {
                        if (p.active_leases >= self.max_conns_per_upstream) return .limit_reached;
                        p.active_leases += 1;
                        holding_slot = true;
                    }
                    break :blk p.conns.pop();
                } else {
                    if (!holding_slot) {
                        if (p.active_leases >= self.max_conns_per_upstream) return .limit_reached;
                        p.active_leases += 1;
                    }
                    return .create_slot;
                }
            };

            if (popped) |conn_val| {
                var c = conn_val;
                if (!c.dead and !c.io.isDead(c.is_h2)) {
                    return .{ .reused = c };
                }
                c.close();
            }
        }
    }

    fn releaseSlot(self: *DohClientPool, key: []const u8) void {
        self.lock.lock();
        defer self.lock.unlock();
        if (self.pools.get(key)) |p| {
            if (p.active_leases > 0) p.active_leases -= 1;
        }
    }

    fn returnOrClose(self: *DohClientPool, key: []const u8, conn_in: DohConn) void {
        var c = conn_in;
        const now = timer.nowMs();
        const unusable = c.dead or !c.keep_alive_ok or c.io.isDead(c.is_h2);
        var should_close = unusable;

        {
            self.lock.lock();
            defer self.lock.unlock();
            const p = self.getOrCreatePoolLocked(key) catch {
                should_close = true;
                return;
            };
            if (p.active_leases > 0) p.active_leases -= 1;

            if (!unusable) {
                if (p.active_leases + p.conns.items.len < self.max_conns_per_upstream) {
                    c.last_used_ms = now;
                    p.conns.append(self.allocator, c) catch {
                        should_close = true;
                    };
                } else {
                    should_close = true;
                }
            }
        }
        if (should_close) {
            c.close();
        }
    }

    fn resolveHostViaPool(self: *DohClientPool, host: []const u8, port: u16, bootstrap: ?[]const u8) ?net.IpAddress {
        if (resolveConnectIp(host, port)) |ip| return ip;
        const r_ctx, const r_fn = blk: {
            self.lock.lock();
            defer self.lock.unlock();
            break :blk .{ self.host_resolver_ctx, self.host_resolver_fn };
        };
        if (r_fn) |f| {
            return f(r_ctx, host, port, bootstrap);
        }
        return null;
    }

    fn connectFresh(
        self: *DohClientPool,
        url: *const ParsedDohUrl,
        resolved_ip: ?net.IpAddress,
        proxy_opt: ?ProxySpec,
        opts: UpstreamOptions,
        deadline_ms: i64,
    ) !?DohConn {
        if (url.is_https and !build_options.enable_tls) {
            return error.TlsDisabled;
        }

        var target_ip_opt: ?net.IpAddress = resolved_ip;
        if (target_ip_opt == null and (proxy_opt == null or proxy_opt.?.kind != .socks5h)) {
            target_ip_opt = self.resolveHostViaPool(url.host, url.port, opts.bootstrap);
        }

        const connect_addr: net.IpAddress = if (proxy_opt) |proxy|
            self.resolveHostViaPool(proxy.host, proxy.port, opts.bootstrap) orelse return null
        else
            target_ip_opt orelse return null;

        const rem = deadline_ms - timer.nowMs();
        if (rem <= 0) return null;

        var tcp_conn = connection_pool.connectNonBlocking(connect_addr, opts.mark, @intCast(rem)) catch return null;
        var conn_handed_off = false;
        defer if (!conn_handed_off) tcp_conn.close();

        var io = IoStream{ .fd = tcp_conn.fd };
        if (proxy_opt) |proxy| {
            const tun_ok = switch (proxy.kind) {
                .http_connect => tunnelHttpConnect(&io, proxy, url.authority(), deadline_ms),
                .socks5, .socks5h => tunnelSocks5(&io, proxy, url.host, url.port, target_ip_opt, deadline_ms),
            };
            if (!tun_ok) return null;
        }

        var is_h2 = false;
        if (url.is_https and build_options.enable_tls) {
            const ctx = try self.getOrCreateSslCtx(opts.cert_verify, opts.ca_certs);
            const ssl = tls.c.SSL_new(ctx) orelse return null;
            var ssl_handed_off = false;
            defer if (!ssl_handed_off) tls.c.SSL_free(ssl);

            if (tls.c.SSL_set_fd(ssl, tcp_conn.fd) != 1) return null;
            const verify_addr = target_ip_opt orelse connect_addr;
            if (!tls.configureSslVerification(ssl, url.host, verify_addr, opts.cert_verify)) return null;

            while (true) {
                const ret = tls.c.SSL_connect(ssl);
                if (ret == 1) break;
                const err = tls.c.SSL_get_error(ssl, ret);
                if (err == tls.c.SSL_ERROR_WANT_READ or err == tls.c.SSL_ERROR_WANT_WRITE) {
                    const ev: i16 = if (err == tls.c.SSL_ERROR_WANT_READ) os_compat.posix.POLL.IN else os_compat.posix.POLL.OUT;
                    if (!pollFdDeadline(tcp_conn.fd, ev, deadline_ms)) return null;
                } else {
                    return null;
                }
            }

            var alpn_ptr: ?[*]const u8 = null;
            var alpn_len: c_uint = 0;
            tls.c.SSL_get0_alpn_selected(ssl, &alpn_ptr, &alpn_len);
            if (alpn_ptr) |ap| {
                if (alpn_len == 2 and std.mem.eql(u8, ap[0..2], "h2")) {
                    is_h2 = true;
                }
            }
            io.ssl = ssl;
            ssl_handed_off = true;
        }

        conn_handed_off = true;
        return DohConn{
            .io = io,
            .is_h2 = is_h2,
            .last_used_ms = timer.nowMs(),
        };
    }

    pub fn resolveWithIp(
        self: *DohClientPool,
        allocator: std.mem.Allocator,
        url_str: []const u8,
        resolved_ip: ?net.IpAddress,
        query_bytes: []const u8,
        opts: UpstreamOptions,
        timeout_ms: u64,
    ) !?[]u8 {
        return self.resolveWithIpMeasured(allocator, url_str, resolved_ip, query_bytes, opts, timeout_ms, null);
    }

    pub fn resolveWithIpMeasured(
        self: *DohClientPool,
        allocator: std.mem.Allocator,
        url_str: []const u8,
        resolved_ip: ?net.IpAddress,
        query_bytes: []const u8,
        opts: UpstreamOptions,
        timeout_ms: u64,
        out_exchange_rtt_ms: ?*u32,
    ) !?[]u8 {
        if (query_bytes.len < 2 or query_bytes.len > 65535) return null;
        const parsed = parseDohUrl(url_str) catch return null;
        if (parsed.is_https and !build_options.enable_tls) {
            return error.TlsDisabled;
        }

        const proxy_opt = selectProxyForTarget(parsed.is_https, parsed.host);
        const deadline_ms = timer.nowMs() + @as(i64, @intCast(@min(timeout_ms, std.math.maxInt(i32))));
        var key_buf: [1600]u8 = undefined;
        const pool_key = try formatPoolKey(&key_buf, &parsed, resolved_ip, opts, proxy_opt);

        switch (try self.acquireOrReserve(pool_key)) {
            .reused => |conn_val| {
                var conn = conn_val;
                const ex0 = timer.nowMs();
                const res = if (conn.is_h2)
                    conn.exchangeH2(allocator, &parsed, query_bytes, opts, deadline_ms)
                else
                    conn.exchangeH1(allocator, &parsed, query_bytes, opts, deadline_ms);
                if (res catch null) |resp| {
                    if (out_exchange_rtt_ms) |p| p.* = @intCast(@max(1, timer.nowMs() - ex0));
                    self.returnOrClose(pool_key, conn);
                    return resp;
                }
                // Stale pooled connection failed; close and retry once on a fresh connection using our slot
                conn.close();
                if (timer.nowMs() >= deadline_ms) {
                    self.releaseSlot(pool_key);
                    return null;
                }
                var fresh = (self.connectFresh(&parsed, resolved_ip, proxy_opt, opts, deadline_ms) catch |err| {
                    self.releaseSlot(pool_key);
                    return err;
                }) orelse {
                    self.releaseSlot(pool_key);
                    return null;
                };
                const ex1 = timer.nowMs();
                const retry_res = if (fresh.is_h2)
                    fresh.exchangeH2(allocator, &parsed, query_bytes, opts, deadline_ms)
                else
                    fresh.exchangeH1(allocator, &parsed, query_bytes, opts, deadline_ms);
                if (retry_res catch null) |resp| {
                    if (out_exchange_rtt_ms) |p| p.* = @intCast(@max(1, timer.nowMs() - ex1));
                    self.returnOrClose(pool_key, fresh);
                    return resp;
                }
                fresh.close();
                self.releaseSlot(pool_key);
                return null;
            },
            .limit_reached => return error.ConnectionLimitReached,
            .create_slot => {
                var fresh = (self.connectFresh(&parsed, resolved_ip, proxy_opt, opts, deadline_ms) catch |err| {
                    self.releaseSlot(pool_key);
                    return err;
                }) orelse {
                    self.releaseSlot(pool_key);
                    return null;
                };
                const ex1 = timer.nowMs();
                const res = if (fresh.is_h2)
                    fresh.exchangeH2(allocator, &parsed, query_bytes, opts, deadline_ms)
                else
                    fresh.exchangeH1(allocator, &parsed, query_bytes, opts, deadline_ms);
                if (res catch null) |resp| {
                    if (out_exchange_rtt_ms) |p| p.* = @intCast(@max(1, timer.nowMs() - ex1));
                    self.returnOrClose(pool_key, fresh);
                    return resp;
                }
                fresh.close();
                self.releaseSlot(pool_key);
                return null;
            },
        }
    }

    pub fn resolve(
        self: *DohClientPool,
        allocator: std.mem.Allocator,
        url: []const u8,
        query_bytes: []const u8,
        opts: UpstreamOptions,
        timeout_ms: u64,
    ) !?[]u8 {
        return self.resolveWithIp(allocator, url, null, query_bytes, opts, timeout_ms);
    }
};

/// Send DNS-over-HTTPS (DoH) query using HTTP POST with application/dns-message (RFC 8484).
pub fn resolveViaDoh(
    query: []const u8,
    url: []const u8,
    opts: UpstreamOptions,
    timeout_ms: u64,
    allocator: std.mem.Allocator,
) !?[]u8 {
    var pool = DohClientPool.init(allocator);
    defer pool.deinit();
    return pool.resolve(allocator, url, query, opts, timeout_ms);
}

// --------------------------------------------------------------------------------
// Unit Tests
// --------------------------------------------------------------------------------

test "transport: parseUpstream variants" {
    const up1 = parseUpstream("8.8.8.8").?;
    try std.testing.expect(up1 == .udp_and_tcp);
    try std.testing.expectEqual(@as(u16, 53), up1.udp_and_tcp.addr.ip4.port);

    const up_hash_port = parseUpstream("8.8.8.8#5353").?;
    try std.testing.expect(up_hash_port == .udp_and_tcp);
    try std.testing.expectEqual(@as(u16, 5353), up_hash_port.udp_and_tcp.addr.ip4.port);

    const up2 = parseUpstream("tcp://1.1.1.1:5353").?;
    try std.testing.expect(up2 == .tcp);
    try std.testing.expectEqual(@as(u16, 5353), up2.tcp.addr.ip4.port);

    const up3 = parseUpstream("udp+tcp://[::1]:8053").?;
    try std.testing.expect(up3 == .udp_and_tcp);
    try std.testing.expectEqual(@as(u16, 8053), up3.udp_and_tcp.addr.ip6.port);

    const up4 = parseUpstream("tls://dns.quad9.net:853#mark=42,ca=/path/to/ca.pem").?;
    try std.testing.expect(up4 == .dot);
    try std.testing.expectEqualStrings("dns.quad9.net", up4.dot.hostname);
    try std.testing.expectEqual(@as(u16, 853), up4.dot.port);
    try std.testing.expectEqual(@as(?u32, 42), up4.dot.opts.mark);
    try std.testing.expectEqualStrings("/path/to/ca.pem", up4.dot.opts.ca_certs.?);

    const up_dot_v6_br = parseUpstream("tls://[::1]:8853").?;
    try std.testing.expect(up_dot_v6_br == .dot);
    try std.testing.expectEqualStrings("::1", up_dot_v6_br.dot.hostname);
    try std.testing.expectEqual(@as(u16, 8853), up_dot_v6_br.dot.port);
    try std.testing.expect(up_dot_v6_br.dot.addr != null);

    const up_dot_v6_raw = parseUpstream("doq://2001:db8::1").?;
    try std.testing.expect(up_dot_v6_raw == .doq);
    try std.testing.expectEqualStrings("2001:db8::1", up_dot_v6_raw.doq.hostname);
    try std.testing.expectEqual(@as(u16, 853), up_dot_v6_raw.doq.port);
    try std.testing.expect(up_dot_v6_raw.doq.addr != null);

    const up5 = parseUpstream("https://cloudflare-dns.com/dns-query").?;
    try std.testing.expect(up5 == .doh);
    try std.testing.expectEqualStrings("https://cloudflare-dns.com/dns-query", up5.doh.url);

    const up6 = parseUpstream("h3://dns.google/dns-query").?;
    try std.testing.expect(up6 == .doh_h3);
    try std.testing.expectEqualStrings("h3://dns.google/dns-query", up6.doh_h3.url);

    const up_explicit_udp = parseUpstream("udp://8.8.8.8:53").?;
    try std.testing.expect(up_explicit_udp == .udp);
    try std.testing.expectEqual(@as(u16, 53), up_explicit_udp.udp.addr.ip4.port);

    // Invalid option / port syntax returns null
    try std.testing.expect(parseUpstream("8.8.8.8#foo=bar") == null);
    try std.testing.expect(parseUpstream("8.8.8.8|mark=abc") == null);
    try std.testing.expect(parseUpstream("8.8.8.8|ca=") == null);
    try std.testing.expect(parseUpstream("8.8.8.8|cert_verify=maybe") == null);
    try std.testing.expect(parseUpstream("8.8.8.8:abc") == null);
    try std.testing.expect(parseUpstream("tls://dns.google:abc") == null);
}

test "transport: isTruncated, isGoodResponse, isAcceptableResponse, and validateUpstreamResponse" {
    // Valid NOERROR response (QR=1, RCODE=0, TC=0)
    var resp_good = [_]u8{ 0x12, 0x34, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0 };
    var q = [_]u8{ 0x12, 0x34, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0 };
    try std.testing.expect(UpstreamProtocol.isGoodResponse(&resp_good));
    try std.testing.expect(UpstreamProtocol.isAcceptableResponse(&resp_good));
    try std.testing.expect(!UpstreamProtocol.isTruncated(&resp_good));
    try std.testing.expect(validateUpstreamResponse(&q, &resp_good));

    // Truncated response (TC=1) -> not good, but acceptable for fallback
    var resp_tc = [_]u8{ 0x12, 0x34, 0x83, 0x80, 0, 0, 0, 0, 0, 0, 0, 0 };
    try std.testing.expect(UpstreamProtocol.isTruncated(&resp_tc));
    try std.testing.expect(!UpstreamProtocol.isGoodResponse(&resp_tc));
    try std.testing.expect(UpstreamProtocol.isAcceptableResponse(&resp_tc));

    // Server failure (RCODE=2) -> not good, but acceptable
    var resp_servfail = [_]u8{ 0x12, 0x34, 0x81, 0x82, 0, 0, 0, 0, 0, 0, 0, 0 };
    try std.testing.expect(!UpstreamProtocol.isGoodResponse(&resp_servfail));
    try std.testing.expect(UpstreamProtocol.isAcceptableResponse(&resp_servfail));

    // Mismatched TXID rejected by validateUpstreamResponse
    var resp_bad_id = [_]u8{ 0x99, 0x99, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0 };
    try std.testing.expect(!validateUpstreamResponse(&q, &resp_bad_id));
}

test "transport: parseUpstream pipe and compound options" {
    // Pipe delimiter with mark
    const up_pipe_mark = parseUpstream("223.5.5.5|mark=50").?;
    try std.testing.expect(up_pipe_mark == .udp_and_tcp);
    try std.testing.expectEqual(@as(u16, 53), up_pipe_mark.udp_and_tcp.addr.ip4.port);
    try std.testing.expectEqual(@as(?u32, 50), up_pipe_mark.udp_and_tcp.opts.mark);

    // Pipe delimiter with ca
    const up_pipe_ca = parseUpstream("1.1.1.1|ca=/path/to/ca.crt").?;
    try std.testing.expect(up_pipe_ca == .udp_and_tcp);
    try std.testing.expectEqualStrings("/path/to/ca.crt", up_pipe_ca.udp_and_tcp.opts.ca_certs.?);

    // Pipe delimiter with multiple attributes
    const up_doh_pipe = parseUpstream("https://dns.example/dns-query|ca=/etc/ssl/certs/ca-certificates.crt|mark=200").?;
    try std.testing.expect(up_doh_pipe == .doh);
    try std.testing.expectEqualStrings("https://dns.example/dns-query", up_doh_pipe.doh.url);
    try std.testing.expectEqualStrings("/etc/ssl/certs/ca-certificates.crt", up_doh_pipe.doh.opts.ca_certs.?);
    try std.testing.expectEqual(@as(?u32, 200), up_doh_pipe.doh.opts.mark);

    // Hash delimiter with compound comma-separated options including bootstrap
    const up_compound_comma = parseUpstream("8.8.8.8#mark=100,ca=/path/to/ca.crt,bootstrap=1.1.1.1").?;
    try std.testing.expect(up_compound_comma == .udp_and_tcp);
    try std.testing.expectEqual(@as(?u32, 100), up_compound_comma.udp_and_tcp.opts.mark);
    try std.testing.expectEqualStrings("/path/to/ca.crt", up_compound_comma.udp_and_tcp.opts.ca_certs.?);
    try std.testing.expectEqualStrings("1.1.1.1", up_compound_comma.udp_and_tcp.opts.bootstrap.?);

    // Pipe delimiter with compound semicolon-separated options
    const up_compound_semi = parseUpstream("tls://1.1.1.1:853|mark=100;ca=/path/to/ca.crt;bootstrap=223.5.5.5:53").?;
    try std.testing.expect(up_compound_semi == .dot);
    try std.testing.expectEqualStrings("1.1.1.1", up_compound_semi.dot.hostname);
    try std.testing.expectEqual(@as(u16, 853), up_compound_semi.dot.port);
    try std.testing.expectEqual(@as(?u32, 100), up_compound_semi.dot.opts.mark);
    try std.testing.expectEqualStrings("/path/to/ca.crt", up_compound_semi.dot.opts.ca_certs.?);
    try std.testing.expectEqualStrings("223.5.5.5:53", up_compound_semi.dot.opts.bootstrap.?);

    // Mixed delimiters and whitespace tolerance
    const up_mixed = parseUpstream("tcp://127.0.0.1:5353#mark=77; ca=/foo.pem , bootstrap=8.8.8.8").?;
    try std.testing.expect(up_mixed == .tcp);
    try std.testing.expectEqual(@as(?u32, 77), up_mixed.tcp.opts.mark);
    try std.testing.expectEqualStrings("/foo.pem", up_mixed.tcp.opts.ca_certs.?);
    try std.testing.expectEqualStrings("8.8.8.8", up_mixed.tcp.opts.bootstrap.?);

    // IPv6 bracket notation with pipe mark
    const up_v6 = parseUpstream("[::1]:8053|mark=99").?;
    try std.testing.expect(up_v6 == .udp_and_tcp);
    try std.testing.expectEqual(@as(u16, 8053), up_v6.udp_and_tcp.addr.ip6.port);
    try std.testing.expectEqual(@as(?u32, 99), up_v6.udp_and_tcp.opts.mark);

    // parseUpstreamOptions directly with ca_certs= alias
    const parsed_opts = parseUpstreamOptions("mark=123,ca_certs=/ca.crt;bootstrap=127.0.0.1");
    try std.testing.expectEqual(@as(?u32, 123), parsed_opts.mark);
    try std.testing.expectEqualStrings("/ca.crt", parsed_opts.ca_certs.?);
    try std.testing.expectEqualStrings("127.0.0.1", parsed_opts.bootstrap.?);
}

test "transport: resolveViaDoh rejects unreachable url and disabled TLS" {
    const allocator = std.testing.allocator;
    const dummy_query = [_]u8{ 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
    const opts = UpstreamOptions{};

    // Port 1 on 127.0.0.1 should refuse connection
    const res = try resolveViaDoh(&dummy_query, "http://127.0.0.1:1/dns-query", opts, 50, allocator);
    try std.testing.expect(res == null);

    if (!build_options.enable_tls) {
        try std.testing.expectError(error.TlsDisabled, resolveViaDoh(&dummy_query, "https://127.0.0.1/dns-query", opts, 50, allocator));
    }
}

test "transport: resolveViaDoh succeeds with RFC 8484 compliant mock DoH server" {
    const allocator = std.testing.allocator;

    const sock_rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.STREAM, 0);
    try std.testing.expect(os_compat.posix.errno(sock_rc) == .SUCCESS);
    const listen_fd: os_compat.posix.system.fd_t = @intCast(sock_rc);
    defer _ = os_compat.posix.system.close(listen_fd);

    var sa = os_compat.posix.sockaddr.in{
        .family = os_compat.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    try os_compat.posix.setsockopt(listen_fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.REUSEADDR, std.mem.asBytes(&@as(c_int, 1)));
    const bind_rc = os_compat.posix.system.bind(listen_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&sa)), @sizeOf(os_compat.posix.sockaddr.in));
    try std.testing.expect(os_compat.posix.errno(bind_rc) == .SUCCESS);
    const listen_rc = os_compat.posix.system.listen(listen_fd, 5);
    try std.testing.expect(os_compat.posix.errno(listen_rc) == .SUCCESS);

    var bound_sa: os_compat.posix.sockaddr.in = undefined;
    var bound_len: os_compat.posix.socklen_t = @sizeOf(os_compat.posix.sockaddr.in);
    _ = os_compat.posix.system.getsockname(listen_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&bound_sa)), &bound_len);
    const port = std.mem.bigToNative(u16, bound_sa.port);

    const ServerThread = struct {
        fn run(lfd: os_compat.posix.system.fd_t) void {
            const client_rc = os_compat.posix.system.accept(lfd, null, null);
            if (os_compat.posix.errno(client_rc) != .SUCCESS) return;
            const cfd: os_compat.posix.system.fd_t = @intCast(client_rc);
            defer _ = os_compat.posix.system.close(cfd);

            var req_buf: [1024]u8 = undefined;
            const n_read = os_compat.posix.system.read(cfd, &req_buf, req_buf.len);
            if (n_read <= 0) return;

            const req = req_buf[0..@intCast(n_read)];
            if (std.mem.indexOf(u8, req, "POST") == null) return;
            if (std.mem.indexOf(u8, req, "application/dns-message") == null) return;

            // RFC 8484 200 OK reply with 12 bytes DNS response
            const http_resp = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 12\r\nConnection: close\r\n\r\n\xab\xcd\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00";
            _ = os_compat.posix.system.write(cfd, http_resp, http_resp.len);
        }
    };

    const thread = try std.Thread.spawn(.{}, ServerThread.run, .{listen_fd});
    defer thread.join();

    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/dns-query", .{port});

    const dummy_query = [_]u8{ 0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
    const opts = UpstreamOptions{};

    const res = try resolveViaDoh(&dummy_query, url, opts, 1000, allocator);
    try std.testing.expect(res != null);
    defer allocator.free(res.?);

    try std.testing.expectEqual(@as(usize, 12), res.?.len);
    try std.testing.expectEqual(@as(u8, 0xab), res.?[0]);
    try std.testing.expectEqual(@as(u8, 0xcd), res.?[1]);
    try std.testing.expect(UpstreamProtocol.isGoodResponse(res.?));
}

test "transport: DohClientPool init, resolve, and clean deinit" {
    const allocator = std.testing.allocator;

    var pool = DohClientPool.init(allocator);
    defer pool.deinit();

    // Rejection on unreachable port
    const dummy_query = [_]u8{ 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
    const res = try pool.resolve(allocator, "http://127.0.0.1:1/dns-query", &dummy_query, .{}, 50);
    try std.testing.expect(res == null);
}

test "transport: DohClientPool successful resolution with mock server" {
    const allocator = std.testing.allocator;

    const sock_rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.STREAM, 0);
    try std.testing.expect(os_compat.posix.errno(sock_rc) == .SUCCESS);
    const listen_fd: os_compat.posix.system.fd_t = @intCast(sock_rc);
    defer _ = os_compat.posix.system.close(listen_fd);

    var sa = os_compat.posix.sockaddr.in{
        .family = os_compat.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    try os_compat.posix.setsockopt(listen_fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.REUSEADDR, std.mem.asBytes(&@as(c_int, 1)));
    const bind_rc = os_compat.posix.system.bind(listen_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&sa)), @sizeOf(os_compat.posix.sockaddr.in));
    try std.testing.expect(os_compat.posix.errno(bind_rc) == .SUCCESS);
    const listen_rc = os_compat.posix.system.listen(listen_fd, 5);
    try std.testing.expect(os_compat.posix.errno(listen_rc) == .SUCCESS);

    var bound_sa: os_compat.posix.sockaddr.in = undefined;
    var bound_len: os_compat.posix.socklen_t = @sizeOf(os_compat.posix.sockaddr.in);
    _ = os_compat.posix.system.getsockname(listen_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&bound_sa)), &bound_len);
    const port = std.mem.bigToNative(u16, bound_sa.port);

    const MockServer = struct {
        fn run(lfd: os_compat.posix.system.fd_t) void {
            const client_rc = os_compat.posix.system.accept(lfd, null, null);
            if (os_compat.posix.errno(client_rc) != .SUCCESS) return;
            const cfd: os_compat.posix.system.fd_t = @intCast(client_rc);
            defer _ = os_compat.posix.system.close(cfd);

            var req_buf: [1024]u8 = undefined;
            const n_read = os_compat.posix.system.read(cfd, &req_buf, req_buf.len);
            if (n_read <= 0) return;

            const req = req_buf[0..@intCast(n_read)];
            if (std.mem.indexOf(u8, req, "POST") == null) return;
            if (std.mem.indexOf(u8, req, "application/dns-message") == null) return;

            const http_resp = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 12\r\nConnection: close\r\n\r\n\xef\xbe\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00";
            _ = os_compat.posix.system.write(cfd, http_resp, http_resp.len);
        }
    };

    const thread = try std.Thread.spawn(.{}, MockServer.run, .{listen_fd});
    defer thread.join();

    var pool = DohClientPool.init(allocator);
    defer pool.deinit();

    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/dns-query", .{port});

    const dummy_query = [_]u8{ 0xef, 0xbe, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
    const res = try pool.resolve(allocator, url, &dummy_query, .{}, 1000);
    try std.testing.expect(res != null);
    defer allocator.free(res.?);

    try std.testing.expectEqual(@as(usize, 12), res.?.len);
    try std.testing.expectEqual(@as(u8, 0xef), res.?[0]);
    try std.testing.expectEqual(@as(u8, 0xbe), res.?[1]);
    try std.testing.expect(UpstreamProtocol.isGoodResponse(res.?));
}

test "transport: DohClientPool rejects invalid content-type and retries stale keepalive" {
    const allocator = std.testing.allocator;

    const sock_rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.STREAM, 0);
    try std.testing.expect(os_compat.posix.errno(sock_rc) == .SUCCESS);
    const listen_fd: os_compat.posix.system.fd_t = @intCast(sock_rc);
    defer _ = os_compat.posix.system.close(listen_fd);

    var sa = os_compat.posix.sockaddr.in{
        .family = os_compat.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    try os_compat.posix.setsockopt(listen_fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.REUSEADDR, std.mem.asBytes(&@as(c_int, 1)));
    const bind_rc = os_compat.posix.system.bind(listen_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&sa)), @sizeOf(os_compat.posix.sockaddr.in));
    try std.testing.expect(os_compat.posix.errno(bind_rc) == .SUCCESS);
    const listen_rc = os_compat.posix.system.listen(listen_fd, 5);
    try std.testing.expect(os_compat.posix.errno(listen_rc) == .SUCCESS);

    var bound_sa: os_compat.posix.sockaddr.in = undefined;
    var bound_len: os_compat.posix.socklen_t = @sizeOf(os_compat.posix.sockaddr.in);
    _ = os_compat.posix.system.getsockname(listen_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&bound_sa)), &bound_len);
    const port = std.mem.bigToNative(u16, bound_sa.port);

    const BadCtServer = struct {
        fn run(lfd: os_compat.posix.system.fd_t) void {
            const client_rc = os_compat.posix.system.accept(lfd, null, null);
            if (os_compat.posix.errno(client_rc) != .SUCCESS) return;
            const cfd: os_compat.posix.system.fd_t = @intCast(client_rc);
            defer _ = os_compat.posix.system.close(cfd);

            var req_buf: [1024]u8 = undefined;
            _ = os_compat.posix.system.read(cfd, &req_buf, req_buf.len);
            const http_resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 12\r\nConnection: close\r\n\r\n\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00";
            _ = os_compat.posix.system.write(cfd, http_resp, http_resp.len);
        }
    };

    const thread = try std.Thread.spawn(.{}, BadCtServer.run, .{listen_fd});
    defer thread.join();

    var pool = DohClientPool.init(allocator);
    defer pool.deinit();

    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/dns-query", .{port});
    const dummy_query = [_]u8{ 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
    const res = try pool.resolve(allocator, url, &dummy_query, .{}, 1000);
    try std.testing.expect(res == null);
}

test "transport: resolveViaTcp retries once on stale pooled connection" {
    const allocator = std.testing.allocator;

    const sock_rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.STREAM, 0);
    try std.testing.expect(os_compat.posix.errno(sock_rc) == .SUCCESS);
    const listen_fd: os_compat.posix.system.fd_t = @intCast(sock_rc);
    defer _ = os_compat.posix.system.close(listen_fd);

    var sa = os_compat.posix.sockaddr.in{
        .family = os_compat.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    try os_compat.posix.setsockopt(listen_fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.REUSEADDR, std.mem.asBytes(&@as(c_int, 1)));
    const bind_rc = os_compat.posix.system.bind(listen_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&sa)), @sizeOf(os_compat.posix.sockaddr.in));
    try std.testing.expect(os_compat.posix.errno(bind_rc) == .SUCCESS);
    const listen_rc = os_compat.posix.system.listen(listen_fd, 5);
    try std.testing.expect(os_compat.posix.errno(listen_rc) == .SUCCESS);

    var bound_sa: os_compat.posix.sockaddr.in = undefined;
    var bound_len: os_compat.posix.socklen_t = @sizeOf(os_compat.posix.sockaddr.in);
    _ = os_compat.posix.system.getsockname(listen_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&bound_sa)), &bound_len);
    const port = std.mem.bigToNative(u16, bound_sa.port);
    const target = net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };

    const TcpMock = struct {
        fn run(lfd: os_compat.posix.system.fd_t) void {
            // 1st conn: reply once, then immediately close
            const c1_rc = os_compat.posix.system.accept(lfd, null, null);
            if (os_compat.posix.errno(c1_rc) == .SUCCESS) {
                const c1: os_compat.posix.system.fd_t = @intCast(c1_rc);
                var buf: [64]u8 = undefined;
                _ = os_compat.posix.system.read(c1, &buf, buf.len);
                const reply1 = [_]u8{ 0, 12, 0xaa, 0xbb, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0 };
                _ = os_compat.posix.system.write(c1, &reply1, reply1.len);
                // Wait for second query on c1 then close without answering -> forces stale retry!
                _ = os_compat.posix.system.read(c1, &buf, buf.len);
                _ = os_compat.posix.system.close(c1);
            }
            // 2nd conn: answer properly
            const c2_rc = os_compat.posix.system.accept(lfd, null, null);
            if (os_compat.posix.errno(c2_rc) == .SUCCESS) {
                const c2: os_compat.posix.system.fd_t = @intCast(c2_rc);
                var buf: [64]u8 = undefined;
                _ = os_compat.posix.system.read(c2, &buf, buf.len);
                const reply2 = [_]u8{ 0, 12, 0xcc, 0xdd, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0 };
                _ = os_compat.posix.system.write(c2, &reply2, reply2.len);
                _ = os_compat.posix.system.close(c2);
            }
        }
    };

    const thread = try std.Thread.spawn(.{}, TcpMock.run, .{listen_fd});
    defer thread.join();

    var tcp_pool = connection_pool.ConnectionPool.init(allocator, 4, 5000);
    defer tcp_pool.deinit();

    const q1 = [_]u8{ 0xaa, 0xbb, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    const r1 = (try resolveViaTcp(&q1, target, &tcp_pool, null, 1000, allocator)).?;
    allocator.free(r1);

    const q2 = [_]u8{ 0xcc, 0xdd, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    const r2 = (try resolveViaTcp(&q2, target, &tcp_pool, null, 1000, allocator)).?;
    defer allocator.free(r2);
    try std.testing.expectEqual(@as(u8, 0xcc), r2[0]);
}

test "transport: UpstreamProtocol.format preserves default and distinguishes mark/bootstrap" {
    var b1: [256]u8 = undefined;
    var b2: [256]u8 = undefined;
    var b3: [256]u8 = undefined;
    var b4: [256]u8 = undefined;

    const up_plain = parseUpstream("8.8.8.8:53").?;
    try std.testing.expectEqualStrings("udp+tcp://8.8.8.8:53", try up_plain.format(&b1));

    const up_mark = parseUpstream("8.8.8.8:53#mark=42").?;
    try std.testing.expectEqualStrings("udp+tcp://8.8.8.8:53#mark=42", try up_mark.format(&b2));

    const up_boot = parseUpstream("tls://dns.google:853#bootstrap=1.1.1.1").?;
    try std.testing.expectEqualStrings("tls://dns.google:853#bootstrap=1.1.1.1", try up_boot.format(&b3));

    const up_both = parseUpstream("tls://dns.google:853#mark=7,bootstrap=9.9.9.9,insecure").?;
    try std.testing.expectEqualStrings("tls://dns.google:853#mark=7#bootstrap=9.9.9.9", try up_both.format(&b4));
    try std.testing.expect(up_both.dot.opts.cert_verify_set);
    try std.testing.expect(!up_both.dot.opts.cert_verify);
}

test "transport: validateUpstreamResponse rejects QDCOUNT==0 when query has question" {
    var qbuf: [128]u8 = undefined;
    const query = dns.builder.buildQuery("example.com", 1, 0x1234, &qbuf).?;
    const resp_no_qd = [_]u8{ 0x12, 0x34, 0x81, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    try std.testing.expect(!validateUpstreamResponse(query, &resp_no_qd));
}

test "transport: isHttpStatus200 strict status line and scope_id keys" {
    try std.testing.expect(isHttpStatus200("HTTP/1.1 200 OK"));
    try std.testing.expect(isHttpStatus200("HTTP/1.0 200"));
    try std.testing.expect(!isHttpStatus200("HTTP/1.1 404 Not Found 200"));
    try std.testing.expect(!isHttpStatus200("HTTP/1.1 2000 OK"));
    try std.testing.expect(!isHttpStatus200("NOTHTTP 200 OK"));

    const a1 = net.IpAddress{ .ip6 = .{
        .bytes = .{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        .port = 53,
        .flow = 0,
        .interface = .{ .index = 2 },
    } };
    const a2 = net.IpAddress{ .ip6 = .{
        .bytes = .{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        .port = 53,
        .flow = 0,
        .interface = .{ .index = 3 },
    } };
    var eb1: [128]u8 = undefined;
    var eb2: [128]u8 = undefined;
    const e1 = try UpstreamProtocol.formatIpEndpoint(&eb1, "udp://", a1);
    const e2 = try UpstreamProtocol.formatIpEndpoint(&eb2, "udp://", a2);
    try std.testing.expect(!std.mem.eql(u8, e1, e2));

    const parsed = try parseDohUrl("https://dns.example/dns-query");
    var kb1: [256]u8 = undefined;
    var kb2: [256]u8 = undefined;
    const k1 = try DohClientPool.formatPoolKey(&kb1, &parsed, a1, .{}, null);
    const k2 = try DohClientPool.formatPoolKey(&kb2, &parsed, a2, .{}, null);
    try std.testing.expect(!std.mem.eql(u8, k1, k2));
}
