//! Transport layer and protocol definitions for PolarDNS upstreams.

const std = @import("std");
pub const DNS_MIN_QUERY_LEN: usize = 2;
pub const DNS_MIN_RESP_LEN: usize = 12;
pub const DNS_MAX_MSG_LEN: usize = 65535;
pub const H2_MAX_FRAME_PAYLOAD_LEN: usize = 16384;
pub const H2_MAX_HEADER_BLOCK_LEN: usize = 16384;
pub const H2_MAX_FRAMES_PER_EXCHANGE: usize = 64;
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

pub const CancelSignal = udp_mux.CancelSignal;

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
        if (r_info.qclass != q_info.qclass) return false;
        if (!std.ascii.eqlIgnoreCase(r_info.qname, q_info.qname)) return false;
    }
    return true;
}

/// Strictly parse options appended after '#' or '|'. Returns null on unknown keys or invalid values.
fn hasControlChars(s: []const u8) bool {
    for (s) |ch| {
        if (ch < 0x20 or ch == 0x7F) return true;
    }
    return false;
}

fn hasWhitespaceOrControl(s: []const u8) bool {
    for (s) |ch| {
        if (ch <= 0x20 or ch == 0x7F) return true;
    }
    return false;
}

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
                if (val.len == 0 or hasControlChars(val)) return null;
                opts.ca_certs = val;
                if (!opts.cert_verify_set) {
                    opts.cert_verify = true;
                    opts.cert_verify_set = true;
                }
            } else if (std.mem.eql(u8, key, "bootstrap")) {
                if (val.len == 0 or hasControlChars(val)) return null;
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
                if (val.len == 0 or hasControlChars(val)) return null;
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
    return resolveViaUdpCancel(query, addr, mux, mark, timeout_ms, allocator, null);
}

pub fn resolveViaUdpCancel(
    query: []const u8,
    addr: net.IpAddress,
    mux: ?*udp_mux.UdpMultiplexer,
    mark: ?u32,
    timeout_ms: u64,
    allocator: std.mem.Allocator,
    cancel: ?CancelSignal,
) !?[]u8 {
    if (cancel) |cs| {
        if (cs.isCancelled()) return error.Cancelled;
    }
    if (query.len < 2) return null;

    if (mux) |m| {
        const res = try m.sendQueryCancel(addr, query, timeout_ms, allocator, cancel);
        if (res) |r| return r;
        if (cancel) |cs| {
            if (cs.isCancelled()) return error.Cancelled;
        }
        return null;
    }

    const is_ipv6 = (addr == .ip6);
    const family: u32 = if (is_ipv6) os_compat.posix.AF.INET6 else os_compat.posix.AF.INET;

    const sock_rc = os_compat.posix.system.socket(family, os_compat.posix.SOCK.DGRAM | os_compat.posix.SOCK.CLOEXEC, 0);
    if (os_compat.posix.errno(sock_rc) != .SUCCESS) return null;
    const fd: os_compat.posix.system.fd_t = @intCast(sock_rc);
    defer _ = os_compat.posix.system.close(fd);

    try utils.configureOutboundSocket(fd, is_ipv6, mark, null);

    const sa_res = utils.toSockaddr(addr);
    const conn_rc = os_compat.posix.system.connect(fd, &sa_res.sa.any, sa_res.len);
    if (os_compat.posix.errno(conn_rc) != .SUCCESS) return null;

    var send_stack: [4096]u8 = undefined;
    var send_heap: ?[]u8 = null;
    defer if (send_heap) |sh| allocator.free(sh);
    const wire_txid = udp_mux.nextRandomTxid();
    const orig_id0 = query[0];
    const orig_id1 = query[1];
    const send_buf: []const u8 = if (query.len >= 2) blk: {
        const dst = if (query.len <= send_stack.len)
            send_stack[0..query.len]
        else blk2: {
            const h = try allocator.alloc(u8, query.len);
            send_heap = h;
            break :blk2 h;
        };
        @memcpy(dst, query);
        dst[0] = @intCast((wire_txid >> 8) & 0xFF);
        dst[1] = @intCast(wire_txid & 0xFF);
        break :blk dst;
    } else query;

    const deadline_ms = timer.nowMs() + @as(i64, @intCast(@min(timeout_ms, std.math.maxInt(i32))));
    while (true) {
        if (cancel) |cs| {
            if (cs.isCancelled()) return error.Cancelled;
        }
        const send_rc = os_compat.posix.system.sendto(fd, send_buf.ptr, send_buf.len, 0, null, 0);
        const s_err = os_compat.posix.errno(send_rc);
        if (s_err == .SUCCESS) break;
        if (s_err == .INTR) continue;
        if (s_err == .AGAIN) {
            switch (pollFdDeadlineCancel(fd, os_compat.posix.POLL.OUT, deadline_ms, cancel)) {
                .ready => continue,
                .cancelled => return error.Cancelled,
                .timed_out_or_failed => return null,
            }
        }
        return null;
    }
    var buf: [udp_mux.MAX_UDP_PAYLOAD_SIZE]u8 = undefined;
    const recv_flags: u32 = if (comptime os_compat.is_linux) linux.MSG.TRUNC else 0;

    while (true) {
        switch (pollFdDeadlineCancel(fd, os_compat.posix.POLL.IN, deadline_ms, cancel)) {
            .ready => {},
            .cancelled => return error.Cancelled,
            .timed_out_or_failed => return null,
        }

        const recv_rc = os_compat.posix.system.recvfrom(fd, &buf, buf.len, recv_flags, null, null);
        const r_err = os_compat.posix.errno(recv_rc);
        if (r_err == .AGAIN or r_err == .INTR) continue;
        if (r_err != .SUCCESS or recv_rc <= 0) return null;

        const len: usize = @intCast(recv_rc);
        if (len > buf.len) continue;
        if (!validateUpstreamResponse(send_buf, buf[0..len])) continue;
        if (len >= 2) {
            buf[0] = orig_id0;
            buf[1] = orig_id1;
        }
        return try allocator.dupe(u8, buf[0..len]);
    }
}

const PollOutcome = enum {
    ready,
    timed_out_or_failed,
    cancelled,
};

fn pollFdDeadlineCancel(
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
        const wait_ms: i32 = if (cancel != null)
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
                const p_res = os_compat.posix.poll(&pfds, wait_ms) catch |err| {
                    if (err == error.Interrupted) continue;
                    return .timed_out_or_failed;
                };
                if (cs.isCancelled()) return .cancelled;
                if (pfds[1].revents & (os_compat.posix.POLL.IN | os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP | os_compat.posix.POLL.NVAL) != 0) {
                    return .cancelled;
                }
                if (p_res == 0) {
                    if (timer.nowMs() >= eff_dl) return .timed_out_or_failed;
                    continue;
                }
                pfd0 = pfds[0];
            } else {
                var pfd = [_]os_compat.posix.pollfd{
                    .{ .fd = fd, .events = events, .revents = 0 },
                };
                const p_res = os_compat.posix.poll(&pfd, wait_ms) catch |err| {
                    if (err == error.Interrupted) continue;
                    return .timed_out_or_failed;
                };
                if (p_res == 0) {
                    if (timer.nowMs() >= eff_dl) return .timed_out_or_failed;
                    continue;
                }
                pfd0 = pfd[0];
            }
        } else {
            var pfd = [_]os_compat.posix.pollfd{
                .{ .fd = fd, .events = events, .revents = 0 },
            };
            const p_res = os_compat.posix.poll(&pfd, wait_ms) catch |err| {
                if (err == error.Interrupted) continue;
                return .timed_out_or_failed;
            };
            if (p_res == 0) return .timed_out_or_failed;
            pfd0 = pfd[0];
        }

        if (pfd0.revents & (os_compat.posix.POLL.ERR | os_compat.posix.POLL.NVAL) != 0) return .timed_out_or_failed;
        if ((pfd0.revents & os_compat.posix.POLL.HUP != 0) and
            ((events & os_compat.posix.POLL.OUT != 0) or (pfd0.revents & os_compat.posix.POLL.IN == 0)))
        {
            return .timed_out_or_failed;
        }
        return .ready;
    }
}

fn exchangeTcpOnConn(
    fd: os_compat.posix.system.fd_t,
    write_buf: []const u8,
    deadline_ms: i64,
    query: []const u8,
    allocator: std.mem.Allocator,
    cancel: ?CancelSignal,
) !?[]u8 {
    var total_written: usize = 0;
    while (total_written < write_buf.len) {
        if (cancel) |cs| {
            if (cs.isCancelled()) return error.Cancelled;
        }
        const rc = os_compat.posix.system.sendto(
            fd,
            write_buf[total_written..].ptr,
            write_buf.len - total_written,
            linux.MSG.NOSIGNAL,
            null,
            0,
        );
        const err = os_compat.posix.errno(rc);
        if (err == .INTR) continue;
        if (err == .AGAIN) {
            switch (pollFdDeadlineCancel(fd, os_compat.posix.POLL.OUT, deadline_ms, cancel)) {
                .ready => continue,
                .cancelled => return error.Cancelled,
                .timed_out_or_failed => return null,
            }
        }
        if (err != .SUCCESS or rc <= 0) return null;
        total_written += @intCast(rc);
    }

    var len_buf: [2]u8 = undefined;
    var len_read: usize = 0;
    while (len_read < 2) {
        if (cancel) |cs| {
            if (cs.isCancelled()) return error.Cancelled;
        }
        const rc = os_compat.posix.system.recvfrom(fd, len_buf[len_read..].ptr, 2 - len_read, 0, null, null);
        const err = os_compat.posix.errno(rc);
        if (err == .INTR) continue;
        if (err == .AGAIN) {
            switch (pollFdDeadlineCancel(fd, os_compat.posix.POLL.IN, deadline_ms, cancel)) {
                .ready => continue,
                .cancelled => return error.Cancelled,
                .timed_out_or_failed => return null,
            }
        }
        if (err != .SUCCESS or rc <= 0) return null;
        len_read += @intCast(rc);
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
        const rc = os_compat.posix.system.recvfrom(fd, resp_buf[resp_read..].ptr, resp_len - resp_read, 0, null, null);
        const err = os_compat.posix.errno(rc);
        if (err == .INTR) continue;
        if (err == .AGAIN) {
            switch (pollFdDeadlineCancel(fd, os_compat.posix.POLL.IN, deadline_ms, cancel)) {
                .ready => continue,
                .cancelled => return error.Cancelled,
                .timed_out_or_failed => return null,
            }
        }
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
    return resolveViaTcpMeasuredCancel(query, addr, pool, mark, timeout_ms, allocator, null, null);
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
    return resolveViaTcpMeasuredCancel(query, addr, pool, mark, timeout_ms, allocator, out_exchange_rtt_ms, null);
}

pub fn resolveViaTcpMeasuredCancel(
    query: []const u8,
    addr: net.IpAddress,
    pool: ?*connection_pool.ConnectionPool,
    mark: ?u32,
    timeout_ms: u64,
    allocator: std.mem.Allocator,
    out_exchange_rtt_ms: ?*u32,
    cancel: ?CancelSignal,
) !?[]u8 {
    if (cancel) |cs| {
        if (cs.isCancelled()) return error.Cancelled;
    }
    if (query.len < DNS_MIN_QUERY_LEN or query.len > DNS_MAX_MSG_LEN) return null;

    var stack_buf: [1280]u8 = undefined;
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
    const keepalive = if (pool) |p| p.enable_keepalive else false;

    if (pool) |p| {
        const rem0 = (if (cancel) |cs| cs.effectiveDeadline(deadline_ms) else deadline_ms) - timer.nowMs();
        if (rem0 <= 0) return null;

        switch (p.acquireOrReserve(addr, mark) catch return null) {
            .reused => |conn| {
                const ex0 = timer.nowMs();
                const resp = exchangeTcpOnConn(conn.fd, write_buf, deadline_ms, query, allocator, cancel) catch |err| {
                    conn.close();
                    p.releaseSlot(addr, mark);
                    if (err == error.Cancelled) return error.Cancelled;
                    return null;
                };
                if (resp) |r| {
                    if (out_exchange_rtt_ms) |rtt_ptr| {
                        rtt_ptr.* = @intCast(@max(1, timer.nowMs() - ex0));
                    }
                    p.release(addr, mark, conn);
                    return r;
                }
                // Stale pooled connection failed; close and retry once on a fresh connection using our reserved slot
                conn.close();
                if (cancel) |cs| {
                    if (cs.isCancelled()) {
                        p.releaseSlot(addr, mark);
                        return error.Cancelled;
                    }
                }
                const rem1 = (if (cancel) |cs| cs.effectiveDeadline(deadline_ms) else deadline_ms) - timer.nowMs();
                if (rem1 <= 0) {
                    p.releaseSlot(addr, mark);
                    return null;
                }
                const fresh = connection_pool.connectNonBlockingCancel(addr, mark, @intCast(rem1), keepalive, cancel) catch |err| {
                    p.releaseSlot(addr, mark);
                    if (err == error.Cancelled) return error.Cancelled;
                    return null;
                };
                const ex1 = timer.nowMs();
                const retry_resp = exchangeTcpOnConn(fresh.fd, write_buf, deadline_ms, query, allocator, cancel) catch |err| {
                    p.discard(addr, mark, fresh);
                    if (err == error.Cancelled) return error.Cancelled;
                    return null;
                };
                if (retry_resp) |r| {
                    if (out_exchange_rtt_ms) |rtt_ptr| {
                        rtt_ptr.* = @intCast(@max(1, timer.nowMs() - ex1));
                    }
                    p.release(addr, mark, fresh);
                    return r;
                }
                p.discard(addr, mark, fresh);
                return null;
            },
            .limit_reached => return null,
            .create_slot => {
                const fresh = connection_pool.connectNonBlockingCancel(addr, mark, @intCast(rem0), keepalive, cancel) catch |err| {
                    p.releaseSlot(addr, mark);
                    if (err == error.Cancelled) return error.Cancelled;
                    return null;
                };
                const ex1 = timer.nowMs();
                const resp = exchangeTcpOnConn(fresh.fd, write_buf, deadline_ms, query, allocator, cancel) catch |err| {
                    p.discard(addr, mark, fresh);
                    if (err == error.Cancelled) return error.Cancelled;
                    return null;
                };
                if (resp) |r| {
                    if (out_exchange_rtt_ms) |rtt_ptr| {
                        rtt_ptr.* = @intCast(@max(1, timer.nowMs() - ex1));
                    }
                    p.release(addr, mark, fresh);
                    return r;
                }
                p.discard(addr, mark, fresh);
                return null;
            },
        }
    }

    const conn = connection_pool.connectNonBlockingCancel(addr, mark, timeout_ms, false, cancel) catch |err| {
        if (err == error.Cancelled) return error.Cancelled;
        return null;
    };
    defer conn.close();
    const ex_start = timer.nowMs();
    const resp = try exchangeTcpOnConn(conn.fd, write_buf, deadline_ms, query, allocator, cancel);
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
    if (hasWhitespaceOrControl(raw_url)) return error.InvalidUrl;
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

fn parseProxySpec(raw: []const u8) ?ProxySpec {
    if (hasWhitespaceOrControl(raw)) return null;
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
    dead_fatal: bool = false,

    fn writeAll(self: *IoStream, data: []const u8, deadline_ms: i64) bool {
        return self.writeAllCancel(data, deadline_ms, null) catch false;
    }

    fn writeAllCancel(self: *IoStream, data: []const u8, deadline_ms: i64, cancel: ?CancelSignal) !bool {
        var off: usize = 0;
        while (off < data.len) {
            if (cancel) |cs| {
                if (cs.isCancelled()) return error.Cancelled;
            }
            if (timer.nowMs() >= deadline_ms) return false;
            if (build_options.enable_tls and self.ssl != null) {
                const ssl = self.ssl.?;
                const chunk: c_int = @intCast(@min(data.len - off, 16384));
                tls.c.ERR_clear_error();
                const ret = tls.c.SSL_write(ssl, data[off..].ptr, chunk);
                if (ret > 0) {
                    off += @intCast(ret);
                } else {
                    const err = tls.c.SSL_get_error(ssl, ret);
                    if (err == tls.c.SSL_ERROR_WANT_WRITE or err == tls.c.SSL_ERROR_WANT_READ) {
                        const ev: i16 = if (err == tls.c.SSL_ERROR_WANT_READ) os_compat.posix.POLL.IN else os_compat.posix.POLL.OUT;
                        switch (pollFdDeadlineCancel(self.fd, ev, deadline_ms, cancel)) {
                            .ready => {},
                            .cancelled => return error.Cancelled,
                            .timed_out_or_failed => return false,
                        }
                    } else {
                        if (err == tls.c.SSL_ERROR_SSL or err == tls.c.SSL_ERROR_SYSCALL or err == tls.c.SSL_ERROR_ZERO_RETURN) {
                            self.dead_fatal = true;
                        }
                        tls.c.ERR_clear_error();
                        return false;
                    }
                }
            } else {
                const rc = os_compat.posix.system.sendto(self.fd, data[off..].ptr, data.len - off, linux.MSG.NOSIGNAL, null, 0);
                const err = os_compat.posix.errno(rc);
                if (err == .INTR) continue;
                if (err == .AGAIN) {
                    switch (pollFdDeadlineCancel(self.fd, os_compat.posix.POLL.OUT, deadline_ms, cancel)) {
                        .ready => continue,
                        .cancelled => return error.Cancelled,
                        .timed_out_or_failed => return false,
                    }
                }
                if (err != .SUCCESS or rc <= 0) return false;
                off += @intCast(rc);
            }
        }
        return true;
    }

    fn readSome(self: *IoStream, buf: []u8, deadline_ms: i64) ?usize {
        return self.readSomeCancel(buf, deadline_ms, null) catch null;
    }

    fn readSomeCancel(self: *IoStream, buf: []u8, deadline_ms: i64, cancel: ?CancelSignal) !?usize {
        while (true) {
            if (cancel) |cs| {
                if (cs.isCancelled()) return error.Cancelled;
            }
            if (timer.nowMs() >= deadline_ms) return null;
            if (build_options.enable_tls and self.ssl != null) {
                const ssl = self.ssl.?;
                tls.c.ERR_clear_error();
                const r = tls.c.SSL_read(ssl, buf.ptr, @intCast(buf.len));
                if (r > 0) return @intCast(r);
                const err = tls.c.SSL_get_error(ssl, r);
                if (err == tls.c.SSL_ERROR_ZERO_RETURN) {
                    self.dead_fatal = true;
                    return 0;
                }
                if (err == tls.c.SSL_ERROR_WANT_READ or err == tls.c.SSL_ERROR_WANT_WRITE) {
                    const ev: i16 = if (err == tls.c.SSL_ERROR_WANT_READ) os_compat.posix.POLL.IN else os_compat.posix.POLL.OUT;
                    switch (pollFdDeadlineCancel(self.fd, ev, deadline_ms, cancel)) {
                        .ready => continue,
                        .cancelled => return error.Cancelled,
                        .timed_out_or_failed => return null,
                    }
                }
                if (err == tls.c.SSL_ERROR_SSL or err == tls.c.SSL_ERROR_SYSCALL) {
                    self.dead_fatal = true;
                }
                tls.c.ERR_clear_error();
                return null;
            } else {
                const rc = os_compat.posix.system.recvfrom(self.fd, buf.ptr, buf.len, 0, null, null);
                const err = os_compat.posix.errno(rc);
                if (err == .INTR) continue;
                if (err == .AGAIN) {
                    switch (pollFdDeadlineCancel(self.fd, os_compat.posix.POLL.IN, deadline_ms, cancel)) {
                        .ready => continue,
                        .cancelled => return error.Cancelled,
                        .timed_out_or_failed => return null,
                    }
                }
                if (err != .SUCCESS) return null;
                return @intCast(rc);
            }
        }
    }

    fn readExact(self: *IoStream, buf: []u8, deadline_ms: i64) bool {
        return self.readExactCancel(buf, deadline_ms, null) catch false;
    }

    fn readExactCancel(self: *IoStream, buf: []u8, deadline_ms: i64, cancel: ?CancelSignal) !bool {
        var off: usize = 0;
        while (off < buf.len) {
            const n = (try self.readSomeCancel(buf[off..], deadline_ms, cancel)) orelse return false;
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
            if (pfd[0].revents & (os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP | os_compat.posix.POLL.NVAL) != 0) return true;
            if (pfd[0].revents & os_compat.posix.POLL.IN != 0) {
                var peek_b: [1]u8 = undefined;
                const rc = os_compat.posix.system.recv(self.fd, &peek_b, 1, os_compat.posix.MSG.PEEK | os_compat.posix.MSG.DONTWAIT);
                const err = os_compat.posix.errno(rc);
                if (err == .AGAIN or err == .INTR) return false;
                if (err != .SUCCESS or rc == 0) return true;
                // On plaintext HTTP/1.1, stray unread bytes on an idle connection indicate desync/pipelined junk.
                // Over TLS, rc > 0 may be TLS 1.3 NewSessionTicket or post-handshake control records.
                if (!is_h2 and self.ssl == null and rc > 0) return true;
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

fn tunnelHttpConnect(io: *IoStream, spec: ProxySpec, target_host: []const u8, target_port: u16, deadline_ms: i64, cancel: ?CancelSignal) !bool {
    var target_buf: [320]u8 = undefined;
    const target_authority = if (std.mem.indexOfScalar(u8, target_host, ':') != null and !std.mem.startsWith(u8, target_host, "["))
        std.fmt.bufPrint(&target_buf, "[{s}]:{d}", .{ target_host, target_port }) catch return false
    else
        std.fmt.bufPrint(&target_buf, "{s}:{d}", .{ target_host, target_port }) catch return false;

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

    if (!(try io.writeAllCancel(req_buf[0..len], deadline_ms, cancel))) return false;

    var resp_buf: [2048]u8 = undefined;
    var rlen: usize = 0;
    while (rlen < resp_buf.len) {
        const n = (try io.readSomeCancel(resp_buf[rlen..], deadline_ms, cancel)) orelse return false;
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
    io: *IoStream,
    spec: ProxySpec,
    target_host: []const u8,
    target_port: u16,
    resolved_ip: ?net.IpAddress,
    deadline_ms: i64,
    cancel: ?CancelSignal,
) !bool {
    const has_auth = (spec.user != null);
    var greet: [4]u8 = .{ 0x05, if (has_auth) 2 else 1, 0x00, 0x02 };
    const greet_len: usize = if (has_auth) 4 else 3;
    if (!(try io.writeAllCancel(greet[0..greet_len], deadline_ms, cancel))) return false;

    var g_resp: [2]u8 = undefined;
    if (!(try io.readExactCancel(&g_resp, deadline_ms, cancel))) return false;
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
        if (!(try io.writeAllCancel(auth_buf[0 .. 3 + u.len + p.len], deadline_ms, cancel))) return false;
        var auth_resp: [2]u8 = undefined;
        if (!(try io.readExactCancel(&auth_resp, deadline_ms, cancel))) return false;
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
    if (!(try io.writeAllCancel(req_buf[0..idx], deadline_ms, cancel))) return false;

    var rep_head: [4]u8 = undefined;
    if (!(try io.readExactCancel(&rep_head, deadline_ms, cancel))) return false;
    if (rep_head[0] != 0x05 or rep_head[1] != 0x00) return false;

    var discard: [258]u8 = undefined;
    switch (rep_head[3]) {
        0x01 => if (!(try io.readExactCancel(discard[0..6], deadline_ms, cancel))) return false,
        0x04 => if (!(try io.readExactCancel(discard[0..18], deadline_ms, cancel))) return false,
        0x03 => {
            var dlen: [1]u8 = undefined;
            if (!(try io.readExactCancel(&dlen, deadline_ms, cancel))) return false;
            const rem_len = @as(usize, dlen[0]) + 2;
            if (!(try io.readExactCancel(discard[0..rem_len], deadline_ms, cancel))) return false;
        },
        else => return false,
    }
    return true;
}

fn sendH2Frame(io: *IoStream, frame_type: u8, flags: u8, stream_id: u31, payload: []const u8, deadline_ms: i64, cancel: ?CancelSignal) !bool {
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
    if (!(try io.writeAllCancel(&hdr, deadline_ms, cancel))) return false;
    if (payload.len > 0) {
        if (!(try io.writeAllCancel(payload, deadline_ms, cancel))) return false;
    }
    return true;
}

fn readH2FrameSlice(
    io: *IoStream,
    allocator: std.mem.Allocator,
    deadline_ms: i64,
    cancel: ?CancelSignal,
    stack_buf: *[4096]u8,
    heap_buf: *std.ArrayList(u8),
) !?struct { frame_type: u8, flags: u8, stream_id: u31, payload: []const u8 } {
    var hdr: [9]u8 = undefined;
    if (!(try io.readExactCancel(&hdr, deadline_ms, cancel))) return null;
    const plen: usize = (@as(usize, hdr[0]) << 16) | (@as(usize, hdr[1]) << 8) | hdr[2];
    if (plen > H2_MAX_FRAME_PAYLOAD_LEN) return error.FrameTooLarge;

    const payload: []const u8 = if (plen == 0)
        &.{}
    else if (plen <= stack_buf.len) blk: {
        if (!(try io.readExactCancel(stack_buf[0..plen], deadline_ms, cancel))) return null;
        break :blk stack_buf[0..plen];
    } else blk: {
        heap_buf.clearRetainingCapacity();
        try heap_buf.resize(allocator, plen);
        if (!(try io.readExactCancel(heap_buf.items[0..plen], deadline_ms, cancel))) return null;
        break :blk heap_buf.items[0..plen];
    };

    const sid: u31 = @intCast(((@as(u32, hdr[5] & 0x7F) << 24) | (@as(u32, hdr[6]) << 16) | (@as(u32, hdr[7]) << 8) | hdr[8]));
    return .{
        .frame_type = hdr[3],
        .flags = hdr[4],
        .stream_id = sid,
        .payload = payload,
    };
}

fn hpackSkipString(data: []const u8) !usize {
    if (data.len == 0) return error.UnexpectedEof;
    const len_res = try quic_client.decodePrefixInt(data, 7);
    if (len_res.val > data.len - len_res.len) return error.UnexpectedEof;
    return len_res.len + len_res.val;
}

const tls_server_huff = @import("../listener/tls_server.zig");

fn hpackStringMeasure(data: []const u8) !struct { dec_len: usize, wire_len: usize } {
    if (data.len == 0) return error.UnexpectedEof;
    const is_huff = (data[0] & 0x80) != 0;
    const len_res = try quic_client.decodePrefixInt(data, 7);
    if (len_res.val > data.len - len_res.len) return error.UnexpectedEof;
    const raw = data[len_res.len .. len_res.len + len_res.val];
    if (!is_huff) {
        return .{ .dec_len = raw.len, .wire_len = len_res.len + len_res.val };
    }
    var pos: usize = 0;
    var curr: usize = 0;
    var bits_in_partial: usize = 0;
    var partial_all_ones = true;
    const tree = &tls_server_huff.HUFFMAN_TREE;
    for (raw) |b| {
        var bit_idx: u5 = 8;
        while (bit_idx > 0) {
            bit_idx -= 1;
            const bit = (b >> @as(u3, @intCast(bit_idx))) & 1;
            curr = if (bit == 0) tree[curr].left else tree[curr].right;
            if (curr == 0) return error.InvalidHuffman;
            bits_in_partial += 1;
            if (bit == 0) partial_all_ones = false;
            if (tree[curr].sym != null) {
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
    return .{ .dec_len = pos, .wire_len = len_res.len + len_res.val };
}

fn hpackDecodeString(data: []const u8, out: []u8) !struct { str: []const u8, len: usize } {
    if (data.len == 0) return error.UnexpectedEof;
    const is_huff = (data[0] & 0x80) != 0;
    const len_res = try quic_client.decodePrefixInt(data, 7);
    if (len_res.val > data.len - len_res.len) return error.UnexpectedEof;
    const raw = data[len_res.len .. len_res.len + len_res.val];
    if (is_huff) {
        const dec = try quic_client.decodeHuffmanBuf(raw, out);
        return .{ .str = dec, .len = len_res.len + len_res.val };
    }
    if (raw.len > out.len) return error.BufferTooSmall;
    @memcpy(out[0..raw.len], raw);
    return .{ .str = out[0..raw.len], .len = len_res.len + len_res.val };
}

const HpackNameKind = enum(u8) {
    other,
    status,
    content_type,
};

const HpackValKind = enum(u8) {
    other,
    status_200,
    status_other,
    ct_valid,
    ct_invalid,
};

const HpackDynTable = struct {
    const MAX_SLOTS: usize = 128;
    const Entry = struct {
        name_kind: HpackNameKind = .other,
        val_kind: HpackValKind = .other,
        name_len: u16 = 0,
        entry_size: u16 = 32,
    };

    entries: [MAX_SLOTS]Entry = undefined,
    len: usize = 0,
    cur_bytes: usize = 0,
    max_bytes: usize = 4096,

    fn setMaxSize(self: *HpackDynTable, new_max: usize) void {
        self.max_bytes = new_max;
        self.evictOverflow();
    }

    fn evictOverflow(self: *HpackDynTable) void {
        while (self.len > 0 and self.cur_bytes > self.max_bytes) {
            self.len -= 1;
            self.cur_bytes -= self.entries[self.len].entry_size;
        }
    }

    fn insert(self: *HpackDynTable, name_kind: HpackNameKind, name_len: usize, val_kind: HpackValKind, val_len: usize) void {
        const entry_size = name_len +| val_len +| 32;
        if (entry_size > self.max_bytes) {
            self.len = 0;
            self.cur_bytes = 0;
            return;
        }
        while (self.len > 0 and self.cur_bytes + entry_size > self.max_bytes) {
            self.len -= 1;
            self.cur_bytes -= self.entries[self.len].entry_size;
        }
        if (self.len == MAX_SLOTS) {
            self.len -= 1;
            self.cur_bytes -= self.entries[self.len].entry_size;
        }
        var i = self.len;
        while (i > 0) : (i -= 1) {
            self.entries[i] = self.entries[i - 1];
        }
        self.entries[0] = .{
            .name_kind = name_kind,
            .val_kind = val_kind,
            .name_len = @intCast(@min(name_len, std.math.maxInt(u16))),
            .entry_size = @intCast(entry_size),
        };
        self.len += 1;
        self.cur_bytes += entry_size;
    }

    fn get(self: *const HpackDynTable, dyn_idx: usize) ?Entry {
        if (dyn_idx >= self.len) return null;
        return self.entries[dyn_idx];
    }
};

const STATIC_HPACK_NAME_LENS: [62]u8 = .{
    0, 10, 7, 7, 5, 5, 7, 7, 7, 7, // 0..9
    7, 7, 7, 7, 7, 14, 15, 15, 13, 6, // 10..19
    27, 3, 5, 13, 13, 19, 16, 16, 14, 16, // 20..29
    13, 12, 6, 4, 4, 6, 7, 4, 4, 8, // 30..39
    17, 13, 8, 19, 13, 4, 8, 12, 18, 19, // 40..49
    5, 7, 7, 11, 6, 10, 25, 17, 10, 4, // 50..59
    3, 16, // 60..61
};

fn staticHpackNameLen(idx: usize) usize {
    if (idx < STATIC_HPACK_NAME_LENS.len) return STATIC_HPACK_NAME_LENS[idx];
    return 0;
}

fn verifyH2HeadersBlockWithDyn(block: []const u8, dyn: *HpackDynTable) bool {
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
            if (res.val == 0) return false;
            if (res.val == 8) {
                saw_status = true;
                status_200 = true;
            } else if (res.val >= 9 and res.val <= 14) {
                saw_status = true;
                status_200 = false;
            } else if (res.val == 31) {
                ct_valid = quic_client.isValidDnsContentType("");
            } else if (res.val >= 62) {
                const dyn_entry = dyn.get(@intCast(res.val - 62)) orelse return false;
                switch (dyn_entry.val_kind) {
                    .status_200 => {
                        saw_status = true;
                        status_200 = true;
                    },
                    .status_other => {
                        saw_status = true;
                        status_200 = false;
                    },
                    .ct_valid => ct_valid = true,
                    .ct_invalid => ct_valid = false,
                    .other => {},
                }
            }
        } else if ((b & 0xC0) == 0x40 or (b & 0xF0) == 0x00 or (b & 0xF0) == 0x10) {
            const is_inc = (b & 0xC0) == 0x40;
            const pbits: u4 = if (is_inc) 6 else 4;
            const nres = quic_client.decodePrefixInt(block[idx..], pbits) catch return false;
            idx += nres.len;

            var name_kind: HpackNameKind = .other;
            var name_dec_len: usize = 0;

            if (nres.val == 0) {
                if (hpackDecodeString(block[idx..], &name_buf)) |ns| {
                    idx += ns.len;
                    name_dec_len = ns.str.len;
                    if (std.ascii.eqlIgnoreCase(ns.str, ":status")) {
                        name_kind = .status;
                    } else if (std.ascii.eqlIgnoreCase(ns.str, "content-type")) {
                        name_kind = .content_type;
                    }
                } else |err| {
                    if (err == error.BufferTooSmall) {
                        const m = hpackStringMeasure(block[idx..]) catch return false;
                        idx += m.wire_len;
                        name_dec_len = m.dec_len;
                    } else {
                        return false;
                    }
                }
            } else if (nres.val >= 8 and nres.val <= 14) {
                name_kind = .status;
                name_dec_len = 7;
            } else if (nres.val == 31) {
                name_kind = .content_type;
                name_dec_len = 12;
            } else if (nres.val < 62) {
                name_dec_len = staticHpackNameLen(@intCast(nres.val));
            } else {
                const dyn_entry = dyn.get(@intCast(nres.val - 62)) orelse return false;
                name_kind = dyn_entry.name_kind;
                name_dec_len = dyn_entry.name_len;
            }

            if (name_kind != .other) {
                const vs = hpackDecodeString(block[idx..], &val_buf) catch return false;
                idx += vs.len;

                var val_kind: HpackValKind = .other;
                if (name_kind == .status) {
                    saw_status = true;
                    status_200 = std.mem.eql(u8, vs.str, "200");
                    val_kind = if (status_200) .status_200 else .status_other;
                } else {
                    ct_valid = quic_client.isValidDnsContentType(vs.str);
                    val_kind = if (ct_valid) .ct_valid else .ct_invalid;
                }
                if (is_inc) {
                    dyn.insert(name_kind, name_dec_len, val_kind, vs.str.len);
                }
            } else if (is_inc) {
                const m = hpackStringMeasure(block[idx..]) catch return false;
                idx += m.wire_len;
                dyn.insert(.other, name_dec_len, .other, m.dec_len);
            } else {
                const skipped = hpackSkipString(block[idx..]) catch return false;
                idx += skipped;
            }
        } else if ((b & 0xE0) == 0x20) {
            // Dynamic Table Size Update
            const sres = quic_client.decodePrefixInt(block[idx..], 5) catch return false;
            idx += sres.len;
            if (sres.val > 4096) return false;
            dyn.setMaxSize(@intCast(sres.val));
        } else {
            return false;
        }
    }

    return saw_status and status_200 and ct_valid;
}

fn verifyH2HeadersBlock(block: []const u8) bool {
    var dyn: HpackDynTable = .{};
    return verifyH2HeadersBlockWithDyn(block, &dyn);
}

fn encodeH2RequestHeaders(
    buf: []u8,
    is_https: bool,
    authority: []const u8,
    path: []const u8,
    body_len: usize,
    user_agent: ?[]const u8,
) ![]const u8 {
    if (buf.len < 3) return error.BufferTooSmall;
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
    if (pos >= buf.len) return error.BufferTooSmall;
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
    hpack_dyn: HpackDynTable = .{},
    last_cached_ticket_gen: usize = 0,
    cached_initial_session: bool = false,

    fn close(self: *DohConn) void {
        if (build_options.enable_tls) {
            if (self.io.ssl) |ssl| {
                if (!self.io.dead_fatal) {
                    _ = tls.c.SSL_shutdown(ssl);
                }
                tls.c.SSL_free(ssl);
                tls.c.ERR_clear_error();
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
        cancel: ?CancelSignal,
    ) !?[]u8 {
        if (!self.h2_initialized) {
            const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
            if (!(try self.io.writeAllCancel(preface, deadline_ms, cancel))) {
                self.dead = true;
                return null;
            }
            // SETTINGS: HEADER_TABLE_SIZE=0, ENABLE_PUSH=0, INITIAL_WINDOW_SIZE=65535
            const settings = [_]u8{
                0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x04, 0x00, 0x00, 0xFF, 0xFF,
            };
            if (!(try sendH2Frame(&self.io, 0x04, 0x00, 0, &settings, deadline_ms, cancel))) {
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
        if (!(try sendH2Frame(&self.io, 0x01, 0x04, stream_id, hpack_headers, deadline_ms, cancel))) {
            self.dead = true;
            return null;
        }
        var data_off: usize = 0;
        while (true) {
            const chunk_len = @min(query.len - data_off, 16384);
            const is_last = (data_off + chunk_len >= query.len);
            const data_flags: u8 = if (is_last) 0x01 else 0x00;
            if (!(try sendH2Frame(&self.io, 0x00, data_flags, stream_id, query[data_off .. data_off + chunk_len], deadline_ms, cancel))) {
                self.dead = true;
                return null;
            }
            data_off += chunk_len;
            if (is_last) break;
        }

        var frame_stack: [4096]u8 = undefined;
        var frame_heap: std.ArrayList(u8) = .empty;
        defer frame_heap.deinit(allocator);

        var hdr_stack: [1024]u8 = undefined;
        var hdr_stack_len: usize = 0;
        var hdr_heap: std.ArrayList(u8) = .empty;
        defer hdr_heap.deinit(allocator);
        var hdr_using_heap = false;

        var body_stack: [4096]u8 = undefined;
        var body_stack_len: usize = 0;
        var body_heap: std.ArrayList(u8) = .empty;
        defer body_heap.deinit(allocator);
        var body_using_heap = false;

        var waiting_continuation = false;
        var ignore_continuation = false;
        var end_stream_received = false;
        var headers_ok = false;
        var headers_checked = false;
        var stream_consumed: u32 = 0;

        var frame_count: usize = 0;

        while (true) {
            if (cancel) |cs| {
                if (cs.isCancelled()) return error.Cancelled;
            }
            if (timer.nowMs() >= deadline_ms) {
                self.dead = true;
                return null;
            }
            frame_count += 1;
            if (frame_count > H2_MAX_FRAMES_PER_EXCHANGE) {
                self.dead = true;
                return null;
            }
            const frame = (readH2FrameSlice(&self.io, allocator, deadline_ms, cancel, &frame_stack, &frame_heap) catch |err| {
                self.dead = true;
                if (err == error.Cancelled) return error.Cancelled;
                return null;
            }) orelse {
                self.dead = true;
                return null;
            };
            const payload = frame.payload;

            if (waiting_continuation and (frame.frame_type != 0x09 or frame.stream_id != stream_id)) {
                self.dead = true;
                return null;
            }

            switch (frame.frame_type) {
                0x04 => { // SETTINGS
                    if ((frame.flags & 0x01) == 0) {
                        if (!(try sendH2Frame(&self.io, 0x04, 0x01, 0, &.{}, deadline_ms, cancel))) {
                            self.dead = true;
                            return null;
                        }
                    }
                },
                0x06 => { // PING
                    if ((frame.flags & 0x01) == 0 and payload.len == 8) {
                        if (!(try sendH2Frame(&self.io, 0x06, 0x01, 0, payload, deadline_ms, cancel))) {
                            self.dead = true;
                            return null;
                        }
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
                    if (frame.stream_id != stream_id) {
                        self.keep_alive_ok = false;
                        continue;
                    }
                    const end_headers = (frame.flags & 0x04) != 0;
                    const end_stream = (frame.flags & 0x01) != 0;
                    if (end_stream) end_stream_received = true;

                    if (headers_checked) {
                        self.keep_alive_ok = false;
                        if (!end_headers) {
                            waiting_continuation = true;
                            ignore_continuation = true;
                        } else if (end_stream_received) {
                            break;
                        }
                        continue;
                    }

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

                    const cur_hdr_len = if (hdr_using_heap) hdr_heap.items.len else hdr_stack_len;
                    if (cur_hdr_len + slice.len > H2_MAX_HEADER_BLOCK_LEN) return null;
                    if (!hdr_using_heap and hdr_stack_len + slice.len <= hdr_stack.len) {
                        @memcpy(hdr_stack[hdr_stack_len .. hdr_stack_len + slice.len], slice);
                        hdr_stack_len += slice.len;
                    } else {
                        if (!hdr_using_heap) {
                            try hdr_heap.appendSlice(allocator, hdr_stack[0..hdr_stack_len]);
                            hdr_using_heap = true;
                        }
                        try hdr_heap.appendSlice(allocator, slice);
                    }

                    if (end_headers) {
                        const hdr_block = if (hdr_using_heap) hdr_heap.items else hdr_stack[0..hdr_stack_len];
                        headers_ok = verifyH2HeadersBlockWithDyn(hdr_block, &self.hpack_dyn);
                        headers_checked = true;
                        hdr_stack_len = 0;
                        hdr_heap.clearRetainingCapacity();
                        hdr_using_heap = false;
                        if (!headers_ok) return null;
                        if (end_stream_received) break;
                    } else {
                        waiting_continuation = true;
                    }
                },
                0x09 => { // CONTINUATION
                    if (frame.stream_id != stream_id or !waiting_continuation) continue;
                    const end_headers = (frame.flags & 0x04) != 0;
                    if (ignore_continuation) {
                        if (end_headers) {
                            waiting_continuation = false;
                            ignore_continuation = false;
                            if (end_stream_received) break;
                        }
                        continue;
                    }
                    const cur_hdr_len = if (hdr_using_heap) hdr_heap.items.len else hdr_stack_len;
                    if (cur_hdr_len + payload.len > H2_MAX_HEADER_BLOCK_LEN) return null;
                    if (!hdr_using_heap and hdr_stack_len + payload.len <= hdr_stack.len) {
                        @memcpy(hdr_stack[hdr_stack_len .. hdr_stack_len + payload.len], payload);
                        hdr_stack_len += payload.len;
                    } else {
                        if (!hdr_using_heap) {
                            try hdr_heap.appendSlice(allocator, hdr_stack[0..hdr_stack_len]);
                            hdr_using_heap = true;
                        }
                        try hdr_heap.appendSlice(allocator, payload);
                    }
                    if (end_headers) {
                        waiting_continuation = false;
                        const hdr_block = if (hdr_using_heap) hdr_heap.items else hdr_stack[0..hdr_stack_len];
                        headers_ok = verifyH2HeadersBlockWithDyn(hdr_block, &self.hpack_dyn);
                        headers_checked = true;
                        hdr_stack_len = 0;
                        hdr_heap.clearRetainingCapacity();
                        hdr_using_heap = false;
                        if (!headers_ok) return null;
                        if (end_stream_received) break;
                    }
                },
                0x00 => { // DATA
                    if (payload.len > 0) {
                        const inc: u32 = @intCast(@min(payload.len, std.math.maxInt(u31)));
                        self.h2_conn_consumed +|= inc;
                        if (self.h2_conn_consumed >= 32768) {
                            var wu: [4]u8 = undefined;
                            std.mem.writeInt(u32, &wu, self.h2_conn_consumed & 0x7FFF_FFFF, .big);
                            if (!(try sendH2Frame(&self.io, 0x08, 0x00, 0, &wu, deadline_ms, cancel))) {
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
                    const cur_body_len = if (body_using_heap) body_heap.items.len else body_stack_len;
                    if (cur_body_len + slice.len > MAX_DOH_RESPONSE_SIZE) {
                        self.dead = true;
                        return null;
                    }
                    if (!body_using_heap and body_stack_len + slice.len <= body_stack.len) {
                        @memcpy(body_stack[body_stack_len .. body_stack_len + slice.len], slice);
                        body_stack_len += slice.len;
                    } else {
                        if (!body_using_heap) {
                            try body_heap.appendSlice(allocator, body_stack[0..body_stack_len]);
                            body_using_heap = true;
                        }
                        try body_heap.appendSlice(allocator, slice);
                    }

                    if ((frame.flags & 0x01) == 0 and payload.len > 0) {
                        const s_inc: u32 = @intCast(@min(payload.len, std.math.maxInt(u31)));
                        stream_consumed +|= s_inc;
                        if (stream_consumed >= 32768) {
                            var swu: [4]u8 = undefined;
                            std.mem.writeInt(u32, &swu, stream_consumed & 0x7FFF_FFFF, .big);
                            if (!(try sendH2Frame(&self.io, 0x08, 0x00, stream_id, &swu, deadline_ms, cancel))) {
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
        if (body_using_heap) {
            if (!validateUpstreamResponse(query, body_heap.items)) return null;
            return try body_heap.toOwnedSlice(allocator);
        }
        const body_slice = body_stack[0..body_stack_len];
        if (!validateUpstreamResponse(query, body_slice)) return null;
        return try allocator.dupe(u8, body_slice);
    }

    fn parseAsciiDecimal(s: []const u8) ?usize {
        if (s.len == 0) return null;
        var val: usize = 0;
        for (s) |ch| {
            if (ch < '0' or ch > '9') return null;
            val = std.math.mul(usize, val, 10) catch return null;
            val = std.math.add(usize, val, ch - '0') catch return null;
        }
        return val;
    }

    fn parseAsciiHex(s: []const u8) ?usize {
        if (s.len == 0) return null;
        var val: usize = 0;
        for (s) |ch| {
            const digit: usize = switch (ch) {
                '0'...'9' => ch - '0',
                'a'...'f' => ch - 'a' + 10,
                'A'...'F' => ch - 'A' + 10,
                else => return null,
            };
            val = std.math.mul(usize, val, 16) catch return null;
            val = std.math.add(usize, val, digit) catch return null;
        }
        return val;
    }

    fn exchangeH1(
        self: *DohConn,
        allocator: std.mem.Allocator,
        url: *const ParsedDohUrl,
        query: []const u8,
        opts: UpstreamOptions,
        deadline_ms: i64,
        cancel: ?CancelSignal,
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

        if (!(try self.io.writeAllCancel(full_req, deadline_ms, cancel))) {
            self.dead = true;
            return null;
        }

        var hdr_stack: [8192]u8 = undefined;
        var hdr_stack_len: usize = 0;
        var raw_heap: std.ArrayList(u8) = .empty;
        defer raw_heap.deinit(allocator);
        var using_heap = false;
        var chunk: [4096]u8 = undefined;

        var hdr_end_pos: ?usize = null;
        while (hdr_end_pos == null) {
            const prev_len = if (using_heap) raw_heap.items.len else hdr_stack_len;
            const n = (try self.io.readSomeCancel(&chunk, deadline_ms, cancel)) orelse {
                self.dead = true;
                return null;
            };
            if (n == 0) {
                self.dead = true;
                return null;
            }
            if (prev_len + n > 16384 + MAX_DOH_RESPONSE_SIZE) {
                self.dead = true;
                return null;
            }
            if (!using_heap and hdr_stack_len + n <= hdr_stack.len) {
                @memcpy(hdr_stack[hdr_stack_len .. hdr_stack_len + n], chunk[0..n]);
                hdr_stack_len += n;
            } else {
                if (!using_heap) {
                    try raw_heap.appendSlice(allocator, hdr_stack[0..hdr_stack_len]);
                    using_heap = true;
                }
                try raw_heap.appendSlice(allocator, chunk[0..n]);
            }
            const cur_slice = if (using_heap) raw_heap.items else hdr_stack[0..hdr_stack_len];
            const scan_off = if (prev_len >= 3) prev_len - 3 else 0;
            if (std.mem.indexOf(u8, cur_slice[scan_off..], "\r\n\r\n")) |rel_p| {
                hdr_end_pos = scan_off + rel_p;
                break;
            }
        }

        const cur_all = if (using_heap) raw_heap.items else hdr_stack[0..hdr_stack_len];
        const hend = hdr_end_pos.?;
        const hdr_bytes = cur_all[0..hend];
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
        var connection_keep_alive = false;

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
                const parsed_clen = parseAsciiDecimal(hval) orelse {
                    self.dead = true;
                    return null;
                };
                if (content_length) |prev| {
                    if (prev != parsed_clen) {
                        self.dead = true;
                        return null;
                    }
                }
                content_length = parsed_clen;
            } else if (std.ascii.eqlIgnoreCase(hname, "transfer-encoding")) {
                var te_it = std.mem.splitScalar(u8, hval, ',');
                while (te_it.next()) |tok_raw| {
                    const tok = std.mem.trim(u8, tok_raw, " \t");
                    if (tok.len == 0) continue;
                    if (std.ascii.eqlIgnoreCase(tok, "chunked")) {
                        is_chunked = true;
                    } else {
                        self.dead = true;
                        return null;
                    }
                }
            } else if (std.ascii.eqlIgnoreCase(hname, "connection")) {
                var c_it = std.mem.splitScalar(u8, hval, ',');
                while (c_it.next()) |tok_raw| {
                    const tok = std.mem.trim(u8, tok_raw, " \t");
                    if (std.ascii.eqlIgnoreCase(tok, "close")) {
                        connection_close = true;
                    } else if (std.ascii.eqlIgnoreCase(tok, "keep-alive")) {
                        connection_keep_alive = true;
                    }
                }
            }
        }
        if (connection_close or (std.mem.startsWith(u8, status_line, "HTTP/1.0") and !connection_keep_alive)) {
            self.keep_alive_ok = false;
        }
        if (!ct_valid) return null;

        if (is_chunked and content_length != null) {
            self.dead = true;
            return null;
        }

        if (is_chunked) {
            var pos: usize = 0;
            if (!using_heap) {
                try raw_heap.appendSlice(allocator, cur_all[body_start..]);
            } else {
                pos = body_start;
            }
            const chunk_base = if (using_heap) body_start else 0;
            var decoded: std.ArrayList(u8) = .empty;
            defer decoded.deinit(allocator);
            while (true) {
                var line_crlf_rel: ?usize = std.mem.indexOf(u8, raw_heap.items[pos..], "\r\n");
                while (line_crlf_rel == null) {
                    const prev_items_len = raw_heap.items.len;
                    const n = (try self.io.readSomeCancel(&chunk, deadline_ms, cancel)) orelse {
                        self.dead = true;
                        return null;
                    };
                    if (n == 0) {
                        self.dead = true;
                        return null;
                    }
                    if ((prev_items_len - chunk_base) + n > MAX_DOH_RESPONSE_SIZE + 8192) {
                        self.dead = true;
                        return null;
                    }
                    try raw_heap.appendSlice(allocator, chunk[0..n]);
                    const search_from = if (prev_items_len > pos) prev_items_len - 1 else pos;
                    if (std.mem.indexOf(u8, raw_heap.items[search_from..], "\r\n")) |rel| {
                        line_crlf_rel = (search_from - pos) + rel;
                    }
                }
                const crlf_rel = line_crlf_rel.?;
                var size_slice = raw_heap.items[pos .. pos + crlf_rel];
                if (std.mem.indexOfScalar(u8, size_slice, ';')) |semi| {
                    size_slice = size_slice[0..semi];
                }
                const chunk_len = parseAsciiHex(std.mem.trim(u8, size_slice, " \t")) orelse {
                    self.dead = true;
                    return null;
                };
                pos += crlf_rel + 2;
                if (chunk_len == 0) {
                    // Drain optional trailers and final terminating \r\n to keep HTTP/1.1 keep-alive framing clean.
                    var end_found = false;
                    while (true) {
                        const tail = raw_heap.items[pos..];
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
                        const n = (self.io.readSomeCancel(&chunk, deadline_ms, cancel) catch |err| {
                            if (err == error.Cancelled) return error.Cancelled;
                            break;
                        }) orelse break;
                        if (n == 0) break;
                        if ((raw_heap.items.len - chunk_base) + n > MAX_DOH_RESPONSE_SIZE + 8192) break;
                        try raw_heap.appendSlice(allocator, chunk[0..n]);
                    }
                    if (!end_found or pos < raw_heap.items.len) {
                        self.keep_alive_ok = false;
                    }
                    break;
                }
                if (chunk_len > MAX_DOH_RESPONSE_SIZE or chunk_len > MAX_DOH_RESPONSE_SIZE - decoded.items.len) {
                    self.dead = true;
                    return null;
                }
                while (raw_heap.items.len - pos < chunk_len + 2) {
                    const n = (try self.io.readSomeCancel(&chunk, deadline_ms, cancel)) orelse {
                        self.dead = true;
                        return null;
                    };
                    if (n == 0) {
                        self.dead = true;
                        return null;
                    }
                    if ((raw_heap.items.len - chunk_base) + n > MAX_DOH_RESPONSE_SIZE + 8192) {
                        self.dead = true;
                        return null;
                    }
                    try raw_heap.appendSlice(allocator, chunk[0..n]);
                }
                if (raw_heap.items[pos + chunk_len] != '\r' or raw_heap.items[pos + chunk_len + 1] != '\n') {
                    self.dead = true;
                    return null;
                }
                try decoded.appendSlice(allocator, raw_heap.items[pos .. pos + chunk_len]);
                pos += chunk_len + 2;
            }
            if (!validateUpstreamResponse(query, decoded.items)) return null;
            return try decoded.toOwnedSlice(allocator);
        }

        if (content_length) |cl| {
            if (cl < 12 or cl > MAX_DOH_RESPONSE_SIZE) return null;
            const available = cur_all[body_start..];
            if (available.len > cl) {
                self.keep_alive_ok = false;
            }
            const resp_buf = try allocator.alloc(u8, cl);
            var resp_ok = false;
            defer if (!resp_ok) allocator.free(resp_buf);

            const take = @min(cl, available.len);
            if (take > 0) {
                @memcpy(resp_buf[0..take], available[0..take]);
            }
            if (take < cl) {
                if (!(try self.io.readExactCancel(resp_buf[take..cl], deadline_ms, cancel))) {
                    self.dead = true;
                    return null;
                }
            }
            if (!validateUpstreamResponse(query, resp_buf)) return null;
            resp_ok = true;
            return resp_buf;
        }

        // Read until EOF (non-keepalive HTTP/1.1 or HTTP/1.0 response without Content-Length)
        self.keep_alive_ok = false;
        const eof_base = if (using_heap) body_start else 0;
        if (!using_heap) {
            try raw_heap.appendSlice(allocator, cur_all[body_start..]);
        }
        while (true) {
            const n = (try self.io.readSomeCancel(&chunk, deadline_ms, cancel)) orelse {
                self.dead = true;
                return null;
            };
            if (n == 0) break;
            if ((raw_heap.items.len - eof_base) + n > MAX_DOH_RESPONSE_SIZE) {
                self.dead = true;
                return null;
            }
            try raw_heap.appendSlice(allocator, chunk[0..n]);
        }
        const body = raw_heap.items[eof_base..];
        if (!validateUpstreamResponse(query, body)) return null;
        return try allocator.dupe(u8, body);
    }
};

const SingleDohPool = struct {
    lock: timer.SpinLock = .{},
    conns: std.ArrayList(DohConn) = .empty,
    active_leases: usize = 0,
    in_use_refs: usize = 0,
    cached_session: ?*tls.c.SSL_SESSION = null,
    cached_session_expires_ms: i64 = 0,
    last_used_ms: i64 = 0,

    fn deinit(self: *SingleDohPool, allocator: std.mem.Allocator) void {
        self.lock.lock();
        var conns = self.conns;
        self.conns = .empty;
        const sess = self.cached_session;
        self.cached_session = null;
        self.cached_session_expires_ms = 0;
        self.lock.unlock();

        for (conns.items) |*conn| {
            conn.close();
        }
        conns.deinit(allocator);

        if (build_options.enable_tls) {
            if (sess) |s| {
                tls.c.SSL_SESSION_free(s);
            }
        }
    }
};

/// Thread-safe client pool for DNS-over-HTTPS (DoH, RFC 8484) supporting HTTP/1.1, HTTP/2,
/// isolated TLS verification, SO_MARK, bootstrap IPs, and HTTP CONNECT / SOCKS5 proxies.
pub const DohClientPool = struct {
    pub const HostResolverFn = *const fn (ctx: ?*anyopaque, host: []const u8, port: u16, bootstrap: ?[]const u8, timeout_ms: u64) ?net.IpAddress;

    lock: timer.SpinLock = .{},
    allocator: std.mem.Allocator,
    max_conns_per_upstream: usize = DEFAULT_MAX_DOH_CONNS_PER_HOST,
    idle_timeout_ms: u64 = DEFAULT_DOH_IDLE_TIMEOUT_MS,
    pools: std.StringHashMapUnmanaged(*SingleDohPool) = .empty,
    ssl_ctxs: std.StringHashMapUnmanaged(*tls.c.SSL_CTX) = .empty,
    host_resolver_ctx: ?*anyopaque = null,
    host_resolver_fn: ?HostResolverFn = null,
    no_proxy_buf: ?[]u8 = null,
    http_proxy_buf: ?[]u8 = null,
    https_proxy_buf: ?[]u8 = null,
    http_proxy_spec: ?ProxySpec = null,
    https_proxy_spec: ?ProxySpec = null,
    closing: bool = false,
    active_pruners: usize = 0,
    active_ops: usize = 0,

    fn loadProxyConfig(self: *DohClientPool) void {
        if (getEnvNonEmpty("NO_PROXY") orelse getEnvNonEmpty("no_proxy")) |np| {
            self.no_proxy_buf = self.allocator.dupe(u8, np) catch null;
        }
        const all_raw = getEnvNonEmpty("ALL_PROXY") orelse getEnvNonEmpty("all_proxy");
        if (getEnvNonEmpty("HTTPS_PROXY") orelse getEnvNonEmpty("https_proxy") orelse all_raw) |raw| {
            if (self.allocator.dupe(u8, raw)) |buf| {
                if (parseProxySpec(buf)) |spec| {
                    self.https_proxy_buf = buf;
                    self.https_proxy_spec = spec;
                } else {
                    self.allocator.free(buf);
                }
            } else |_| {}
        }
        if (getEnvNonEmpty("HTTP_PROXY") orelse getEnvNonEmpty("http_proxy") orelse all_raw) |raw| {
            if (self.allocator.dupe(u8, raw)) |buf| {
                if (parseProxySpec(buf)) |spec| {
                    self.http_proxy_buf = buf;
                    self.http_proxy_spec = spec;
                } else {
                    self.allocator.free(buf);
                }
            } else |_| {}
        }
    }

    fn selectCachedProxy(self: *const DohClientPool, is_https: bool, host: []const u8) ?ProxySpec {
        if (self.no_proxy_buf) |np| {
            if (hostMatchesNoProxy(host, np)) return null;
        }
        return if (is_https) self.https_proxy_spec else self.http_proxy_spec;
    }

    pub fn init(allocator: std.mem.Allocator) DohClientPool {
        return initWithOptions(allocator, DEFAULT_MAX_DOH_CONNS_PER_HOST, DEFAULT_DOH_IDLE_TIMEOUT_MS);
    }

    pub fn initWithOptions(allocator: std.mem.Allocator, max_conns: usize, idle_timeout_ms: u64) DohClientPool {
        var pool = DohClientPool{
            .allocator = allocator,
            .max_conns_per_upstream = if (max_conns > 0) max_conns else DEFAULT_MAX_DOH_CONNS_PER_HOST,
            .idle_timeout_ms = if (idle_timeout_ms > 0) idle_timeout_ms else DEFAULT_DOH_IDLE_TIMEOUT_MS,
        };
        pool.loadProxyConfig();
        return pool;
    }

    pub fn setHostResolver(self: *DohClientPool, ctx: ?*anyopaque, resolver_fn: ?HostResolverFn) void {
        self.lock.lock();
        defer self.lock.unlock();
        self.host_resolver_ctx = ctx;
        self.host_resolver_fn = resolver_fn;
    }

    pub fn deinit(self: *DohClientPool) void {
        self.lock.lock();
        self.closing = true;
        while (self.active_pruners > 0 or self.active_ops > 0) {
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

        if (build_options.enable_tls) {
            var ctx_it = ssl_ctxs.iterator();
            while (ctx_it.next()) |entry| {
                self.allocator.free(entry.key_ptr.*);
                tls.c.SSL_CTX_free(entry.value_ptr.*);
            }
        }
        ssl_ctxs.deinit(self.allocator);

        if (self.no_proxy_buf) |b| self.allocator.free(b);
        if (self.http_proxy_buf) |b| self.allocator.free(b);
        if (self.https_proxy_buf) |b| self.allocator.free(b);
        self.no_proxy_buf = null;
        self.http_proxy_buf = null;
        self.https_proxy_buf = null;
        self.http_proxy_spec = null;
        self.https_proxy_spec = null;
    }

    pub fn pruneIdle(self: *DohClientPool) usize {
        const Candidate = struct {
            pool: *SingleDohPool,
            conn: DohConn,
        };
        const EvictedPool = struct {
            key: []const u8,
            pool: *SingleDohPool,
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
                const p = entry.value_ptr.*;
                p.lock.lock();
                var idx: usize = 0;
                var removed_any = false;
                while (idx < p.conns.items.len) {
                    const age = scan_now - p.conns.items[idx].last_used_ms;
                    if (age > idle_limit_ms or age >= liveness_check_ms) {
                        const conn = p.conns.swapRemove(idx);
                        removed_any = true;
                        candidates.append(self.allocator, .{ .pool = p, .conn = conn }) catch {
                            p.conns.append(self.allocator, conn) catch {};
                            break;
                        };
                    } else {
                        idx += 1;
                    }
                }
                if (removed_any) {
                    p.conns.shrinkAndFree(self.allocator, p.conns.items.len);
                }
                p.lock.unlock();
            }

            if (candidates.items.len == 0) {
                if (self.active_pruners == 1) {
                    var pit = self.pools.iterator();
                    while (pit.next()) |entry| {
                        const p = entry.value_ptr.*;
                        if (p.in_use_refs > 0) continue;
                        p.lock.lock();
                        const is_empty = (p.conns.items.len == 0 and p.active_leases == 0 and
                            (scan_now - p.last_used_ms >= empty_pool_ttl_ms));
                        p.lock.unlock();
                        if (is_empty) {
                            evicted_pools.append(self.allocator, .{
                                .key = entry.key_ptr.*,
                                .pool = p,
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

        for (candidates.items) |*item| {
            const expired = (now - item.conn.last_used_ms > idle_limit_ms);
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

        for (survivors.items) |*item| {
            var keep = false;
            item.pool.lock.lock();
            if (item.pool.active_leases + item.pool.conns.items.len < self.max_conns_per_upstream) {
                if (item.pool.conns.append(self.allocator, item.conn)) |_| {
                    keep = true;
                } else |_| {
                    keep = false;
                }
            }
            item.pool.lock.unlock();

            if (!keep) {
                item.conn.close();
                pruned += 1;
            }
        }

        {
            self.lock.lock();
            defer self.lock.unlock();
            if (pruner_active) {
                if (self.active_pruners > 0) self.active_pruners -= 1;
                pruner_active = false;
            }
            if (!self.closing and self.active_pruners == 0) {
                var pit = self.pools.iterator();
                while (pit.next()) |entry| {
                    const p = entry.value_ptr.*;
                    if (p.in_use_refs > 0) continue;
                    p.lock.lock();
                    const is_empty = (p.conns.items.len == 0 and p.active_leases == 0 and
                        (now - p.last_used_ms >= empty_pool_ttl_ms));
                    p.lock.unlock();
                    if (is_empty) {
                        evicted_pools.append(self.allocator, .{
                            .key = entry.key_ptr.*,
                            .pool = p,
                        }) catch break;
                    }
                }
                for (evicted_pools.items) |ep| {
                    _ = self.pools.remove(ep.key);
                }
            }
        }

        return pruned;
    }

    fn getOrCreateSslCtx(self: *DohClientPool, cert_verify: bool, ca_certs: ?[]const u8) !*tls.c.SSL_CTX {
        if (!build_options.enable_tls) return error.TlsDisabled;

        var key_buf: [2200]u8 = undefined;
        const ctx_key = if (!cert_verify)
            "noverify"
        else if (ca_certs) |ca|
            try std.fmt.bufPrint(&key_buf, "ca:{s}", .{ca})
        else
            "sys";

        self.lock.lock();
        if (self.closing) {
            self.lock.unlock();
            return error.PoolClosing;
        }
        if (self.ssl_ctxs.get(ctx_key)) |existing| {
            const up_rc = tls.c.SSL_CTX_up_ref(existing);
            self.lock.unlock();
            if (up_rc <= 0) {
                tls.c.ERR_clear_error();
                return error.SslInitFailed;
            }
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
        if (self.closing) {
            return error.PoolClosing;
        }
        if (self.ssl_ctxs.get(ctx_key)) |existing| {
            if (tls.c.SSL_CTX_up_ref(existing) <= 0) {
                tls.c.ERR_clear_error();
                return error.SslInitFailed;
            }
            tls.c.SSL_CTX_free(new_ctx);
            self.allocator.free(key_dupe);
            return existing;
        }
        if (tls.c.SSL_CTX_up_ref(new_ctx) <= 0) {
            tls.c.ERR_clear_error();
            return error.SslInitFailed;
        }
        errdefer tls.c.SSL_CTX_free(new_ctx);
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
                    v6.bytes[0],        v6.bytes[1],  v6.bytes[2],  v6.bytes[3],
                    v6.bytes[4],        v6.bytes[5],  v6.bytes[6],  v6.bytes[7],
                    v6.bytes[8],        v6.bytes[9],  v6.bytes[10], v6.bytes[11],
                    v6.bytes[12],       v6.bytes[13], v6.bytes[14], v6.bytes[15],
                    v6.interface.index, v6.port,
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
            try std.fmt.bufPrint(&proxy_buf, "{d}:{s}:{d}:{s}", .{ @backingInt(p.kind), p.host, p.port, p.user orelse "" })
        else
            "none";

        const https_u8: u8 = if (url.is_https) 1 else 0;
        const verify_u8: u8 = if (opts.cert_verify) 1 else 0;
        const ca_str = if (opts.cert_verify) (opts.ca_certs orelse "sys") else "none";
        const bootstrap_str = opts.bootstrap orelse "";
        if (opts.mark) |m| {
            return std.fmt.bufPrint(buf, "{d}|{s}|{d}|{s}|p={s}|m={d}|v={d}|ca={s}|b={s}", .{
                https_u8, url.host, url.port, ip_str, proxy_str, m, verify_u8, ca_str, bootstrap_str,
            });
        }
        return std.fmt.bufPrint(buf, "{d}|{s}|{d}|{s}|p={s}|v={d}|ca={s}|b={s}", .{
            https_u8, url.host, url.port, ip_str, proxy_str, verify_u8, ca_str, bootstrap_str,
        });
    }

    const AcquireRes = union(enum) {
        reused: DohConn,
        create_slot: void,
        limit_reached: void,
    };

    fn acquirePoolRef(self: *DohClientPool, key: []const u8, create: bool) !?*SingleDohPool {
        self.lock.lock();
        defer self.lock.unlock();

        if (self.closing) return error.PoolClosing;
        if (self.pools.get(key)) |p| {
            p.in_use_refs += 1;
            self.active_ops += 1;
            p.last_used_ms = timer.nowMs();
            return p;
        }
        if (!create) return null;

        const key_dupe = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(key_dupe);
        const p = try self.allocator.create(SingleDohPool);
        errdefer self.allocator.destroy(p);
        p.* = .{
            .in_use_refs = 1,
            .last_used_ms = timer.nowMs(),
        };
        try self.pools.put(self.allocator, key_dupe, p);
        self.active_ops += 1;
        return p;
    }

    fn releasePoolRef(self: *DohClientPool, p: *SingleDohPool) void {
        self.lock.lock();
        defer self.lock.unlock();
        if (p.in_use_refs > 0) p.in_use_refs -= 1;
        if (self.active_ops > 0) self.active_ops -= 1;
        p.last_used_ms = timer.nowMs();
    }

    fn acquireOrReserve(self: *DohClientPool, key: []const u8) !AcquireRes {
        const p = (try self.acquirePoolRef(key, true)).?;
        defer self.releasePoolRef(p);
        var holding_slot = false;
        while (true) {
            const popped: ?DohConn = blk: {
                p.lock.lock();
                defer p.lock.unlock();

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
        const pool_opt = self.acquirePoolRef(key, false) catch return;
        if (pool_opt) |p| {
            defer self.releasePoolRef(p);
            p.lock.lock();
            defer p.lock.unlock();
            if (p.active_leases > 0) p.active_leases -= 1;
        }
    }

    fn returnOrClose(self: *DohClientPool, key: []const u8, conn_in: DohConn) void {
        var c = conn_in;
        const now = timer.nowMs();
        const unusable = c.dead or !c.keep_alive_ok or c.io.fd < 0;
        var should_close = unusable;

        var new_cloned: ?tls.ClonedSession = null;
        if (build_options.enable_tls and !c.dead and !c.io.dead_fatal and c.io.fd >= 0) {
            if (c.io.ssl) |ssl| {
                new_cloned = tls.extractFreshCacheableSession(
                    ssl,
                    c.last_cached_ticket_gen,
                    c.cached_initial_session,
                );
            }
        }

        var old_pool_sess_to_free: ?*tls.c.SSL_SESSION = null;
        const pool_opt = self.acquirePoolRef(key, false) catch null;
        if (pool_opt) |p| {
            defer self.releasePoolRef(p);
            p.lock.lock();
            defer p.lock.unlock();
            if (p.active_leases > 0) p.active_leases -= 1;

            if (build_options.enable_tls) {
                if (new_cloned) |cloned| {
                    old_pool_sess_to_free = p.cached_session;
                    p.cached_session = cloned.session;
                    p.cached_session_expires_ms = cloned.expires_ms;
                    c.last_cached_ticket_gen = cloned.ticket_gen;
                    c.cached_initial_session = true;
                    new_cloned = null;
                }
            }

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
        } else {
            should_close = true;
        }
        if (build_options.enable_tls) {
            if (old_pool_sess_to_free) |old| tls.c.SSL_SESSION_free(old);
            if (new_cloned) |cloned| tls.c.SSL_SESSION_free(cloned.session);
        }
        if (should_close) {
            c.close();
        }
    }

    fn resolveHostViaPool(self: *DohClientPool, host: []const u8, port: u16, bootstrap: ?[]const u8, timeout_ms: u64) ?net.IpAddress {
        if (resolveConnectIp(host, port)) |ip| return ip;
        const r_ctx, const r_fn = blk: {
            self.lock.lock();
            defer self.lock.unlock();
            break :blk .{ self.host_resolver_ctx, self.host_resolver_fn };
        };
        if (r_fn) |f| {
            return f(r_ctx, host, port, bootstrap, timeout_ms);
        }
        return null;
    }

    fn getCachedSession(self: *DohClientPool, key: []const u8) ?*tls.c.SSL_SESSION {
        if (!build_options.enable_tls) return null;
        const p = (self.acquirePoolRef(key, false) catch return null) orelse return null;
        defer self.releasePoolRef(p);

        const now = timer.nowMs();
        var expired_to_free: ?*tls.c.SSL_SESSION = null;
        const result: ?*tls.c.SSL_SESSION = blk: {
            p.lock.lock();
            defer p.lock.unlock();
            if (p.cached_session) |sess| {
                if (p.cached_session_expires_ms > 0 and now >= p.cached_session_expires_ms) {
                    expired_to_free = sess;
                    p.cached_session = null;
                    p.cached_session_expires_ms = 0;
                    break :blk null;
                }
                if (tls.c.SSL_SESSION_up_ref(sess) == 1) {
                    break :blk sess;
                }
            }
            break :blk null;
        };
        if (expired_to_free) |old| tls.c.SSL_SESSION_free(old);
        return result;
    }

    fn invalidateCachedSession(self: *DohClientPool, key: []const u8, failed_sess: *tls.c.SSL_SESSION) void {
        if (!build_options.enable_tls) return;
        const p = (self.acquirePoolRef(key, false) catch return) orelse return;
        defer self.releasePoolRef(p);

        var old_to_free: ?*tls.c.SSL_SESSION = null;
        p.lock.lock();
        if (p.cached_session == failed_sess) {
            old_to_free = p.cached_session;
            p.cached_session = null;
            p.cached_session_expires_ms = 0;
        }
        p.lock.unlock();
        if (old_to_free) |old| tls.c.SSL_SESSION_free(old);
    }

    fn cacheClonedSession(self: *DohClientPool, key: []const u8, cloned: tls.ClonedSession) void {
        if (!build_options.enable_tls) return;
        const p = (self.acquirePoolRef(key, false) catch {
            tls.c.SSL_SESSION_free(cloned.session);
            return;
        }) orelse {
            tls.c.SSL_SESSION_free(cloned.session);
            return;
        };
        defer self.releasePoolRef(p);

        p.lock.lock();
        const old = p.cached_session;
        p.cached_session = cloned.session;
        p.cached_session_expires_ms = cloned.expires_ms;
        p.lock.unlock();
        if (old) |o| tls.c.SSL_SESSION_free(o);
    }

    fn connectFreshOnce(
        self: *DohClientPool,
        url: *const ParsedDohUrl,
        target_ip_opt: ?net.IpAddress,
        connect_addr: net.IpAddress,
        proxy_opt: ?ProxySpec,
        opts: UpstreamOptions,
        deadline_ms: i64,
        key: []const u8,
        cached_session: ?*tls.c.SSL_SESSION,
        cancel: ?CancelSignal,
        out_resumed_handshake_failed: ?*bool,
        out_session_apply_failed: ?*bool,
    ) !?DohConn {
        if (cancel) |c| {
            if (c.isCancelled()) return null;
        }
        const rem = deadline_ms - timer.nowMs();
        if (rem <= 0) return null;

        var tcp_conn = connection_pool.connectNonBlockingCancel(connect_addr, opts.mark, @intCast(rem), true, cancel) catch return null;
        var conn_handed_off = false;
        defer if (!conn_handed_off) tcp_conn.close();

        var io = IoStream{ .fd = tcp_conn.fd };
        if (proxy_opt) |proxy| {
            const tun_ok = switch (proxy.kind) {
                .http_connect => tunnelHttpConnect(&io, proxy, url.host, url.port, deadline_ms, cancel) catch false,
                .socks5, .socks5h => tunnelSocks5(&io, proxy, url.host, url.port, target_ip_opt, deadline_ms, cancel) catch false,
            };
            if (!tun_ok) return null;
        }

        var is_h2 = false;
        var last_ticket_gen: usize = 0;
        var cached_initial = false;
        if (url.is_https and build_options.enable_tls) {
            const ctx = try self.getOrCreateSslCtx(opts.cert_verify, opts.ca_certs);
            defer tls.c.SSL_CTX_free(ctx);
            const ssl = tls.c.SSL_new(ctx) orelse {
                tls.c.ERR_clear_error();
                return null;
            };
            var ssl_handed_off = false;
            defer if (!ssl_handed_off) tls.c.SSL_free(ssl);

            const native_fd = os_compat.nativeSocketForSsl(tcp_conn.fd);
            if (native_fd < 0 or tls.c.SSL_set_fd(ssl, native_fd) != 1) {
                tls.c.ERR_clear_error();
                return null;
            }
            const verify_addr = target_ip_opt orelse connect_addr;
            if (!tls.configureSslVerification(ssl, url.host, verify_addr, opts.cert_verify)) {
                tls.c.ERR_clear_error();
                return null;
            }

            tls.installSessionTicketTracker(ssl);

            var applied_cached_session = false;
            if (cached_session) |cached| {
                applied_cached_session = tls.applyDetachedSession(ssl, cached);
                if (!applied_cached_session) {
                    if (out_session_apply_failed) |p| p.* = true;
                }
            }

            while (true) {
                if (cancel) |c| {
                    if (c.isCancelled()) return null;
                }
                tls.c.ERR_clear_error();
                const ret = tls.c.SSL_connect(ssl);
                if (ret == 1) break;
                const err = tls.c.SSL_get_error(ssl, ret);
                if (err == tls.c.SSL_ERROR_WANT_READ or err == tls.c.SSL_ERROR_WANT_WRITE) {
                    const ev: i16 = if (err == tls.c.SSL_ERROR_WANT_READ) os_compat.posix.POLL.IN else os_compat.posix.POLL.OUT;
                    switch (pollFdDeadlineCancel(tcp_conn.fd, ev, deadline_ms, cancel)) {
                        .ready => continue,
                        .cancelled => return null,
                        .timed_out_or_failed => {
                            if (applied_cached_session and timer.nowMs() < deadline_ms) {
                                if (out_resumed_handshake_failed) |p| p.* = true;
                            }
                            return null;
                        },
                    }
                } else {
                    tls.c.ERR_clear_error();
                    if (applied_cached_session) {
                        if (out_resumed_handshake_failed) |p| p.* = true;
                    }
                    return null;
                }
            }

            if (tls.extractFreshCacheableSession(ssl, 0, false)) |cloned| {
                last_ticket_gen = cloned.ticket_gen;
                cached_initial = true;
                self.cacheClonedSession(key, cloned);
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
            .last_cached_ticket_gen = last_ticket_gen,
            .cached_initial_session = cached_initial,
        };
    }

    fn connectFresh(
        self: *DohClientPool,
        url: *const ParsedDohUrl,
        resolved_ip: ?net.IpAddress,
        proxy_opt: ?ProxySpec,
        opts: UpstreamOptions,
        deadline_ms: i64,
        key: []const u8,
        cancel: ?CancelSignal,
    ) !?DohConn {
        if (cancel) |c| {
            if (c.isCancelled()) return null;
        }
        if (url.is_https and !build_options.enable_tls) {
            return error.TlsDisabled;
        }

        var target_ip_opt: ?net.IpAddress = resolved_ip;
        if (target_ip_opt == null and (proxy_opt == null or proxy_opt.?.kind == .socks5)) {
            const rem_host = deadline_ms - timer.nowMs();
            if (rem_host <= 0) return null;
            target_ip_opt = self.resolveHostViaPool(url.host, url.port, opts.bootstrap, @intCast(rem_host));
        }

        const connect_addr: net.IpAddress = if (proxy_opt) |proxy| blk: {
            const rem_proxy = deadline_ms - timer.nowMs();
            if (rem_proxy <= 0) return null;
            break :blk self.resolveHostViaPool(proxy.host, proxy.port, opts.bootstrap, @intCast(rem_proxy)) orelse return null;
        } else target_ip_opt orelse return null;

        const cached_sess = if (url.is_https and build_options.enable_tls) self.getCachedSession(key) else null;
        defer if (build_options.enable_tls) {
            if (cached_sess) |s| tls.c.SSL_SESSION_free(s);
        };

        var resumed_failed = false;
        var session_apply_failed = false;
        if (try self.connectFreshOnce(url, target_ip_opt, connect_addr, proxy_opt, opts, deadline_ms, key, cached_sess, cancel, &resumed_failed, &session_apply_failed)) |conn| {
            if (build_options.enable_tls and session_apply_failed) {
                if (cached_sess) |cs| self.invalidateCachedSession(key, cs);
            }
            return conn;
        }
        if (build_options.enable_tls and session_apply_failed) {
            if (cached_sess) |cs| self.invalidateCachedSession(key, cs);
        }

        if (build_options.enable_tls and cached_sess != null and resumed_failed) {
            // Evict rejected/corrupt cached ticket and retry once with a clean full handshake.
            self.invalidateCachedSession(key, cached_sess.?);
            const is_cancelled = if (cancel) |c| c.isCancelled() else false;
            if (!is_cancelled and timer.nowMs() < deadline_ms) {
                return self.connectFreshOnce(url, target_ip_opt, connect_addr, proxy_opt, opts, deadline_ms, key, null, cancel, null, null);
            }
        }
        return null;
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
        return self.resolveWithIpMeasuredCancel(allocator, url_str, resolved_ip, query_bytes, opts, timeout_ms, out_exchange_rtt_ms, null);
    }

    pub fn resolveWithIpMeasuredCancel(
        self: *DohClientPool,
        allocator: std.mem.Allocator,
        url_str: []const u8,
        resolved_ip: ?net.IpAddress,
        query_bytes: []const u8,
        opts: UpstreamOptions,
        timeout_ms: u64,
        out_exchange_rtt_ms: ?*u32,
        cancel: ?CancelSignal,
    ) !?[]u8 {
        if (cancel) |c| {
            if (c.isCancelled()) return null;
        }
        if (query_bytes.len < DNS_MIN_QUERY_LEN or query_bytes.len > DNS_MAX_MSG_LEN) return null;
        const parsed = parseDohUrl(url_str) catch return null;
        if (parsed.is_https and !build_options.enable_tls) {
            return error.TlsDisabled;
        }

        const proxy_opt = self.selectCachedProxy(parsed.is_https, parsed.host);
        const base_dl = timer.nowMs() + @as(i64, @intCast(@min(timeout_ms, std.math.maxInt(i32))));
        const deadline_ms = if (cancel) |c| c.effectiveDeadline(base_dl) else base_dl;
        var key_buf: [2200]u8 = undefined;
        const pool_key = try formatPoolKey(&key_buf, &parsed, resolved_ip, opts, proxy_opt);

        switch (try self.acquireOrReserve(pool_key)) {
            .reused => |conn_val| {
                var conn = conn_val;
                const ex0 = timer.nowMs();
                const res = if (conn.is_h2)
                    conn.exchangeH2(allocator, &parsed, query_bytes, opts, deadline_ms, cancel)
                else
                    conn.exchangeH1(allocator, &parsed, query_bytes, opts, deadline_ms, cancel);
                if (res) |opt_resp| {
                    if (opt_resp) |resp| {
                        if (out_exchange_rtt_ms) |p| p.* = @intCast(@max(1, timer.nowMs() - ex0));
                        self.returnOrClose(pool_key, conn);
                        return resp;
                    }
                } else |err| {
                    if (err == error.Cancelled) {
                        conn.close();
                        self.releaseSlot(pool_key);
                        return error.Cancelled;
                    }
                }
                // Stale pooled connection failed; close and retry once on a fresh connection using our slot
                conn.close();
                if (cancel) |c| {
                    if (c.isCancelled()) {
                        self.releaseSlot(pool_key);
                        return error.Cancelled;
                    }
                }
                if (timer.nowMs() >= deadline_ms) {
                    self.releaseSlot(pool_key);
                    return null;
                }
                var fresh = (self.connectFresh(&parsed, resolved_ip, proxy_opt, opts, deadline_ms, pool_key, cancel) catch |err| {
                    self.releaseSlot(pool_key);
                    return err;
                }) orelse {
                    self.releaseSlot(pool_key);
                    return null;
                };
                const ex1 = timer.nowMs();
                const retry_res = if (fresh.is_h2)
                    fresh.exchangeH2(allocator, &parsed, query_bytes, opts, deadline_ms, cancel)
                else
                    fresh.exchangeH1(allocator, &parsed, query_bytes, opts, deadline_ms, cancel);
                if (retry_res) |opt_resp| {
                    if (opt_resp) |resp| {
                        if (out_exchange_rtt_ms) |p| p.* = @intCast(@max(1, timer.nowMs() - ex1));
                        self.returnOrClose(pool_key, fresh);
                        return resp;
                    }
                } else |err| {
                    if (err == error.Cancelled) {
                        fresh.close();
                        self.releaseSlot(pool_key);
                        return error.Cancelled;
                    }
                }
                fresh.close();
                self.releaseSlot(pool_key);
                return null;
            },
            .limit_reached => return error.ConnectionLimitReached,
            .create_slot => {
                var fresh = (self.connectFresh(&parsed, resolved_ip, proxy_opt, opts, deadline_ms, pool_key, cancel) catch |err| {
                    self.releaseSlot(pool_key);
                    return err;
                }) orelse {
                    self.releaseSlot(pool_key);
                    return null;
                };
                const ex1 = timer.nowMs();
                const res = if (fresh.is_h2)
                    fresh.exchangeH2(allocator, &parsed, query_bytes, opts, deadline_ms, cancel)
                else
                    fresh.exchangeH1(allocator, &parsed, query_bytes, opts, deadline_ms, cancel);
                if (res) |opt_resp| {
                    if (opt_resp) |resp| {
                        if (out_exchange_rtt_ms) |p| p.* = @intCast(@max(1, timer.nowMs() - ex1));
                        self.returnOrClose(pool_key, fresh);
                        return resp;
                    }
                } else |err| {
                    if (err == error.Cancelled) {
                        fresh.close();
                        self.releaseSlot(pool_key);
                        return error.Cancelled;
                    }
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

    pub fn resolveCancel(
        self: *DohClientPool,
        allocator: std.mem.Allocator,
        url: []const u8,
        query_bytes: []const u8,
        opts: UpstreamOptions,
        timeout_ms: u64,
        cancel: ?CancelSignal,
    ) !?[]u8 {
        return self.resolveWithIpMeasuredCancel(allocator, url, null, query_bytes, opts, timeout_ms, null, cancel);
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
    return resolveViaDohCancel(query, url, opts, timeout_ms, allocator, null);
}

pub fn resolveViaDohCancel(
    query: []const u8,
    url: []const u8,
    opts: UpstreamOptions,
    timeout_ms: u64,
    allocator: std.mem.Allocator,
    cancel: ?CancelSignal,
) !?[]u8 {
    var pool = DohClientPool.init(allocator);
    defer pool.deinit();
    return pool.resolveCancel(allocator, url, query, opts, timeout_ms, cancel);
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

test "transport: DohClientPool evicts expired session and CAS-invalidates matching pointer" {
    if (!build_options.enable_tls) return;
    const TestC = struct {
        extern "c" fn wolfSSL_SESSION_new() ?*tls.c.SSL_SESSION;
    };
    tls.ensureWolfsslInit();

    const allocator = std.testing.allocator;
    var pool = DohClientPool.init(allocator);
    defer pool.deinit();

    // Ensure SingleDohPool entry exists for "doh-test-key"
    const p = (try pool.acquirePoolRef("doh-test-key", true)).?;
    pool.releasePoolRef(p);

    const s1 = TestC.wolfSSL_SESSION_new() orelse return error.OutOfMemory;
    const s2 = TestC.wolfSSL_SESSION_new() orelse {
        tls.c.SSL_SESSION_free(s1);
        return error.OutOfMemory;
    };
    defer tls.c.SSL_SESSION_free(s2);

    pool.cacheClonedSession("doh-test-key", .{
        .session = s1,
        .expires_ms = timer.nowMs() + 60_000,
        .ticket_gen = 1,
    });
    if (pool.getCachedSession("doh-test-key")) |got| {
        try std.testing.expectEqual(s1, got);
        tls.c.SSL_SESSION_free(got);
    } else {
        return error.TestUnexpectedResult;
    }

    // Mismatched CAS must not evict s1
    pool.invalidateCachedSession("doh-test-key", s2);
    if (pool.getCachedSession("doh-test-key")) |got| {
        try std.testing.expectEqual(s1, got);
        tls.c.SSL_SESSION_free(got);
    } else {
        return error.TestUnexpectedResult;
    }

    // Matching CAS evicts s1
    pool.invalidateCachedSession("doh-test-key", s1);
    try std.testing.expect(pool.getCachedSession("doh-test-key") == null);

    // Expired session evicted on getCachedSession
    const s3 = TestC.wolfSSL_SESSION_new() orelse return error.OutOfMemory;
    pool.cacheClonedSession("doh-test-key", .{
        .session = s3,
        .expires_ms = timer.nowMs() - 1,
        .ticket_gen = 2,
    });
    try std.testing.expect(pool.getCachedSession("doh-test-key") == null);
}

test "transport: DohClientPool TLS 1.3 resumption survives missing NewSessionTicket and recovers after decrypt_error" {
    if (!build_options.enable_tls or os_compat.is_windows) return;

    const SrvC = struct {
        extern "c" fn wolfTLS_server_method() ?*const tls.c.SSL_METHOD;
        extern "c" fn wolfSSL_CTX_use_certificate_buffer(ctx: *tls.c.SSL_CTX, in: [*]const u8, sz: c_long, format: c_int) c_int;
        extern "c" fn wolfSSL_CTX_use_PrivateKey_buffer(ctx: *tls.c.SSL_CTX, in: [*]const u8, sz: c_long, format: c_int) c_int;
        extern "c" fn wolfSSL_CTX_UseSessionTicket(ctx: *tls.c.SSL_CTX) c_int;
        extern "c" fn wolfSSL_CTX_set_num_tickets(ctx: *tls.c.SSL_CTX, num: c_int) c_int;
        extern "c" fn wolfSSL_accept(ssl: *tls.c.SSL) c_int;
        extern "c" fn wolfSSL_no_ticket_TLSv13(ssl: *tls.c.SSL) c_int;
        extern "c" fn wolfSSL_session_reused(ssl: *tls.c.SSL) c_int;
        const SSL_FILETYPE_PEM: c_int = 1;
    };

    tls.ensureWolfsslInit();
    const meth = SrvC.wolfTLS_server_method() orelse return error.SslInitFailed;
    const srv_ctx = tls.c.SSL_CTX_new(meth) orelse return error.SslInitFailed;
    defer tls.c.SSL_CTX_free(srv_ctx);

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
    _ = tls.c.SSL_CTX_ctrl(srv_ctx, 123, 0x0304, null); // TLS 1.3 only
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

    var conn2_reused: std.atomic.Value(bool) = .init(false);
    var conn3_reused: std.atomic.Value(bool) = .init(false);
    var conn4_retry_full: std.atomic.Value(bool) = .init(false);

    const Server = struct {
        fn handleDohOnce(ctx: *tls.c.SSL_CTX, lfd: os_compat.posix.system.fd_t, disable_ticket: bool, out_reused: ?*std.atomic.Value(bool)) void {
            const cfd_rc = os_compat.posix.system.accept(lfd, null, null);
            if (os_compat.posix.errno(cfd_rc) != .SUCCESS) return;
            const cfd: os_compat.posix.system.fd_t = @intCast(cfd_rc);
            defer _ = os_compat.posix.system.close(cfd);

            const ssl = tls.c.SSL_new(ctx) orelse return;
            defer tls.c.SSL_free(ssl);
            if (disable_ticket) {
                _ = SrvC.wolfSSL_no_ticket_TLSv13(ssl);
            }
            if (tls.c.SSL_set_fd(ssl, cfd) != 1) return;
            if (SrvC.wolfSSL_accept(ssl) != 1) return;
            if (out_reused) |flag| {
                flag.store(SrvC.wolfSSL_session_reused(ssl) == 1, .release);
            }

            var req_buf: [2048]u8 = undefined;
            var total: usize = 0;
            var body_start: ?usize = null;
            while (total < req_buf.len) {
                const n = tls.c.SSL_read(ssl, req_buf[total..].ptr, @intCast(req_buf.len - total));
                if (n <= 0) break;
                total += @intCast(n);
                if (body_start == null) {
                    if (std.mem.indexOf(u8, req_buf[0..total], "\r\n\r\n")) |idx| {
                        body_start = idx + 4;
                    }
                }
                if (body_start) |bs| {
                    if (total >= bs + 12) break;
                }
            }
            const bs = body_start orelse return;
            if (total < bs + 12) return;
            const tx0 = req_buf[bs];
            const tx1 = req_buf[bs + 1];

            var resp_buf: [256]u8 = undefined;
            const hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 12\r\nConnection: close\r\n\r\n";
            @memcpy(resp_buf[0..hdr.len], hdr);
            const dns_body = [_]u8{ tx0, tx1, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0 };
            @memcpy(resp_buf[hdr.len .. hdr.len + dns_body.len], &dns_body);
            _ = tls.c.SSL_write(ssl, &resp_buf, @intCast(hdr.len + dns_body.len));
            _ = tls.c.SSL_shutdown(ssl);
        }

        fn sendDecryptErrorAndClose(lfd: os_compat.posix.system.fd_t) void {
            const cfd_rc = os_compat.posix.system.accept(lfd, null, null);
            if (os_compat.posix.errno(cfd_rc) != .SUCCESS) return;
            const cfd: os_compat.posix.system.fd_t = @intCast(cfd_rc);
            defer _ = os_compat.posix.system.close(cfd);

            var ch_buf: [2048]u8 = undefined;
            _ = os_compat.posix.system.read(cfd, &ch_buf, ch_buf.len);
            const alert = [_]u8{ 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x33 };
            _ = os_compat.posix.system.write(cfd, &alert, alert.len);
        }

        fn run(
            ctx: *tls.c.SSL_CTX,
            lfd: os_compat.posix.system.fd_t,
            c2_reused: *std.atomic.Value(bool),
            c3_reused: *std.atomic.Value(bool),
            c4_full: *std.atomic.Value(bool),
        ) void {
            handleDohOnce(ctx, lfd, false, null);
            handleDohOnce(ctx, lfd, true, c2_reused);
            handleDohOnce(ctx, lfd, true, c3_reused);
            sendDecryptErrorAndClose(lfd);
            var retry_reused: std.atomic.Value(bool) = .init(true);
            handleDohOnce(ctx, lfd, false, &retry_reused);
            c4_full.store(!retry_reused.load(.acquire), .release);
        }
    };

    const srv_thread = try std.Thread.spawn(.{}, Server.run, .{ srv_ctx, listen_fd, &conn2_reused, &conn3_reused, &conn4_retry_full });
    var srv_joined = false;
    defer if (!srv_joined) srv_thread.join();

    const allocator = std.testing.allocator;
    var pool = DohClientPool.init(allocator);
    defer pool.deinit();

    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "https://127.0.0.1:{d}/dns-query", .{port});
    const opts = UpstreamOptions{ .cert_verify = false };

    const tx_ids = [_][2]u8{ .{ 0xaa, 0x11 }, .{ 0xbb, 0x22 }, .{ 0xcc, 0x33 }, .{ 0xdd, 0x44 } };
    for (tx_ids) |id| {
        const q = [_]u8{ id[0], id[1], 1, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        const resp = (try pool.resolve(allocator, url, &q, opts, 3000)) orelse return error.TestUnexpectedResult;
        defer allocator.free(resp);
        try std.testing.expectEqual(id[0], resp[0]);
        try std.testing.expectEqual(id[1], resp[1]);
    }

    srv_thread.join();
    srv_joined = true;

    try std.testing.expect(conn2_reused.load(.acquire));
    try std.testing.expect(conn3_reused.load(.acquire));
    try std.testing.expect(conn4_retry_full.load(.acquire));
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

test "transport: HpackDynTable insert, lookup, and size eviction" {
    var table = HpackDynTable{};
    table.insert(.status, 7, .status_200, 3);
    try std.testing.expectEqual(@as(usize, 1), table.len);
    const ent = table.get(0).?;
    try std.testing.expectEqual(HpackNameKind.status, ent.name_kind);
    try std.testing.expectEqual(HpackValKind.status_200, ent.val_kind);

    // Dynamic table max size eviction
    table.setMaxSize(50);
    // Overfilling table evicts older entries (entry_size = 10 + 10 + 32 = 52 > 50 -> evicted immediately)
    table.insert(.other, 10, .other, 10);
    try std.testing.expectEqual(@as(usize, 0), table.len);
}

test "transport: CancelSignal immediate abort" {
    const cancel_atomic = std.atomic.Value(bool).init(true);
    const dl_atomic = os_compat.Atomic64(i64).init(1000);
    const cancel_sig = CancelSignal{
        .cancelled = &cancel_atomic,
        .deadline_ms = &dl_atomic,
    };
    try std.testing.expect(cancel_sig.isCancelled());

    var pool = DohClientPool.init(std.testing.allocator);
    defer pool.deinit();
    const query = [_]u8{ 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1 };
    const res = try pool.resolveCancel(std.testing.allocator, "https://127.0.0.1:9999/dns-query", &query, .{}, 50, cancel_sig);
    try std.testing.expect(res == null);
}
