//! Transport layer and protocol definitions for PolarDNS upstreams.

const std = @import("std");
const utils = @import("../utils.zig");
const timer = @import("../timer.zig");
const udp_mux = @import("udp_mux.zig");
const connection_pool = @import("connection_pool.zig");
const net = utils.net;

pub const DEFAULT_DNS_PORT: u16 = 53;
pub const DEFAULT_DOT_PORT: u16 = 853;
pub const DEFAULT_DOQ_PORT: u16 = 853;
pub const DEFAULT_DOH_PORT: u16 = 443;

pub const UpstreamOptions = struct {
    ca_certs: ?[]const u8 = null,
    mark: ?u32 = null,
    bootstrap: ?[]const u8 = null,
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
            .doq => |q| q.opts,
        };
    }

    /// Check if DNS response has the Truncated (TC) bit set in its header.
    pub fn isTruncated(resp: []const u8) bool {
        if (resp.len < 12) return false;
        return (resp[2] & 0x02) != 0;
    }

    /// Check if DNS response has a valid DNS header with QR=1 (response).
    pub fn isGoodResponse(resp: []const u8) bool {
        if (resp.len < 12) return false;
        // QR bit is bit 7 of byte 2
        const is_response = (resp[2] & 0x80) != 0;
        const rcode = resp[3] & 0x0F;
        // RCODE 0 (NOERROR) or 3 (NXDOMAIN)
        return is_response and (rcode == 0 or rcode == 3);
    }

    /// Format upstream identifier into buffer for logging and tracking.
    pub fn format(self: UpstreamProtocol, buf: []u8) ![]const u8 {
        switch (self) {
            .udp => |u| return std.fmt.bufPrint(buf, "udp://{any}", .{u.addr}),
            .tcp => |t| return std.fmt.bufPrint(buf, "tcp://{any}", .{t.addr}),
            .udp_and_tcp => |ut| return std.fmt.bufPrint(buf, "udp+tcp://{any}", .{ut.addr}),
            .dot => |d| return std.fmt.bufPrint(buf, "tls://{s}:{d}", .{ d.hostname, d.port }),
            .doh => |h| return std.fmt.bufPrint(buf, "doh:{s}", .{h.url}),
            .doq => |q| return std.fmt.bufPrint(buf, "doq://{s}:{d}", .{ q.hostname, q.port }),
        }
    }
};

/// Parse options appended after '#' or '|' in upstream string (e.g. "#mark=100,ca=/path/to/ca.pem" or "|mark=50;ca=/foo").
pub fn parseUpstreamOptions(raw_opts: []const u8) UpstreamOptions {
    var opts = UpstreamOptions{};
    var it = std.mem.tokenizeAny(u8, raw_opts, ",;|#");
    while (it.next()) |item| {
        const trimmed = std.mem.trim(u8, item, " \t\r\n");
        if (trimmed.len == 0) continue;

        if (std.mem.indexOfScalar(u8, trimmed, '=')) |eq_pos| {
            const key = std.mem.trim(u8, trimmed[0..eq_pos], " \t");
            const val = std.mem.trim(u8, trimmed[eq_pos + 1 ..], " \t");
            if (std.mem.eql(u8, key, "mark")) {
                opts.mark = std.fmt.parseInt(u32, val, 10) catch null;
            } else if (std.mem.eql(u8, key, "ca") or std.mem.eql(u8, key, "ca_certs")) {
                if (val.len > 0) opts.ca_certs = val;
            } else if (std.mem.eql(u8, key, "bootstrap")) {
                if (val.len > 0) opts.bootstrap = val;
            }
        }
    }
    return opts;
}

/// Parse a string into an UpstreamProtocol.
pub fn parseUpstream(input: []const u8) ?UpstreamProtocol {
    if (input.len == 0) return null;

    var s = input;
    var opts = UpstreamOptions{};

    if (std.mem.indexOfAny(u8, input, "#|")) |delim_pos| {
        opts = parseUpstreamOptions(input[delim_pos + 1 ..]);
        s = input[0..delim_pos];
    }
    s = std.mem.trim(u8, s, " \t\r\n");
    if (s.len == 0) return null;

    // DoH URL
    if (std.mem.startsWith(u8, s, "https://")) {
        return .{
            .doh = .{
                .url = s,
                .opts = opts,
            },
        };
    }

    // DoT URL
    if (std.mem.startsWith(u8, s, "tls://")) {
        const rest = s[6..];
        var host = rest;
        var port: u16 = DEFAULT_DOT_PORT;

        if (std.mem.lastIndexOfScalar(u8, rest, ':')) |colon| {
            if (utils.parsePort(rest[colon + 1 ..])) |p| {
                port = p;
                host = rest[0..colon];
            }
        }

        const ip_opt = net.IpAddress.parse(host, port) catch null;
        return .{
            .dot = .{
                .addr = ip_opt,
                .hostname = host,
                .port = port,
                .opts = opts,
            },
        };
    }

    // DoQ URL
    if (std.mem.startsWith(u8, s, "quic://") or std.mem.startsWith(u8, s, "doq://")) {
        const prefix_len: usize = if (std.mem.startsWith(u8, s, "quic://")) 7 else 6;
        const rest = s[prefix_len..];
        var host = rest;
        var port: u16 = DEFAULT_DOQ_PORT;

        if (std.mem.lastIndexOfScalar(u8, rest, ':')) |colon| {
            if (utils.parsePort(rest[colon + 1 ..])) |p| {
                port = p;
                host = rest[0..colon];
            }
        }

        const ip_opt = net.IpAddress.parse(host, port) catch null;
        return .{
            .doq = .{
                .addr = ip_opt,
                .hostname = host,
                .port = port,
                .opts = opts,
            },
        };
    }

    // TCP URL
    if (std.mem.startsWith(u8, s, "tcp://")) {
        const rest = s[6..];
        const addr = parseHostPort(rest, DEFAULT_DNS_PORT) orelse return null;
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
        const addr = parseHostPort(rest, DEFAULT_DNS_PORT) orelse return null;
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
        const addr = parseHostPort(rest, DEFAULT_DNS_PORT) orelse return null;
        return .{
            .udp = .{
                .addr = addr,
                .opts = opts,
            },
        };
    }

    // Default IP literal or IP:port -> UDP
    const addr = parseHostPort(s, DEFAULT_DNS_PORT) orelse return null;
    return .{
        .udp = .{
            .addr = addr,
            .opts = opts,
        },
    };
}

fn parseHostPort(s: []const u8, default_port: u16) ?net.IpAddress {
    if (s.len == 0) return null;

    // IPv6 bracket notation [::1]:53 or [::1]
    if (s[0] == '[') {
        const close = std.mem.indexOfScalar(u8, s, ']') orelse return null;
        const host = s[1..close];
        var port = default_port;
        if (s.len > close + 1 and s[close + 1] == ':') {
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
pub fn resolveViaUdp(
    query: []const u8,
    addr: net.IpAddress,
    mux: ?*udp_mux.UdpMultiplexer,
    mark: ?u32,
    timeout_ms: u64,
    allocator: std.mem.Allocator,
) !?[]u8 {
    // If multiplexer is available and no per-upstream custom mark: reuse multiplexer
    if (mux) |m| {
        if (mark == null) {
            return m.sendQuery(addr, query, timeout_ms, allocator);
        }
    }

    // Fallback: standalone UDP socket
    const is_ipv6 = (addr == .ip6);
    const family: u32 = if (is_ipv6) std.posix.AF.INET6 else std.posix.AF.INET;

    const sock_rc = std.posix.system.socket(family, std.posix.SOCK.DGRAM, 0);
    if (std.posix.errno(sock_rc) != .SUCCESS) return null;
    const fd: std.posix.system.fd_t = @intCast(sock_rc);
    defer _ = std.posix.system.close(fd);

    try utils.configureOutboundSocket(fd, is_ipv6, mark, null);

    const sa_res = utils.toSockaddr(addr);
    const conn_rc = std.posix.system.connect(fd, &sa_res.sa.any, sa_res.len);
    if (std.posix.errno(conn_rc) != .SUCCESS) return null;

    const send_rc = std.posix.system.sendto(fd, query.ptr, query.len, 0, null, 0);
    if (std.posix.errno(send_rc) != .SUCCESS) return null;

    var pfd = [_]std.posix.pollfd{
        .{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 },
    };

    const poll_res = std.posix.poll(&pfd, @intCast(@min(timeout_ms, std.math.maxInt(i32)))) catch return null;
    if (poll_res == 0) return null;

    var buf: [udp_mux.MAX_UDP_PAYLOAD_SIZE]u8 = undefined;
    const recv_rc = std.posix.system.recvfrom(fd, &buf, buf.len, 0, null, null);
    if (std.posix.errno(recv_rc) != .SUCCESS) return null;

    const len: usize = @intCast(recv_rc);
    return try allocator.dupe(u8, buf[0..len]);
}

/// Send TCP DNS query with 2-byte framing prefix.
pub fn resolveViaTcp(
    query: []const u8,
    addr: net.IpAddress,
    pool: ?*connection_pool.ConnectionPool,
    mark: ?u32,
    timeout_ms: u64,
    allocator: std.mem.Allocator,
) !?[]u8 {
    var conn = if (pool) |p|
        p.lease(addr, mark, timeout_ms) catch return null
    else
        connection_pool.connectNonBlocking(addr, mark, timeout_ms) catch return null;

    var lease_active = true;
    defer {
        if (pool) |p| {
            if (lease_active) p.release(addr, mark, conn);
        } else {
            conn.close();
        }
    }

    // Write 2-byte big-endian length prefix followed by query bytes
    var prefix: [2]u8 = undefined;
    prefix[0] = @truncate(query.len >> 8);
    prefix[1] = @truncate(query.len & 0xFF);

    var write_buf = try allocator.alloc(u8, 2 + query.len);
    defer allocator.free(write_buf);
    @memcpy(write_buf[0..2], &prefix);
    @memcpy(write_buf[2..], query);

    var total_written: usize = 0;
    while (total_written < write_buf.len) {
        var pfd = [_]std.posix.pollfd{
            .{ .fd = conn.fd, .events = std.posix.POLL.OUT, .revents = 0 },
        };
        const p_res = std.posix.poll(&pfd, @intCast(@min(timeout_ms, std.math.maxInt(i32)))) catch return null;
        if (p_res == 0) {
            lease_active = false;
            conn.close();
            return null;
        }

        const rc = std.posix.system.sendto(
            conn.fd,
            write_buf[total_written..].ptr,
            write_buf.len - total_written,
            0,
            null,
            0,
        );
        const err = std.posix.errno(rc);
        if (err != .SUCCESS) {
            lease_active = false;
            conn.close();
            return null;
        }
        total_written += @intCast(rc);
    }

    // Read 2-byte response length
    var len_buf: [2]u8 = undefined;
    var len_read: usize = 0;
    while (len_read < 2) {
        var pfd = [_]std.posix.pollfd{
            .{ .fd = conn.fd, .events = std.posix.POLL.IN, .revents = 0 },
        };
        const p_res = std.posix.poll(&pfd, @intCast(@min(timeout_ms, std.math.maxInt(i32)))) catch return null;
        if (p_res == 0) {
            lease_active = false;
            conn.close();
            return null;
        }

        const rc = std.posix.system.recvfrom(
            conn.fd,
            len_buf[len_read..].ptr,
            2 - len_read,
            0,
            null,
            null,
        );
        const err = std.posix.errno(rc);
        if (err != .SUCCESS or rc == 0) {
            lease_active = false;
            conn.close();
            return null;
        }
        len_read += @intCast(rc);
    }

    const resp_len = (@as(usize, len_buf[0]) << 8) | @as(usize, len_buf[1]);
    if (resp_len < 12 or resp_len > 65535) {
        lease_active = false;
        conn.close();
        return null;
    }

    var resp_buf = try allocator.alloc(u8, resp_len);
    errdefer allocator.free(resp_buf);

    var resp_read: usize = 0;
    while (resp_read < resp_len) {
        var pfd = [_]std.posix.pollfd{
            .{ .fd = conn.fd, .events = std.posix.POLL.IN, .revents = 0 },
        };
        const p_res = std.posix.poll(&pfd, @intCast(@min(timeout_ms, std.math.maxInt(i32)))) catch return null;
        if (p_res == 0) {
            lease_active = false;
            conn.close();
            return null;
        }

        const rc = std.posix.system.recvfrom(
            conn.fd,
            resp_buf[resp_read..].ptr,
            resp_len - resp_read,
            0,
            null,
            null,
        );
        const err = std.posix.errno(rc);
        if (err != .SUCCESS or rc == 0) {
            lease_active = false;
            conn.close();
            return null;
        }
        resp_read += @intCast(rc);
    }

    return resp_buf;
}

// --------------------------------------------------------------------------------
// Unit Tests
// --------------------------------------------------------------------------------

test "transport: parseUpstream variants" {
    const up1 = parseUpstream("8.8.8.8").?;
    try std.testing.expect(up1 == .udp);
    try std.testing.expectEqual(@as(u16, 53), up1.udp.addr.ip4.port);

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

    const up5 = parseUpstream("https://cloudflare-dns.com/dns-query").?;
    try std.testing.expect(up5 == .doh);
    try std.testing.expectEqualStrings("https://cloudflare-dns.com/dns-query", up5.doh.url);
}

test "transport: isTruncated and isGoodResponse" {
    // Valid NOERROR response (QR=1, RCODE=0, TC=0)
    var resp_good = [_]u8{ 0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0 };
    try std.testing.expect(UpstreamProtocol.isGoodResponse(&resp_good));
    try std.testing.expect(!UpstreamProtocol.isTruncated(&resp_good));

    // Truncated response (TC=1)
    var resp_tc = [_]u8{ 0, 1, 0x83, 0x80, 0, 1, 0, 0, 0, 0, 0, 0 };
    try std.testing.expect(UpstreamProtocol.isTruncated(&resp_tc));

    // Server failure (RCODE=2)
    var resp_servfail = [_]u8{ 0, 1, 0x81, 0x82, 0, 1, 0, 0, 0, 0, 0, 0 };
    try std.testing.expect(!UpstreamProtocol.isGoodResponse(&resp_servfail));
}

test "transport: parseUpstream pipe and compound options" {
    // Pipe delimiter with mark
    const up_pipe_mark = parseUpstream("223.5.5.5|mark=50").?;
    try std.testing.expect(up_pipe_mark == .udp);
    try std.testing.expectEqual(@as(u16, 53), up_pipe_mark.udp.addr.ip4.port);
    try std.testing.expectEqual(@as(?u32, 50), up_pipe_mark.udp.opts.mark);

    // Pipe delimiter with ca
    const up_pipe_ca = parseUpstream("1.1.1.1|ca=/path/to/ca.crt").?;
    try std.testing.expect(up_pipe_ca == .udp);
    try std.testing.expectEqualStrings("/path/to/ca.crt", up_pipe_ca.udp.opts.ca_certs.?);

    // Pipe delimiter with multiple attributes
    const up_doh_pipe = parseUpstream("https://dns.example/dns-query|ca=/etc/ssl/certs/ca-certificates.crt|mark=200").?;
    try std.testing.expect(up_doh_pipe == .doh);
    try std.testing.expectEqualStrings("https://dns.example/dns-query", up_doh_pipe.doh.url);
    try std.testing.expectEqualStrings("/etc/ssl/certs/ca-certificates.crt", up_doh_pipe.doh.opts.ca_certs.?);
    try std.testing.expectEqual(@as(?u32, 200), up_doh_pipe.doh.opts.mark);

    // Hash delimiter with compound comma-separated options including bootstrap
    const up_compound_comma = parseUpstream("8.8.8.8#mark=100,ca=/path/to/ca.crt,bootstrap=1.1.1.1").?;
    try std.testing.expect(up_compound_comma == .udp);
    try std.testing.expectEqual(@as(?u32, 100), up_compound_comma.udp.opts.mark);
    try std.testing.expectEqualStrings("/path/to/ca.crt", up_compound_comma.udp.opts.ca_certs.?);
    try std.testing.expectEqualStrings("1.1.1.1", up_compound_comma.udp.opts.bootstrap.?);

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
    try std.testing.expect(up_v6 == .udp);
    try std.testing.expectEqual(@as(u16, 8053), up_v6.udp.addr.ip6.port);
    try std.testing.expectEqual(@as(?u32, 99), up_v6.udp.opts.mark);

    // parseUpstreamOptions directly with ca_certs= alias
    const parsed_opts = parseUpstreamOptions("mark=123,ca_certs=/ca.crt;bootstrap=127.0.0.1");
    try std.testing.expectEqual(@as(?u32, 123), parsed_opts.mark);
    try std.testing.expectEqualStrings("/ca.crt", parsed_opts.ca_certs.?);
    try std.testing.expectEqualStrings("127.0.0.1", parsed_opts.bootstrap.?);
}
