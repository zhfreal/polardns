//! QUIC client pool and freestanding query functions using ngtcp2 + nghttp3 + wolfSSL.

const std = @import("std");
const build_options = @import("build_options");
const enable_upstream_quic: bool = if (@hasDecl(build_options, "enable_upstream_h3")) build_options.enable_upstream_h3 else build_options.enable_quic;
const utils = @import("../utils.zig");
const net = utils.net;
const transport = @import("transport.zig");
const timer = @import("../timer.zig");
const CancelSignal = @import("udp_mux.zig").CancelSignal;
const quic_client = @import("quic_client.zig");
const quic_c = @import("../quic_c_ngtcp2.zig");
const os_compat = @import("../os_compat.zig");
const posix = os_compat.posix;

pub const H3ResourceLimits = quic_client.H3ResourceLimits;
pub const parseH3Url = quic_client.parseH3Url;
pub const ParsedH3Url = quic_client.ParsedH3Url;
pub const DEFAULT_QUIC_IDLE_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_MAX_CONNS_PER_UPSTREAM: usize = 16;

fn fillSockAddr(addr: net.IpAddress, storage: *posix.sockaddr.storage) posix.socklen_t {
    storage.* = std.mem.zeroes(posix.sockaddr.storage);
    switch (addr) {
        .ip4 => |ip4| {
            var sa: *posix.sockaddr.in = @ptrCast(@alignCast(storage));
            sa.family = posix.AF.INET;
            sa.port = std.mem.nativeToBig(u16, ip4.port);
            sa.addr = @bitCast(ip4.bytes);
            return @sizeOf(posix.sockaddr.in);
        },
        .ip6 => |ip6| {
            var sa: *posix.sockaddr.in6 = @ptrCast(@alignCast(storage));
            sa.family = posix.AF.INET6;
            sa.port = std.mem.nativeToBig(u16, ip6.port);
            sa.flowinfo = ip6.flow;
            sa.addr = ip6.bytes;
            sa.scope_id = ip6.interface.index;
            return @sizeOf(posix.sockaddr.in6);
        },
    }
}

pub const QuicClientPool = struct {
    pub const HostResolverFn = *const fn (ctx: ?*anyopaque, host: []const u8, port: u16, bootstrap: ?[]const u8, timeout_ms: u64) ?net.IpAddress;

    allocator: std.mem.Allocator,
    limits: H3ResourceLimits = H3ResourceLimits.balanced,
    max_conns_per_upstream: usize = DEFAULT_MAX_CONNS_PER_UPSTREAM,
    quic_idle_timeout_ms: u64 = DEFAULT_QUIC_IDLE_TIMEOUT_MS,
    host_resolver_ctx: ?*anyopaque = null,
    host_resolver_fn: ?HostResolverFn = null,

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
        self.* = .{
            .allocator = allocator,
            .limits = limits,
            .max_conns_per_upstream = if (max_conns_per_upstream > 0) max_conns_per_upstream else DEFAULT_MAX_CONNS_PER_UPSTREAM,
            .quic_idle_timeout_ms = if (quic_idle_timeout_ms > 0) quic_idle_timeout_ms else DEFAULT_QUIC_IDLE_TIMEOUT_MS,
        };
        return self;
    }

    pub fn setHostResolver(self: *QuicClientPool, ctx: ?*anyopaque, resolver_fn: ?HostResolverFn) void {
        self.host_resolver_ctx = ctx;
        self.host_resolver_fn = resolver_fn;
    }

    pub fn deinit(self: *QuicClientPool) void {
        self.allocator.destroy(self);
    }

    pub fn pruneIdle(self: *QuicClientPool, idle_timeout_ms: u64) void {
        _ = self;
        _ = idle_timeout_ms;
    }

    fn resolveHostViaPool(self: *QuicClientPool, host: []const u8, port: u16, bootstrap: ?[]const u8, timeout_ms: u64) ?net.IpAddress {
        if (net.IpAddress.parse(host, port)) |ip| {
            return ip;
        } else |_| {}
        if (std.ascii.eqlIgnoreCase(host, "localhost")) {
            return net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };
        }
        if (self.host_resolver_fn) |resolver| {
            return resolver(self.host_resolver_ctx, host, port, bootstrap, timeout_ms);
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
        return self.resolveDoqMeasuredCancel(allocator, query_bytes, addr, hostname, opts, timeout_ms, null, null);
    }

    pub fn resolveDoqMeasured(
        self: *QuicClientPool,
        allocator: std.mem.Allocator,
        query_bytes: []const u8,
        addr: net.IpAddress,
        hostname: []const u8,
        opts: transport.UpstreamOptions,
        timeout_ms: u64,
        out_exchange_rtt_ms: ?*u32,
    ) !?[]u8 {
        return self.resolveDoqMeasuredCancel(allocator, query_bytes, addr, hostname, opts, timeout_ms, out_exchange_rtt_ms, null);
    }

    pub fn resolveDoqMeasuredCancel(
        self: *QuicClientPool,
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
        if (cancel) |cs| {
            if (cs.isCancelled()) return null;
        }
        if (query_bytes.len < 2 or query_bytes.len > 65535) return null;

        var storage: posix.sockaddr.storage = undefined;
        const slen = fillSockAddr(addr, &storage);

        var hostname_z_buf: [256]u8 = undefined;
        const hostname_z: ?[*:0]const u8 = if (hostname.len > 0) blk: {
            if (hostname.len >= hostname_z_buf.len) return null;
            @memcpy(hostname_z_buf[0..hostname.len], hostname);
            hostname_z_buf[hostname.len] = 0;
            break :blk @ptrCast(&hostname_z_buf);
        } else null;

        var resp_buf: [65536]u8 = undefined;
        var resp_len: usize = 0;
        var rtt: u32 = 0;

        var cancel_val: c_int = 0;
        const cancel_fd: c_int = if (cancel) |cs| cs.cancel_fd else -1;
        const p_cancel: ?*const volatile c_int = if (cancel) |cs| blk: {
            if (cs.isCancelled()) return null;
            break :blk &cancel_val;
        } else null;

        const insecure: c_int = if (opts.cert_verify) 0 else 1;

        const rc = quic_c.polardns_quic_client_doq(
            @ptrCast(&storage),
            slen,
            hostname_z,
            insecure,
            query_bytes.ptr,
            query_bytes.len,
            &resp_buf,
            resp_buf.len,
            &resp_len,
            timeout_ms,
            p_cancel,
            cancel_fd,
            &rtt,
        );

        if (rc != 0 or resp_len < 12) return null;

        if (resp_len >= 2) {
            resp_buf[0] = query_bytes[0];
            resp_buf[1] = query_bytes[1];
        }

        if (out_exchange_rtt_ms) |out_rtt| {
            out_rtt.* = rtt;
        }

        return try allocator.dupe(u8, resp_buf[0..resp_len]);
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
        return self.resolveDoh3MeasuredCancel(allocator, query_bytes, url, resolved_ip, opts, timeout_ms, null, null);
    }

    pub fn resolveDoh3Measured(
        self: *QuicClientPool,
        allocator: std.mem.Allocator,
        query_bytes: []const u8,
        url: []const u8,
        resolved_ip: ?net.IpAddress,
        opts: transport.UpstreamOptions,
        timeout_ms: u64,
        out_exchange_rtt_ms: ?*u32,
    ) !?[]u8 {
        return self.resolveDoh3MeasuredCancel(allocator, query_bytes, url, resolved_ip, opts, timeout_ms, out_exchange_rtt_ms, null);
    }

    pub fn resolveDoh3MeasuredCancel(
        self: *QuicClientPool,
        allocator: std.mem.Allocator,
        query_bytes: []const u8,
        url: []const u8,
        resolved_ip: ?net.IpAddress,
        opts: transport.UpstreamOptions,
        timeout_ms: u64,
        out_exchange_rtt_ms: ?*u32,
        cancel: ?CancelSignal,
    ) !?[]u8 {
        if (cancel) |cs| {
            if (cs.isCancelled()) return null;
        }
        if (query_bytes.len < 2 or query_bytes.len > 65535) return null;

        const parsed = parseH3Url(url) catch return null;

        var target_ip: net.IpAddress = if (resolved_ip) |rip|
            rip
        else if (self.resolveHostViaPool(parsed.host, parsed.port, opts.bootstrap, timeout_ms)) |bip|
            bip
        else
            return null;

        switch (target_ip) {
            .ip4 => |*ip4| {
                if (ip4.port == 0) ip4.port = parsed.port;
            },
            .ip6 => |*ip6| {
                if (ip6.port == 0) ip6.port = parsed.port;
            },
        }

        var storage: posix.sockaddr.storage = undefined;
        const slen = fillSockAddr(target_ip, &storage);

        var hostname_z_buf: [256]u8 = undefined;
        const hostname_z: ?[*:0]const u8 = if (parsed.host.len > 0) blk: {
            if (parsed.host.len >= hostname_z_buf.len) return null;
            @memcpy(hostname_z_buf[0..parsed.host.len], parsed.host);
            hostname_z_buf[parsed.host.len] = 0;
            break :blk @ptrCast(&hostname_z_buf);
        } else null;

        var path_z_buf: [1024]u8 = undefined;
        const path_z: ?[*:0]const u8 = if (parsed.path.len > 0) blk: {
            if (parsed.path.len >= path_z_buf.len) return null;
            @memcpy(path_z_buf[0..parsed.path.len], parsed.path);
            path_z_buf[parsed.path.len] = 0;
            break :blk @ptrCast(&path_z_buf);
        } else null;

        var ua_z_buf: [128]u8 = undefined;
        const ua_z: ?[*:0]const u8 = if (opts.user_agent) |ua| blk: {
            if (ua.len > 0 and ua.len < ua_z_buf.len) {
                @memcpy(ua_z_buf[0..ua.len], ua);
                ua_z_buf[ua.len] = 0;
                break :blk @ptrCast(&ua_z_buf);
            }
            break :blk null;
        } else null;

        var resp_buf: [65536]u8 = undefined;
        var resp_len: usize = 0;
        var rtt: u32 = 0;

        var cancel_val: c_int = 0;
        const cancel_fd: c_int = if (cancel) |cs| cs.cancel_fd else -1;
        const p_cancel: ?*const volatile c_int = if (cancel) |cs| blk: {
            if (cs.isCancelled()) return null;
            break :blk &cancel_val;
        } else null;

        const insecure: c_int = if (opts.cert_verify) 0 else 1;

        const rc = quic_c.polardns_quic_client_doh3(
            @ptrCast(&storage),
            slen,
            hostname_z,
            parsed.port,
            path_z,
            ua_z,
            insecure,
            query_bytes.ptr,
            query_bytes.len,
            &resp_buf,
            resp_buf.len,
            &resp_len,
            timeout_ms,
            p_cancel,
            cancel_fd,
            &rtt,
        );

        if (rc != 0 or resp_len < 12) return null;

        if (out_exchange_rtt_ms) |out_rtt| {
            out_rtt.* = rtt;
        }

        return try allocator.dupe(u8, resp_buf[0..resp_len]);
    }
};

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
    if (!enable_upstream_quic) return error.QuicDisabled;
    var pool = QuicClientPool{
        .allocator = allocator,
    };
    return pool.resolveDoqMeasuredCancel(allocator, query_bytes, addr, hostname, opts, timeout_ms, null, cancel);
}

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
    if (!enable_upstream_quic) return error.QuicDisabled;
    var pool = QuicClientPool{
        .allocator = allocator,
    };
    return pool.resolveDoh3MeasuredCancel(allocator, query_bytes, url, null, opts, timeout_ms, null, cancel);
}

test "quic_client_ngtcp2: pool lifecycle and limits" {
    const allocator = std.testing.allocator;
    const pool = try QuicClientPool.init(allocator);
    defer pool.deinit();

    try std.testing.expectEqual(DEFAULT_MAX_CONNS_PER_UPSTREAM, pool.max_conns_per_upstream);
    try std.testing.expectEqual(DEFAULT_QUIC_IDLE_TIMEOUT_MS, pool.quic_idle_timeout_ms);

    pool.pruneIdle(5000);
}

test "quic_client_ngtcp2: CancelSignal immediate abort" {
    const allocator = std.testing.allocator;
    var cancelled = std.atomic.Value(bool).init(true);
    var deadline = std.atomic.Value(i64).init(std.math.maxInt(i64));
    const cancel_sig = CancelSignal{
        .cancelled = &cancelled,
        .deadline_ms = &deadline,
    };

    const dummy_addr = net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 853 } };
    const dummy_query = [_]u8{ 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

    const res_doq = try resolveViaDoqCancel(allocator, &dummy_query, dummy_addr, "localhost", .{}, 500, cancel_sig);
    try std.testing.expect(res_doq == null);

    const res_doh3 = try resolveViaDoh3Cancel(allocator, &dummy_query, "https://localhost/dns-query", .{}, 500, cancel_sig);
    try std.testing.expect(res_doh3 == null);
}

test "quic_client_ngtcp2: fillSockAddr correctness" {
    var storage: posix.sockaddr.storage = undefined;
    const ip4 = net.IpAddress{ .ip4 = .{ .bytes = .{ 192, 168, 1, 100 }, .port = 853 } };
    const slen4 = fillSockAddr(ip4, &storage);
    try std.testing.expectEqual(@sizeOf(posix.sockaddr.in), slen4);
    const sa4: *const posix.sockaddr.in = @ptrCast(@alignCast(&storage));
    try std.testing.expectEqual(@as(u16, posix.AF.INET), sa4.family);
    try std.testing.expectEqual(std.mem.nativeToBig(u16, 853), sa4.port);

    const ip6 = net.IpAddress{ .ip6 = .{ .bytes = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, .port = 853, .flow = 0, .interface = .{ .index = 0 } } };
    const slen6 = fillSockAddr(ip6, &storage);
    try std.testing.expectEqual(@sizeOf(posix.sockaddr.in6), slen6);
    const sa6: *const posix.sockaddr.in6 = @ptrCast(@alignCast(&storage));
    try std.testing.expectEqual(@as(u16, posix.AF.INET6), sa6.family);
    try std.testing.expectEqual(std.mem.nativeToBig(u16, 853), sa6.port);
}
