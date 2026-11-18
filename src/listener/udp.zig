//! High-Performance UDP DNS Server for PolarDNS.
//!
//! Features:
//! - Multi-packet batch I/O using Linux `recvmmsg` and `sendmmsg`
//! - Fallback to standard `recvfrom` and `sendto`
//! - SO_REUSEPORT support for multi-worker scaling
//! - Configurable receive and send buffer sizes

const std = @import("std");
const os_compat = @import("../os_compat.zig");
const linux = os_compat.linux;
const posix = os_compat.posix;
const iface_watcher = @import("../iface_watcher.zig");
const IpAddr = iface_watcher.IpAddr;
const SocketAddr = iface_watcher.SocketAddr;
const utils = @import("../utils.zig");
const event_loop = @import("../event_loop.zig");
const timer = @import("../timer.zig");

pub const DNS_MAX_PACKET_SIZE: usize = 4096;
pub const BATCH_SIZE: usize = 16;

/// Reusable per-server pool of response scratch buffers for worker threads,
/// keeping 64KB DNS response buffers off small (e.g. 64KB) worker thread stacks.
pub const RespBufPool = struct {
    lock: timer.SpinLock = .{},
    bufs: [16]?[]u8 = @splat(null),
    count: usize = 0,

    pub fn acquire(self: *RespBufPool, allocator: std.mem.Allocator, size: usize) ?[]u8 {
        self.lock.lock();
        if (self.count > 0) {
            self.count -= 1;
            const buf = self.bufs[self.count].?;
            self.bufs[self.count] = null;
            self.lock.unlock();
            return buf;
        }
        self.lock.unlock();
        return allocator.alloc(u8, size) catch null;
    }

    pub fn release(self: *RespBufPool, allocator: std.mem.Allocator, buf: []u8) void {
        self.lock.lock();
        if (self.count < self.bufs.len) {
            self.bufs[self.count] = buf;
            self.count += 1;
            self.lock.unlock();
            return;
        }
        self.lock.unlock();
        allocator.free(buf);
    }

    pub fn deinit(self: *RespBufPool, allocator: std.mem.Allocator) void {
        self.lock.lock();
        for (0..self.count) |i| {
            if (self.bufs[i]) |buf| {
                allocator.free(buf);
                self.bufs[i] = null;
            }
        }
        self.count = 0;
        self.lock.unlock();
    }
};

pub fn toIoIpAddress(addr: SocketAddr) std.Io.net.IpAddress {
    return switch (addr.ip) {
        .v4 => |v4| .{ .ip4 = .{
            .bytes = v4,
            .port = addr.port,
        } },
        .v6 => |v6| .{ .ip6 = .{
            .bytes = v6,
            .port = addr.port,
            .flow = 0,
            .interface = if (addr.scope_id) |sid| .{ .index = sid } else .none,
        } },
    };
}

pub const QueryHandlerFn = *const fn (
    ctx: *anyopaque,
    query_data: []const u8,
    client_addr: SocketAddr,
    is_udp: bool,
    resp_buf: []u8,
) ?usize;

pub const UdpServer = struct {
    fd: i32,
    stop_fd: i32,
    addr: SocketAddr,
    is_wildcard: bool,
    iface: ?[]const u8,
    running: std.atomic.Value(bool),
    thread: ?std.Thread = null,
    handler: QueryHandlerFn,
    handler_ctx: *anyopaque,
    allocator: std.mem.Allocator,

    pub fn init(
        allocator: std.mem.Allocator,
        addr: SocketAddr,
        iface: ?[]const u8,
        reuse_port: bool,
        buffer_size: usize,
        handler: QueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*UdpServer {
        const is_v6 = (addr.ip == .v6);
        const domain: u32 = if (is_v6) linux.AF.INET6 else linux.AF.INET;
        const sock_type: u32 = linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;

        const fd_raw = linux.socket(domain, sock_type, 0);
        if (linux.errno(fd_raw) != .SUCCESS) {
            return error.SocketCreationFailed;
        }
        const fd: i32 = @intCast(fd_raw);
        errdefer _ = linux.close(fd);

        const stop_raw = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(stop_raw) != .SUCCESS) {
            return error.EventFdCreateFailed;
        }
        const stop_fd: i32 = @intCast(stop_raw);
        errdefer _ = linux.close(stop_fd);

        // Configure listener options including IP_PKTINFO / IPV6_RECVPKTINFO for wildcard UDP
        const io_addr = toIoIpAddress(addr);
        utils.configureListenerSocket(fd, io_addr, iface, true, iface != null) catch {};
        utils.setReusePort(fd, reuse_port) catch {};

        // Clamp and apply socket buffer sizes
        if (buffer_size > 0) {
            const buf_int: c_int = @intCast(@min(buffer_size, std.math.maxInt(c_int)));
            _ = posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVBUF, std.mem.asBytes(&buf_int)) catch {};
            _ = posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&buf_int)) catch {};
        }

        // Bind
        var sa_storage: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
        const sa_len = fillSockAddr(addr, &sa_storage);

        const bind_rc = linux.bind(fd, @ptrCast(&sa_storage), sa_len);
        const err = linux.errno(bind_rc);
        if (err != .SUCCESS) {
            return switch (err) {
                .ADDRINUSE => error.AddressInUse,
                .ADDRNOTAVAIL => error.AddressNotAvailable,
                .ACCES, .PERM => error.AccessDenied,
                else => error.BindFailed,
            };
        }

        const self = try allocator.create(UdpServer);
        errdefer allocator.destroy(self);
        const iface_copy: ?[]const u8 = if (iface) |i| try allocator.dupe(u8, i) else null;
        errdefer if (iface_copy) |ic| allocator.free(ic);

        self.* = .{
            .fd = fd,
            .stop_fd = stop_fd,
            .addr = addr,
            .is_wildcard = addr.isUnspecified(),
            .iface = iface_copy,
            .running = std.atomic.Value(bool).init(true),
            .thread = null,
            .handler = handler,
            .handler_ctx = handler_ctx,
            .allocator = allocator,
        };

        self.thread = try std.Thread.spawn(.{ .stack_size = event_loop.getDefaultStackSize() }, workerLoop, .{self});
        return self;
    }

    pub fn deinit(self: *UdpServer) void {
        self.running.store(false, .release);
        const one: u64 = 1;
        _ = posix.system.write(self.stop_fd, std.mem.asBytes(&one).ptr, 8);
        if (self.thread) |t| {
            t.join();
        }
        _ = linux.close(self.fd);
        _ = linux.close(self.stop_fd);
        if (self.iface) |i| {
            self.allocator.free(i);
        }
        self.allocator.destroy(self);
    }

    fn sendReply(
        self: *UdpServer,
        payload: []const u8,
        peer_sa: *const linux.sockaddr.storage,
        peer_len: linux.socklen_t,
        ctrl_ptr: ?*anyopaque,
        ctrl_len: usize,
    ) void {
        if (self.is_wildcard and ctrl_ptr != null and ctrl_len > 0) {
            var iov = os_compat.posix.iovec_const{
                .base = payload.ptr,
                .len = payload.len,
            };
            const msg = linux.msghdr_const{
                .name = @ptrCast(peer_sa),
                .namelen = peer_len,
                .iov = @ptrCast(&iov),
                .iovlen = 1,
                .control = ctrl_ptr,
                .controllen = @intCast(ctrl_len),
                .flags = 0,
            };
            const rc = linux.sendmsg(self.fd, &msg, 0);
            if (linux.errno(rc) == .SUCCESS) return;
        }
        _ = linux.sendto(
            self.fd,
            payload.ptr,
            payload.len,
            0,
            @ptrCast(peer_sa),
            peer_len,
        );
    }

    fn workerLoop(self: *UdpServer) void {
        const rx_buffers_opt: ?[][DNS_MAX_PACKET_SIZE]u8 = self.allocator.alloc([DNS_MAX_PACKET_SIZE]u8, BATCH_SIZE) catch null;
        defer if (rx_buffers_opt) |bufs| self.allocator.free(bufs);
        var tx_buffer: [DNS_MAX_PACKET_SIZE]u8 = undefined;
        var sockaddrs: [BATCH_SIZE]linux.sockaddr.storage = undefined;
        var ctrl_buffers: [BATCH_SIZE][128]u8 align(@alignOf(usize)) = undefined;
        var iovs: [BATCH_SIZE]posix.iovec = undefined;
        var msgvec: [BATCH_SIZE]linux.mmsghdr = undefined;

        if (rx_buffers_opt) |rx_buffers| {
            for (0..BATCH_SIZE) |i| {
                iovs[i] = .{
                    .base = &rx_buffers[i],
                    .len = DNS_MAX_PACKET_SIZE,
                };
                msgvec[i].hdr = .{
                    .name = @ptrCast(&sockaddrs[i]),
                    .namelen = @sizeOf(linux.sockaddr.storage),
                    .iov = @ptrCast(&iovs[i]),
                    .iovlen = 1,
                    .control = if (self.is_wildcard) &ctrl_buffers[i] else null,
                    .controllen = if (self.is_wildcard) ctrl_buffers[i].len else 0,
                    .flags = 0,
                };
                msgvec[i].len = 0;
            }
        }

        var no_recvmmsg = (rx_buffers_opt == null);
        while (self.running.load(.acquire)) {
            var pfds = [2]linux.pollfd{
                .{ .fd = self.fd, .events = linux.POLL.IN, .revents = 0 },
                .{ .fd = self.stop_fd, .events = linux.POLL.IN, .revents = 0 },
            };

            const poll_rc = linux.poll(&pfds, 2, 500);
            if (linux.errno(poll_rc) != .SUCCESS or poll_rc == 0) continue;
            if ((pfds[1].revents & linux.POLL.IN) != 0) break;
            if ((pfds[0].revents & linux.POLL.IN) == 0) continue;

            if (no_recvmmsg) {
                self.fallbackSingleRecv();
                continue;
            }
            const rx_buffers = rx_buffers_opt.?;

            const count_raw = linux.recvmmsg(self.fd, &msgvec, BATCH_SIZE, linux.MSG.DONTWAIT, null);
            const recvmmsg_err = linux.errno(count_raw);
            if (recvmmsg_err == .AGAIN or recvmmsg_err == .INTR) continue;
            if (recvmmsg_err == .NOSYS) {
                no_recvmmsg = true;
                self.fallbackSingleRecv();
                continue;
            }
            if (recvmmsg_err != .SUCCESS) continue;

            const signed_count: isize = @bitCast(count_raw);
            if (signed_count <= 0) continue;

            const packets_received: usize = @min(@as(usize, @intCast(signed_count)), BATCH_SIZE);
            for (0..packets_received) |i| {
                const pkt_len = msgvec[i].len;
                const recv_ctrl_len = msgvec[i].hdr.controllen;

                if (pkt_len >= 12) {
                    const client_addr = parseSockAddrStorage(&sockaddrs[i]);
                    const query_slice = rx_buffers[i][0..pkt_len];

                    if (self.handler(self.handler_ctx, query_slice, client_addr, true, &tx_buffer)) |resp_len| {
                        if (resp_len > 0 and resp_len <= DNS_MAX_PACKET_SIZE) {
                            self.sendReply(
                                tx_buffer[0..resp_len],
                                &sockaddrs[i],
                                msgvec[i].hdr.namelen,
                                if (self.is_wildcard and recv_ctrl_len > 0) &ctrl_buffers[i] else null,
                                recv_ctrl_len,
                            );
                        }
                    }
                }

                // Reset namelen and controllen for next batch
                msgvec[i].hdr.namelen = @sizeOf(linux.sockaddr.storage);
                msgvec[i].hdr.controllen = if (self.is_wildcard) ctrl_buffers[i].len else 0;
            }
        }
    }

    fn fallbackSingleRecv(self: *UdpServer) void {
        var buf: [DNS_MAX_PACKET_SIZE]u8 = undefined;
        var resp_buf: [DNS_MAX_PACKET_SIZE]u8 = undefined;
        var from_sa: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
        var ctrl_buf: [128]u8 align(@alignOf(usize)) = undefined;

        while (self.running.load(.acquire)) {
            var iov = posix.iovec{ .base = &buf, .len = buf.len };
            var msg = linux.msghdr{
                .name = @ptrCast(&from_sa),
                .namelen = @sizeOf(linux.sockaddr.storage),
                .iov = @ptrCast(&iov),
                .iovlen = 1,
                .control = if (self.is_wildcard) &ctrl_buf else null,
                .controllen = if (self.is_wildcard) ctrl_buf.len else 0,
                .flags = 0,
            };

            const n = linux.recvmsg(self.fd, &msg, linux.MSG.DONTWAIT);
            const err = linux.errno(n);
            if (err == .AGAIN) break;
            if (err == .INTR) continue;
            if (err != .SUCCESS) break;

            const signed_n: isize = @bitCast(n);
            if (signed_n >= 12 and signed_n <= buf.len) {
                const client_addr = parseSockAddrStorage(&from_sa);
                const query_slice = buf[0..@intCast(signed_n)];
                if (self.handler(self.handler_ctx, query_slice, client_addr, true, &resp_buf)) |resp_len| {
                    if (resp_len > 0 and resp_len <= DNS_MAX_PACKET_SIZE) {
                        self.sendReply(
                            resp_buf[0..resp_len],
                            &from_sa,
                            msg.namelen,
                            if (self.is_wildcard and msg.controllen > 0) &ctrl_buf else null,
                            msg.controllen,
                        );
                    }
                }
            }
        }
    }
};

pub fn fillSockAddr(addr: SocketAddr, storage: *linux.sockaddr.storage) linux.socklen_t {
    switch (addr.ip) {
        .v4 => |v4| {
            var in: *linux.sockaddr.in = @ptrCast(@alignCast(storage));
            in.family = linux.AF.INET;
            in.port = std.mem.nativeToBig(u16, addr.port);
            @memcpy(std.mem.asBytes(&in.addr), &v4);
            return @sizeOf(linux.sockaddr.in);
        },
        .v6 => |v6| {
            var in6: *linux.sockaddr.in6 = @ptrCast(@alignCast(storage));
            in6.family = linux.AF.INET6;
            in6.port = std.mem.nativeToBig(u16, addr.port);
            in6.flowinfo = 0;
            @memcpy(&in6.addr, &v6);
            in6.scope_id = addr.scope_id orelse 0;
            return @sizeOf(linux.sockaddr.in6);
        },
    }
}

pub fn parseSockAddrStorage(storage: *const linux.sockaddr.storage) SocketAddr {
    const family = storage.family;
    if (family == linux.AF.INET) {
        const in: *const linux.sockaddr.in = @ptrCast(@alignCast(storage));
        var v4: [4]u8 = undefined;
        @memcpy(&v4, std.mem.asBytes(&in.addr));
        return SocketAddr{
            .ip = .{ .v4 = v4 },
            .port = std.mem.bigToNative(u16, in.port),
            .scope_id = null,
        };
    } else if (family == linux.AF.INET6) {
        const in6: *const linux.sockaddr.in6 = @ptrCast(@alignCast(storage));
        return SocketAddr{
            .ip = .{ .v6 = in6.addr },
            .port = std.mem.bigToNative(u16, in6.port),
            .scope_id = if (in6.scope_id != 0) in6.scope_id else null,
        };
    }
    return SocketAddr{
        .ip = .{ .v4 = .{ 0, 0, 0, 0 } },
        .port = 0,
        .scope_id = null,
    };
}

// --------------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------------

fn mockUdpHandler(
    _: *anyopaque,
    query_data: []const u8,
    _: SocketAddr,
    _: bool,
    resp_buf: []u8,
) ?usize {
    if (query_data.len < 12) return null;
    @memcpy(resp_buf[0..query_data.len], query_data);
    // Set QR bit (response)
    resp_buf[2] |= 0x80;
    return query_data.len;
}

test "UdpServer init, echo query, and deinit" {
    const allocator = std.testing.allocator;
    const addr = SocketAddr.parse("127.0.0.1:0", 0).?;

    var dummy: u8 = 0;
    const server = try UdpServer.init(
        allocator,
        addr,
        null,
        false,
        65536,
        mockUdpHandler,
        &dummy,
    );
    defer server.deinit();

    // Query our dynamically bound port using a client socket
    var bound_sa: linux.sockaddr.storage = undefined;
    var sa_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
    _ = linux.getsockname(server.fd, @ptrCast(&bound_sa), &sa_len);
    const server_addr = parseSockAddrStorage(&bound_sa);
    try std.testing.expect(server_addr.port > 0);

    const client_fd_raw = linux.socket(linux.AF.INET, linux.SOCK.DGRAM, 0);
    try std.testing.expect(linux.errno(client_fd_raw) == .SUCCESS);
    const client_fd: i32 = @intCast(client_fd_raw);
    defer _ = linux.close(client_fd);

    var target_sa: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
    const target_len = fillSockAddr(server_addr, &target_sa);

    // Standard 12-byte DNS query header
    const dns_query = [_]u8{
        0x12, 0x34, // ID
        0x01, 0x00, // Flags (standard query)
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, // ANCOUNT = 0
        0x00, 0x00, // NSCOUNT = 0
        0x00, 0x00, // ARCOUNT = 0
    };

    _ = linux.sendto(client_fd, &dns_query, dns_query.len, 0, @ptrCast(&target_sa), target_len);

    var pfd = [1]linux.pollfd{.{
        .fd = client_fd,
        .events = linux.POLL.IN,
        .revents = 0,
    }};
    const poll_res = linux.poll(&pfd, 1, 1000);
    try std.testing.expect(poll_res > 0);

    var resp_buf: [512]u8 = undefined;
    const n = linux.recvfrom(client_fd, &resp_buf, resp_buf.len, 0, null, null);
    try std.testing.expect(n >= 12);
    // Response QR bit must be set
    try std.testing.expect((resp_buf[2] & 0x80) != 0);
    try std.testing.expectEqual(@as(u8, 0x12), resp_buf[0]);
    try std.testing.expectEqual(@as(u8, 0x34), resp_buf[1]);
}

test "UdpServer wildcard 0.0.0.0 with IP_PKTINFO and large buffer clamp" {
    const allocator = std.testing.allocator;
    const addr = SocketAddr.parse("0.0.0.0:0", 0).?;

    var dummy: u8 = 0;
    const server = try UdpServer.init(
        allocator,
        addr,
        null,
        false,
        @as(usize, std.math.maxInt(c_int)) + 1024,
        mockUdpHandler,
        &dummy,
    );
    defer server.deinit();

    var bound_sa: linux.sockaddr.storage = undefined;
    var sa_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
    _ = linux.getsockname(server.fd, @ptrCast(&bound_sa), &sa_len);
    const bound_port = parseSockAddrStorage(&bound_sa).port;
    try std.testing.expect(bound_port > 0);

    const client_fd_raw = linux.socket(linux.AF.INET, linux.SOCK.DGRAM, 0);
    try std.testing.expect(linux.errno(client_fd_raw) == .SUCCESS);
    const client_fd: i32 = @intCast(client_fd_raw);
    defer _ = linux.close(client_fd);

    const target_sa_addr = SocketAddr.parse("127.0.0.1:0", bound_port).?;
    var target_sa: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
    const target_len = fillSockAddr(.{ .ip = target_sa_addr.ip, .port = bound_port }, &target_sa);

    const dns_query = [_]u8{ 0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    _ = linux.sendto(client_fd, &dns_query, dns_query.len, 0, @ptrCast(&target_sa), target_len);

    var pfd = [1]linux.pollfd{.{ .fd = client_fd, .events = linux.POLL.IN, .revents = 0 }};
    try std.testing.expect(linux.poll(&pfd, 1, 1000) > 0);

    var resp_buf: [128]u8 = undefined;
    const n = linux.recvfrom(client_fd, &resp_buf, resp_buf.len, 0, null, null);
    try std.testing.expect(n >= 12);
    try std.testing.expectEqual(@as(u8, 0xab), resp_buf[0]);
    try std.testing.expectEqual(@as(u8, 0xcd), resp_buf[1]);
    try std.testing.expect((resp_buf[2] & 0x80) != 0);
}
