//! High-Performance UDP DNS Server for PolarDNS.
//!
//! Features:
//! - Multi-packet batch I/O using Linux `recvmmsg` and `sendmmsg`
//! - Fallback to standard `recvfrom` and `sendto`
//! - SO_REUSEPORT support for multi-worker scaling
//! - Configurable receive and send buffer sizes

const std = @import("std");
const linux = std.os.linux;
const iface_watcher = @import("../iface_watcher.zig");
const IpAddr = iface_watcher.IpAddr;
const SocketAddr = iface_watcher.SocketAddr;

pub const DNS_MAX_PACKET_SIZE: usize = 4096;
pub const BATCH_SIZE: usize = 16;

pub const QueryHandlerFn = *const fn (
    ctx: *anyopaque,
    query_data: []const u8,
    client_addr: SocketAddr,
    resp_buf: []u8,
) ?usize;

pub const UdpServer = struct {
    fd: i32,
    addr: SocketAddr,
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
        const sock_type: u32 = linux.SOCK.DGRAM | linux.SOCK.CLOEXEC;

        const fd_raw = linux.socket(domain, sock_type, 0);
        if (std.posix.errno(fd_raw) != .SUCCESS) {
            return error.SocketCreationFailed;
        }
        const fd: i32 = @intCast(fd_raw);
        errdefer _ = linux.close(fd);

        const posix = std.posix;
        // 1. SO_REUSEADDR
        const opt_one: c_int = 1;
        _ = posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.REUSEADDR, std.mem.asBytes(&opt_one)) catch {};

        // 2. SO_REUSEPORT
        if (reuse_port) {
            _ = posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.REUSEPORT, std.mem.asBytes(&opt_one)) catch {};
        }

        // 3. IPV6_V6ONLY
        if (is_v6) {
            _ = posix.setsockopt(fd, posix.IPPROTO.IPV6, posix.IPV6.V6ONLY, std.mem.asBytes(&opt_one)) catch {};
        }

        // 4. IP_FREEBIND
        if (is_v6) {
            _ = posix.setsockopt(fd, posix.IPPROTO.IPV6, posix.IPV6.FREEBIND, std.mem.asBytes(&opt_one)) catch {};
        } else {
            _ = posix.setsockopt(fd, posix.IPPROTO.IP, posix.IP.FREEBIND, std.mem.asBytes(&opt_one)) catch {};
        }

        // 5. Interface binding (SO_BINDTODEVICE)
        if (iface) |dev| {
            if (dev.len > 0 and dev.len < 16) {
                var ifr_buf: [16]u8 = std.mem.zeroes([16]u8);
                @memcpy(ifr_buf[0..dev.len], dev);
                _ = posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.BINDTODEVICE, ifr_buf[0 .. dev.len + 1]) catch {};
            }
        }

        // 6. Buffer sizes
        if (buffer_size > 0) {
            const buf_int: c_int = @intCast(buffer_size);
            _ = posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVBUF, std.mem.asBytes(&buf_int)) catch {};
            _ = posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&buf_int)) catch {};
        }

        // 7. Bind
        var sa_storage: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
        const sa_len = fillSockAddr(addr, &sa_storage);

        const bind_rc = linux.bind(fd, @ptrCast(&sa_storage), sa_len);
        const err = std.posix.errno(bind_rc);
        if (err != .SUCCESS) {
            return switch (err) {
                .ADDRINUSE => error.AddressInUse,
                .ADDRNOTAVAIL => error.AddressNotAvailable,
                .ACCES, .PERM => error.AccessDenied,
                else => error.BindFailed,
            };
        }

        const self = try allocator.create(UdpServer);
        self.* = .{
            .fd = fd,
            .addr = addr,
            .iface = if (iface) |i| try allocator.dupe(u8, i) else null,
            .running = std.atomic.Value(bool).init(true),
            .thread = null,
            .handler = handler,
            .handler_ctx = handler_ctx,
            .allocator = allocator,
        };

        self.thread = try std.Thread.spawn(.{}, workerLoop, .{self});
        return self;
    }

    pub fn deinit(self: *UdpServer) void {
        self.running.store(false, .release);
        _ = linux.close(self.fd);
        if (self.thread) |t| {
            t.join();
        }
        if (self.iface) |i| {
            self.allocator.free(i);
        }
        self.allocator.destroy(self);
    }

    fn workerLoop(self: *UdpServer) void {
        var rx_buffers: [BATCH_SIZE][DNS_MAX_PACKET_SIZE]u8 = undefined;
        var tx_buffers: [BATCH_SIZE][DNS_MAX_PACKET_SIZE]u8 = undefined;
        var sockaddrs: [BATCH_SIZE]linux.sockaddr.storage = undefined;
        var iovs: [BATCH_SIZE]std.posix.iovec = undefined;
        var msgvec: [BATCH_SIZE]linux.mmsghdr = undefined;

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
                .control = null,
                .controllen = 0,
                .flags = 0,
            };
            msgvec[i].len = 0;
        }

        while (self.running.load(.acquire)) {
            var pfd = [1]linux.pollfd{.{
                .fd = self.fd,
                .events = linux.POLL.IN,
                .revents = 0,
            }};

            const poll_rc = linux.poll(&pfd, 1, 500);
            if (poll_rc <= 0) continue;

            const count_raw = linux.recvmmsg(self.fd, &msgvec, BATCH_SIZE, linux.MSG.DONTWAIT, null);
            const signed_count: isize = @bitCast(count_raw);
            if (signed_count <= 0) {
                // If recvmmsg failed, fallback to single recvfrom
                self.fallbackSingleRecv();
                continue;
            }

            const packets_received: usize = @min(@as(usize, @intCast(signed_count)), BATCH_SIZE);
            for (0..packets_received) |i| {
                const pkt_len = msgvec[i].len;
                if (pkt_len < 12) continue; // Minimal DNS header is 12 bytes

                const client_addr = parseSockAddrStorage(&sockaddrs[i]);
                const query_slice = rx_buffers[i][0..pkt_len];

                if (self.handler(self.handler_ctx, query_slice, client_addr, &tx_buffers[i])) |resp_len| {
                    if (resp_len > 0) {
                        _ = linux.sendto(
                            self.fd,
                            tx_buffers[i][0..resp_len].ptr,
                            resp_len,
                            0,
                            @ptrCast(&sockaddrs[i]),
                            msgvec[i].hdr.namelen,
                        );
                    }
                }

                // Reset namelen for next batch
                msgvec[i].hdr.namelen = @sizeOf(linux.sockaddr.storage);
            }
        }
    }

    fn fallbackSingleRecv(self: *UdpServer) void {
        var buf: [DNS_MAX_PACKET_SIZE]u8 = undefined;
        var resp_buf: [DNS_MAX_PACKET_SIZE]u8 = undefined;
        var from_sa: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
        var from_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);

        const n = linux.recvfrom(
            self.fd,
            &buf,
            buf.len,
            0,
            @ptrCast(&from_sa),
            &from_len,
        );

        const signed_n: isize = @bitCast(n);
        if (signed_n >= 12 and signed_n <= buf.len) {
            const client_addr = parseSockAddrStorage(&from_sa);
            const query_slice = buf[0..@intCast(signed_n)];
            if (self.handler(self.handler_ctx, query_slice, client_addr, &resp_buf)) |resp_len| {
                if (resp_len > 0) {
                    _ = linux.sendto(
                        self.fd,
                        resp_buf[0..resp_len].ptr,
                        resp_len,
                        0,
                        @ptrCast(&from_sa),
                        from_len,
                    );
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
    try std.testing.expect(std.posix.errno(client_fd_raw) == .SUCCESS);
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
