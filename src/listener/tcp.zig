//! High-Performance TCP DNS Server for PolarDNS.
//!
//! Features:
//! - Standard RFC 1035 2-byte big-endian framing
//! - TCP keepalive configuration (TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_KEEPCNT)
//! - TCP_NODELAY optimization
//! - Connection reuse and pipelining
//! - Clean teardown and graceful shutdown

const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const iface_watcher = @import("../iface_watcher.zig");
const IpAddr = iface_watcher.IpAddr;
const SocketAddr = iface_watcher.SocketAddr;
const udp = @import("udp.zig");

pub const DNS_MAX_PACKET_SIZE: usize = 4096;
pub const SERVER_TCP_KEEPALIVE_IDLE_SECS: c_int = 60;
pub const SERVER_TCP_KEEPALIVE_INTVL_SECS: c_int = 10;
pub const SERVER_TCP_KEEPALIVE_CNT: c_int = 3;

pub const TcpQueryHandlerFn = *const fn (
    ctx: *anyopaque,
    query_data: []const u8,
    client_addr: SocketAddr,
    resp_buf: []u8,
) ?usize;

pub const TcpServer = struct {
    fd: i32,
    addr: SocketAddr,
    iface: ?[]const u8,
    running: std.atomic.Value(bool),
    accept_thread: ?std.Thread = null,
    handler: TcpQueryHandlerFn,
    handler_ctx: *anyopaque,
    idle_timeout_ms: u32,
    allocator: std.mem.Allocator,

    pub fn init(
        allocator: std.mem.Allocator,
        addr: SocketAddr,
        iface: ?[]const u8,
        reuse_port: bool,
        idle_timeout_ms: u32,
        handler: TcpQueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*TcpServer {
        const is_v6 = (addr.ip == .v6);
        const domain: u32 = if (is_v6) linux.AF.INET6 else linux.AF.INET;
        const sock_type: u32 = linux.SOCK.STREAM | linux.SOCK.CLOEXEC;

        const fd_raw = linux.socket(domain, sock_type, 0);
        if (posix.errno(fd_raw) != .SUCCESS) {
            return error.SocketCreationFailed;
        }
        const fd: i32 = @intCast(fd_raw);
        errdefer _ = linux.close(fd);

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

        // 5. Interface binding
        if (iface) |dev| {
            if (dev.len > 0 and dev.len < 16) {
                var ifr_buf: [16]u8 = std.mem.zeroes([16]u8);
                @memcpy(ifr_buf[0..dev.len], dev);
                _ = posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.BINDTODEVICE, ifr_buf[0 .. dev.len + 1]) catch {};
            }
        }

        // 6. Bind
        var sa_storage: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
        const sa_len = udp.fillSockAddr(addr, &sa_storage);

        const bind_rc = linux.bind(fd, @ptrCast(&sa_storage), sa_len);
        const err = posix.errno(bind_rc);
        if (err != .SUCCESS) {
            return switch (err) {
                .ADDRINUSE => error.AddressInUse,
                .ADDRNOTAVAIL => error.AddressNotAvailable,
                .ACCES, .PERM => error.AccessDenied,
                else => error.BindFailed,
            };
        }

        // 7. Listen
        const listen_rc = linux.listen(fd, 128);
        if (posix.errno(listen_rc) != .SUCCESS) {
            return error.ListenFailed;
        }

        const self = try allocator.create(TcpServer);
        self.* = .{
            .fd = fd,
            .addr = addr,
            .iface = if (iface) |i| try allocator.dupe(u8, i) else null,
            .running = std.atomic.Value(bool).init(true),
            .accept_thread = null,
            .handler = handler,
            .handler_ctx = handler_ctx,
            .idle_timeout_ms = if (idle_timeout_ms > 0) idle_timeout_ms else 10000,
            .allocator = allocator,
        };

        self.accept_thread = try std.Thread.spawn(.{}, acceptLoop, .{self});
        return self;
    }

    pub fn deinit(self: *TcpServer) void {
        self.running.store(false, .release);
        _ = linux.close(self.fd);
        if (self.accept_thread) |t| {
            t.join();
        }
        if (self.iface) |i| {
            self.allocator.free(i);
        }
        self.allocator.destroy(self);
    }

    fn acceptLoop(self: *TcpServer) void {
        while (self.running.load(.acquire)) {
            var pfd = [1]linux.pollfd{.{
                .fd = self.fd,
                .events = linux.POLL.IN,
                .revents = 0,
            }};

            const poll_rc = linux.poll(&pfd, 1, 500);
            if (poll_rc <= 0) continue;

            var client_sa: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
            var sa_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);

            const client_fd_raw = linux.accept(self.fd, @ptrCast(&client_sa), &sa_len);
            const signed_fd: isize = @bitCast(client_fd_raw);
            if (signed_fd < 0) continue;
            const client_fd: i32 = @intCast(signed_fd);

            // Configure TCP Keepalive
            const opt_one: c_int = 1;
            _ = posix.setsockopt(client_fd, posix.SOL.SOCKET, posix.SO.KEEPALIVE, std.mem.asBytes(&opt_one)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.KEEPIDLE, std.mem.asBytes(&SERVER_TCP_KEEPALIVE_IDLE_SECS)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.KEEPINTVL, std.mem.asBytes(&SERVER_TCP_KEEPALIVE_INTVL_SECS)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.KEEPCNT, std.mem.asBytes(&SERVER_TCP_KEEPALIVE_CNT)) catch {};

            // Configure TCP_NODELAY
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.NODELAY, std.mem.asBytes(&opt_one)) catch {};

            const client_addr = udp.parseSockAddrStorage(&client_sa);

            // Spawn client handler thread
            const ClientArgs = struct {
                server: *TcpServer,
                client_fd: i32,
                client_addr: SocketAddr,
            };
            const args = ClientArgs{
                .server = self,
                .client_fd = client_fd,
                .client_addr = client_addr,
            };

            const t = std.Thread.spawn(.{}, handleClientConnection, .{args}) catch {
                _ = linux.close(client_fd);
                continue;
            };
            t.detach();
        }
    }

    fn handleClientConnection(args: anytype) void {
        const self = args.server;
        const client_fd = args.client_fd;
        const client_addr = args.client_addr;
        defer _ = linux.close(client_fd);

        var query_buf: [DNS_MAX_PACKET_SIZE]u8 = undefined;
        var resp_buf: [DNS_MAX_PACKET_SIZE]u8 = undefined;

        while (self.running.load(.acquire)) {
            var pfd = [1]linux.pollfd{.{
                .fd = client_fd,
                .events = linux.POLL.IN,
                .revents = 0,
            }};

            const poll_rc = linux.poll(&pfd, 1, @intCast(self.idle_timeout_ms));
            if (poll_rc <= 0) break; // Timeout or closed

            // 1. Read 2-byte big-endian length prefix
            var len_bytes: [2]u8 = undefined;
            if (!readExact(client_fd, &len_bytes)) break;

            const query_len = (@as(usize, len_bytes[0]) << 8) | @as(usize, len_bytes[1]);
            if (query_len < 12 or query_len > DNS_MAX_PACKET_SIZE) break;

            // 2. Read query payload
            if (!readExact(client_fd, query_buf[0..query_len])) break;

            // 3. Process query
            if (self.handler(self.handler_ctx, query_buf[0..query_len], client_addr, &resp_buf)) |resp_len| {
                if (resp_len > 0 and resp_len <= DNS_MAX_PACKET_SIZE) {
                    const resp_len_u16: u16 = @intCast(resp_len);
                    const prefix = [2]u8{ @intCast(resp_len_u16 >> 8), @intCast(resp_len_u16 & 0xFF) };
                    if (!writeAll(client_fd, &prefix)) break;
                    if (!writeAll(client_fd, resp_buf[0..resp_len])) break;
                }
            }
        }
    }

    fn readExact(fd: i32, dest: []u8) bool {
        var total_read: usize = 0;
        while (total_read < dest.len) {
            const n = linux.read(fd, dest[total_read..].ptr, dest.len - total_read);
            if (posix.errno(n) != .SUCCESS or n <= 0) return false;
            total_read += @intCast(n);
        }
        return true;
    }

    fn writeAll(fd: i32, data: []const u8) bool {
        var total_written: usize = 0;
        while (total_written < data.len) {
            const n = linux.write(fd, data[total_written..].ptr, data.len - total_written);
            if (posix.errno(n) != .SUCCESS or n <= 0) return false;
            total_written += @intCast(n);
        }
        return true;
    }
};

// --------------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------------

fn mockTcpHandler(
    _: *anyopaque,
    query_data: []const u8,
    _: SocketAddr,
    resp_buf: []u8,
) ?usize {
    if (query_data.len < 12) return null;
    @memcpy(resp_buf[0..query_data.len], query_data);
    resp_buf[2] |= 0x80; // QR bit
    return query_data.len;
}

test "TcpServer 2-byte framing query and response" {
    const allocator = std.testing.allocator;
    const addr = SocketAddr.parse("127.0.0.1:0", 0).?;

    var dummy: u8 = 0;
    const server = try TcpServer.init(
        allocator,
        addr,
        null,
        false,
        5000,
        mockTcpHandler,
        &dummy,
    );
    defer server.deinit();

    var bound_sa: linux.sockaddr.storage = undefined;
    var sa_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
    _ = linux.getsockname(server.fd, @ptrCast(&bound_sa), &sa_len);
    const server_addr = udp.parseSockAddrStorage(&bound_sa);
    try std.testing.expect(server_addr.port > 0);

    const client_fd_raw = linux.socket(linux.AF.INET, linux.SOCK.STREAM, 0);
    try std.testing.expect(posix.errno(client_fd_raw) == .SUCCESS);
    const client_fd: i32 = @intCast(client_fd_raw);
    defer _ = linux.close(client_fd);

    var target_sa: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
    const target_len = udp.fillSockAddr(server_addr, &target_sa);

    const connect_rc = linux.connect(client_fd, @ptrCast(&target_sa), target_len);
    try std.testing.expect(posix.errno(connect_rc) == .SUCCESS);

    // DNS Query with 2-byte length prefix
    const raw_dns = [_]u8{
        0x56, 0x78, // ID
        0x01, 0x00, // Flags
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, // ANCOUNT = 0
        0x00, 0x00, // NSCOUNT = 0
        0x00, 0x00, // ARCOUNT = 0
    };
    const prefix = [2]u8{ 0, raw_dns.len };

    _ = linux.write(client_fd, &prefix, 2);
    _ = linux.write(client_fd, &raw_dns, raw_dns.len);

    var resp_prefix: [2]u8 = undefined;
    var total_read: usize = 0;
    while (total_read < 2) {
        const n = linux.read(client_fd, resp_prefix[total_read..].ptr, 2 - total_read);
        try std.testing.expect(n > 0);
        total_read += @intCast(n);
    }
    const resp_len = (@as(usize, resp_prefix[0]) << 8) | @as(usize, resp_prefix[1]);
    try std.testing.expectEqual(raw_dns.len, resp_len);

    var resp_data: [12]u8 = undefined;
    total_read = 0;
    while (total_read < resp_len) {
        const n = linux.read(client_fd, resp_data[total_read..].ptr, resp_len - total_read);
        try std.testing.expect(n > 0);
        total_read += @intCast(n);
    }

    try std.testing.expectEqual(@as(u8, 0x56), resp_data[0]);
    try std.testing.expectEqual(@as(u8, 0x78), resp_data[1]);
    try std.testing.expect((resp_data[2] & 0x80) != 0);
}
