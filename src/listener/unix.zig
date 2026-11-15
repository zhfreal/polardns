//! Unix Domain Socket Listeners (Stream and Datagram) for PolarDNS.
//!
//! Supports:
//! - Unix Stream Sockets (`unix:/path/to/socket`): RFC 1035 2-byte framing
//! - Unix Datagram Sockets (`unixgram:/path/to/socket`): raw DNS datagrams
//! - Automatic unlinking of stale socket files before binding

const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const iface_watcher = @import("../iface_watcher.zig");
const SocketAddr = iface_watcher.SocketAddr;

pub const DNS_MAX_PACKET_SIZE: usize = 4096;

pub const UnixQueryHandlerFn = *const fn (
    ctx: *anyopaque,
    query_data: []const u8,
    client_addr: SocketAddr,
    resp_buf: []u8,
) ?usize;

pub fn unlinkFile(path: []const u8) void {
    if (path.len >= 256) return;
    var buf: [256]u8 = undefined;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    _ = linux.unlink(@ptrCast(&buf));
}

pub const UnixStreamServer = struct {
    fd: i32,
    path: []const u8,
    running: std.atomic.Value(bool),
    thread: ?std.Thread = null,
    handler: UnixQueryHandlerFn,
    handler_ctx: *anyopaque,
    allocator: std.mem.Allocator,

    pub fn init(
        allocator: std.mem.Allocator,
        path_raw: []const u8,
        handler: UnixQueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*UnixStreamServer {
        const path = if (std.mem.startsWith(u8, path_raw, "unix:"))
            path_raw["unix:".len..]
        else
            path_raw;

        if (path.len == 0 or path.len >= 108) return error.InvalidPath;

        // Unlink previous socket file if exists
        unlinkFile(path);

        const fd_raw = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        if (posix.errno(fd_raw) != .SUCCESS) return error.SocketCreationFailed;
        const fd: i32 = @intCast(fd_raw);
        errdefer _ = linux.close(fd);

        var addr_un: linux.sockaddr.un = std.mem.zeroes(linux.sockaddr.un);
        addr_un.family = linux.AF.UNIX;
        @memcpy(addr_un.path[0..path.len], path);

        const bind_rc = linux.bind(fd, @ptrCast(&addr_un), @sizeOf(linux.sockaddr.un));
        if (posix.errno(bind_rc) != .SUCCESS) return error.BindFailed;

        const listen_rc = linux.listen(fd, 128);
        if (posix.errno(listen_rc) != .SUCCESS) return error.ListenFailed;

        const self = try allocator.create(UnixStreamServer);
        self.* = .{
            .fd = fd,
            .path = try allocator.dupe(u8, path),
            .running = std.atomic.Value(bool).init(true),
            .thread = null,
            .handler = handler,
            .handler_ctx = handler_ctx,
            .allocator = allocator,
        };

        self.thread = try std.Thread.spawn(.{}, acceptLoop, .{self});
        return self;
    }

    pub fn deinit(self: *UnixStreamServer) void {
        self.running.store(false, .release);
        _ = linux.close(self.fd);
        if (self.thread) |t| {
            t.join();
        }
        unlinkFile(self.path);
        self.allocator.free(self.path);
        self.allocator.destroy(self);
    }

    fn acceptLoop(self: *UnixStreamServer) void {
        const dummy_addr = SocketAddr{
            .ip = .{ .v4 = .{ 0, 0, 0, 0 } },
            .port = 0,
        };

        while (self.running.load(.acquire)) {
            var pfd = [1]linux.pollfd{.{
                .fd = self.fd,
                .events = linux.POLL.IN,
                .revents = 0,
            }};

            const poll_rc = linux.poll(&pfd, 1, 500);
            if (poll_rc <= 0) continue;

            const client_fd_raw = linux.accept(self.fd, null, null);
            const signed_fd: isize = @bitCast(client_fd_raw);
            if (signed_fd < 0) continue;
            const client_fd: i32 = @intCast(signed_fd);

            const ClientArgs = struct {
                server: *UnixStreamServer,
                client_fd: i32,
                client_addr: SocketAddr,
            };
            const args = ClientArgs{
                .server = self,
                .client_fd = client_fd,
                .client_addr = dummy_addr,
            };

            const t = std.Thread.spawn(.{}, handleClient, .{args}) catch {
                _ = linux.close(client_fd);
                continue;
            };
            t.detach();
        }
    }

    fn handleClient(args: anytype) void {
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

            const poll_rc = linux.poll(&pfd, 1, 10000); // 10s idle timeout
            if (poll_rc <= 0) break;

            var len_bytes: [2]u8 = undefined;
            if (!readExact(client_fd, &len_bytes)) break;

            const query_len = (@as(usize, len_bytes[0]) << 8) | @as(usize, len_bytes[1]);
            if (query_len < 12 or query_len > DNS_MAX_PACKET_SIZE) break;

            if (!readExact(client_fd, query_buf[0..query_len])) break;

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

pub const UnixDatagramServer = struct {
    fd: i32,
    path: []const u8,
    running: std.atomic.Value(bool),
    thread: ?std.Thread = null,
    handler: UnixQueryHandlerFn,
    handler_ctx: *anyopaque,
    allocator: std.mem.Allocator,

    pub fn init(
        allocator: std.mem.Allocator,
        path_raw: []const u8,
        handler: UnixQueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*UnixDatagramServer {
        const path = if (std.mem.startsWith(u8, path_raw, "unixgram:"))
            path_raw["unixgram:".len..]
        else
            path_raw;

        if (path.len == 0 or path.len >= 108) return error.InvalidPath;

        unlinkFile(path);

        const fd_raw = linux.socket(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
        if (posix.errno(fd_raw) != .SUCCESS) return error.SocketCreationFailed;
        const fd: i32 = @intCast(fd_raw);
        errdefer _ = linux.close(fd);

        var addr_un: linux.sockaddr.un = std.mem.zeroes(linux.sockaddr.un);
        addr_un.family = linux.AF.UNIX;
        @memcpy(addr_un.path[0..path.len], path);

        const bind_rc = linux.bind(fd, @ptrCast(&addr_un), @sizeOf(linux.sockaddr.un));
        if (posix.errno(bind_rc) != .SUCCESS) return error.BindFailed;

        const self = try allocator.create(UnixDatagramServer);
        self.* = .{
            .fd = fd,
            .path = try allocator.dupe(u8, path),
            .running = std.atomic.Value(bool).init(true),
            .thread = null,
            .handler = handler,
            .handler_ctx = handler_ctx,
            .allocator = allocator,
        };

        self.thread = try std.Thread.spawn(.{}, workerLoop, .{self});
        return self;
    }

    pub fn deinit(self: *UnixDatagramServer) void {
        self.running.store(false, .release);
        _ = linux.close(self.fd);
        if (self.thread) |t| {
            t.join();
        }
        unlinkFile(self.path);
        self.allocator.free(self.path);
        self.allocator.destroy(self);
    }

    fn workerLoop(self: *UnixDatagramServer) void {
        var query_buf: [DNS_MAX_PACKET_SIZE]u8 = undefined;
        var resp_buf: [DNS_MAX_PACKET_SIZE]u8 = undefined;
        var peer_sa: linux.sockaddr.un = std.mem.zeroes(linux.sockaddr.un);
        var sa_len: linux.socklen_t = @sizeOf(linux.sockaddr.un);

        const dummy_addr = SocketAddr{
            .ip = .{ .v4 = .{ 0, 0, 0, 0 } },
            .port = 0,
        };

        while (self.running.load(.acquire)) {
            var pfd = [1]linux.pollfd{.{
                .fd = self.fd,
                .events = linux.POLL.IN,
                .revents = 0,
            }};

            const poll_rc = linux.poll(&pfd, 1, 500);
            if (poll_rc <= 0) continue;

            sa_len = @sizeOf(linux.sockaddr.un);
            const n = linux.recvfrom(self.fd, &query_buf, query_buf.len, 0, @ptrCast(&peer_sa), &sa_len);
            const signed_n: isize = @bitCast(n);
            if (signed_n < 12) continue;

            const query_len: usize = @intCast(n);
            if (self.handler(self.handler_ctx, query_buf[0..query_len], dummy_addr, &resp_buf)) |resp_len| {
                if (resp_len > 0 and sa_len > 2) {
                    _ = linux.sendto(self.fd, &resp_buf, resp_len, 0, @ptrCast(&peer_sa), sa_len);
                }
            }
        }
    }
};

// --------------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------------

fn mockUnixHandler(
    _: *anyopaque,
    query_data: []const u8,
    _: SocketAddr,
    resp_buf: []u8,
) ?usize {
    if (query_data.len < 12) return null;
    @memcpy(resp_buf[0..query_data.len], query_data);
    resp_buf[2] |= 0x80; // QR
    return query_data.len;
}

test "UnixStreamServer query and response" {
    const allocator = std.testing.allocator;
    const test_sock = "/tmp/test_dns_stream.sock";

    var dummy: u8 = 0;
    const server = try UnixStreamServer.init(allocator, test_sock, mockUnixHandler, &dummy);
    defer server.deinit();

    const client_fd_raw = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM, 0);
    try std.testing.expect(posix.errno(client_fd_raw) == .SUCCESS);
    const client_fd: i32 = @intCast(client_fd_raw);
    defer _ = linux.close(client_fd);

    var target_sa: linux.sockaddr.un = std.mem.zeroes(linux.sockaddr.un);
    target_sa.family = linux.AF.UNIX;
    @memcpy(target_sa.path[0..test_sock.len], test_sock);

    const connect_rc = linux.connect(client_fd, @ptrCast(&target_sa), @sizeOf(linux.sockaddr.un));
    try std.testing.expect(posix.errno(connect_rc) == .SUCCESS);

    const raw_dns = [_]u8{ 0x99, 0x88, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    const prefix = [2]u8{ 0, raw_dns.len };
    _ = linux.write(client_fd, &prefix, 2);
    _ = linux.write(client_fd, &raw_dns, raw_dns.len);

    var resp_prefix: [2]u8 = undefined;
    _ = linux.read(client_fd, &resp_prefix, 2);
    const resp_len = (@as(usize, resp_prefix[0]) << 8) | @as(usize, resp_prefix[1]);
    try std.testing.expectEqual(raw_dns.len, resp_len);

    var resp_buf: [12]u8 = undefined;
    _ = linux.read(client_fd, &resp_buf, 12);
    try std.testing.expectEqual(@as(u8, 0x99), resp_buf[0]);
    try std.testing.expect((resp_buf[2] & 0x80) != 0);
}

test "UnixDatagramServer query and response" {
    const allocator = std.testing.allocator;
    const srv_sock = "/tmp/test_dns_dgram_srv.sock";
    const cli_sock = "/tmp/test_dns_dgram_cli.sock";

    var dummy: u8 = 0;
    const server = try UnixDatagramServer.init(allocator, srv_sock, mockUnixHandler, &dummy);
    defer server.deinit();

    unlinkFile(cli_sock);
    defer unlinkFile(cli_sock);

    const client_fd_raw = linux.socket(linux.AF.UNIX, linux.SOCK.DGRAM, 0);
    try std.testing.expect(posix.errno(client_fd_raw) == .SUCCESS);
    const client_fd: i32 = @intCast(client_fd_raw);
    defer _ = linux.close(client_fd);

    var client_sa: linux.sockaddr.un = std.mem.zeroes(linux.sockaddr.un);
    client_sa.family = linux.AF.UNIX;
    @memcpy(client_sa.path[0..cli_sock.len], cli_sock);
    const bind_rc = linux.bind(client_fd, @ptrCast(&client_sa), @sizeOf(linux.sockaddr.un));
    try std.testing.expect(posix.errno(bind_rc) == .SUCCESS);

    var srv_sa: linux.sockaddr.un = std.mem.zeroes(linux.sockaddr.un);
    srv_sa.family = linux.AF.UNIX;
    @memcpy(srv_sa.path[0..srv_sock.len], srv_sock);

    const raw_dns = [_]u8{ 0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    _ = linux.sendto(client_fd, &raw_dns, raw_dns.len, 0, @ptrCast(&srv_sa), @sizeOf(linux.sockaddr.un));

    var pfd = [1]linux.pollfd{.{
        .fd = client_fd,
        .events = linux.POLL.IN,
        .revents = 0,
    }};
    const poll_rc = linux.poll(&pfd, 1, 1000);
    try std.testing.expect(poll_rc > 0);

    var resp_buf: [128]u8 = undefined;
    const n = linux.recvfrom(client_fd, &resp_buf, resp_buf.len, 0, null, null);
    try std.testing.expect(n >= 12);
    try std.testing.expectEqual(@as(u8, 0x11), resp_buf[0]);
    try std.testing.expect((resp_buf[2] & 0x80) != 0);
}
