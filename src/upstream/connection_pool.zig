//! TCP persistent connection pool with keepalive and dead connection detection.

const std = @import("std");
const utils = @import("../utils.zig");
const timer = @import("../timer.zig");
const net = utils.net;

pub const DEFAULT_MAX_CONNS_PER_UPSTREAM: usize = 16;
pub const DEFAULT_TCP_IDLE_TIMEOUT_MS: u64 = 10000;
pub const DEFAULT_TCP_CONNECT_TIMEOUT_MS: u64 = 2000;

pub const TCP_NODELAY: u32 = 1;
pub const TCP_KEEPIDLE: u32 = 4;
pub const TCP_KEEPINTVL: u32 = 5;
pub const TCP_KEEPCNT: u32 = 6;

/// Represents an active TCP socket connection.
pub const TcpConnection = struct {
    fd: std.posix.system.fd_t,
    last_used_ms: i64,

    /// Check if the remote peer has closed or reset the connection,
    /// or if unexpected unread bytes are pending on an idle socket.
    pub fn isDead(self: TcpConnection) bool {
        var pfd = [_]std.posix.pollfd{
            .{
                .fd = self.fd,
                .events = std.posix.POLL.IN | std.posix.POLL.ERR | std.posix.POLL.HUP,
                .revents = 0,
            },
        };

        const poll_res = std.posix.poll(&pfd, 0) catch return true;
        if (poll_res > 0) {
            // Connection reset or hangup
            if (pfd[0].revents & (std.posix.POLL.ERR | std.posix.POLL.HUP) != 0) {
                return true;
            }
            // Readable: check if EOF or stray data
            if (pfd[0].revents & std.posix.POLL.IN != 0) {
                var buf: [1]u8 = undefined;
                const rc = std.posix.system.recv(
                    self.fd,
                    &buf,
                    1,
                    std.posix.MSG.PEEK | std.posix.MSG.DONTWAIT,
                );
                const err = std.posix.errno(rc);
                if (err != .SUCCESS) return true;
                if (rc == 0) return true; // EOF received
                if (rc > 0) return true; // Unexpected unread bytes on idle connection
            }
        }
        return false;
    }

    /// Safely close the underlying socket.
    pub fn close(self: TcpConnection) void {
        _ = std.posix.system.close(self.fd);
    }
};

/// Configure TCP socket with NODELAY, non-blocking, and keepalive.
pub fn configureTcpSocket(
    fd: std.posix.system.fd_t,
    is_ipv6: bool,
    mark: ?u32,
    enable_keepalive: bool,
) !void {
    try utils.configureOutboundSocket(fd, is_ipv6, mark, null);

    const one: c_int = 1;
    // Set TCP_NODELAY
    _ = std.posix.setsockopt(fd, std.posix.IPPROTO.TCP, TCP_NODELAY, std.mem.asBytes(&one)) catch {};

    if (enable_keepalive) {
        // Enable SO_KEEPALIVE
        _ = std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.KEEPALIVE, std.mem.asBytes(&one)) catch {};

        // 60s keepalive idle, 10s interval, 3 probes
        const idle: c_int = 60;
        const intvl: c_int = 10;
        const cnt: c_int = 3;
        _ = std.posix.setsockopt(fd, std.posix.IPPROTO.TCP, TCP_KEEPIDLE, std.mem.asBytes(&idle)) catch {};
        _ = std.posix.setsockopt(fd, std.posix.IPPROTO.TCP, TCP_KEEPINTVL, std.mem.asBytes(&intvl)) catch {};
        _ = std.posix.setsockopt(fd, std.posix.IPPROTO.TCP, TCP_KEEPCNT, std.mem.asBytes(&cnt)) catch {};
    }
}

/// Establish a non-blocking TCP connection with a specified timeout.
pub fn connectNonBlocking(
    addr: net.IpAddress,
    mark: ?u32,
    timeout_ms: u64,
) !TcpConnection {
    const is_ipv6 = (addr == .ip6);
    const family: u32 = if (is_ipv6) std.posix.AF.INET6 else std.posix.AF.INET;

    const sock_rc = std.posix.system.socket(family, std.posix.SOCK.STREAM, 0);
    if (std.posix.errno(sock_rc) != .SUCCESS) return error.SocketCreateFailed;
    const fd: std.posix.system.fd_t = @intCast(sock_rc);
    errdefer _ = std.posix.system.close(fd);

    try configureTcpSocket(fd, is_ipv6, mark, true);

    const sa_res = utils.toSockaddr(addr);
    const deadline_ms = timer.nowMs() + @as(i64, @intCast(@min(timeout_ms, std.math.maxInt(i32))));

    var conn_err: std.posix.E = .SUCCESS;
    while (true) {
        const conn_rc = std.posix.system.connect(fd, &sa_res.sa.any, sa_res.len);
        conn_err = std.posix.errno(conn_rc);
        if (conn_err == .INTR) {
            if (timer.nowMs() >= deadline_ms) return error.ConnectionTimedOut;
            continue;
        }
        break;
    }

    if (conn_err != .SUCCESS) {
        if (conn_err == .INPROGRESS or conn_err == .AGAIN) {
            while (true) {
                const rem = deadline_ms - timer.nowMs();
                if (rem <= 0) return error.ConnectionTimedOut;

                // Await connection completion via poll for writeability
                var pfd = [_]std.posix.pollfd{
                    .{ .fd = fd, .events = std.posix.POLL.OUT, .revents = 0 },
                };

                const poll_res = std.posix.poll(&pfd, @intCast(@min(rem, std.math.maxInt(i32)))) catch |err| {
                    if (err == error.Interrupted) continue;
                    return err;
                };
                if (poll_res == 0) return error.ConnectionTimedOut;

                if (pfd[0].revents & (std.posix.POLL.ERR | std.posix.POLL.HUP) != 0) {
                    return error.ConnectionRefused;
                }

                // Check SO_ERROR
                var sock_err: c_int = 0;
                var opt_len: std.posix.socklen_t = @sizeOf(c_int);
                const opt_rc = std.posix.system.getsockopt(
                    fd,
                    std.posix.SOL.SOCKET,
                    std.posix.SO.ERROR,
                    &sock_err,
                    &opt_len,
                );
                if (std.posix.errno(opt_rc) != .SUCCESS or sock_err != 0) {
                    return error.ConnectionRefused;
                }
                break;
            }
        } else {
            return error.ConnectionFailed;
        }
    }

    return .{
        .fd = fd,
        .last_used_ms = timer.nowMs(),
    };
}

/// Pool managing connections for a single upstream destination.
pub const SingleUpstreamPool = struct {
    max_conns: usize,
    active_leases: usize,
    conns: std.ArrayList(TcpConnection),
    lock: timer.SpinLock,
    allocator: std.mem.Allocator,

    pub const AcquireResult = union(enum) {
        reused: TcpConnection,
        create_slot: void,
        limit_reached: void,
    };

    pub fn init(allocator: std.mem.Allocator, max_conns: usize) SingleUpstreamPool {
        return .{
            .max_conns = max_conns,
            .active_leases = 0,
            .conns = .empty,
            .lock = .{},
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *SingleUpstreamPool) void {
        self.lock.lock();
        defer self.lock.unlock();

        for (self.conns.items) |conn| {
            conn.close();
        }
        self.conns.deinit(self.allocator);
    }

    /// Try to acquire an existing alive connection from the pool.
    pub fn acquire(self: *SingleUpstreamPool) ?TcpConnection {
        self.lock.lock();
        defer self.lock.unlock();

        while (self.conns.items.len > 0) {
            const conn = self.conns.pop() orelse break;
            if (!conn.isDead()) {
                self.active_leases += 1;
                return conn;
            } else {
                conn.close();
            }
        }
        return null;
    }

    /// Atomically acquire a pooled alive connection or reserve a slot for a new connection
    /// up to `max_conns` active leases.
    pub fn acquireOrReserve(self: *SingleUpstreamPool) AcquireResult {
        self.lock.lock();
        defer self.lock.unlock();

        while (self.conns.items.len > 0) {
            const conn = self.conns.pop() orelse break;
            if (!conn.isDead()) {
                self.active_leases += 1;
                return .{ .reused = conn };
            } else {
                conn.close();
            }
        }

        if (self.active_leases >= self.max_conns) {
            return .limit_reached;
        }
        self.active_leases += 1;
        return .create_slot;
    }

    /// Release a reserved slot when establishing a new connection fails or when discarding.
    pub fn releaseSlot(self: *SingleUpstreamPool) void {
        self.lock.lock();
        defer self.lock.unlock();
        if (self.active_leases > 0) {
            self.active_leases -= 1;
        }
    }

    /// Discard a broken leased connection without returning it to the pool.
    pub fn discard(self: *SingleUpstreamPool, conn: TcpConnection) void {
        conn.close();
        self.releaseSlot();
    }

    /// Return a connection to the pool, or close it if the pool is full or dead.
    pub fn release(self: *SingleUpstreamPool, conn: TcpConnection, max_idle_ms: u64) void {
        const now = timer.nowMs();
        const unusable = now - conn.last_used_ms > @as(i64, @intCast(max_idle_ms)) or conn.isDead();

        self.lock.lock();
        defer self.lock.unlock();

        if (self.active_leases > 0) {
            self.active_leases -= 1;
        }

        if (unusable) {
            conn.close();
            return;
        }

        if (self.active_leases + self.conns.items.len < self.max_conns) {
            var updated = conn;
            updated.last_used_ms = now;
            self.conns.append(self.allocator, updated) catch {
                conn.close();
            };
        } else {
            conn.close();
        }
    }

    /// Prune connections that are dead or exceeded idle timeout.
    pub fn pruneIdle(self: *SingleUpstreamPool, max_idle_ms: u64) usize {
        self.lock.lock();
        defer self.lock.unlock();

        const now = timer.nowMs();
        var pruned: usize = 0;
        var i: usize = 0;

        while (i < self.conns.items.len) {
            const conn = self.conns.items[i];
            const is_expired = (now - conn.last_used_ms > @as(i64, @intCast(max_idle_ms)));

            if (is_expired or conn.isDead()) {
                conn.close();
                _ = self.conns.swapRemove(i);
                pruned += 1;
            } else {
                i += 1;
            }
        }
        return pruned;
    }
};

/// Upstream TCP connection pool for PolarDNS.
pub const ConnectionPool = struct {
    max_conns_per_upstream: usize,
    idle_timeout_ms: u64,
    pools: std.StringHashMapUnmanaged(*SingleUpstreamPool),
    lock: timer.SpinLock,
    allocator: std.mem.Allocator,

    pub fn init(
        allocator: std.mem.Allocator,
        max_conns: usize,
        idle_timeout_ms: u64,
    ) ConnectionPool {
        return .{
            .max_conns_per_upstream = if (max_conns > 0) max_conns else DEFAULT_MAX_CONNS_PER_UPSTREAM,
            .idle_timeout_ms = if (idle_timeout_ms > 0) idle_timeout_ms else DEFAULT_TCP_IDLE_TIMEOUT_MS,
            .pools = .empty,
            .lock = .{},
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *ConnectionPool) void {
        self.lock.lock();
        defer self.lock.unlock();

        var it = self.pools.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            entry.value_ptr.*.deinit();
            self.allocator.destroy(entry.value_ptr.*);
        }
        self.pools.deinit(self.allocator);
    }

    fn formatKey(buf: []u8, addr: net.IpAddress, mark: ?u32) ![]const u8 {
        switch (addr) {
            .ip4 => |ip4| {
                if (mark) |m| {
                    return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}:{d}|mark={d}", .{
                        ip4.bytes[0], ip4.bytes[1], ip4.bytes[2], ip4.bytes[3], ip4.port, m,
                    });
                } else {
                    return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}:{d}", .{
                        ip4.bytes[0], ip4.bytes[1], ip4.bytes[2], ip4.bytes[3], ip4.port,
                    });
                }
            },
            .ip6 => |ip6| {
                if (mark) |m| {
                    return std.fmt.bufPrint(buf, "[{x}:{x}:{x}:{x}:{x}:{x}:{x}:{x}]:{d}|mark={d}", .{
                        (@as(u16, ip6.bytes[0]) << 8) | ip6.bytes[1],
                        (@as(u16, ip6.bytes[2]) << 8) | ip6.bytes[3],
                        (@as(u16, ip6.bytes[4]) << 8) | ip6.bytes[5],
                        (@as(u16, ip6.bytes[6]) << 8) | ip6.bytes[7],
                        (@as(u16, ip6.bytes[8]) << 8) | ip6.bytes[9],
                        (@as(u16, ip6.bytes[10]) << 8) | ip6.bytes[11],
                        (@as(u16, ip6.bytes[12]) << 8) | ip6.bytes[13],
                        (@as(u16, ip6.bytes[14]) << 8) | ip6.bytes[15],
                        ip6.port,
                        m,
                    });
                } else {
                    return std.fmt.bufPrint(buf, "[{x}:{x}:{x}:{x}:{x}:{x}:{x}:{x}]:{d}", .{
                        (@as(u16, ip6.bytes[0]) << 8) | ip6.bytes[1],
                        (@as(u16, ip6.bytes[2]) << 8) | ip6.bytes[3],
                        (@as(u16, ip6.bytes[4]) << 8) | ip6.bytes[5],
                        (@as(u16, ip6.bytes[6]) << 8) | ip6.bytes[7],
                        (@as(u16, ip6.bytes[8]) << 8) | ip6.bytes[9],
                        (@as(u16, ip6.bytes[10]) << 8) | ip6.bytes[11],
                        (@as(u16, ip6.bytes[12]) << 8) | ip6.bytes[13],
                        (@as(u16, ip6.bytes[14]) << 8) | ip6.bytes[15],
                        ip6.port,
                    });
                }
            },
        }
    }

    fn getOrCreatePool(self: *ConnectionPool, addr: net.IpAddress, mark: ?u32) !*SingleUpstreamPool {
        var key_buf: [128]u8 = undefined;
        const key_str = try formatKey(&key_buf, addr, mark);

        self.lock.lock();
        defer self.lock.unlock();

        if (self.pools.get(key_str)) |pool| {
            return pool;
        }

        const new_pool = try self.allocator.create(SingleUpstreamPool);
        errdefer self.allocator.destroy(new_pool);
        new_pool.* = SingleUpstreamPool.init(self.allocator, self.max_conns_per_upstream);

        const key_copy = try self.allocator.dupe(u8, key_str);
        errdefer self.allocator.free(key_copy);

        try self.pools.put(self.allocator, key_copy, new_pool);
        return new_pool;
    }

    /// Lease an active connection to the destination, or create a new one.
    pub fn lease(
        self: *ConnectionPool,
        addr: net.IpAddress,
        mark: ?u32,
        connect_timeout_ms: u64,
    ) !TcpConnection {
        const pool = try self.getOrCreatePool(addr, mark);

        switch (pool.acquireOrReserve()) {
            .reused => |conn| return conn,
            .limit_reached => return error.ConnectionLimitReached,
            .create_slot => {
                errdefer pool.releaseSlot();
                return try connectNonBlocking(addr, mark, connect_timeout_ms);
            },
        }
    }

    /// Discard a broken leased connection without returning it to the pool.
    pub fn discard(
        self: *ConnectionPool,
        addr: net.IpAddress,
        mark: ?u32,
        conn: TcpConnection,
    ) void {
        var key_buf: [128]u8 = undefined;
        const key_str = formatKey(&key_buf, addr, mark) catch {
            conn.close();
            return;
        };

        const pool_opt = p: {
            self.lock.lock();
            defer self.lock.unlock();
            break :p self.pools.get(key_str);
        };

        if (pool_opt) |pool| {
            pool.discard(conn);
        } else {
            conn.close();
        }
    }

    /// Return a borrowed connection back to the pool.
    pub fn release(
        self: *ConnectionPool,
        addr: net.IpAddress,
        mark: ?u32,
        conn: TcpConnection,
    ) void {
        var key_buf: [128]u8 = undefined;
        const key_str = formatKey(&key_buf, addr, mark) catch {
            conn.close();
            return;
        };

        const pool_opt = p: {
            self.lock.lock();
            defer self.lock.unlock();
            break :p self.pools.get(key_str);
        };

        if (pool_opt) |pool| {
            pool.release(conn, self.idle_timeout_ms);
        } else {
            conn.close();
        }
    }

    /// Prune idle or dead connections across all managed upstreams.
    pub fn pruneIdle(self: *ConnectionPool) usize {
        self.lock.lock();
        defer self.lock.unlock();

        var total_pruned: usize = 0;
        var it = self.pools.iterator();
        while (it.next()) |entry| {
            total_pruned += entry.value_ptr.*.pruneIdle(self.idle_timeout_ms);
        }
        return total_pruned;
    }
};

// --------------------------------------------------------------------------------
// Unit Tests
// --------------------------------------------------------------------------------

test "connection_pool: create, lease and return" {
    const allocator = std.testing.allocator;

    // 1. Create a dummy TCP echo server on 127.0.0.1
    const s_rc = std.posix.system.socket(std.posix.AF.INET, std.posix.SOCK.STREAM, 0);
    try std.testing.expect(std.posix.errno(s_rc) == .SUCCESS);
    const server_fd: std.posix.system.fd_t = @intCast(s_rc);
    defer _ = std.posix.system.close(server_fd);

    var sa_in = std.posix.sockaddr.in{
        .family = std.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    try std.posix.setsockopt(server_fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEADDR, std.mem.asBytes(&@as(c_int, 1)));
    const bind_rc = std.posix.system.bind(server_fd, @as(*std.posix.sockaddr, @ptrCast(&sa_in)), @sizeOf(std.posix.sockaddr.in));
    try std.testing.expect(std.posix.errno(bind_rc) == .SUCCESS);

    const listen_rc = std.posix.system.listen(server_fd, 128);
    try std.testing.expect(std.posix.errno(listen_rc) == .SUCCESS);

    var bound_sa: std.posix.sockaddr.in = undefined;
    var bound_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in);
    _ = std.posix.system.getsockname(server_fd, @as(*std.posix.sockaddr, @ptrCast(&bound_sa)), &bound_len);
    const server_port = std.mem.bigToNative(u16, bound_sa.port);

    const target_addr = net.IpAddress{
        .ip4 = .{
            .bytes = .{ 127, 0, 0, 1 },
            .port = server_port,
        },
    };

    // Background accept thread
    const ServerAcceptor = struct {
        fn run(lfd: std.posix.system.fd_t) void {
            while (true) {
                const conn = std.posix.system.accept(lfd, null, null);
                if (std.posix.errno(conn) != .SUCCESS) break;
                // Keep open until closed by client
            }
        }
    };
    const s_thread = try std.Thread.spawn(.{}, ServerAcceptor.run, .{server_fd});
    defer {
        _ = std.posix.system.shutdown(server_fd, std.posix.SHUT.RDWR);
        s_thread.join();
    }

    var pool = ConnectionPool.init(allocator, 4, 5000);
    defer pool.deinit();

    // First lease: connects new
    const conn1 = try pool.lease(target_addr, null, 1000);
    try std.testing.expect(!conn1.isDead());

    // Release back to pool
    pool.release(target_addr, null, conn1);

    // Second lease: reuses from pool
    const conn2 = try pool.lease(target_addr, null, 1000);
    try std.testing.expect(!conn2.isDead());
    try std.testing.expectEqual(conn1.fd, conn2.fd); // Reused identical fd!

    pool.release(target_addr, null, conn2);
}

test "connection_pool: dead connection detection" {
    const allocator = std.testing.allocator;

    // Create a local TCP server
    const s_rc = std.posix.system.socket(std.posix.AF.INET, std.posix.SOCK.STREAM, 0);
    try std.testing.expect(std.posix.errno(s_rc) == .SUCCESS);
    const server_fd: std.posix.system.fd_t = @intCast(s_rc);
    defer _ = std.posix.system.close(server_fd);

    var sa_in = std.posix.sockaddr.in{
        .family = std.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    try std.posix.setsockopt(server_fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEADDR, std.mem.asBytes(&@as(c_int, 1)));
    _ = std.posix.system.bind(server_fd, @as(*std.posix.sockaddr, @ptrCast(&sa_in)), @sizeOf(std.posix.sockaddr.in));
    _ = std.posix.system.listen(server_fd, 16);

    var bound_sa: std.posix.sockaddr.in = undefined;
    var bound_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in);
    _ = std.posix.system.getsockname(server_fd, @as(*std.posix.sockaddr, @ptrCast(&bound_sa)), &bound_len);
    const server_port = std.mem.bigToNative(u16, bound_sa.port);

    const target_addr = net.IpAddress{
        .ip4 = .{
            .bytes = .{ 127, 0, 0, 1 },
            .port = server_port,
        },
    };

    var server_accepted: std.atomic.Value(std.posix.system.fd_t) = .init(-1);
    const AcceptClose = struct {
        fn run(lfd: std.posix.system.fd_t, out_fd: *std.atomic.Value(std.posix.system.fd_t)) void {
            const c = std.posix.system.accept(lfd, null, null);
            if (std.posix.errno(c) == .SUCCESS) {
                out_fd.store(@intCast(c), .release);
            }
        }
    };

    const thread = try std.Thread.spawn(.{}, AcceptClose.run, .{ server_fd, &server_accepted });
    defer thread.join();

    var pool = ConnectionPool.init(allocator, 2, 5000);
    defer pool.deinit();

    const conn = try pool.lease(target_addr, null, 1000);
    pool.release(target_addr, null, conn);

    // Wait until server accepted, then close server side to simulate peer disconnect
    while (server_accepted.load(.acquire) == -1) {
        _ = std.posix.system.sched_yield();
    }
    const accepted_fd = server_accepted.load(.acquire);
    _ = std.posix.system.close(accepted_fd);

    // Short sleep for FIN packet delivery
    var req = std.posix.timespec{ .sec = 0, .nsec = 10 * 1000 * 1000 };
    _ = std.posix.system.nanosleep(&req, null);

    // Lease should detect the dead connection, discard it, and fail or establish new
    const single_pool = try pool.getOrCreatePool(target_addr, null);
    const dead_reused = single_pool.acquire();
    // Dead connection was purged, so acquire returns null!
    try std.testing.expect(dead_reused == null);
}

test "connection_pool: enforces max_conns across active leases" {
    const allocator = std.testing.allocator;

    const s_rc = std.posix.system.socket(std.posix.AF.INET, std.posix.SOCK.STREAM, 0);
    try std.testing.expect(std.posix.errno(s_rc) == .SUCCESS);
    const server_fd: std.posix.system.fd_t = @intCast(s_rc);
    defer _ = std.posix.system.close(server_fd);

    var sa_in = std.posix.sockaddr.in{
        .family = std.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    try std.posix.setsockopt(server_fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEADDR, std.mem.asBytes(&@as(c_int, 1)));
    const bind_rc = std.posix.system.bind(server_fd, @as(*std.posix.sockaddr, @ptrCast(&sa_in)), @sizeOf(std.posix.sockaddr.in));
    try std.testing.expect(std.posix.errno(bind_rc) == .SUCCESS);
    const listen_rc = std.posix.system.listen(server_fd, 8);
    try std.testing.expect(std.posix.errno(listen_rc) == .SUCCESS);

    var bound_sa: std.posix.sockaddr.in = undefined;
    var bound_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in);
    _ = std.posix.system.getsockname(server_fd, @as(*std.posix.sockaddr, @ptrCast(&bound_sa)), &bound_len);
    const server_port = std.mem.bigToNative(u16, bound_sa.port);

    const target_addr = net.IpAddress{
        .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = server_port },
    };

    var pool = ConnectionPool.init(allocator, 2, 5000);
    defer pool.deinit();

    const c1 = try pool.lease(target_addr, null, 1000);
    const c2 = try pool.lease(target_addr, null, 1000);
    try std.testing.expectError(error.ConnectionLimitReached, pool.lease(target_addr, null, 1000));

    pool.discard(target_addr, null, c1);
    const c3 = try pool.lease(target_addr, null, 1000);
    pool.release(target_addr, null, c2);
    pool.release(target_addr, null, c3);
}
