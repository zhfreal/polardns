//! TCP persistent connection pool with keepalive and dead connection detection.

const std = @import("std");
const os_compat = @import("../os_compat.zig");
const utils = @import("../utils.zig");
const timer = @import("../timer.zig");
const net = utils.net;

pub const DEFAULT_MAX_CONNS_PER_UPSTREAM: usize = 16;
pub const DEFAULT_TCP_IDLE_TIMEOUT_MS: u64 = 10000;
pub const DEFAULT_TCP_CONNECT_TIMEOUT_MS: u64 = 2000;

pub const TCP_NODELAY: u32 = os_compat.linux.TCP.NODELAY;
pub const TCP_KEEPIDLE: u32 = os_compat.linux.TCP.KEEPIDLE;
pub const TCP_KEEPINTVL: u32 = os_compat.linux.TCP.KEEPINTVL;
pub const TCP_KEEPCNT: u32 = os_compat.linux.TCP.KEEPCNT;

/// Represents an active TCP socket connection.
pub const TcpConnection = struct {
    fd: os_compat.posix.system.fd_t,
    last_used_ms: i64,

    /// Check if the remote peer has closed or reset the connection,
    /// or if unexpected unread bytes are pending on an idle socket.
    pub fn isDead(self: TcpConnection) bool {
        var pfd = [_]os_compat.posix.pollfd{
            .{
                .fd = self.fd,
                .events = os_compat.posix.POLL.IN | os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP,
                .revents = 0,
            },
        };

        const poll_res = os_compat.posix.poll(&pfd, 0) catch return true;
        if (poll_res > 0) {
            // Connection reset or hangup
            if (pfd[0].revents & (os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP) != 0) {
                return true;
            }
            // Readable: check if EOF or stray data
            if (pfd[0].revents & os_compat.posix.POLL.IN != 0) {
                var buf: [1]u8 = undefined;
                const rc = os_compat.posix.system.recv(
                    self.fd,
                    &buf,
                    1,
                    os_compat.posix.MSG.PEEK | os_compat.posix.MSG.DONTWAIT,
                );
                const err = os_compat.posix.errno(rc);
                if (err != .SUCCESS) return true;
                if (rc == 0) return true; // EOF received
                if (rc > 0) return true; // Unexpected unread bytes on idle connection
            }
        }
        return false;
    }

    /// Safely close the underlying socket.
    pub fn close(self: TcpConnection) void {
        _ = os_compat.posix.system.close(self.fd);
    }
};

/// Configure TCP socket with NODELAY, non-blocking, and keepalive.
pub fn configureTcpSocket(
    fd: os_compat.posix.system.fd_t,
    is_ipv6: bool,
    mark: ?u32,
    enable_keepalive: bool,
) !void {
    try utils.configureOutboundSocket(fd, is_ipv6, mark, null);

    const one: c_int = 1;
    // Set TCP_NODELAY
    _ = os_compat.posix.setsockopt(fd, os_compat.posix.IPPROTO.TCP, TCP_NODELAY, std.mem.asBytes(&one)) catch {};

    if (enable_keepalive) {
        // Enable SO_KEEPALIVE
        _ = os_compat.posix.setsockopt(fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.KEEPALIVE, std.mem.asBytes(&one)) catch {};

        // 60s keepalive idle, 10s interval, 3 probes
        const idle: c_int = 60;
        const intvl: c_int = 10;
        const cnt: c_int = 3;
        _ = os_compat.posix.setsockopt(fd, os_compat.posix.IPPROTO.TCP, TCP_KEEPIDLE, std.mem.asBytes(&idle)) catch {};
        _ = os_compat.posix.setsockopt(fd, os_compat.posix.IPPROTO.TCP, TCP_KEEPINTVL, std.mem.asBytes(&intvl)) catch {};
        _ = os_compat.posix.setsockopt(fd, os_compat.posix.IPPROTO.TCP, TCP_KEEPCNT, std.mem.asBytes(&cnt)) catch {};
    }
}

/// Establish a non-blocking TCP connection with a specified timeout.
pub fn connectNonBlocking(
    addr: net.IpAddress,
    mark: ?u32,
    timeout_ms: u64,
) !TcpConnection {
    const is_ipv6 = (addr == .ip6);
    const family: u32 = if (is_ipv6) os_compat.posix.AF.INET6 else os_compat.posix.AF.INET;

    const sock_rc = os_compat.posix.system.socket(family, os_compat.posix.SOCK.STREAM, 0);
    if (os_compat.posix.errno(sock_rc) != .SUCCESS) return error.SocketCreateFailed;
    const fd: os_compat.posix.system.fd_t = @intCast(sock_rc);
    errdefer _ = os_compat.posix.system.close(fd);

    try configureTcpSocket(fd, is_ipv6, mark, true);

    const sa_res = utils.toSockaddr(addr);
    const deadline_ms = timer.nowMs() + @as(i64, @intCast(@min(timeout_ms, std.math.maxInt(i32))));

    var conn_err: os_compat.posix.E = .SUCCESS;
    while (true) {
        const conn_rc = os_compat.posix.system.connect(fd, &sa_res.sa.any, sa_res.len);
        conn_err = os_compat.posix.errno(conn_rc);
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
                var pfd = [_]os_compat.posix.pollfd{
                    .{ .fd = fd, .events = os_compat.posix.POLL.OUT, .revents = 0 },
                };

                const poll_res = os_compat.posix.poll(&pfd, @intCast(@min(rem, std.math.maxInt(i32)))) catch |err| {
                    if (err == error.Interrupted) continue;
                    return err;
                };
                if (poll_res == 0) return error.ConnectionTimedOut;

                // Read SO_ERROR first so pending socket errors are retrieved/cleared even on POLLERR/POLLHUP
                var sock_err: c_int = 0;
                var opt_len: os_compat.posix.socklen_t = @sizeOf(c_int);
                const opt_rc = os_compat.posix.system.getsockopt(
                    fd,
                    os_compat.posix.SOL.SOCKET,
                    os_compat.posix.SO.ERROR,
                    &sock_err,
                    &opt_len,
                );
                if (os_compat.posix.errno(opt_rc) != .SUCCESS or sock_err != 0) {
                    return error.ConnectionRefused;
                }
                if (pfd[0].revents & (os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP) != 0) {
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
        var conns = self.conns;
        self.conns = .empty;
        self.lock.unlock();

        for (conns.items) |conn| {
            conn.close();
        }
        conns.deinit(self.allocator);
    }

    /// Try to acquire an existing alive connection from the pool.
    pub fn acquire(self: *SingleUpstreamPool) ?TcpConnection {
        var holding_slot = false;
        while (true) {
            const popped: ?TcpConnection = blk: {
                self.lock.lock();
                defer self.lock.unlock();

                if (self.conns.items.len > 0) {
                    if (!holding_slot) {
                        if (self.active_leases >= self.max_conns) break :blk null;
                        self.active_leases += 1;
                        holding_slot = true;
                    }
                    break :blk self.conns.pop();
                } else {
                    if (holding_slot and self.active_leases > 0) {
                        self.active_leases -= 1;
                    }
                    break :blk null;
                }
            };

            const conn = popped orelse return null;
            if (!conn.isDead()) {
                return conn;
            }
            conn.close();
        }
    }

    /// Atomically acquire a pooled alive connection or reserve a slot for a new connection
    /// up to `max_conns` active leases.
    pub fn acquireOrReserve(self: *SingleUpstreamPool) AcquireResult {
        var holding_slot = false;
        while (true) {
            const popped: ?TcpConnection = blk: {
                self.lock.lock();
                defer self.lock.unlock();

                if (self.conns.items.len > 0) {
                    if (!holding_slot) {
                        if (self.active_leases >= self.max_conns) return .limit_reached;
                        self.active_leases += 1;
                        holding_slot = true;
                    }
                    break :blk self.conns.pop();
                } else {
                    if (!holding_slot) {
                        if (self.active_leases >= self.max_conns) return .limit_reached;
                        self.active_leases += 1;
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

        var should_close = unusable;
        {
            self.lock.lock();
            defer self.lock.unlock();

            if (self.active_leases > 0) {
                self.active_leases -= 1;
            }

            if (!unusable) {
                if (self.active_leases + self.conns.items.len < self.max_conns) {
                    var updated = conn;
                    updated.last_used_ms = now;
                    self.conns.append(self.allocator, updated) catch {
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

    /// Prune connections that are dead or exceeded idle timeout.
    pub fn pruneIdle(self: *SingleUpstreamPool, max_idle_ms: u64) usize {
        var candidates: std.ArrayList(TcpConnection) = .empty;
        defer candidates.deinit(self.allocator);

        {
            self.lock.lock();
            defer self.lock.unlock();
            candidates = self.conns;
            self.conns = .empty;
        }

        const now = timer.nowMs();
        var pruned: usize = 0;
        var survivors: std.ArrayList(TcpConnection) = .empty;
        defer survivors.deinit(self.allocator);

        for (candidates.items) |conn| {
            const is_expired = (now - conn.last_used_ms > @as(i64, @intCast(max_idle_ms)));
            if (is_expired or conn.isDead()) {
                conn.close();
                pruned += 1;
            } else {
                survivors.append(self.allocator, conn) catch {
                    conn.close();
                    pruned += 1;
                };
            }
        }

        var excess: std.ArrayList(TcpConnection) = .empty;
        defer excess.deinit(self.allocator);

        {
            self.lock.lock();
            defer self.lock.unlock();
            for (survivors.items) |conn| {
                if (self.active_leases + self.conns.items.len < self.max_conns) {
                    self.conns.append(self.allocator, conn) catch {
                        excess.append(self.allocator, conn) catch conn.close();
                    };
                } else {
                    excess.append(self.allocator, conn) catch conn.close();
                }
            }
        }

        for (excess.items) |conn| {
            conn.close();
            pruned += 1;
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
        var pools = self.pools;
        self.pools = .empty;
        self.lock.unlock();

        var it = pools.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            entry.value_ptr.*.deinit();
            self.allocator.destroy(entry.value_ptr.*);
        }
        pools.deinit(self.allocator);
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
                const scope_id = ip6.interface.index;
                if (scope_id != 0) {
                    if (mark) |m| {
                        return std.fmt.bufPrint(buf, "[{x}:{x}:{x}:{x}:{x}:{x}:{x}:{x}%{d}]:{d}|mark={d}", .{
                            (@as(u16, ip6.bytes[0]) << 8) | ip6.bytes[1],
                            (@as(u16, ip6.bytes[2]) << 8) | ip6.bytes[3],
                            (@as(u16, ip6.bytes[4]) << 8) | ip6.bytes[5],
                            (@as(u16, ip6.bytes[6]) << 8) | ip6.bytes[7],
                            (@as(u16, ip6.bytes[8]) << 8) | ip6.bytes[9],
                            (@as(u16, ip6.bytes[10]) << 8) | ip6.bytes[11],
                            (@as(u16, ip6.bytes[12]) << 8) | ip6.bytes[13],
                            (@as(u16, ip6.bytes[14]) << 8) | ip6.bytes[15],
                            scope_id,
                            ip6.port,
                            m,
                        });
                    } else {
                        return std.fmt.bufPrint(buf, "[{x}:{x}:{x}:{x}:{x}:{x}:{x}:{x}%{d}]:{d}", .{
                            (@as(u16, ip6.bytes[0]) << 8) | ip6.bytes[1],
                            (@as(u16, ip6.bytes[2]) << 8) | ip6.bytes[3],
                            (@as(u16, ip6.bytes[4]) << 8) | ip6.bytes[5],
                            (@as(u16, ip6.bytes[6]) << 8) | ip6.bytes[7],
                            (@as(u16, ip6.bytes[8]) << 8) | ip6.bytes[9],
                            (@as(u16, ip6.bytes[10]) << 8) | ip6.bytes[11],
                            (@as(u16, ip6.bytes[12]) << 8) | ip6.bytes[13],
                            (@as(u16, ip6.bytes[14]) << 8) | ip6.bytes[15],
                            scope_id,
                            ip6.port,
                        });
                    }
                }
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
        var stack_pools: [64]*SingleUpstreamPool = undefined;
        var heap_pools: ?[]*SingleUpstreamPool = null;
        defer if (heap_pools) |hp| self.allocator.free(hp);
        var slice: []*SingleUpstreamPool = &.{};

        {
            self.lock.lock();
            defer self.lock.unlock();
            const count = self.pools.count();
            if (count == 0) return 0;

            if (count <= stack_pools.len) {
                slice = stack_pools[0..count];
            } else {
                const hp = self.allocator.alloc(*SingleUpstreamPool, count) catch return 0;
                heap_pools = hp;
                slice = hp;
            }
            var it = self.pools.valueIterator();
            var idx: usize = 0;
            while (it.next()) |p| : (idx += 1) {
                slice[idx] = p.*;
            }
        }

        var total_pruned: usize = 0;
        for (slice) |pool| {
            total_pruned += pool.pruneIdle(self.idle_timeout_ms);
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
    const s_rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.STREAM, 0);
    try std.testing.expect(os_compat.posix.errno(s_rc) == .SUCCESS);
    const server_fd: os_compat.posix.system.fd_t = @intCast(s_rc);
    defer _ = os_compat.posix.system.close(server_fd);

    var sa_in = os_compat.posix.sockaddr.in{
        .family = os_compat.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    try os_compat.posix.setsockopt(server_fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.REUSEADDR, std.mem.asBytes(&@as(c_int, 1)));
    const bind_rc = os_compat.posix.system.bind(server_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&sa_in)), @sizeOf(os_compat.posix.sockaddr.in));
    try std.testing.expect(os_compat.posix.errno(bind_rc) == .SUCCESS);

    const listen_rc = os_compat.posix.system.listen(server_fd, 128);
    try std.testing.expect(os_compat.posix.errno(listen_rc) == .SUCCESS);

    var bound_sa: os_compat.posix.sockaddr.in = undefined;
    var bound_len: os_compat.posix.socklen_t = @sizeOf(os_compat.posix.sockaddr.in);
    _ = os_compat.posix.system.getsockname(server_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&bound_sa)), &bound_len);
    const server_port = std.mem.bigToNative(u16, bound_sa.port);

    const target_addr = net.IpAddress{
        .ip4 = .{
            .bytes = .{ 127, 0, 0, 1 },
            .port = server_port,
        },
    };

    // Background accept thread
    const ServerAcceptor = struct {
        fn run(lfd: os_compat.posix.system.fd_t) void {
            while (true) {
                const conn = os_compat.posix.system.accept(lfd, null, null);
                if (os_compat.posix.errno(conn) != .SUCCESS) break;
                // Keep open until closed by client
            }
        }
    };
    const s_thread = try std.Thread.spawn(.{}, ServerAcceptor.run, .{server_fd});
    defer {
        _ = os_compat.posix.system.shutdown(server_fd, os_compat.posix.SHUT.RDWR);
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
    const s_rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.STREAM, 0);
    try std.testing.expect(os_compat.posix.errno(s_rc) == .SUCCESS);
    const server_fd: os_compat.posix.system.fd_t = @intCast(s_rc);
    defer _ = os_compat.posix.system.close(server_fd);

    var sa_in = os_compat.posix.sockaddr.in{
        .family = os_compat.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    try os_compat.posix.setsockopt(server_fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.REUSEADDR, std.mem.asBytes(&@as(c_int, 1)));
    _ = os_compat.posix.system.bind(server_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&sa_in)), @sizeOf(os_compat.posix.sockaddr.in));
    _ = os_compat.posix.system.listen(server_fd, 16);

    var bound_sa: os_compat.posix.sockaddr.in = undefined;
    var bound_len: os_compat.posix.socklen_t = @sizeOf(os_compat.posix.sockaddr.in);
    _ = os_compat.posix.system.getsockname(server_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&bound_sa)), &bound_len);
    const server_port = std.mem.bigToNative(u16, bound_sa.port);

    const target_addr = net.IpAddress{
        .ip4 = .{
            .bytes = .{ 127, 0, 0, 1 },
            .port = server_port,
        },
    };

    var server_accepted: std.atomic.Value(os_compat.posix.system.fd_t) = .init(-1);
    const AcceptClose = struct {
        fn run(lfd: os_compat.posix.system.fd_t, out_fd: *std.atomic.Value(os_compat.posix.system.fd_t)) void {
            const c = os_compat.posix.system.accept(lfd, null, null);
            if (os_compat.posix.errno(c) == .SUCCESS) {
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
        _ = os_compat.posix.system.sched_yield();
    }
    const accepted_fd = server_accepted.load(.acquire);
    _ = os_compat.posix.system.close(accepted_fd);

    // Short sleep for FIN packet delivery
    var req = os_compat.posix.timespec{ .sec = 0, .nsec = 10 * 1000 * 1000 };
    _ = os_compat.posix.system.nanosleep(&req, null);

    // Lease should detect the dead connection, discard it, and fail or establish new
    const single_pool = try pool.getOrCreatePool(target_addr, null);
    const dead_reused = single_pool.acquire();
    // Dead connection was purged, so acquire returns null!
    try std.testing.expect(dead_reused == null);
}

test "connection_pool: enforces max_conns across active leases" {
    const allocator = std.testing.allocator;

    const s_rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.STREAM, 0);
    try std.testing.expect(os_compat.posix.errno(s_rc) == .SUCCESS);
    const server_fd: os_compat.posix.system.fd_t = @intCast(s_rc);
    defer _ = os_compat.posix.system.close(server_fd);

    var sa_in = os_compat.posix.sockaddr.in{
        .family = os_compat.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    try os_compat.posix.setsockopt(server_fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.REUSEADDR, std.mem.asBytes(&@as(c_int, 1)));
    const bind_rc = os_compat.posix.system.bind(server_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&sa_in)), @sizeOf(os_compat.posix.sockaddr.in));
    try std.testing.expect(os_compat.posix.errno(bind_rc) == .SUCCESS);
    const listen_rc = os_compat.posix.system.listen(server_fd, 8);
    try std.testing.expect(os_compat.posix.errno(listen_rc) == .SUCCESS);

    var bound_sa: os_compat.posix.sockaddr.in = undefined;
    var bound_len: os_compat.posix.socklen_t = @sizeOf(os_compat.posix.sockaddr.in);
    _ = os_compat.posix.system.getsockname(server_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&bound_sa)), &bound_len);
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

test "connection_pool: formatKey distinguishes IPv6 scope_id" {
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
    var b1: [128]u8 = undefined;
    var b2: [128]u8 = undefined;
    const k1 = try ConnectionPool.formatKey(&b1, a1, null);
    const k2 = try ConnectionPool.formatKey(&b2, a2, null);
    try std.testing.expect(!std.mem.eql(u8, k1, k2));
}
