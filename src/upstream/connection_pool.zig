//! TCP persistent connection pool with keepalive and dead connection detection.

const std = @import("std");
const os_compat = @import("../os_compat.zig");
const utils = @import("../utils.zig");
const timer = @import("../timer.zig");
const udp_mux = @import("udp_mux.zig");
const net = utils.net;

pub const CancelSignal = udp_mux.CancelSignal;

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
            // Connection reset, hangup, or invalid fd
            if (pfd[0].revents & (os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP | os_compat.posix.POLL.NVAL) != 0) {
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
                if (err == .AGAIN or err == .INTR) return false;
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
    return connectNonBlockingCancel(addr, mark, timeout_ms, true, null);
}

pub fn connectNonBlockingCancel(
    addr: net.IpAddress,
    mark: ?u32,
    timeout_ms: u64,
    enable_keepalive: bool,
    cancel: ?CancelSignal,
) !TcpConnection {
    if (cancel) |c| {
        if (c.isCancelled()) return error.Cancelled;
    }

    const is_ipv6 = (addr == .ip6);
    const family: u32 = if (is_ipv6) os_compat.posix.AF.INET6 else os_compat.posix.AF.INET;

    const sock_rc = os_compat.posix.system.socket(family, os_compat.posix.SOCK.STREAM | os_compat.posix.SOCK.CLOEXEC, 0);
    if (os_compat.posix.errno(sock_rc) != .SUCCESS) return error.SocketCreateFailed;
    const fd: os_compat.posix.system.fd_t = @intCast(sock_rc);
    errdefer _ = os_compat.posix.system.close(fd);

    try configureTcpSocket(fd, is_ipv6, mark, enable_keepalive);

    const sa_res = utils.toSockaddr(addr);
    const deadline_ms = timer.nowMs() + @as(i64, @intCast(@min(timeout_ms, std.math.maxInt(i32))));

    const conn_rc = os_compat.posix.system.connect(fd, &sa_res.sa.any, sa_res.len);
    const conn_err = os_compat.posix.errno(conn_rc);

    if (conn_err != .SUCCESS and conn_err != .ISCONN) {
        if (conn_err == .INPROGRESS or conn_err == .AGAIN or conn_err == .INTR or conn_err == .ALREADY) {
            while (true) {
                if (cancel) |c| {
                    if (c.isCancelled()) return error.Cancelled;
                }
                const eff_dl = if (cancel) |c| c.effectiveDeadline(deadline_ms) else deadline_ms;
                const rem = eff_dl - timer.nowMs();
                if (rem <= 0) return error.ConnectionTimedOut;

                const wait_ms: i32 = if (cancel != null)
                    @intCast(@min(rem, 150))
                else
                    @intCast(@min(rem, std.math.maxInt(i32)));

                // Await connection completion via poll for writeability
                var poll_ev: i16 = 0;
                if (cancel) |c| {
                    if (c.cancel_fd >= 0) {
                        var pfds = [_]os_compat.posix.pollfd{
                            .{ .fd = fd, .events = os_compat.posix.POLL.OUT, .revents = 0 },
                            .{ .fd = c.cancel_fd, .events = os_compat.posix.POLL.IN, .revents = 0 },
                        };
                        const poll_res = os_compat.posix.poll(&pfds, wait_ms) catch |err| {
                            if (err == error.Interrupted) continue;
                            return err;
                        };
                        if (c.isCancelled()) return error.Cancelled;
                        if (pfds[1].revents & (os_compat.posix.POLL.IN | os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP | os_compat.posix.POLL.NVAL) != 0) {
                            return error.Cancelled;
                        }
                        if (poll_res == 0) {
                            if (timer.nowMs() >= eff_dl) return error.ConnectionTimedOut;
                            continue;
                        }
                        poll_ev = pfds[0].revents;
                    } else {
                        var pfd = [_]os_compat.posix.pollfd{
                            .{ .fd = fd, .events = os_compat.posix.POLL.OUT, .revents = 0 },
                        };
                        const poll_res = os_compat.posix.poll(&pfd, wait_ms) catch |err| {
                            if (err == error.Interrupted) continue;
                            return err;
                        };
                        if (poll_res == 0) {
                            if (timer.nowMs() >= eff_dl) return error.ConnectionTimedOut;
                            continue;
                        }
                        poll_ev = pfd[0].revents;
                    }
                } else {
                    var pfd = [_]os_compat.posix.pollfd{
                        .{ .fd = fd, .events = os_compat.posix.POLL.OUT, .revents = 0 },
                    };
                    const poll_res = os_compat.posix.poll(&pfd, wait_ms) catch |err| {
                        if (err == error.Interrupted) continue;
                        return err;
                    };
                    if (poll_res == 0) return error.ConnectionTimedOut;
                    poll_ev = pfd[0].revents;
                }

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
                if (poll_ev & (os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP | os_compat.posix.POLL.NVAL) != 0) {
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
    in_use_refs: usize = 0,
    last_used_ms: i64 = 0,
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
            .in_use_refs = 0,
            .last_used_ms = timer.nowMs(),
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
        _ = max_idle_ms;
        const now = timer.nowMs();
        const unusable = (conn.fd < 0);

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
        const scan_now = timer.nowMs();
        const max_idle_i64: i64 = @intCast(@min(max_idle_ms, @as(u64, std.math.maxInt(i64))));
        const liveness_check_ms: i64 = @min(1000, max_idle_i64);

        var candidates: std.ArrayList(TcpConnection) = .empty;
        defer candidates.deinit(self.allocator);

        {
            self.lock.lock();
            defer self.lock.unlock();
            var idx: usize = 0;
            var removed_any = false;
            while (idx < self.conns.items.len) {
                const age = scan_now - self.conns.items[idx].last_used_ms;
                if (age > max_idle_i64 or age >= liveness_check_ms) {
                    const conn = self.conns.swapRemove(idx);
                    removed_any = true;
                    candidates.append(self.allocator, conn) catch {
                        self.conns.append(self.allocator, conn) catch {};
                        break;
                    };
                } else {
                    idx += 1;
                }
            }
            if (removed_any and self.conns.items.len == 0 and self.conns.capacity > 0) {
                self.conns.shrinkAndFree(self.allocator, 0);
            }
        }

        if (candidates.items.len == 0) return 0;

        const now = timer.nowMs();
        var pruned: usize = 0;
        var survivors: std.ArrayList(TcpConnection) = .empty;
        defer survivors.deinit(self.allocator);

        for (candidates.items) |conn| {
            const is_expired = (now - conn.last_used_ms > max_idle_i64);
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

        if (survivors.items.len == 0) return pruned;

        var excess: std.ArrayList(TcpConnection) = .empty;
        defer excess.deinit(self.allocator);
        excess.ensureTotalCapacity(self.allocator, survivors.items.len) catch {
            for (survivors.items) |conn| {
                conn.close();
                pruned += 1;
            }
            return pruned;
        };

        {
            self.lock.lock();
            defer self.lock.unlock();
            for (survivors.items) |conn| {
                if (self.active_leases + self.conns.items.len < self.max_conns) {
                    self.conns.append(self.allocator, conn) catch {
                        excess.appendAssumeCapacity(conn);
                    };
                } else {
                    excess.appendAssumeCapacity(conn);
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

pub const TcpPoolKey = struct {
    ip: [16]u8 = @splat(0),
    port: u16 = 0,
    scope_id: u32 = 0,
    mark: u32 = 0,
    has_mark: bool = false,
    is_v6: bool = false,

    pub fn fromAddr(addr: net.IpAddress, mark: ?u32) TcpPoolKey {
        var key = TcpPoolKey{
            .mark = mark orelse 0,
            .has_mark = mark != null,
        };
        switch (addr) {
            .ip4 => |ip4| {
                @memcpy(key.ip[0..4], &ip4.bytes);
                key.port = ip4.port;
                key.is_v6 = false;
            },
            .ip6 => |ip6| {
                key.ip = ip6.bytes;
                key.port = ip6.port;
                key.scope_id = ip6.interface.index;
                key.is_v6 = true;
            },
        }
        return key;
    }
};

/// Upstream TCP connection pool for PolarDNS.
pub const ConnectionPool = struct {
    max_conns_per_upstream: usize,
    idle_timeout_ms: u64,
    enable_keepalive: bool = true,
    pools: std.AutoHashMapUnmanaged(TcpPoolKey, *SingleUpstreamPool),
    lock: timer.SpinLock,
    closing: bool = false,
    active_pruners: usize = 0,
    active_ops: usize = 0,
    allocator: std.mem.Allocator,

    pub fn init(
        allocator: std.mem.Allocator,
        max_conns: usize,
        idle_timeout_ms: u64,
    ) ConnectionPool {
        return initWithOptions(allocator, max_conns, idle_timeout_ms, true);
    }

    pub fn initWithOptions(
        allocator: std.mem.Allocator,
        max_conns: usize,
        idle_timeout_ms: u64,
        enable_keepalive: bool,
    ) ConnectionPool {
        return .{
            .max_conns_per_upstream = if (max_conns > 0) max_conns else DEFAULT_MAX_CONNS_PER_UPSTREAM,
            .idle_timeout_ms = if (idle_timeout_ms > 0) idle_timeout_ms else DEFAULT_TCP_IDLE_TIMEOUT_MS,
            .enable_keepalive = enable_keepalive,
            .pools = .empty,
            .lock = .{},
            .closing = false,
            .active_pruners = 0,
            .active_ops = 0,
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *ConnectionPool) void {
        self.lock.lock();
        self.closing = true;
        while (self.active_pruners > 0 or self.active_ops > 0) {
            self.lock.unlock();
            std.Thread.yield() catch {};
            self.lock.lock();
        }
        var pools = self.pools;
        self.pools = .empty;
        self.lock.unlock();

        var it = pools.iterator();
        while (it.next()) |entry| {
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
        const key = TcpPoolKey.fromAddr(addr, mark);

        self.lock.lock();
        defer self.lock.unlock();
        if (self.closing) return error.PoolClosing;

        if (self.pools.get(key)) |pool| {
            pool.last_used_ms = timer.nowMs();
            return pool;
        }

        const new_pool = try self.allocator.create(SingleUpstreamPool);
        errdefer self.allocator.destroy(new_pool);
        new_pool.* = SingleUpstreamPool.init(self.allocator, self.max_conns_per_upstream);

        try self.pools.put(self.allocator, key, new_pool);
        return new_pool;
    }

    fn acquirePoolRef(self: *ConnectionPool, addr: net.IpAddress, mark: ?u32, create: bool) !?*SingleUpstreamPool {
        const key = TcpPoolKey.fromAddr(addr, mark);

        self.lock.lock();
        defer self.lock.unlock();
        if (self.closing) return error.PoolClosing;

        if (self.pools.get(key)) |pool| {
            pool.in_use_refs += 1;
            self.active_ops += 1;
            pool.last_used_ms = timer.nowMs();
            return pool;
        }
        if (!create) return null;

        const new_pool = try self.allocator.create(SingleUpstreamPool);
        errdefer self.allocator.destroy(new_pool);
        new_pool.* = SingleUpstreamPool.init(self.allocator, self.max_conns_per_upstream);
        new_pool.in_use_refs = 1;

        try self.pools.put(self.allocator, key, new_pool);
        self.active_ops += 1;
        return new_pool;
    }

    fn releasePoolRef(self: *ConnectionPool, pool: *SingleUpstreamPool) void {
        self.lock.lock();
        defer self.lock.unlock();
        if (pool.in_use_refs > 0) pool.in_use_refs -= 1;
        if (self.active_ops > 0) self.active_ops -= 1;
        pool.last_used_ms = timer.nowMs();
    }

    /// Atomically acquire a pooled alive connection or reserve a slot for a new connection.
    pub fn acquireOrReserve(
        self: *ConnectionPool,
        addr: net.IpAddress,
        mark: ?u32,
    ) !SingleUpstreamPool.AcquireResult {
        const pool = (try self.acquirePoolRef(addr, mark, true)).?;
        defer self.releasePoolRef(pool);
        return pool.acquireOrReserve();
    }

    /// Release a reserved slot when establishing a new connection fails or before dialing a replacement.
    pub fn releaseSlot(
        self: *ConnectionPool,
        addr: net.IpAddress,
        mark: ?u32,
    ) void {
        const pool_opt = self.acquirePoolRef(addr, mark, false) catch return;
        if (pool_opt) |pool| {
            defer self.releasePoolRef(pool);
            pool.releaseSlot();
        }
    }

    /// Lease an active connection to the destination, or create a new one.
    pub fn lease(
        self: *ConnectionPool,
        addr: net.IpAddress,
        mark: ?u32,
        connect_timeout_ms: u64,
    ) !TcpConnection {
        const pool = (try self.acquirePoolRef(addr, mark, true)).?;
        defer self.releasePoolRef(pool);

        switch (pool.acquireOrReserve()) {
            .reused => |conn| return conn,
            .limit_reached => return error.ConnectionLimitReached,
            .create_slot => {
                errdefer pool.releaseSlot();
                return try connectNonBlockingCancel(addr, mark, connect_timeout_ms, self.enable_keepalive, null);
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
        const pool_opt = self.acquirePoolRef(addr, mark, false) catch {
            conn.close();
            return;
        };

        if (pool_opt) |pool| {
            defer self.releasePoolRef(pool);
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
        const pool_opt = self.acquirePoolRef(addr, mark, false) catch {
            conn.close();
            return;
        };

        if (pool_opt) |pool| {
            defer self.releasePoolRef(pool);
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
            self.active_pruners += 1;
            pruner_active = true;
        }

        var total_pruned: usize = 0;
        for (slice) |pool| {
            total_pruned += pool.pruneIdle(self.idle_timeout_ms);
        }

        const now = timer.nowMs();
        const evict_age: i64 = @intCast(self.idle_timeout_ms *| 2);
        self.lock.lock();
        if (pruner_active) {
            if (self.active_pruners > 0) self.active_pruners -= 1;
            pruner_active = false;
        }
        if (!self.closing and self.active_pruners == 0) {
            var dead_keys: [64]TcpPoolKey = undefined;
            var dead_count: usize = 0;
            var it = self.pools.iterator();
            while (it.next()) |entry| {
                const pool = entry.value_ptr.*;
                pool.lock.lock();
                const is_empty = (pool.conns.items.len == 0 and pool.active_leases == 0);
                pool.lock.unlock();
                if (is_empty and pool.in_use_refs == 0 and (now - pool.last_used_ms > evict_age)) {
                    if (dead_count < dead_keys.len) {
                        dead_keys[dead_count] = entry.key_ptr.*;
                        dead_count += 1;
                    }
                }
            }
            for (dead_keys[0..dead_count]) |k| {
                if (self.pools.fetchRemove(k)) |kv| {
                    kv.value.deinit();
                    self.allocator.destroy(kv.value);
                }
            }
        }
        self.lock.unlock();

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

test "connection_pool: initWithOptions enable_keepalive and immediate cancel" {
    const allocator = std.testing.allocator;
    var pool = ConnectionPool.initWithOptions(allocator, 4, 5000, false);
    defer pool.deinit();
    try std.testing.expect(!pool.enable_keepalive);

    const addr = net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 53 } };
    var cancelled: std.atomic.Value(bool) = .init(true);
    var dl: os_compat.Atomic64(i64) = .init(std.math.maxInt(i64));
    try std.testing.expectError(error.Cancelled, connectNonBlockingCancel(addr, null, 1000, false, .{
        .cancelled = &cancelled,
        .deadline_ms = &dl,
    }));
}
