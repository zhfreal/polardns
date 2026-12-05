//! Outbound UDP multiplexer sharing a non-blocking socket keyed by 16-bit transaction ID.

const std = @import("std");
const os_compat = @import("../os_compat.zig");
const utils = @import("../utils.zig");
const timer = @import("../timer.zig");
const dns = @import("../dns.zig");
const net = utils.net;
const linux = os_compat.linux;

pub const MUX_SHARD_COUNT: usize = 64;
pub const MUX_SHARD_MASK: u16 = 63;
pub const MAX_UDP_PAYLOAD_SIZE: usize = 4096;
pub const MAX_IN_FLIGHT: usize = 8192;
const SOCKET_POOL_SIZE: usize = 16;

pub const CancelSignal = struct {
    cancelled: *const std.atomic.Value(bool),
    deadline_ms: *const os_compat.Atomic64(i64),
    cancel_fd: os_compat.posix.system.fd_t = -1,

    pub inline fn isCancelled(self: CancelSignal) bool {
        if (self.cancelled.load(.acquire)) return true;
        const cap_dl = self.deadline_ms.load(.acquire);
        return cap_dl < std.math.maxInt(i64) and timer.nowMs() >= cap_dl;
    }

    pub inline fn effectiveDeadline(self: CancelSignal, deadline_ms: i64) i64 {
        return @min(deadline_ms, self.deadline_ms.load(.acquire));
    }
};

pub const PendingQuery = struct {
    allocator: std.mem.Allocator,
    mux: ?*UdpMultiplexer = null,
    resp: ?[]u8 = null,
    done: std.atomic.Value(bool) = .init(false),
    eventfd: os_compat.posix.system.fd_t,
    ref_count: std.atomic.Value(usize) = .init(1),
    has_question: bool = false,
    qtype: u16 = 0,
    qclass: u16 = 0,
    qname_buf: [256]u8 = undefined,
    qname_len: u8 = 0,

    pub fn release(self: *PendingQuery) void {
        if (self.ref_count.fetchSub(1, .acq_rel) == 1) {
            if (self.resp) |r| {
                self.allocator.free(r);
                self.resp = null;
            }
            if (self.mux) |m| {
                m.releaseEventFd(self.eventfd);
                self.eventfd = -1;
                m.recyclePendingQuery(self);
            } else {
                if (self.eventfd >= 0) {
                    _ = os_compat.posix.system.close(self.eventfd);
                }
                self.allocator.destroy(self);
            }
        }
    }
};

pub const MuxKey = struct {
    ip: [16]u8,
    port: u16,
    id: u16,
    is_v6: bool,
    scope_id: u32 = 0,

    pub fn init(addr: net.IpAddress, id: u16) MuxKey {
        switch (addr) {
            .ip4 => |v4| {
                var ip = std.mem.zeroes([16]u8);
                @memcpy(ip[0..4], &v4.bytes);
                return .{ .ip = ip, .port = v4.port, .id = id, .is_v6 = false, .scope_id = 0 };
            },
            .ip6 => |v6| {
                // Normalize IPv4-mapped IPv6 (::ffff:a.b.c.d) to IPv4 on dual-stack sockets
                if (std.mem.eql(u8, v6.bytes[0..12], &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF })) {
                    var ip = std.mem.zeroes([16]u8);
                    @memcpy(ip[0..4], v6.bytes[12..16]);
                    return .{ .ip = ip, .port = v6.port, .id = id, .is_v6 = false, .scope_id = 0 };
                }
                return .{ .ip = v6.bytes, .port = v6.port, .id = id, .is_v6 = true, .scope_id = v6.interface.index };
            },
        }
    }
};

pub const Shard = struct {
    lock: timer.SpinLock align(64) = .{},
    map: std.AutoHashMapUnmanaged(MuxKey, *PendingQuery) = .empty,
};

const builtin = @import("builtin");

/// Compare two IP addresses for equality (matching family, IP bytes, scope ID, and port).
pub fn ipAddressEql(a: net.IpAddress, b: net.IpAddress) bool {
    switch (a) {
        .ip4 => |a_v4| switch (b) {
            .ip4 => |b_v4| return a_v4.port == b_v4.port and std.mem.eql(u8, &a_v4.bytes, &b_v4.bytes),
            .ip6 => return false,
        },
        .ip6 => |a_v6| switch (b) {
            .ip6 => |b_v6| return a_v6.port == b_v6.port and a_v6.interface.index == b_v6.interface.index and std.mem.eql(u8, &a_v6.bytes, &b_v6.bytes),
            .ip4 => return false,
        },
    }
}

threadlocal var tl_txid_rng: ?std.Random.ChaCha = null;

pub fn nextRandomTxid() u16 {
    if (tl_txid_rng == null) {
        var seed: [32]u8 = undefined;
        var filled: usize = 0;
        var failed = false;
        while (filled < seed.len) {
            const got = os_compat.posix.system.getrandom(@ptrCast(seed[filled..].ptr), seed.len - filled, 0);
            const err = os_compat.posix.errno(got);
            if (err == .INTR) continue;
            if (err != .SUCCESS or got == 0) {
                failed = true;
                break;
            }
            filled += @intCast(got);
        }
        if (failed) {
            const t: u64 = @bitCast(timer.nowMs());
            const p: u64 = @intFromPtr(&tl_txid_rng);
            var fallback = std.Random.DefaultPrng.init(t ^ p);
            fallback.random().bytes(&seed);
        }
        tl_txid_rng = std.Random.ChaCha.init(seed);
    }
    return tl_txid_rng.?.random().int(u16);
}

const EV_POOL_CAP: usize = if (os_compat.is_linux) 256 else 64;

/// Outbound UDP Multiplexer for PolarDNS.
/// Reuses non-blocking ephemeral UDP sockets to transmit concurrent DNS queries
/// to upstreams, demultiplexing incoming replies by 16-bit transaction ID.
pub const UdpMultiplexer = struct {
    fd: os_compat.posix.system.fd_t,
    extra_fds: [SOCKET_POOL_SIZE - 1]os_compat.posix.system.fd_t = @splat(-1),
    extra_fd_count: usize = 0,
    is_ipv6: bool,
    shards: [MUX_SHARD_COUNT]Shard,
    in_flight: std.atomic.Value(usize) = .init(0),
    last_assigned_id: std.atomic.Value(u16),
    running: std.atomic.Value(bool),
    receiver_thread: ?std.Thread,
    cancel_fd: os_compat.posix.system.fd_t,
    ev_pool_lock: timer.SpinLock = .{},
    ev_pool: [EV_POOL_CAP]os_compat.posix.system.fd_t = undefined,
    ev_pool_len: usize = 0,
    pq_pool_lock: timer.SpinLock = .{},
    pq_pool: [EV_POOL_CAP]*PendingQuery = undefined,
    pq_pool_len: usize = 0,
    allocator: std.mem.Allocator,

    fn createBoundUdpSocket(is_ipv6: bool, buffer_size: usize, mark: ?u32) !os_compat.posix.system.fd_t {
        const family: u32 = if (is_ipv6) os_compat.posix.AF.INET6 else os_compat.posix.AF.INET;
        const sock_rc = os_compat.posix.system.socket(family, os_compat.posix.SOCK.DGRAM | os_compat.posix.SOCK.CLOEXEC, 0);
        const sock_err = os_compat.posix.errno(sock_rc);
        if (sock_err != .SUCCESS) {
            if (sock_err == .AFNOSUPPORT) return error.AddressFamilyNotSupported;
            return error.SocketCreateFailed;
        }
        const fd: os_compat.posix.system.fd_t = @intCast(sock_rc);
        errdefer _ = os_compat.posix.system.close(fd);

        try utils.configureOutboundSocket(fd, is_ipv6, mark, null);
        utils.setBufferSize(fd, buffer_size, buffer_size) catch {};

        if (!is_ipv6) {
            var sa_in = os_compat.posix.sockaddr.in{
                .family = os_compat.posix.AF.INET,
                .port = 0,
                .addr = 0,
            };
            const bind_rc = os_compat.posix.system.bind(fd, @as(*os_compat.posix.sockaddr, @ptrCast(&sa_in)), @sizeOf(os_compat.posix.sockaddr.in));
            if (os_compat.posix.errno(bind_rc) != .SUCCESS) return error.SocketBindFailed;
        } else {
            var sa_in6 = os_compat.posix.sockaddr.in6{
                .family = os_compat.posix.AF.INET6,
                .port = 0,
                .flowinfo = 0,
                .addr = std.mem.zeroes([16]u8),
                .scope_id = 0,
            };
            const bind_rc = os_compat.posix.system.bind(fd, @as(*os_compat.posix.sockaddr, @ptrCast(&sa_in6)), @sizeOf(os_compat.posix.sockaddr.in6));
            if (os_compat.posix.errno(bind_rc) != .SUCCESS) return error.SocketBindFailed;
        }
        return fd;
    }

    pub fn init(
        allocator: std.mem.Allocator,
        is_ipv6: bool,
        buffer_size: usize,
        mark: ?u32,
    ) !*UdpMultiplexer {
        const fd = try createBoundUdpSocket(is_ipv6, buffer_size, mark);
        errdefer _ = os_compat.posix.system.close(fd);

        var extra_fds: [SOCKET_POOL_SIZE - 1]os_compat.posix.system.fd_t = @splat(-1);
        var extra_fd_count: usize = 0;
        errdefer for (extra_fds[0..extra_fd_count]) |efd| {
            _ = os_compat.posix.system.close(efd);
        };
        while (extra_fd_count < extra_fds.len) {
            if (createBoundUdpSocket(is_ipv6, buffer_size, mark)) |efd| {
                extra_fds[extra_fd_count] = efd;
                extra_fd_count += 1;
            } else |_| break;
        }

        const cancel_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (os_compat.posix.errno(cancel_rc) != .SUCCESS) return error.EventFdCreateFailed;
        const cancel_fd: os_compat.posix.system.fd_t = @intCast(cancel_rc);
        errdefer _ = os_compat.posix.system.close(cancel_fd);

        const self = try allocator.create(UdpMultiplexer);
        errdefer allocator.destroy(self);

        self.* = .{
            .fd = fd,
            .extra_fds = extra_fds,
            .extra_fd_count = extra_fd_count,
            .is_ipv6 = is_ipv6,
            .shards = @splat(.{}),
            .last_assigned_id = .init(0),
            .running = .init(true),
            .receiver_thread = null,
            .cancel_fd = cancel_fd,
            .allocator = allocator,
        };

        self.receiver_thread = try std.Thread.spawn(.{ .stack_size = 512 * 1024 }, receiverLoop, .{self});

        return self;
    }

    fn acquireEventFd(self: *UdpMultiplexer) !os_compat.posix.system.fd_t {
        {
            self.ev_pool_lock.lock();
            defer self.ev_pool_lock.unlock();
            if (self.ev_pool_len > 0) {
                self.ev_pool_len -= 1;
                return self.ev_pool[self.ev_pool_len];
            }
        }
        const ev_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (os_compat.posix.errno(ev_rc) != .SUCCESS) return error.EventFdCreateFailed;
        return @intCast(ev_rc);
    }

    fn drainEventFd(ev_fd: os_compat.posix.system.fd_t) bool {
        var drain: u64 = 0;
        var i: usize = 0;
        while (i < 16) {
            const rc = os_compat.posix.system.read(ev_fd, std.mem.asBytes(&drain).ptr, 8);
            const err = os_compat.posix.errno(rc);
            if (err == .INTR) continue;
            if (err == .AGAIN) return true;
            if (err != .SUCCESS or rc <= 0) return false;
            i += 1;
        }
        return false;
    }

    fn releaseEventFd(self: *UdpMultiplexer, ev_fd: os_compat.posix.system.fd_t) void {
        if (!drainEventFd(ev_fd)) {
            _ = os_compat.posix.system.close(ev_fd);
            return;
        }
        self.ev_pool_lock.lock();
        if (self.ev_pool_len < EV_POOL_CAP) {
            self.ev_pool[self.ev_pool_len] = ev_fd;
            self.ev_pool_len += 1;
            self.ev_pool_lock.unlock();
            return;
        }
        self.ev_pool_lock.unlock();
        _ = os_compat.posix.system.close(ev_fd);
    }

    fn acquirePendingQuery(self: *UdpMultiplexer, eventfd: os_compat.posix.system.fd_t) !*PendingQuery {
        const pq: *PendingQuery = blk: {
            self.pq_pool_lock.lock();
            if (self.pq_pool_len > 0) {
                self.pq_pool_len -= 1;
                const cached = self.pq_pool[self.pq_pool_len];
                self.pq_pool_lock.unlock();
                break :blk cached;
            }
            self.pq_pool_lock.unlock();
            break :blk try self.allocator.create(PendingQuery);
        };
        pq.* = .{
            .allocator = self.allocator,
            .mux = self,
            .resp = null,
            .done = .init(false),
            .eventfd = eventfd,
            .ref_count = .init(2),
            .has_question = false,
            .qtype = 0,
            .qclass = 0,
            .qname_buf = undefined,
            .qname_len = 0,
        };
        return pq;
    }

    fn recyclePendingQuery(self: *UdpMultiplexer, pq: *PendingQuery) void {
        if (!self.running.load(.acquire)) {
            self.allocator.destroy(pq);
            return;
        }
        self.pq_pool_lock.lock();
        if (self.pq_pool_len < EV_POOL_CAP) {
            self.pq_pool[self.pq_pool_len] = pq;
            self.pq_pool_len += 1;
            self.pq_pool_lock.unlock();
            return;
        }
        self.pq_pool_lock.unlock();
        self.allocator.destroy(pq);
    }

    pub fn deinit(self: *UdpMultiplexer) void {
        self.running.store(false, .release);

        // Signal cancel_fd to wake up receiver thread
        const val: u64 = 1;
        _ = os_compat.posix.system.write(self.cancel_fd, std.mem.asBytes(&val).ptr, 8);

        if (self.receiver_thread) |t| {
            t.join();
            self.receiver_thread = null;
        }

        _ = os_compat.posix.system.close(self.cancel_fd);
        _ = os_compat.posix.system.close(self.fd);
        for (self.extra_fds[0..self.extra_fd_count]) |efd| {
            _ = os_compat.posix.system.close(efd);
        }

        // Cleanup any pending queries left in shards
        for (&self.shards) |*shard| {
            shard.lock.lock();
            var it = shard.map.iterator();
            while (it.next()) |entry| {
                const q = entry.value_ptr.*;
                q.release();
            }
            shard.map.deinit(self.allocator);
            shard.lock.unlock();
        }

        self.ev_pool_lock.lock();
        for (self.ev_pool[0..self.ev_pool_len]) |ev_fd| {
            _ = os_compat.posix.system.close(ev_fd);
        }
        self.ev_pool_len = 0;
        self.ev_pool_lock.unlock();

        self.pq_pool_lock.lock();
        for (self.pq_pool[0..self.pq_pool_len]) |pq| {
            self.allocator.destroy(pq);
        }
        self.pq_pool_len = 0;
        self.pq_pool_lock.unlock();

        const alloc = self.allocator;
        alloc.destroy(self);
    }

    /// Background receiver worker loop.
    fn receiverLoop(self: *UdpMultiplexer) void {
        const sock_count: usize = 1 + self.extra_fd_count;
        var pfds: [SOCKET_POOL_SIZE + 1]os_compat.posix.pollfd = undefined;
        const recv_flags: u32 = if (os_compat.is_linux) os_compat.posix.MSG.TRUNC else 0;

        var buf: [MAX_UDP_PAYLOAD_SIZE]u8 = undefined;

        while (self.running.load(.acquire)) {
            pfds[0] = .{ .fd = self.fd, .events = os_compat.posix.POLL.IN, .revents = 0 };
            for (0..self.extra_fd_count) |i| {
                pfds[1 + i] = .{ .fd = self.extra_fds[i], .events = os_compat.posix.POLL.IN, .revents = 0 };
            }
            pfds[sock_count] = .{ .fd = self.cancel_fd, .events = os_compat.posix.POLL.IN, .revents = 0 };

            const poll_res = os_compat.posix.poll(pfds[0 .. sock_count + 1], -1) catch continue;
            if (poll_res == 0) continue;

            if (pfds[sock_count].revents & (os_compat.posix.POLL.IN | os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP | os_compat.posix.POLL.NVAL) != 0) {
                // Cancel signaled or cancel_fd closed
                break;
            }

            var fatal_nval = false;
            for (0..sock_count) |si| {
                const sock_fd = pfds[si].fd;
                const revents = pfds[si].revents;
                if (revents == 0) continue;

                if (revents & os_compat.posix.POLL.NVAL != 0) {
                    fatal_nval = true;
                    break;
                }

                if (revents & os_compat.posix.POLL.ERR != 0) {
                    var sock_err: c_int = 0;
                    var opt_len: os_compat.posix.socklen_t = @sizeOf(c_int);
                    _ = os_compat.posix.system.getsockopt(sock_fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.ERROR, &sock_err, &opt_len);
                }

                if ((revents & os_compat.posix.POLL.HUP != 0) and (revents & os_compat.posix.POLL.IN == 0)) {
                    fatal_nval = true;
                    break;
                }

                if (revents & (os_compat.posix.POLL.IN | os_compat.posix.POLL.ERR) != 0) {
                    var batch: usize = 0;
                    while (batch < 256 and self.running.load(.acquire)) : (batch += 1) {
                        var src_sa: utils.SockAddr = std.mem.zeroes(utils.SockAddr);
                        var sa_len: os_compat.posix.socklen_t = @sizeOf(utils.SockAddr);

                        const rc = os_compat.posix.system.recvfrom(
                            sock_fd,
                            &buf,
                            buf.len,
                            recv_flags,
                            &src_sa.any,
                            &sa_len,
                        );

                        const err = os_compat.posix.errno(rc);
                        if (err == .INTR) continue;
                        if (err != .SUCCESS) {
                            break; // WouldBlock or error
                        }

                        const len: usize = @intCast(rc);
                        if (len > buf.len or len < 12) continue;

                        const id = (@as(u16, buf[0]) << 8) | @as(u16, buf[1]);
                        const shard_idx = id & MUX_SHARD_MASK;

                        const src_addr = utils.fromSockaddr(&src_sa.any) orelse continue;
                        const key = MuxKey.init(src_addr, id);

                        const shard = &self.shards[shard_idx];
                        shard.lock.lock();
                        const q = shard.map.get(key) orelse {
                            shard.lock.unlock();
                            continue;
                        };

                        if (!q.has_question) {
                            _ = shard.map.remove(key);
                            shard.lock.unlock();

                            q.resp = q.allocator.dupe(u8, buf[0..len]) catch null;
                            q.done.store(true, .release);

                            const wake: u64 = 1;
                            _ = os_compat.posix.system.write(q.eventfd, std.mem.asBytes(&wake).ptr, 8);
                            q.release();
                            continue;
                        }

                        if ((buf[2] & 0x80) == 0) {
                            shard.lock.unlock();
                            continue;
                        }

                        const exp_qtype = q.qtype;
                        const exp_qclass = q.qclass;
                        const exp_len: usize = q.qname_len;
                        var exp_qname_buf: [256]u8 = undefined;
                        @memcpy(exp_qname_buf[0..exp_len], q.qname_buf[0..exp_len]);
                        shard.lock.unlock();

                        var resp_qname_buf: [256]u8 = undefined;
                        const resp_q = dns.parser.parseQuestion(buf[0..len], &resp_qname_buf) orelse continue;
                        if (resp_q.qtype != exp_qtype or resp_q.qclass != exp_qclass) continue;
                        if (!std.ascii.eqlIgnoreCase(resp_q.qname, exp_qname_buf[0..exp_len])) continue;

                        shard.lock.lock();
                        if (shard.map.get(key)) |q2| {
                            if (q2.has_question and q2.qtype == exp_qtype and q2.qclass == exp_qclass and
                                q2.qname_len == exp_len and
                                std.mem.eql(u8, q2.qname_buf[0..q2.qname_len], exp_qname_buf[0..exp_len]))
                            {
                                _ = shard.map.remove(key);
                                shard.lock.unlock();

                                q2.resp = q2.allocator.dupe(u8, buf[0..len]) catch null;
                                q2.done.store(true, .release);

                                const wake: u64 = 1;
                                _ = os_compat.posix.system.write(q2.eventfd, std.mem.asBytes(&wake).ptr, 8);
                                q2.release();
                            } else {
                                shard.lock.unlock();
                            }
                        } else {
                            shard.lock.unlock();
                        }
                    }
                }
            }
            if (fatal_nval) break;
        }
    }

    fn pollWaitWithCancel(
        fd: os_compat.posix.system.fd_t,
        events: i16,
        wait_ms: i32,
        cancel: ?CancelSignal,
    ) enum { ready, timeout, cancelled, err } {
        if (cancel) |c| {
            if (c.isCancelled()) return .cancelled;
            if (c.cancel_fd >= 0) {
                var pfds = [_]os_compat.posix.pollfd{
                    .{ .fd = fd, .events = events, .revents = 0 },
                    .{ .fd = c.cancel_fd, .events = os_compat.posix.POLL.IN, .revents = 0 },
                };
                const res = os_compat.posix.poll(&pfds, wait_ms) catch |e| {
                    if (e == error.Interrupted) return .ready;
                    return .err;
                };
                if (c.isCancelled()) return .cancelled;
                if (pfds[1].revents & (os_compat.posix.POLL.IN | os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP | os_compat.posix.POLL.NVAL) != 0) {
                    return .cancelled;
                }
                if (res == 0) return .timeout;
                if (pfds[0].revents & (os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP | os_compat.posix.POLL.NVAL) != 0) {
                    return .err;
                }
                return .ready;
            }
        }
        var pfd = [_]os_compat.posix.pollfd{
            .{ .fd = fd, .events = events, .revents = 0 },
        };
        const res = os_compat.posix.poll(&pfd, wait_ms) catch |e| {
            if (e == error.Interrupted) return .ready;
            return .err;
        };
        if (res == 0) return .timeout;
        if (pfd[0].revents & (os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP | os_compat.posix.POLL.NVAL) != 0) {
            return .err;
        }
        return .ready;
    }

    /// Send a DNS query through the multiplexer socket and await the matching response.
    /// Replaces the query's transaction ID with a unique randomized multiplexer ID.
    pub fn sendQuery(
        self: *UdpMultiplexer,
        dest_addr: net.IpAddress,
        query: []const u8,
        timeout_ms: u64,
        allocator: std.mem.Allocator,
    ) !?[]u8 {
        return self.sendQueryCancel(dest_addr, query, timeout_ms, allocator, null);
    }

    pub fn sendQueryCancel(
        self: *UdpMultiplexer,
        dest_addr: net.IpAddress,
        query: []const u8,
        timeout_ms: u64,
        allocator: std.mem.Allocator,
        cancel: ?CancelSignal,
    ) !?[]u8 {
        if (query.len < 2) return null;
        if (cancel) |c| {
            if (c.isCancelled()) return null;
        }
        if (self.in_flight.fetchAdd(1, .acq_rel) >= MAX_IN_FLIGHT) {
            _ = self.in_flight.fetchSub(1, .release);
            return error.TooManyInFlightQueries;
        }
        defer _ = self.in_flight.fetchSub(1, .release);

        const eventfd = try self.acquireEventFd();
        var eventfd_owned = false;
        errdefer if (!eventfd_owned) {
            self.releaseEventFd(eventfd);
        };

        const pending = try self.acquirePendingQuery(eventfd);
        errdefer if (!eventfd_owned) {
            pending.mux = null;
            pending.eventfd = -1;
            self.recyclePendingQuery(pending);
        };

        if (dns.parser.parseQuestion(query, &pending.qname_buf)) |q_info| {
            pending.has_question = true;
            pending.qtype = q_info.qtype;
            pending.qclass = q_info.qclass;
            const copy_len = @min(q_info.qname.len, 255);
            if (q_info.qname.ptr != &pending.qname_buf) {
                std.mem.copyForwards(u8, pending.qname_buf[0..copy_len], q_info.qname[0..copy_len]);
            }
            for (pending.qname_buf[0..copy_len]) |*b| {
                b.* = std.ascii.toLower(b.*);
            }
            pending.qname_len = @intCast(copy_len);
        }

        // Find an unused randomized transaction ID slot scoped by destination (addr, port)
        const start_id = nextRandomTxid();
        const step: u16 = nextRandomTxid() | 1;
        var candidate = start_id;
        var selected_id: ?u16 = null;
        var selected_key: MuxKey = undefined;
        var attempts: usize = 0;

        while (attempts < 128) : ({
            attempts += 1;
            candidate +%= step;
        }) {
            const shard_idx = candidate & MUX_SHARD_MASK;
            const shard = &self.shards[shard_idx];
            const key = MuxKey.init(dest_addr, candidate);

            shard.lock.lock();
            const gop = shard.map.getOrPut(self.allocator, key) catch |err| {
                shard.lock.unlock();
                return err;
            };
            if (!gop.found_existing) {
                gop.value_ptr.* = pending;
                if (comptime builtin.is_test) {
                    self.last_assigned_id.store(candidate, .release);
                }
                shard.lock.unlock();
                eventfd_owned = true;
                selected_id = candidate;
                selected_key = key;
                break;
            }
            shard.lock.unlock();
        }

        const id = selected_id orelse return error.NoAvailableTransactionId;

        // Cleanup guard ensures slot removal if query times out or fails
        const Guard = struct {
            active: bool = true,
            pub fn disarm(g: *@This()) void {
                g.active = false;
            }
        };

        var guard = Guard{};
        defer {
            if (guard.active) {
                const shard_idx = id & MUX_SHARD_MASK;
                const shard = &self.shards[shard_idx];
                shard.lock.lock();
                const removed = shard.map.fetchRemove(selected_key);
                shard.lock.unlock();
                if (removed) |kv| {
                    kv.value.release();
                }
            }
            pending.release();
        }

        // Prepare packet buffer with rewritten transaction ID
        var stack_buf: [MAX_UDP_PAYLOAD_SIZE]u8 = undefined;
        var heap_buf: ?[]u8 = null;
        defer if (heap_buf) |h| allocator.free(h);

        const wire_query = if (query.len <= stack_buf.len) q: {
            @memcpy(stack_buf[0..query.len], query);
            stack_buf[0] = @truncate(id >> 8);
            stack_buf[1] = @truncate(id & 0xFF);
            break :q stack_buf[0..query.len];
        } else q: {
            const h = try allocator.dupe(u8, query);
            heap_buf = h;
            h[0] = @truncate(id >> 8);
            h[1] = @truncate(id & 0xFF);
            break :q h;
        };

        // Send datagram via pooled multiplexer socket to destination address
        const deadline_ms = timer.nowMs() + @as(i64, @intCast(@min(timeout_ms, std.math.maxInt(i32))));
        const sa_res = utils.toSockaddr(dest_addr);
        const total_socks: usize = 1 + self.extra_fd_count;
        const send_fd = if (total_socks > 1) blk: {
            const idx = nextRandomTxid() % total_socks;
            break :blk if (idx == 0) self.fd else self.extra_fds[idx - 1];
        } else self.fd;
        while (true) {
            const send_rc = os_compat.posix.system.sendto(
                send_fd,
                wire_query.ptr,
                wire_query.len,
                0,
                &sa_res.sa.any,
                sa_res.len,
            );
            const send_err = os_compat.posix.errno(send_rc);
            if (send_err == .SUCCESS) break;
            if (send_err == .INTR) continue;
            if (send_err == .AGAIN) {
                const eff_dl = if (cancel) |c| c.effectiveDeadline(deadline_ms) else deadline_ms;
                const rem = eff_dl - timer.nowMs();
                if (rem <= 0) return null;
                const slice_ms: i32 = if (cancel != null) @intCast(@min(rem, 150)) else @intCast(@min(rem, std.math.maxInt(i32)));
                switch (pollWaitWithCancel(send_fd, os_compat.posix.POLL.OUT, slice_ms, cancel)) {
                    .ready, .timeout => continue,
                    .cancelled, .err => return null,
                }
            }
            return null;
        }

        // Await response or overall deadline
        while (true) {
            if (pending.done.load(.acquire)) {
                guard.disarm();
                const resp = pending.resp;
                pending.resp = null;
                if (resp) |r| {
                    if (r.len >= 2) {
                        r[0] = query[0];
                        r[1] = query[1];
                    }
                    if (allocator.ptr != self.allocator.ptr or allocator.vtable != self.allocator.vtable) {
                        defer self.allocator.free(r);
                        return try allocator.dupe(u8, r);
                    }
                }
                return resp;
            }
            if (cancel) |c| {
                if (c.isCancelled()) break;
            }
            const eff_dl = if (cancel) |c| c.effectiveDeadline(deadline_ms) else deadline_ms;
            const now = timer.nowMs();
            const rem = eff_dl - now;
            if (rem <= 0) break;

            const wait_ms: i32 = if (cancel != null)
                @intCast(@min(rem, 150))
            else
                @intCast(@min(rem, std.math.maxInt(i32)));

            if (cancel) |c| {
                if (c.cancel_fd >= 0) {
                    var pfds = [_]os_compat.posix.pollfd{
                        .{ .fd = eventfd, .events = os_compat.posix.POLL.IN, .revents = 0 },
                        .{ .fd = c.cancel_fd, .events = os_compat.posix.POLL.IN, .revents = 0 },
                    };
                    const poll_res = os_compat.posix.poll(&pfds, wait_ms) catch |err| {
                        if (err == error.Interrupted) continue;
                        return err;
                    };
                    if (c.isCancelled()) break;
                    if (pfds[1].revents & (os_compat.posix.POLL.IN | os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP | os_compat.posix.POLL.NVAL) != 0) {
                        break;
                    }
                    if (poll_res == 0) {
                        if (timer.nowMs() >= eff_dl) break;
                        continue;
                    }
                    if (pfds[0].revents & (os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP | os_compat.posix.POLL.NVAL) != 0) {
                        break;
                    }
                    if (!pending.done.load(.acquire) and (pfds[0].revents & os_compat.posix.POLL.IN != 0)) {
                        _ = drainEventFd(eventfd);
                    }
                    continue;
                }
            }

            var pfd = [_]os_compat.posix.pollfd{
                .{ .fd = eventfd, .events = os_compat.posix.POLL.IN, .revents = 0 },
            };
            const poll_res = os_compat.posix.poll(&pfd, wait_ms) catch |err| {
                if (err == error.Interrupted) continue;
                return err;
            };
            if (poll_res == 0) {
                if (timer.nowMs() >= eff_dl) break;
                continue;
            }
            if (pfd[0].revents & (os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP | os_compat.posix.POLL.NVAL) != 0) {
                break;
            }
            if (!pending.done.load(.acquire) and (pfd[0].revents & os_compat.posix.POLL.IN != 0)) {
                _ = drainEventFd(eventfd);
            }
        }

        return null;
    }
};

// --------------------------------------------------------------------------------
// Unit Tests
// --------------------------------------------------------------------------------

test "udp_mux: create and deinit" {
    const allocator = std.testing.allocator;
    const mux = try UdpMultiplexer.init(allocator, false, 65536, null);
    defer mux.deinit();

    try std.testing.expect(mux.running.load(.acquire));
}

test "udp_mux: query transmission and loopback loop" {
    const allocator = std.testing.allocator;

    // 1. Create a dummy UDP echo server on 127.0.0.1
    const s_rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.DGRAM, 0);
    try std.testing.expect(os_compat.posix.errno(s_rc) == .SUCCESS);
    const server_fd: os_compat.posix.system.fd_t = @intCast(s_rc);
    defer _ = os_compat.posix.system.close(server_fd);

    var sa_in = os_compat.posix.sockaddr.in{
        .family = os_compat.posix.AF.INET,
        .port = 0, // OS assigns port
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    try os_compat.posix.setsockopt(server_fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.REUSEADDR, std.mem.asBytes(&@as(c_int, 1)));
    const bind_rc = os_compat.posix.system.bind(server_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&sa_in)), @sizeOf(os_compat.posix.sockaddr.in));
    try std.testing.expect(os_compat.posix.errno(bind_rc) == .SUCCESS);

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

    // 2. Start UdpMultiplexer
    const mux = try UdpMultiplexer.init(allocator, false, 65536, null);
    defer mux.deinit();

    // 3. Spawn a thread to act as server responder
    const Responder = struct {
        fn run(fd: os_compat.posix.system.fd_t) void {
            var buf: [512]u8 = undefined;
            var client_sa: utils.SockAddr = undefined;
            var client_len: os_compat.posix.socklen_t = @sizeOf(utils.SockAddr);

            const n = os_compat.posix.system.recvfrom(fd, &buf, buf.len, 0, &client_sa.any, &client_len);
            if (os_compat.posix.errno(n) != .SUCCESS) return;

            // Echo back packet with same ID
            _ = os_compat.posix.system.sendto(fd, &buf, @intCast(n), 0, &client_sa.any, client_len);
        }
    };

    const server_thread = try std.Thread.spawn(.{}, Responder.run, .{server_fd});
    defer server_thread.join();

    // 4. Send query via multiplexer
    const dummy_dns_query = [_]u8{ 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    const resp = try mux.sendQuery(target_addr, &dummy_dns_query, 1000, allocator);
    try std.testing.expect(resp != null);
    defer allocator.free(resp.?);

    try std.testing.expectEqual(dummy_dns_query.len, resp.?.len);
    // Original transaction ID is restored and payload after ID matches
    try std.testing.expectEqualSlices(u8, &dummy_dns_query, resp.?);
}

test "udp_mux: query timeout handling" {
    const allocator = std.testing.allocator;
    const mux = try UdpMultiplexer.init(allocator, false, 65536, null);
    defer mux.deinit();

    // Send to blackhole IP/port with short timeout
    const blackhole_addr = net.IpAddress{
        .ip4 = .{
            .bytes = .{ 192, 0, 2, 1 }, // RFC 5737 TEST-NET-1 (non-routable)
            .port = 5353,
        },
    };

    const dummy_query = [_]u8{ 0xaa, 0xbb, 0x00, 0x00 };
    const resp = try mux.sendQuery(blackhole_addr, &dummy_query, 20, allocator);
    try std.testing.expect(resp == null);
}

test "udp_mux: ipAddressEql unit tests" {
    const a1 = net.IpAddress{ .ip4 = .{ .bytes = .{ 1, 1, 1, 1 }, .port = 53 } };
    const a2 = net.IpAddress{ .ip4 = .{ .bytes = .{ 1, 1, 1, 1 }, .port = 53 } };
    const a3 = net.IpAddress{ .ip4 = .{ .bytes = .{ 1, 1, 1, 1 }, .port = 5353 } };
    const a4 = net.IpAddress{ .ip4 = .{ .bytes = .{ 8, 8, 8, 8 }, .port = 53 } };

    try std.testing.expect(ipAddressEql(a1, a2));
    try std.testing.expect(!ipAddressEql(a1, a3));
    try std.testing.expect(!ipAddressEql(a1, a4));

    const v6_1 = net.IpAddress{ .ip6 = .{ .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, .port = 53, .flow = 0, .interface = .none } };
    const v6_2 = net.IpAddress{ .ip6 = .{ .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, .port = 53, .flow = 0, .interface = .none } };
    const v6_3 = net.IpAddress{ .ip6 = .{ .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 }, .port = 53, .flow = 0, .interface = .none } };

    try std.testing.expect(ipAddressEql(v6_1, v6_2));
    try std.testing.expect(!ipAddressEql(v6_1, v6_3));
    try std.testing.expect(!ipAddressEql(a1, v6_1));
}

test "udp_mux: spoofed response with mismatched sender address is dropped" {
    const allocator = std.testing.allocator;

    // 1. Create a rogue UDP socket that will try to inject a spoofed answer
    const rogue_rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.DGRAM, 0);
    try std.testing.expect(os_compat.posix.errno(rogue_rc) == .SUCCESS);
    const rogue_fd: os_compat.posix.system.fd_t = @intCast(rogue_rc);
    defer _ = os_compat.posix.system.close(rogue_fd);

    var sa_in = os_compat.posix.sockaddr.in{
        .family = os_compat.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    try os_compat.posix.setsockopt(rogue_fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.REUSEADDR, std.mem.asBytes(&@as(c_int, 1)));
    const bind_rc = os_compat.posix.system.bind(rogue_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&sa_in)), @sizeOf(os_compat.posix.sockaddr.in));
    try std.testing.expect(os_compat.posix.errno(bind_rc) == .SUCCESS);

    // 2. Start UdpMultiplexer
    const mux = try UdpMultiplexer.init(allocator, false, 65536, null);
    defer mux.deinit();

    // Query destination is set to an address different from rogue_fd (192.0.2.1:5353)
    const expected_target = net.IpAddress{
        .ip4 = .{
            .bytes = .{ 192, 0, 2, 1 },
            .port = 5353,
        },
    };

    // 3. Sender thread simulates a rogue third-party sending an unsolicited response to the multiplexer port
    var mux_sa: os_compat.posix.sockaddr.in = undefined;
    var mux_len: os_compat.posix.socklen_t = @sizeOf(os_compat.posix.sockaddr.in);
    _ = os_compat.posix.system.getsockname(mux.fd, @as(*os_compat.posix.sockaddr, @ptrCast(&mux_sa)), &mux_len);

    const Spoofer = struct {
        fn run(r_fd: os_compat.posix.system.fd_t, dest: os_compat.posix.sockaddr.in, m: *UdpMultiplexer) void {
            // Sleep briefly to allow sendQuery to register pending ID
            var req = os_compat.posix.timespec{ .sec = 0, .nsec = 10_000_000 };
            _ = os_compat.posix.system.nanosleep(&req, null);

            // Fetch the assigned ID
            const id = m.last_assigned_id.load(.acquire);
            var spoofed_pkt = [_]u8{ @truncate(id >> 8), @truncate(id & 0xFF), 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0 };
            _ = os_compat.posix.system.sendto(r_fd, &spoofed_pkt, spoofed_pkt.len, 0, @as(*const os_compat.posix.sockaddr, @ptrCast(&dest)), @sizeOf(os_compat.posix.sockaddr.in));
        }
    };

    const spoofer_thread = try std.Thread.spawn(.{}, Spoofer.run, .{ rogue_fd, mux_sa, mux });
    defer spoofer_thread.join();

    const dummy_dns_query = [_]u8{ 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    // sendQuery should reject the spoofed packet from rogue_fd and timeout
    const resp = try mux.sendQuery(expected_target, &dummy_dns_query, 50, allocator);
    try std.testing.expect(resp == null);
}

test "udp_mux: mismatched question QNAME or QTYPE responses are dropped" {
    const allocator = std.testing.allocator;

    const s_rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.DGRAM, 0);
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

    const mux = try UdpMultiplexer.init(allocator, false, 65536, null);
    defer mux.deinit();

    // Responder thread responds with question for a DIFFERENT domain ("other.com" instead of "example.com")
    const MismatchResponder = struct {
        fn run(fd: os_compat.posix.system.fd_t) void {
            var buf: [512]u8 = undefined;
            var client_sa: utils.SockAddr = undefined;
            var client_len: os_compat.posix.socklen_t = @sizeOf(utils.SockAddr);

            const n = os_compat.posix.system.recvfrom(fd, &buf, buf.len, 0, &client_sa.any, &client_len);
            if (os_compat.posix.errno(n) != .SUCCESS) return;

            // Craft response with same ID, but question name = "other.com" (5 'o' 't' 'h' 'e' 'r' 3 'c' 'o' 'm' 0)
            const id_high = buf[0];
            const id_low = buf[1];
            const resp_bad_qname = [_]u8{
                id_high, id_low, 0x81, 0x80, // flags
                0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1 question, 0 answers
                5, 'o', 't', 'h', 'e', 'r', 3, 'c', 'o', 'm', 0, // QNAME = other.com
                0x00, 0x01, 0x00, 0x01, // QTYPE=A, QCLASS=IN
            };

            _ = os_compat.posix.system.sendto(fd, &resp_bad_qname, resp_bad_qname.len, 0, &client_sa.any, client_len);
        }
    };

    const resp_thread = try std.Thread.spawn(.{}, MismatchResponder.run, .{server_fd});
    defer resp_thread.join();

    // Query for example.com
    var query_buf: [128]u8 = undefined;
    const query = dns.builder.buildQuery("example.com", 1, 0x1234, &query_buf).?;

    // sendQuery should drop the mismatched packet and return null on timeout
    const res = try mux.sendQuery(target_addr, query, 50, allocator);
    try std.testing.expect(res == null);
}

test "udp_mux: MuxKey isolates pending IDs per destination (ip, port)" {
    const a1 = net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 5353 } };
    const a2 = net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 5354 } };
    const v6_mapped = net.IpAddress{ .ip6 = .{
        .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 127, 0, 0, 1 },
        .port = 5353,
        .flow = 0,
        .interface = .none,
    } };

    const k1 = MuxKey.init(a1, 0x1234);
    const k2 = MuxKey.init(a2, 0x1234);
    const k_mapped = MuxKey.init(v6_mapped, 0x1234);

    try std.testing.expect(!std.meta.eql(k1, k2));
    try std.testing.expect(std.meta.eql(k1, k_mapped));
}

test "udp_mux: eventfd pooling reuses fds and generates randomized TXIDs" {
    const allocator = std.testing.allocator;
    const mux = try UdpMultiplexer.init(allocator, false, 65536, null);
    defer mux.deinit();

    const blackhole = net.IpAddress{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 5353 } };
    const q = [_]u8{ 0x11, 0x22, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };

    var ids: [6]u16 = undefined;
    for (0..ids.len) |i| {
        const res = try mux.sendQuery(blackhole, &q, 1, allocator);
        try std.testing.expect(res == null);
        ids[i] = mux.last_assigned_id.load(.acquire);
    }

    // Eventfd should be pooled after queries finish
    try std.testing.expect(mux.ev_pool_len >= 1);

    // TXIDs must not be purely +1 sequential
    var all_plus_one = true;
    for (1..ids.len) |i| {
        if (ids[i] != ids[i - 1] +% 1) {
            all_plus_one = false;
            break;
        }
    }
    try std.testing.expect(!all_plus_one);
}

test "udp_mux: drops QR=0 and QCLASS mismatch packets and aborts on CancelSignal" {
    const allocator = std.testing.allocator;

    const s_rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.DGRAM, 0);
    try std.testing.expect(os_compat.posix.errno(s_rc) == .SUCCESS);
    const server_fd: os_compat.posix.system.fd_t = @intCast(s_rc);
    defer _ = os_compat.posix.system.close(server_fd);

    var sa_in = os_compat.posix.sockaddr.in{
        .family = os_compat.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    const bind_rc = os_compat.posix.system.bind(server_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&sa_in)), @sizeOf(os_compat.posix.sockaddr.in));
    try std.testing.expect(os_compat.posix.errno(bind_rc) == .SUCCESS);

    var bound_sa: os_compat.posix.sockaddr.in = undefined;
    var bound_len: os_compat.posix.socklen_t = @sizeOf(os_compat.posix.sockaddr.in);
    _ = os_compat.posix.system.getsockname(server_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&bound_sa)), &bound_len);
    const server_port = std.mem.bigToNative(u16, bound_sa.port);
    const target_addr = net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = server_port } };

    const mux = try UdpMultiplexer.init(allocator, false, 65536, null);
    defer mux.deinit();

    const BadThenGood = struct {
        fn run(fd: os_compat.posix.system.fd_t) void {
            var qbuf: [512]u8 = undefined;
            var csa: utils.SockAddr = undefined;
            var clen: os_compat.posix.socklen_t = @sizeOf(utils.SockAddr);
            const n = os_compat.posix.system.recvfrom(fd, &qbuf, qbuf.len, 0, &csa.any, &clen);
            if (os_compat.posix.errno(n) != .SUCCESS or n < 12) return;
            const qlen: usize = @intCast(n);

            // 1. Send QR=0 reflection (should be dropped)
            var qr0: [512]u8 = undefined;
            @memcpy(qr0[0..qlen], qbuf[0..qlen]);
            qr0[2] = 0x01; // QR=0
            _ = os_compat.posix.system.sendto(fd, &qr0, qlen, 0, &csa.any, clen);

            // 2. Send mismatched QCLASS (CH=3 instead of IN=1) with QR=1 (should be dropped)
            var bad_cls: [512]u8 = undefined;
            @memcpy(bad_cls[0..qlen], qbuf[0..qlen]);
            bad_cls[2] = 0x81;
            bad_cls[3] = 0x80;
            bad_cls[qlen - 1] = 3;
            _ = os_compat.posix.system.sendto(fd, &bad_cls, qlen, 0, &csa.any, clen);

            // 3. Send valid QR=1, matching QCLASS=1 response
            var good: [512]u8 = undefined;
            @memcpy(good[0..qlen], qbuf[0..qlen]);
            good[2] = 0x81;
            good[3] = 0x80;
            _ = os_compat.posix.system.sendto(fd, &good, qlen, 0, &csa.any, clen);
        }
    };

    const t = try std.Thread.spawn(.{}, BadThenGood.run, .{server_fd});
    defer t.join();

    var q_buf: [128]u8 = undefined;
    const query = dns.builder.buildQuery("example.com", 1, 0x1234, &q_buf).?;
    const resp = try mux.sendQuery(target_addr, query, 500, allocator);
    try std.testing.expect(resp != null);
    defer allocator.free(resp.?);
    try std.testing.expect((resp.?[2] & 0x80) != 0);
    try std.testing.expectEqual(@as(u8, 1), resp.?[resp.?.len - 1]);

    // Pre-cancelled signal aborts immediately
    var cancelled: std.atomic.Value(bool) = .init(true);
    var dl: os_compat.Atomic64(i64) = .init(std.math.maxInt(i64));
    const t0 = timer.nowMs();
    const cres = try mux.sendQueryCancel(target_addr, query, 2000, allocator, .{
        .cancelled = &cancelled,
        .deadline_ms = &dl,
    });
    try std.testing.expect(cres == null);
    try std.testing.expect(timer.nowMs() - t0 < 100);
}
