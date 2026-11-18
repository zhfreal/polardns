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

pub const PendingQuery = struct {
    id: u16,
    addr: net.IpAddress,
    allocator: std.mem.Allocator,
    mux: ?*UdpMultiplexer = null,
    resp: ?[]u8 = null,
    done: std.atomic.Value(bool) = .init(false),
    eventfd: os_compat.posix.system.fd_t,
    ref_count: std.atomic.Value(usize) = .init(1),
    has_question: bool = false,
    qtype: u16 = 0,
    qname_buf: [256]u8 = undefined,
    qname_len: u8 = 0,

    pub fn release(self: *PendingQuery) void {
        if (self.ref_count.fetchSub(1, .acq_rel) == 1) {
            if (self.mux) |m| {
                m.releaseEventFd(self.eventfd);
            } else {
                _ = os_compat.posix.system.close(self.eventfd);
            }
            if (self.resp) |r| self.allocator.free(r);
            self.allocator.destroy(self);
        }
    }
};

pub const MuxKey = struct {
    ip: [16]u8,
    port: u16,
    id: u16,
    is_v6: bool,

    pub fn init(addr: net.IpAddress, id: u16) MuxKey {
        switch (addr) {
            .ip4 => |v4| {
                var ip = std.mem.zeroes([16]u8);
                @memcpy(ip[0..4], &v4.bytes);
                return .{ .ip = ip, .port = v4.port, .id = id, .is_v6 = false };
            },
            .ip6 => |v6| {
                // Normalize IPv4-mapped IPv6 (::ffff:a.b.c.d) to IPv4 on dual-stack sockets
                if (std.mem.eql(u8, v6.bytes[0..12], &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF })) {
                    var ip = std.mem.zeroes([16]u8);
                    @memcpy(ip[0..4], v6.bytes[12..16]);
                    return .{ .ip = ip, .port = v6.port, .id = id, .is_v6 = false };
                }
                return .{ .ip = v6.bytes, .port = v6.port, .id = id, .is_v6 = true };
            },
        }
    }
};

pub const Shard = struct {
    lock: timer.SpinLock = .{},
    map: std.AutoHashMapUnmanaged(MuxKey, *PendingQuery) = .empty,
};

/// Compare two IP addresses for equality (matching family, IP bytes, and port).
pub fn ipAddressEql(a: net.IpAddress, b: net.IpAddress) bool {
    switch (a) {
        .ip4 => |a_v4| switch (b) {
            .ip4 => |b_v4| return a_v4.port == b_v4.port and std.mem.eql(u8, &a_v4.bytes, &b_v4.bytes),
            .ip6 => return false,
        },
        .ip6 => |a_v6| switch (b) {
            .ip6 => |b_v6| return a_v6.port == b_v6.port and std.mem.eql(u8, &a_v6.bytes, &b_v6.bytes),
            .ip4 => return false,
        },
    }
}

threadlocal var tl_txid_rng: ?std.Random.ChaCha = null;

fn nextRandomTxid() u16 {
    if (tl_txid_rng == null) {
        var seed: [32]u8 = undefined;
        const got = os_compat.posix.system.getrandom(&seed, seed.len, 0);
        if (os_compat.posix.errno(got) != .SUCCESS or got != seed.len) {
            const t: u64 = @bitCast(timer.nowMs());
            const p: u64 = @intFromPtr(&tl_txid_rng);
            var fallback = std.Random.DefaultPrng.init(t ^ p);
            fallback.random().bytes(&seed);
        }
        tl_txid_rng = std.Random.ChaCha.init(seed);
    }
    return tl_txid_rng.?.random().int(u16);
}

const EV_POOL_CAP: usize = 256;

/// Outbound UDP Multiplexer for PolarDNS.
/// Reuses a single non-blocking socket to transmit thousands of concurrent
/// DNS queries to upstreams, demultiplexing incoming replies by 16-bit transaction ID.
pub const UdpMultiplexer = struct {
    fd: os_compat.posix.system.fd_t,
    is_ipv6: bool,
    shards: [MUX_SHARD_COUNT]Shard,
    last_assigned_id: std.atomic.Value(u16),
    running: std.atomic.Value(bool),
    receiver_thread: ?std.Thread,
    cancel_fd: os_compat.posix.system.fd_t,
    ev_pool_lock: timer.SpinLock = .{},
    ev_pool: [EV_POOL_CAP]os_compat.posix.system.fd_t = undefined,
    ev_pool_len: usize = 0,
    allocator: std.mem.Allocator,

    pub fn init(
        allocator: std.mem.Allocator,
        is_ipv6: bool,
        buffer_size: usize,
        mark: ?u32,
    ) !*UdpMultiplexer {
        const family: u32 = if (is_ipv6) os_compat.posix.AF.INET6 else os_compat.posix.AF.INET;
        const sock_rc = os_compat.posix.system.socket(family, os_compat.posix.SOCK.DGRAM, 0);
        const sock_err = os_compat.posix.errno(sock_rc);
        if (sock_err != .SUCCESS) {
            if (sock_err == .AFNOSUPPORT) return error.AddressFamilyNotSupported;
            return error.SocketCreateFailed;
        }
        const fd: os_compat.posix.system.fd_t = @intCast(sock_rc);
        errdefer _ = os_compat.posix.system.close(fd);

        try utils.configureOutboundSocket(fd, is_ipv6, mark, null);
        utils.setBufferSize(fd, buffer_size, buffer_size) catch {};

        // Bind to wildcard address with port 0 (ephemeral port)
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

        const cancel_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (os_compat.posix.errno(cancel_rc) != .SUCCESS) return error.EventFdCreateFailed;
        const cancel_fd: os_compat.posix.system.fd_t = @intCast(cancel_rc);
        errdefer _ = os_compat.posix.system.close(cancel_fd);

        const self = try allocator.create(UdpMultiplexer);
        errdefer allocator.destroy(self);

        self.* = .{
            .fd = fd,
            .is_ipv6 = is_ipv6,
            .shards = std.mem.zeroes([MUX_SHARD_COUNT]Shard),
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

    fn drainEventFd(ev_fd: os_compat.posix.system.fd_t) void {
        var drain: u64 = 0;
        var i: usize = 0;
        while (i < 16) : (i += 1) {
            const rc = os_compat.posix.system.read(ev_fd, std.mem.asBytes(&drain).ptr, 8);
            if (os_compat.posix.errno(rc) != .SUCCESS or rc <= 0) break;
        }
    }

    fn releaseEventFd(self: *UdpMultiplexer, ev_fd: os_compat.posix.system.fd_t) void {
        drainEventFd(ev_fd);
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

        const alloc = self.allocator;
        alloc.destroy(self);
    }

    /// Background receiver worker loop.
    fn receiverLoop(self: *UdpMultiplexer) void {
        var pfds = [_]os_compat.posix.pollfd{
            .{ .fd = self.fd, .events = os_compat.posix.POLL.IN, .revents = 0 },
            .{ .fd = self.cancel_fd, .events = os_compat.posix.POLL.IN, .revents = 0 },
        };

        var buf: [MAX_UDP_PAYLOAD_SIZE]u8 = undefined;

        while (self.running.load(.acquire)) {
            pfds[0].revents = 0;
            pfds[1].revents = 0;
            const poll_res = os_compat.posix.poll(&pfds, 200) catch continue;
            if (poll_res == 0) continue;

            if (pfds[1].revents & (os_compat.posix.POLL.IN | os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP | os_compat.posix.POLL.NVAL) != 0) {
                // Cancel signaled or cancel_fd closed
                break;
            }

            if (pfds[0].revents & os_compat.posix.POLL.NVAL != 0) {
                break;
            }

            if (pfds[0].revents & os_compat.posix.POLL.ERR != 0) {
                var sock_err: c_int = 0;
                var opt_len: os_compat.posix.socklen_t = @sizeOf(c_int);
                _ = os_compat.posix.system.getsockopt(self.fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.ERROR, &sock_err, &opt_len);
            }

            if ((pfds[0].revents & os_compat.posix.POLL.HUP != 0) and (pfds[0].revents & os_compat.posix.POLL.IN == 0)) {
                break;
            }

            if (pfds[0].revents & (os_compat.posix.POLL.IN | os_compat.posix.POLL.ERR) != 0) {
                while (true) {
                    var src_sa: utils.SockAddr = std.mem.zeroes(utils.SockAddr);
                    var sa_len: os_compat.posix.socklen_t = @sizeOf(utils.SockAddr);

                    const rc = os_compat.posix.system.recvfrom(
                        self.fd,
                        &buf,
                        buf.len,
                        0,
                        &src_sa.any,
                        &sa_len,
                    );

                    const err = os_compat.posix.errno(rc);
                    if (err == .INTR) continue;
                    if (err != .SUCCESS) {
                        break; // WouldBlock or error
                    }

                    const len: usize = @intCast(rc);
                    if (len < 2) continue;

                    // Extract 16-bit transaction ID and parse question outside shard.lock
                    const id = (@as(u16, buf[0]) << 8) | @as(u16, buf[1]);
                    const shard_idx = id & MUX_SHARD_MASK;

                    const src_addr = utils.fromSockaddr(&src_sa.any) orelse continue;
                    const key = MuxKey.init(src_addr, id);

                    var resp_qname_buf: [256]u8 = undefined;
                    const resp_q = dns.parser.parseQuestion(buf[0..len], &resp_qname_buf);

                    const shard = &self.shards[shard_idx];
                    shard.lock.lock();
                    if (shard.map.get(key)) |q| {
                        // Validate Question (QNAME and QTYPE)
                        if (q.has_question) {
                            if (resp_q == null) {
                                // Invalid packet without question when question expected: drop packet
                                shard.lock.unlock();
                                continue;
                            }
                            if (resp_q.?.qtype != q.qtype) {
                                shard.lock.unlock();
                                continue;
                            }
                            const expected_qname = q.qname_buf[0..q.qname_len];
                            if (!std.ascii.eqlIgnoreCase(resp_q.?.qname, expected_qname)) {
                                shard.lock.unlock();
                                continue;
                            }
                        }

                        _ = shard.map.remove(key);
                        shard.lock.unlock();

                        q.resp = q.allocator.dupe(u8, buf[0..len]) catch null;
                        q.done.store(true, .release);

                        const wake: u64 = 1;
                        _ = os_compat.posix.system.write(q.eventfd, std.mem.asBytes(&wake).ptr, 8);

                        // receiverLoop is done with its reference
                        q.release();
                    } else {
                        shard.lock.unlock();
                    }
                }
            }
        }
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
        if (query.len < 2) return null;

        const eventfd = try self.acquireEventFd();
        var eventfd_owned = false;
        errdefer if (!eventfd_owned) {
            self.releaseEventFd(eventfd);
        };

        const pending = try allocator.create(PendingQuery);
        errdefer if (!eventfd_owned) {
            allocator.destroy(pending);
        };

        var parsed_qname_buf: [256]u8 = undefined;
        var has_question = false;
        var qtype: u16 = 0;
        var qname_buf: [256]u8 = undefined;
        var qname_len: u8 = 0;

        if (dns.parser.parseQuestion(query, &parsed_qname_buf)) |q_info| {
            has_question = true;
            qtype = q_info.qtype;
            const copy_len = @min(q_info.qname.len, 255);
            @memcpy(qname_buf[0..copy_len], q_info.qname[0..copy_len]);
            for (qname_buf[0..copy_len]) |*b| {
                b.* = std.ascii.toLower(b.*);
            }
            qname_len = @intCast(copy_len);
        }

        // Find an unused randomized transaction ID slot scoped by destination (addr, port)
        const start_id = nextRandomTxid();
        const step: u16 = nextRandomTxid() | 1;
        var candidate = start_id;
        var selected_id: ?u16 = null;
        var selected_key: MuxKey = undefined;
        var attempts: usize = 0;

        while (attempts < 65536) : ({
            attempts += 1;
            candidate +%= step;
        }) {
            const shard_idx = candidate & MUX_SHARD_MASK;
            const shard = &self.shards[shard_idx];
            const key = MuxKey.init(dest_addr, candidate);

            shard.lock.lock();
            if (!shard.map.contains(key)) {
                pending.* = .{
                    .id = candidate,
                    .addr = dest_addr,
                    .allocator = allocator,
                    .mux = self,
                    .resp = null,
                    .done = .init(false),
                    .eventfd = eventfd,
                    .ref_count = .init(2),
                    .has_question = has_question,
                    .qtype = qtype,
                    .qname_buf = qname_buf,
                    .qname_len = qname_len,
                };
                shard.map.put(self.allocator, key, pending) catch |err| {
                    shard.lock.unlock();
                    return err;
                };
                self.last_assigned_id.store(candidate, .release);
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

        // Send datagram to destination address
        const sa_res = utils.toSockaddr(dest_addr);
        const send_rc = os_compat.posix.system.sendto(
            self.fd,
            wire_query.ptr,
            wire_query.len,
            0,
            &sa_res.sa.any,
            sa_res.len,
        );
        if (os_compat.posix.errno(send_rc) != .SUCCESS) return null;

        // Await response or overall deadline
        const deadline_ms = timer.nowMs() + @as(i64, @intCast(@min(timeout_ms, std.math.maxInt(i32))));
        while (true) {
            const now = timer.nowMs();
            const rem = deadline_ms - now;
            if (rem <= 0) break;

            var pfd = [_]os_compat.posix.pollfd{
                .{ .fd = eventfd, .events = os_compat.posix.POLL.IN, .revents = 0 },
            };
            const poll_res = os_compat.posix.poll(&pfd, @intCast(@min(rem, std.math.maxInt(i32)))) catch |err| {
                if (err == error.Interrupted) continue;
                return err;
            };
            if (poll_res > 0 and pending.done.load(.acquire)) {
                guard.disarm();
                const resp = pending.resp;
                pending.resp = null;
                if (resp) |r| {
                    if (r.len >= 2) {
                        r[0] = query[0];
                        r[1] = query[1];
                    }
                }
                return resp;
            }
            if (poll_res == 0) break;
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
