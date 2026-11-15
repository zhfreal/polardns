//! Outbound UDP multiplexer sharing a non-blocking socket keyed by 16-bit transaction ID.

const std = @import("std");
const utils = @import("../utils.zig");
const timer = @import("../timer.zig");
const net = utils.net;
const linux = std.os.linux;

pub const MUX_SHARD_COUNT: usize = 64;
pub const MUX_SHARD_MASK: u16 = 63;
pub const MAX_UDP_PAYLOAD_SIZE: usize = 4096;

pub const PendingQuery = struct {
    id: u16,
    addr: net.IpAddress,
    resp: ?[]u8 = null,
    done: std.atomic.Value(bool) = .init(false),
    eventfd: std.posix.system.fd_t,
};

pub const Shard = struct {
    lock: timer.SpinLock = .{},
    map: std.AutoHashMapUnmanaged(u16, *PendingQuery) = .empty,
};

/// Outbound UDP Multiplexer for PolarDNS.
/// Reuses a single non-blocking socket to transmit thousands of concurrent
/// DNS queries to upstreams, demultiplexing incoming replies by 16-bit transaction ID.
pub const UdpMultiplexer = struct {
    fd: std.posix.system.fd_t,
    is_ipv6: bool,
    shards: [MUX_SHARD_COUNT]Shard,
    next_id: std.atomic.Value(u16),
    running: std.atomic.Value(bool),
    receiver_thread: ?std.Thread,
    cancel_fd: std.posix.system.fd_t,
    allocator: std.mem.Allocator,

    pub fn init(
        allocator: std.mem.Allocator,
        is_ipv6: bool,
        buffer_size: usize,
        mark: ?u32,
    ) !*UdpMultiplexer {
        const family: u32 = if (is_ipv6) std.posix.AF.INET6 else std.posix.AF.INET;
        const sock_rc = std.posix.system.socket(family, std.posix.SOCK.DGRAM, 0);
        if (std.posix.errno(sock_rc) != .SUCCESS) return error.SocketCreateFailed;
        const fd: std.posix.system.fd_t = @intCast(sock_rc);
        errdefer _ = std.posix.system.close(fd);

        try utils.configureOutboundSocket(fd, is_ipv6, mark, null);
        utils.setBufferSize(fd, buffer_size, buffer_size) catch {};

        // Bind to wildcard address with port 0 (ephemeral port)
        if (!is_ipv6) {
            var sa_in = std.posix.sockaddr.in{
                .family = std.posix.AF.INET,
                .port = 0,
                .addr = 0,
            };
            const bind_rc = std.posix.system.bind(fd, @as(*std.posix.sockaddr, @ptrCast(&sa_in)), @sizeOf(std.posix.sockaddr.in));
            if (std.posix.errno(bind_rc) != .SUCCESS) return error.SocketBindFailed;
        } else {
            var sa_in6 = std.posix.sockaddr.in6{
                .family = std.posix.AF.INET6,
                .port = 0,
                .flowinfo = 0,
                .addr = std.mem.zeroes([16]u8),
                .scope_id = 0,
            };
            const bind_rc = std.posix.system.bind(fd, @as(*std.posix.sockaddr, @ptrCast(&sa_in6)), @sizeOf(std.posix.sockaddr.in6));
            if (std.posix.errno(bind_rc) != .SUCCESS) return error.SocketBindFailed;
        }

        const cancel_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (std.posix.errno(cancel_rc) != .SUCCESS) return error.EventFdCreateFailed;
        const cancel_fd: std.posix.system.fd_t = @intCast(cancel_rc);
        errdefer _ = std.posix.system.close(cancel_fd);

        const self = try allocator.create(UdpMultiplexer);
        errdefer allocator.destroy(self);

        // Seed next_id with pseudo-random start based on monotonic timestamp
        const rand_val: u16 = @truncate(@as(u64, @bitCast(timer.nowMs())));

        self.* = .{
            .fd = fd,
            .is_ipv6 = is_ipv6,
            .shards = std.mem.zeroes([MUX_SHARD_COUNT]Shard),
            .next_id = .init(rand_val),
            .running = .init(true),
            .receiver_thread = null,
            .cancel_fd = cancel_fd,
            .allocator = allocator,
        };

        self.receiver_thread = try std.Thread.spawn(.{}, receiverLoop, .{self});

        return self;
    }

    pub fn deinit(self: *UdpMultiplexer) void {
        self.running.store(false, .release);

        // Signal cancel_fd to wake up receiver thread
        const val: u64 = 1;
        _ = std.posix.system.write(self.cancel_fd, std.mem.asBytes(&val).ptr, 8);

        if (self.receiver_thread) |t| {
            t.join();
            self.receiver_thread = null;
        }

        _ = std.posix.system.close(self.cancel_fd);
        _ = std.posix.system.close(self.fd);

        // Cleanup any pending queries left in shards
        for (&self.shards) |*shard| {
            shard.lock.lock();
            var it = shard.map.iterator();
            while (it.next()) |entry| {
                const q = entry.value_ptr.*;
                if (q.resp) |r| self.allocator.free(r);
                _ = std.posix.system.close(q.eventfd);
                self.allocator.destroy(q);
            }
            shard.map.deinit(self.allocator);
            shard.lock.unlock();
        }

        const alloc = self.allocator;
        alloc.destroy(self);
    }

    /// Background receiver worker loop.
    fn receiverLoop(self: *UdpMultiplexer) void {
        var pfds = [_]std.posix.pollfd{
            .{ .fd = self.fd, .events = std.posix.POLL.IN, .revents = 0 },
            .{ .fd = self.cancel_fd, .events = std.posix.POLL.IN, .revents = 0 },
        };

        var buf: [MAX_UDP_PAYLOAD_SIZE]u8 = undefined;

        while (self.running.load(.acquire)) {
            const poll_res = std.posix.poll(&pfds, 200) catch continue;
            if (poll_res == 0) continue;

            if (pfds[1].revents & std.posix.POLL.IN != 0) {
                // Cancel signaled
                break;
            }

            if (pfds[0].revents & std.posix.POLL.IN != 0) {
                while (true) {
                    var src_sa: utils.SockAddr = std.mem.zeroes(utils.SockAddr);
                    var sa_len: std.posix.socklen_t = @sizeOf(utils.SockAddr);

                    const rc = std.posix.system.recvfrom(
                        self.fd,
                        &buf,
                        buf.len,
                        0,
                        &src_sa.any,
                        &sa_len,
                    );

                    const err = std.posix.errno(rc);
                    if (err != .SUCCESS) {
                        break; // WouldBlock or error
                    }

                    const len: usize = @intCast(rc);
                    if (len < 2) continue;

                    // Extract 16-bit transaction ID
                    const id = (@as(u16, buf[0]) << 8) | @as(u16, buf[1]);
                    const shard_idx = id & MUX_SHARD_MASK;

                    const shard = &self.shards[shard_idx];
                    shard.lock.lock();
                    const pending_opt = shard.map.get(id);
                    if (pending_opt) |q| {
                        // Deliver response
                        _ = shard.map.remove(id);
                        shard.lock.unlock();

                        q.resp = self.allocator.dupe(u8, buf[0..len]) catch null;
                        q.done.store(true, .release);

                        const wake: u64 = 1;
                        _ = std.posix.system.write(q.eventfd, std.mem.asBytes(&wake).ptr, 8);
                    } else {
                        shard.lock.unlock();
                    }
                }
            }
        }
    }

    /// Send a DNS query through the multiplexer socket and await the matching response.
    /// Replaces the query's transaction ID with a unique allocated multiplexer ID.
    pub fn sendQuery(
        self: *UdpMultiplexer,
        dest_addr: net.IpAddress,
        query: []const u8,
        timeout_ms: u64,
        allocator: std.mem.Allocator,
    ) !?[]u8 {
        if (query.len < 2) return null;

        const ev_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (std.posix.errno(ev_rc) != .SUCCESS) return error.EventFdCreateFailed;
        const eventfd: std.posix.system.fd_t = @intCast(ev_rc);
        defer _ = std.posix.system.close(eventfd);

        const pending = try allocator.create(PendingQuery);
        errdefer allocator.destroy(pending);

        // Find an unused transaction ID slot
        var selected_id: ?u16 = null;
        var attempts: usize = 0;

        while (attempts < 65536) : (attempts += 1) {
            const candidate = self.next_id.fetchAdd(1, .monotonic);
            const shard_idx = candidate & MUX_SHARD_MASK;
            const shard = &self.shards[shard_idx];

            shard.lock.lock();
            if (!shard.map.contains(candidate)) {
                pending.* = .{
                    .id = candidate,
                    .addr = dest_addr,
                    .resp = null,
                    .done = .init(false),
                    .eventfd = eventfd,
                };
                try shard.map.put(self.allocator, candidate, pending);
                shard.lock.unlock();
                selected_id = candidate;
                break;
            }
            shard.lock.unlock();
        }

        const id = selected_id orelse return error.NoAvailableTransactionId;

        // Cleanup guard ensures slot removal if query times out or fails
        const Guard = struct {
            mux: *UdpMultiplexer,
            id: u16,
            active: bool,
            pending: *PendingQuery,

            pub fn disarm(g: *@This()) void {
                g.active = false;
            }

            pub fn cleanup(g: *@This()) void {
                if (!g.active) return;
                const shard_idx = g.id & MUX_SHARD_MASK;
                const shard = &g.mux.shards[shard_idx];
                shard.lock.lock();
                _ = shard.map.remove(g.id);
                shard.lock.unlock();
            }
        };

        var guard = Guard{
            .mux = self,
            .id = id,
            .active = true,
            .pending = pending,
        };
        defer {
            guard.cleanup();
            if (pending.resp) |r| {
                if (guard.active) allocator.free(r);
            }
            allocator.destroy(pending);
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
        const send_rc = std.posix.system.sendto(
            self.fd,
            wire_query.ptr,
            wire_query.len,
            0,
            &sa_res.sa.any,
            sa_res.len,
        );
        if (std.posix.errno(send_rc) != .SUCCESS) return null;

        // Await response or timeout
        var pfd = [_]std.posix.pollfd{
            .{ .fd = eventfd, .events = std.posix.POLL.IN, .revents = 0 },
        };

        const poll_res = try std.posix.poll(&pfd, @intCast(@min(timeout_ms, std.math.maxInt(i32))));
        if (poll_res > 0 and pending.done.load(.acquire)) {
            guard.disarm();
            const resp = pending.resp;
            pending.resp = null;
            return resp;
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
    const s_rc = std.posix.system.socket(std.posix.AF.INET, std.posix.SOCK.DGRAM, 0);
    try std.testing.expect(std.posix.errno(s_rc) == .SUCCESS);
    const server_fd: std.posix.system.fd_t = @intCast(s_rc);
    defer _ = std.posix.system.close(server_fd);

    var sa_in = std.posix.sockaddr.in{
        .family = std.posix.AF.INET,
        .port = 0, // OS assigns port
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    try std.posix.setsockopt(server_fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEADDR, std.mem.asBytes(&@as(c_int, 1)));
    const bind_rc = std.posix.system.bind(server_fd, @as(*std.posix.sockaddr, @ptrCast(&sa_in)), @sizeOf(std.posix.sockaddr.in));
    try std.testing.expect(std.posix.errno(bind_rc) == .SUCCESS);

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

    // 2. Start UdpMultiplexer
    const mux = try UdpMultiplexer.init(allocator, false, 65536, null);
    defer mux.deinit();

    // 3. Spawn a thread to act as server responder
    const Responder = struct {
        fn run(fd: std.posix.system.fd_t) void {
            var buf: [512]u8 = undefined;
            var client_sa: utils.SockAddr = undefined;
            var client_len: std.posix.socklen_t = @sizeOf(utils.SockAddr);

            const n = std.posix.system.recvfrom(fd, &buf, buf.len, 0, &client_sa.any, &client_len);
            if (std.posix.errno(n) != .SUCCESS) return;

            // Echo back packet with same ID
            _ = std.posix.system.sendto(fd, &buf, @intCast(n), 0, &client_sa.any, client_len);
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
    // Payload after ID should match
    try std.testing.expectEqualSlices(u8, dummy_dns_query[2..], resp.?[2..]);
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
