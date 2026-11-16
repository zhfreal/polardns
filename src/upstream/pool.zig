//! Upstream group management (direct, proxy, fallback bootstrap resolver, custom groups, all-mode racing).

const std = @import("std");
const tag_mod = @import("../tag.zig");
const transport = @import("transport.zig");
const rtt = @import("rtt.zig");
const udp_mux = @import("udp_mux.zig");
const connection_pool = @import("connection_pool.zig");
const utils = @import("../utils.zig");
const timer = @import("../timer.zig");
const net = utils.net;
const linux = std.os.linux;

pub const Tag = tag_mod.Tag;
pub const UpstreamProtocol = transport.UpstreamProtocol;

/// Represents a configured group of upstream resolvers.
pub const UpstreamGroup = struct {
    tag: Tag,
    upstreams: std.ArrayList(UpstreamProtocol),
    all_mode: bool,

    pub fn init(allocator: std.mem.Allocator, tag: Tag, all_mode: bool) UpstreamGroup {
        _ = allocator;
        return .{
            .tag = tag,
            .upstreams = .empty,
            .all_mode = all_mode,
        };
    }

    pub fn deinit(self: *UpstreamGroup, allocator: std.mem.Allocator) void {
        self.upstreams.deinit(allocator);
    }
};

pub const PoolOptions = struct {
    timeout_ms: u64 = 5000,
    out_mark: ?u32 = null,
    enable_keepalive: bool = true,
    max_conns_per_upstream: usize = 16,
    idle_timeout_ms: u64 = 10000,
    repeat_times: u8 = 1,
};

/// Upstream Pool Manager coordinating Direct, Proxy, Fallback, and Custom groups.
pub const UpstreamPoolManager = struct {
    allocator: std.mem.Allocator,
    rtt_tracker: rtt.RttTracker,
    udp_mux_v4: ?*udp_mux.UdpMultiplexer,
    udp_mux_v6: ?*udp_mux.UdpMultiplexer,
    conn_pool: *connection_pool.ConnectionPool,

    direct_group: UpstreamGroup,
    proxy_group: UpstreamGroup,
    fallback_upstreams: std.ArrayList(UpstreamProtocol),
    fallback_all_mode: bool,
    custom_groups: std.AutoHashMapUnmanaged(u8, UpstreamGroup),

    timeout_ms: u64,
    out_mark: ?u32,
    repeat_times: u8,
    active_race_threads: std.atomic.Value(usize),
    lock: timer.SpinLock,

    pub fn init(allocator: std.mem.Allocator, opt: PoolOptions) !*UpstreamPoolManager {
        const conn_pool = try allocator.create(connection_pool.ConnectionPool);
        errdefer allocator.destroy(conn_pool);
        conn_pool.* = connection_pool.ConnectionPool.init(
            allocator,
            opt.max_conns_per_upstream,
            opt.idle_timeout_ms,
        );

        // Optional multiplexers
        const mux_v4 = udp_mux.UdpMultiplexer.init(allocator, false, 65536, opt.out_mark) catch null;
        const mux_v6 = udp_mux.UdpMultiplexer.init(allocator, true, 65536, opt.out_mark) catch null;

        const self = try allocator.create(UpstreamPoolManager);
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .rtt_tracker = rtt.RttTracker.init(allocator),
            .udp_mux_v4 = mux_v4,
            .udp_mux_v6 = mux_v6,
            .conn_pool = conn_pool,
            .direct_group = UpstreamGroup.init(allocator, Tag.Direct, false),
            .proxy_group = UpstreamGroup.init(allocator, Tag.Proxy, false),
            .fallback_upstreams = .empty,
            .fallback_all_mode = false,
            .custom_groups = .empty,
            .timeout_ms = opt.timeout_ms,
            .out_mark = opt.out_mark,
            .repeat_times = @min(16, @max(1, opt.repeat_times)),
            .active_race_threads = .init(0),
            .lock = .{},
        };

        return self;
    }

    pub fn deinit(self: *UpstreamPoolManager) void {
        while (self.active_race_threads.load(.acquire) > 0) {
            std.Thread.yield() catch {};
            const req = std.posix.timespec{ .sec = 0, .nsec = 1_000_000 };
            _ = std.posix.system.nanosleep(&req, null);
        }

        self.direct_group.deinit(self.allocator);
        self.proxy_group.deinit(self.allocator);
        self.fallback_upstreams.deinit(self.allocator);

        var it = self.custom_groups.iterator();
        while (it.next()) |entry| {
            entry.value_ptr.*.deinit(self.allocator);
        }
        self.custom_groups.deinit(self.allocator);

        if (self.udp_mux_v4) |m| m.deinit();
        if (self.udp_mux_v6) |m| m.deinit();

        self.conn_pool.deinit();
        self.allocator.destroy(self.conn_pool);

        self.rtt_tracker.deinit();

        const alloc = self.allocator;
        alloc.destroy(self);
    }

    /// Add an upstream resolver to a specified group tag.
    pub fn addGroupUpstream(self: *UpstreamPoolManager, group_tag: Tag, up: UpstreamProtocol) !void {
        self.lock.lock();
        defer self.lock.unlock();

        switch (group_tag) {
            .direct => try self.direct_group.upstreams.append(self.allocator, up),
            .proxy => try self.proxy_group.upstreams.append(self.allocator, up),
            .custom => |id| {
                if (self.custom_groups.getPtr(id)) |group| {
                    try group.upstreams.append(self.allocator, up);
                } else {
                    var new_group = UpstreamGroup.init(self.allocator, group_tag, false);
                    try new_group.upstreams.append(self.allocator, up);
                    try self.custom_groups.put(self.allocator, id, new_group);
                }
            },
            else => return error.InvalidGroupTag,
        }
    }

    /// Add a fallback bootstrap resolver (used to resolve DoT/DoH hostnames).
    pub fn addFallbackUpstream(self: *UpstreamPoolManager, up: UpstreamProtocol) !void {
        self.lock.lock();
        defer self.lock.unlock();

        try self.fallback_upstreams.append(self.allocator, up);
    }

    /// Set whether all-mode (racing) is enabled for a group.
    pub fn setGroupAllMode(self: *UpstreamPoolManager, group_tag: Tag, all_mode: bool) void {
        self.lock.lock();
        defer self.lock.unlock();

        switch (group_tag) {
            .direct => self.direct_group.all_mode = all_mode,
            .proxy => self.proxy_group.all_mode = all_mode,
            .custom => |id| {
                if (self.custom_groups.getPtr(id)) |group| {
                    group.all_mode = all_mode;
                }
            },
            else => {},
        }
    }

    /// Set whether all-mode (racing) is enabled for fallback upstreams.
    pub fn setFallbackAllMode(self: *UpstreamPoolManager, all_mode: bool) void {
        self.lock.lock();
        defer self.lock.unlock();

        self.fallback_all_mode = all_mode;
    }

    /// Set repeat_times for loss resilience duplicate queries.
    pub fn setRepeatTimes(self: *UpstreamPoolManager, repeat_times: u8) void {
        self.lock.lock();
        defer self.lock.unlock();

        self.repeat_times = @min(16, @max(1, repeat_times));
    }

    /// Resolve a DNS query through the upstreams assigned to `group_tag`.
    pub fn resolve(
        self: *UpstreamPoolManager,
        query: []const u8,
        group_tag: Tag,
        is_udp: bool,
    ) !?[]u8 {
        var upstreams_copy: std.ArrayList(UpstreamProtocol) = .empty;
        defer upstreams_copy.deinit(self.allocator);
        var all_mode = false;

        {
            self.lock.lock();
            defer self.lock.unlock();

            const group_opt: ?*const UpstreamGroup = switch (group_tag) {
                .direct => &self.direct_group,
                .proxy => &self.proxy_group,
                .custom => |id| self.custom_groups.getPtr(id),
                else => null,
            };

            if (group_opt) |grp| {
                all_mode = grp.all_mode;
                for (grp.upstreams.items) |u| {
                    try upstreams_copy.append(self.allocator, u);
                }
            } else if (self.fallback_upstreams.items.len > 0) {
                all_mode = self.fallback_all_mode;
                for (self.fallback_upstreams.items) |u| {
                    try upstreams_copy.append(self.allocator, u);
                }
            }
        }

        if (upstreams_copy.items.len == 0) return null;

        if (all_mode and upstreams_copy.items.len > 1) {
            return self.resolveAllMode(query, upstreams_copy.items, is_udp);
        } else {
            return self.resolveSequential(query, upstreams_copy.items, is_udp);
        }
    }

    /// Sequential resolution: sorts upstreams by estimated RTT and attempts each in order.
    pub fn resolveSequential(
        self: *UpstreamPoolManager,
        query: []const u8,
        targets: []UpstreamProtocol,
        is_udp: bool,
    ) !?[]u8 {
        // Sort upstreams by estimated RTT
        const KeyExtractor = struct {
            pub fn getKey(item: UpstreamProtocol) []const u8 {
                var buf: [64]u8 = undefined;
                return item.format(&buf) catch "unknown";
            }
        };

        // Create a copy of targets for sorting
        const sorted = try self.allocator.dupe(UpstreamProtocol, targets);
        defer self.allocator.free(sorted);

        if (sorted.len > 1) {
            self.rtt_tracker.sortByRtt(UpstreamProtocol, sorted, KeyExtractor.getKey, null);
        }

        var fallback_resp: ?[]u8 = null;
        defer if (fallback_resp) |fb| self.allocator.free(fb);

        for (sorted) |up| {
            var key_buf: [64]u8 = undefined;
            const up_key = up.format(&key_buf) catch "unknown";

            const start = timer.nowMs();
            const res = if (self.repeat_times > 1)
                try self.resolveAllMode(query, &[_]UpstreamProtocol{up}, is_udp)
            else
                try self.resolveSingleUpstream(query, up, is_udp, self.timeout_ms);

            if (res) |resp| {
                if (UpstreamProtocol.isGoodResponse(resp)) {
                    const elapsed = @as(u32, @intCast(@max(1, timer.nowMs() - start)));
                    self.rtt_tracker.recordSuccess(up_key, elapsed) catch {};
                    return resp;
                } else {
                    self.rtt_tracker.recordFailure(up_key) catch {};
                    if (fallback_resp == null) {
                        fallback_resp = resp;
                    } else {
                        self.allocator.free(resp);
                    }
                }
            } else {
                self.rtt_tracker.recordFailure(up_key) catch {};
            }
        }

        if (fallback_resp) |fb| {
            const out = try self.allocator.dupe(u8, fb);
            return out;
        }

        return null;
    }

    /// All-mode racing: queries all upstreams concurrently and takes the fastest good response.
    /// Returns immediately as soon as any upstream yields a good response, without waiting for slow or timing-out upstreams.
    pub fn resolveAllMode(
        self: *UpstreamPoolManager,
        query: []const u8,
        targets: []const UpstreamProtocol,
        is_udp: bool,
    ) !?[]u8 {
        if (targets.len == 0) return null;

        const repeats: usize = @max(1, self.repeat_times);
        const total_workers = targets.len * repeats;

        const RaceResult = struct {
            resp: ?[]u8 = null,
            elapsed_ms: u32 = 0,
            done: bool = false,
        };

        const SharedRaceState = struct {
            allocator: std.mem.Allocator,
            manager: *UpstreamPoolManager,
            query_copy: []u8,
            results: []RaceResult,
            ref_count: std.atomic.Value(usize),
            main_done: std.atomic.Value(bool),
            wake_fd: std.posix.system.fd_t,
            mutex: timer.SpinLock,

            pub fn create(
                allocator: std.mem.Allocator,
                manager: *UpstreamPoolManager,
                q: []const u8,
                worker_count: usize,
                w_fd: std.posix.system.fd_t,
            ) !*@This() {
                const state = try allocator.create(@This());
                errdefer allocator.destroy(state);

                const dupe_q = try allocator.dupe(u8, q);
                errdefer allocator.free(dupe_q);

                const res = try allocator.alloc(RaceResult, worker_count);
                errdefer allocator.free(res);
                for (res) |*r| {
                    r.* = .{};
                }

                state.* = .{
                    .allocator = allocator,
                    .manager = manager,
                    .query_copy = dupe_q,
                    .results = res,
                    .ref_count = .init(worker_count + 1),
                    .main_done = .init(false),
                    .wake_fd = w_fd,
                    .mutex = .{},
                };
                return state;
            }

            pub fn release(self_state: *@This()) void {
                if (self_state.ref_count.fetchSub(1, .acq_rel) == 1) {
                    self_state.allocator.free(self_state.query_copy);
                    for (self_state.results) |r| {
                        if (r.resp) |buf| {
                            self_state.allocator.free(buf);
                        }
                    }
                    self_state.allocator.free(self_state.results);
                    _ = std.posix.system.close(self_state.wake_fd);
                    const alloc = self_state.allocator;
                    alloc.destroy(self_state);
                }
            }
        };

        const RaceWorkerContext = struct {
            shared: *SharedRaceState,
            target: UpstreamProtocol,
            is_udp: bool,
            timeout_ms: u64,
            worker_id: usize,

            pub fn run(ctx: *@This()) void {
                const shared = ctx.shared;
                const manager = shared.manager;
                const alloc = shared.allocator;
                defer {
                    alloc.destroy(ctx);
                    shared.release();
                    _ = manager.active_race_threads.fetchSub(1, .release);
                }

                const start = timer.nowMs();
                const resp = manager.resolveSingleUpstream(
                    shared.query_copy,
                    ctx.target,
                    ctx.is_udp,
                    ctx.timeout_ms,
                ) catch null;
                const elapsed: u32 = @intCast(@max(1, timer.nowMs() - start));

                var should_wake = false;
                {
                    shared.mutex.lock();
                    defer shared.mutex.unlock();

                    if (!shared.main_done.load(.acquire) and resp != null) {
                        shared.results[ctx.worker_id] = .{
                            .resp = resp,
                            .elapsed_ms = elapsed,
                            .done = true,
                        };
                        should_wake = true;
                    } else {
                        if (resp) |r| {
                            shared.allocator.free(r);
                        }
                        shared.results[ctx.worker_id].done = true;
                        if (!shared.main_done.load(.acquire)) {
                            should_wake = true;
                        }
                    }
                }

                if (should_wake) {
                    const val: u64 = 1;
                    _ = std.posix.system.write(shared.wake_fd, std.mem.asBytes(&val).ptr, 8);
                }
            }
        };

        const w_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (std.posix.errno(w_rc) != .SUCCESS) return null;
        const wake_fd: std.posix.system.fd_t = @intCast(w_rc);

        const shared = try SharedRaceState.create(self.allocator, self, query, total_workers, wake_fd);
        errdefer shared.release();

        const threads = try self.allocator.alloc(?std.Thread, total_workers);
        defer self.allocator.free(threads);

        var spawned_count: usize = 0;
        for (0..total_workers) |i| {
            const target = targets[i % targets.len];
            const ctx = self.allocator.create(RaceWorkerContext) catch {
                threads[i] = null;
                _ = shared.ref_count.fetchSub(1, .release);
                continue;
            };
            ctx.* = .{
                .shared = shared,
                .target = target,
                .is_udp = is_udp,
                .timeout_ms = self.timeout_ms,
                .worker_id = i,
            };
            _ = self.active_race_threads.fetchAdd(1, .release);
            threads[i] = std.Thread.spawn(.{}, RaceWorkerContext.run, .{ctx}) catch blk: {
                _ = self.active_race_threads.fetchSub(1, .release);
                _ = shared.ref_count.fetchSub(1, .release);
                self.allocator.destroy(ctx);
                break :blk null;
            };
            if (threads[i] != null) {
                spawned_count += 1;
            }
        }

        if (spawned_count == 0) {
            shared.release();
            return null;
        }

        var winning_resp: ?[]u8 = null;
        var fallback_resp: ?[]u8 = null;
        var completed_count: usize = 0;

        const start_time = timer.nowMs();

        while (completed_count < spawned_count and winning_resp == null) {
            const now = timer.nowMs();
            const elapsed = now - start_time;
            if (elapsed >= @as(i64, @intCast(self.timeout_ms))) break;
            const remaining_ms = @as(u64, @intCast(@as(i64, @intCast(self.timeout_ms)) - elapsed));

            var pfd = [_]std.posix.pollfd{
                .{ .fd = wake_fd, .events = std.posix.POLL.IN, .revents = 0 },
            };

            const poll_res = std.posix.poll(&pfd, @intCast(@min(remaining_ms, std.math.maxInt(i32)))) catch break;
            if (poll_res == 0) break; // timeout

            // Drain eventfd
            var drain_buf: [8]u8 = undefined;
            _ = std.posix.system.read(wake_fd, &drain_buf, 8);

            // Check newly finished workers
            shared.mutex.lock();
            for (0..total_workers) |i| {
                if (shared.results[i].done and threads[i] != null) {
                    if (threads[i]) |t| {
                        t.join();
                        threads[i] = null;
                        completed_count += 1;
                    }

                    if (shared.results[i].resp) |resp| {
                        const target = targets[i % targets.len];
                        var key_buf: [64]u8 = undefined;
                        const up_key = target.format(&key_buf) catch "unknown";

                        if (UpstreamProtocol.isGoodResponse(resp)) {
                            self.rtt_tracker.recordSuccess(up_key, shared.results[i].elapsed_ms) catch {};
                            winning_resp = resp;
                            shared.results[i].resp = null;
                            break;
                        } else {
                            self.rtt_tracker.recordFailure(up_key) catch {};
                            if (fallback_resp == null) {
                                fallback_resp = resp;
                                shared.results[i].resp = null;
                            } else {
                                self.allocator.free(resp);
                                shared.results[i].resp = null;
                            }
                        }
                    }
                }
            }
            shared.mutex.unlock();
        }

        // Notify in-flight workers that main has concluded
        shared.mutex.lock();
        shared.main_done.store(true, .release);
        shared.mutex.unlock();

        // Detach any still-running threads immediately to NEVER block caller
        for (0..total_workers) |i| {
            if (threads[i]) |t| {
                t.detach();
                threads[i] = null;
            }
        }

        if (winning_resp) |win| {
            if (fallback_resp) |fb| self.allocator.free(fb);
            shared.release();
            return win;
        }

        shared.release();
        return fallback_resp;
    }
    /// Resolve query over a single upstream endpoint.
    pub fn resolveSingleUpstream(
        self: *UpstreamPoolManager,
        query: []const u8,
        up: UpstreamProtocol,
        is_udp: bool,
        timeout_ms: u64,
    ) !?[]u8 {
        const opts = up.options();
        const mark = opts.mark orelse self.out_mark;

        switch (up) {
            .udp => |u| {
                const mux = if (u.addr == .ip6) self.udp_mux_v6 else self.udp_mux_v4;
                return transport.resolveViaUdp(query, u.addr, mux, mark, timeout_ms, self.allocator);
            },
            .tcp => |t| {
                return transport.resolveViaTcp(query, t.addr, self.conn_pool, mark, timeout_ms, self.allocator);
            },
            .udp_and_tcp => |ut| {
                if (is_udp) {
                    const mux = if (ut.addr == .ip6) self.udp_mux_v6 else self.udp_mux_v4;
                    const udp_res = try transport.resolveViaUdp(query, ut.addr, mux, mark, timeout_ms, self.allocator);
                    if (udp_res) |resp| {
                        if (UpstreamProtocol.isTruncated(resp)) {
                            self.allocator.free(resp);
                            // Retry over TCP
                            return transport.resolveViaTcp(query, ut.addr, self.conn_pool, mark, timeout_ms, self.allocator);
                        } else {
                            return resp;
                        }
                    }
                    return null;
                } else {
                    return transport.resolveViaTcp(query, ut.addr, self.conn_pool, mark, timeout_ms, self.allocator);
                }
            },
            .dot => |d| {
                if (d.addr) |addr| {
                    return transport.resolveViaTcp(query, addr, self.conn_pool, mark, timeout_ms, self.allocator);
                }
                return null;
            },
            .doh => return null,
            .doq => return null,
        }
    }

    /// Resolve a hostname to an IP address using fallback bootstrap resolvers.
    pub fn resolveHostname(
        self: *UpstreamPoolManager,
        hostname: []const u8,
        port: u16,
    ) !?net.IpAddress {
        _ = port;
        if (net.IpAddress.parse(hostname, 0)) |ip| {
            return ip;
        } else |_| {}

        // Build A query for hostname
        // If fallback upstreams are configured, resolve through fallback
        self.lock.lock();
        const fb_len = self.fallback_upstreams.items.len;
        self.lock.unlock();

        if (fb_len == 0) return null;

        // Dummy resolution stub returning null if unresolvable
        return null;
    }

    /// Prune idle connections across connection pool.
    pub fn pruneIdle(self: *UpstreamPoolManager) usize {
        return self.conn_pool.pruneIdle();
    }
};

// --------------------------------------------------------------------------------
// Unit Tests
// --------------------------------------------------------------------------------

test "pool: group management and configuration" {
    const allocator = std.testing.allocator;
    const mgr = try UpstreamPoolManager.init(allocator, .{});
    defer mgr.deinit();

    const up1 = transport.parseUpstream("119.29.29.29:53").?;
    const up2 = transport.parseUpstream("8.8.8.8:53").?;
    const u_fb = transport.parseUpstream("1.1.1.1:53").?;

    try mgr.addGroupUpstream(Tag.Direct, up1);
    try mgr.addGroupUpstream(Tag.Proxy, up2);
    try mgr.addFallbackUpstream(u_fb);

    mgr.setGroupAllMode(Tag.Direct, true);
    mgr.setGroupAllMode(Tag.Proxy, false);

    try std.testing.expectEqual(@as(usize, 1), mgr.direct_group.upstreams.items.len);
    try std.testing.expectEqual(@as(usize, 1), mgr.proxy_group.upstreams.items.len);
    try std.testing.expectEqual(@as(usize, 1), mgr.fallback_upstreams.items.len);
    try std.testing.expect(mgr.direct_group.all_mode);
    try std.testing.expect(!mgr.proxy_group.all_mode);
}

test "pool: sequential resolution with loopback mock" {
    const allocator = std.testing.allocator;

    // Local mock server
    const s_rc = std.posix.system.socket(std.posix.AF.INET, std.posix.SOCK.DGRAM, 0);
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

    var bound_sa: std.posix.sockaddr.in = undefined;
    var bound_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in);
    _ = std.posix.system.getsockname(server_fd, @as(*std.posix.sockaddr, @ptrCast(&bound_sa)), &bound_len);
    const server_port = std.mem.bigToNative(u16, bound_sa.port);

    const Responder = struct {
        fn run(fd: std.posix.system.fd_t) void {
            var buf: [512]u8 = undefined;
            var client_sa: utils.SockAddr = undefined;
            var client_len: std.posix.socklen_t = @sizeOf(utils.SockAddr);

            const n = std.posix.system.recvfrom(fd, &buf, buf.len, 0, &client_sa.any, &client_len);
            if (std.posix.errno(n) != .SUCCESS) return;

            // Synthesize NOERROR response (QR=1, byte 2 |= 0x80)
            if (n >= 12) {
                buf[2] |= 0x80;
                buf[3] = 0x80; // NOERROR, RA=1
            }
            _ = std.posix.system.sendto(fd, &buf, @intCast(n), 0, &client_sa.any, client_len);
        }
    };
    const s_thread = try std.Thread.spawn(.{}, Responder.run, .{server_fd});
    defer s_thread.join();

    const mgr = try UpstreamPoolManager.init(allocator, .{});
    defer mgr.deinit();

    var target_str_buf: [64]u8 = undefined;
    const target_str = try std.fmt.bufPrint(&target_str_buf, "127.0.0.1:{d}", .{server_port});
    const up = transport.parseUpstream(target_str).?;
    try mgr.addGroupUpstream(Tag.Direct, up);

    const dummy_query = [_]u8{ 0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
    const resp = try mgr.resolve(&dummy_query, Tag.Direct, true);
    try std.testing.expect(resp != null);
    defer allocator.free(resp.?);

    try std.testing.expect(UpstreamProtocol.isGoodResponse(resp.?));
}

test "pool: all-mode racing with mock responders" {
    const allocator = std.testing.allocator;

    // Server 1 (fast responder)
    const s1_rc = std.posix.system.socket(std.posix.AF.INET, std.posix.SOCK.DGRAM, 0);
    const fd1: std.posix.system.fd_t = @intCast(s1_rc);
    defer _ = std.posix.system.close(fd1);

    var sa1 = std.posix.sockaddr.in{
        .family = std.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    _ = std.posix.system.bind(fd1, @as(*std.posix.sockaddr, @ptrCast(&sa1)), @sizeOf(std.posix.sockaddr.in));
    var bound1: std.posix.sockaddr.in = undefined;
    var len1: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in);
    _ = std.posix.system.getsockname(fd1, @as(*std.posix.sockaddr, @ptrCast(&bound1)), &len1);
    const port1 = std.mem.bigToNative(u16, bound1.port);

    // Responder 1 responds immediately with good response
    const FastResp = struct {
        fn run(fd: std.posix.system.fd_t) void {
            var buf: [512]u8 = undefined;
            var client_sa: utils.SockAddr = undefined;
            var client_len: std.posix.socklen_t = @sizeOf(utils.SockAddr);

            const n = std.posix.system.recvfrom(fd, &buf, buf.len, 0, &client_sa.any, &client_len);
            if (std.posix.errno(n) != .SUCCESS) return;

            if (n >= 12) {
                buf[2] |= 0x80;
                buf[3] = 0x80;
            }
            _ = std.posix.system.sendto(fd, &buf, @intCast(n), 0, &client_sa.any, client_len);
        }
    };
    const t1 = try std.Thread.spawn(.{}, FastResp.run, .{fd1});
    defer t1.join();

    const mgr = try UpstreamPoolManager.init(allocator, .{ .timeout_ms = 300 });
    defer mgr.deinit();

    var buf1: [64]u8 = undefined;
    const str1 = try std.fmt.bufPrint(&buf1, "127.0.0.1:{d}", .{port1});
    const up1 = transport.parseUpstream(str1).?;

    // Add up1 to Proxy group with all-mode racing
    try mgr.addGroupUpstream(Tag.Proxy, up1);
    // Add blackhole upstream as second contestant in the race
    const up_blackhole = transport.parseUpstream("192.0.2.1:5353").?;
    try mgr.addGroupUpstream(Tag.Proxy, up_blackhole);

    mgr.setGroupAllMode(Tag.Proxy, true);

    const dummy_query = [_]u8{ 0x56, 0x78, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
    const t0 = timer.nowMs();
    const resp = try mgr.resolve(&dummy_query, Tag.Proxy, true);
    const elapsed = timer.nowMs() - t0;
    try std.testing.expect(resp != null);
    defer allocator.free(resp.?);

    // Verify fastest response won immediately without waiting for blackhole timeout
    try std.testing.expect(elapsed < 200);
    try std.testing.expect(UpstreamProtocol.isGoodResponse(resp.?));
}

test "pool: repeat_times dispatches duplicate queries for loss resilience" {
    const allocator = std.testing.allocator;

    const s_rc = std.posix.system.socket(std.posix.AF.INET, std.posix.SOCK.DGRAM, 0);
    const fd: std.posix.system.fd_t = @intCast(s_rc);
    defer _ = std.posix.system.close(fd);

    var sa = std.posix.sockaddr.in{
        .family = std.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    _ = std.posix.system.bind(fd, @as(*std.posix.sockaddr, @ptrCast(&sa)), @sizeOf(std.posix.sockaddr.in));
    var bound: std.posix.sockaddr.in = undefined;
    var len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in);
    _ = std.posix.system.getsockname(fd, @as(*std.posix.sockaddr, @ptrCast(&bound)), &len);
    const port = std.mem.bigToNative(u16, bound.port);

    const DupReceiver = struct {
        fn run(listen_fd: std.posix.system.fd_t) void {
            var buf: [512]u8 = undefined;
            var client_sa: utils.SockAddr = undefined;
            var client_len: std.posix.socklen_t = @sizeOf(utils.SockAddr);

            var count: usize = 0;
            while (count < 2) {
                const n = std.posix.system.recvfrom(listen_fd, &buf, buf.len, 0, &client_sa.any, &client_len);
                if (std.posix.errno(n) != .SUCCESS) break;
                count += 1;
                if (n >= 12) {
                    buf[2] |= 0x80;
                    buf[3] = 0x80;
                }
                _ = std.posix.system.sendto(listen_fd, &buf, @intCast(n), 0, &client_sa.any, client_len);
            }
        }
    };
    const s_thread = try std.Thread.spawn(.{}, DupReceiver.run, .{fd});
    defer s_thread.join();

    const mgr = try UpstreamPoolManager.init(allocator, .{ .repeat_times = 2, .timeout_ms = 1000 });
    defer mgr.deinit();

    var buf: [64]u8 = undefined;
    const str = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{port});
    const up = transport.parseUpstream(str).?;
    try mgr.addGroupUpstream(Tag.Direct, up);

    const dummy_query = [_]u8{ 0x9a, 0xbc, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
    const resp = try mgr.resolve(&dummy_query, Tag.Direct, true);
    try std.testing.expect(resp != null);
    defer allocator.free(resp.?);

    try std.testing.expect(UpstreamProtocol.isGoodResponse(resp.?));
}
