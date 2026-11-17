//! Upstream group management (direct, proxy, fallback bootstrap resolver, custom groups, all-mode racing).

const std = @import("std");
const build_options = @import("build_options");
const tag_mod = @import("../tag.zig");
const transport = @import("transport.zig");
const rtt = @import("rtt.zig");
const udp_mux = @import("udp_mux.zig");
const connection_pool = @import("connection_pool.zig");
const tls = @import("tls.zig");
const quic_client = @import("quic_client.zig");
const dns = @import("../dns.zig");
const hosts_mod = @import("../hosts.zig");
const cache_mod = @import("../cache.zig");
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
    cert_verify: bool = false,
    ca_certs: ?[]const u8 = null,
    user_agent: []const u8 = "PolarDNS/1.23.0",
    rtt_samples: u32 = 5,
    rtt_failure_penalty: u32 = 1000,
    h3_profile: ?[]const u8 = null,
    h3_low_memory: bool = false,
    quic_idle_timeout_ms: u64 = 30000,
    socket_buffer_size: usize = 65536,
};

fn isPlainDnsProtocol(up: UpstreamProtocol) bool {
    return switch (up) {
        .udp, .tcp, .udp_and_tcp => true,
        else => false,
    };
}

fn checkProtocolEnabled(up: UpstreamProtocol) !void {
    switch (up) {
        .dot => {
            if (!build_options.enable_tls) return error.TlsDisabled;
        },
        .doh => |h| {
            if (!build_options.enable_tls and std.mem.startsWith(u8, h.url, "https://")) {
                return error.TlsDisabled;
            }
        },
        .doq, .doh_h3 => {
            if (!build_options.enable_quic) return error.QuicDisabled;
        },
        .udp, .tcp, .udp_and_tcp => {},
    }
}

/// Upstream Pool Manager coordinating Direct, Proxy, Fallback, and Custom groups.
pub const UpstreamPoolManager = struct {
    allocator: std.mem.Allocator,
    rtt_tracker: rtt.RttTracker,
    udp_mux_v4: ?*udp_mux.UdpMultiplexer,
    udp_mux_v6: ?*udp_mux.UdpMultiplexer,
    conn_pool: *connection_pool.ConnectionPool,
    doh_pool: transport.DohClientPool,
    dot_pool: tls.DotConnectionPool,
    quic_pool: ?*quic_client.QuicClientPool = null,

    direct_group: UpstreamGroup,
    proxy_group: UpstreamGroup,
    fallback_upstreams: std.ArrayList(UpstreamProtocol),
    fallback_all_mode: bool,
    custom_groups: std.AutoHashMapUnmanaged(u8, UpstreamGroup),

    hosts_inst: ?*hosts_mod.Hosts = null,
    dns_cache: ?*cache_mod.DnsCache = null,

    options: PoolOptions,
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
        errdefer conn_pool.deinit();

        const mux_buf_size = if (opt.socket_buffer_size > 0) opt.socket_buffer_size else 65536;
        const mux_v4 = udp_mux.UdpMultiplexer.init(allocator, false, mux_buf_size, opt.out_mark) catch null;
        errdefer if (mux_v4) |m| m.deinit();
        const mux_v6 = udp_mux.UdpMultiplexer.init(allocator, true, mux_buf_size, opt.out_mark) catch null;
        errdefer if (mux_v6) |m| m.deinit();

        var doh_pool = transport.DohClientPool.initWithOptions(
            allocator,
            opt.max_conns_per_upstream,
            opt.idle_timeout_ms,
        );
        errdefer doh_pool.deinit();

        var dot_pool = tls.DotConnectionPool.init(allocator, opt.max_conns_per_upstream, opt.idle_timeout_ms);
        errdefer dot_pool.deinit();

        var quic_pool: ?*quic_client.QuicClientPool = null;
        if (build_options.enable_quic) {
            const limits = quic_client.H3ResourceLimits.fromProfile(opt.h3_profile, opt.h3_low_memory);
            quic_pool = try quic_client.QuicClientPool.initWithOptions(
                allocator,
                limits,
                opt.max_conns_per_upstream,
                opt.quic_idle_timeout_ms,
            );
        }
        errdefer if (quic_pool) |qp| qp.deinit();

        const self = try allocator.create(UpstreamPoolManager);
        errdefer allocator.destroy(self);

        var tracker = rtt.RttTracker.init(allocator);
        tracker.setTuning(opt.rtt_samples, opt.rtt_failure_penalty);

        self.* = .{
            .allocator = allocator,
            .rtt_tracker = tracker,
            .udp_mux_v4 = mux_v4,
            .udp_mux_v6 = mux_v6,
            .conn_pool = conn_pool,
            .doh_pool = doh_pool,
            .dot_pool = dot_pool,
            .quic_pool = quic_pool,
            .direct_group = UpstreamGroup.init(allocator, Tag.Direct, false),
            .proxy_group = UpstreamGroup.init(allocator, Tag.Proxy, false),
            .fallback_upstreams = .empty,
            .fallback_all_mode = false,
            .custom_groups = .empty,
            .hosts_inst = null,
            .dns_cache = null,
            .options = opt,
            .timeout_ms = opt.timeout_ms,
            .out_mark = opt.out_mark,
            .repeat_times = @min(16, @max(1, opt.repeat_times)),
            .active_race_threads = .init(0),
            .lock = .{},
        };

        return self;
    }

    pub const initWithOptions = init;

    pub fn setBootstrapSources(
        self: *UpstreamPoolManager,
        hosts_ptr: ?*hosts_mod.Hosts,
        cache_ptr: ?*cache_mod.DnsCache,
    ) void {
        self.lock.lock();
        defer self.lock.unlock();
        self.hosts_inst = hosts_ptr;
        self.dns_cache = cache_ptr;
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

        self.doh_pool.deinit();
        self.dot_pool.deinit();
        if (self.quic_pool) |qp| {
            qp.deinit();
            self.quic_pool = null;
        }

        self.conn_pool.deinit();
        self.allocator.destroy(self.conn_pool);

        self.rtt_tracker.deinit();

        const alloc = self.allocator;
        alloc.destroy(self);
    }

    /// Add an upstream resolver to a specified group tag.
    pub fn addGroupUpstream(self: *UpstreamPoolManager, group_tag: Tag, up: UpstreamProtocol) !void {
        try checkProtocolEnabled(up);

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

    /// Add a fallback bootstrap resolver (must be plain UDP/TCP to avoid circular hostname resolution).
    pub fn addFallbackUpstream(self: *UpstreamPoolManager, up: UpstreamProtocol) !void {
        if (!isPlainDnsProtocol(up)) {
            return error.InvalidFallbackProtocol;
        }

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
            }
        }

        if (upstreams_copy.items.len == 0) return error.NoUpstreamsAvailable;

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
        const KeyExtractor = struct {
            pub fn getKey(item: UpstreamProtocol, buf: []u8) []const u8 {
                return item.format(buf) catch "unknown";
            }
        };

        const sorted = try self.allocator.dupe(UpstreamProtocol, targets);
        defer self.allocator.free(sorted);

        if (sorted.len > 1) {
            const seed: u64 = @as(u64, @bitCast(timer.nowMs())) ^ @as(u64, @intFromPtr(&sorted));
            var prng = std.Random.DefaultPrng.init(seed);
            self.rtt_tracker.sortByRttWithBuf(UpstreamProtocol, sorted, KeyExtractor.getKey, prng.random());
        }

        var fallback_resp: ?[]u8 = null;
        defer if (fallback_resp) |fb| self.allocator.free(fb);

        for (sorted) |up| {
            var key_buf: [256]u8 = undefined;
            const up_key = up.format(&key_buf) catch "unknown";

            const start = timer.nowMs();
            const res = if (self.repeat_times > 1)
                try self.resolveAllModeInner(query, &[_]UpstreamProtocol{up}, is_udp, self.timeout_ms, false)
            else
                try self.resolveSingleUpstream(query, up, is_udp, self.timeout_ms);

            if (res) |resp| {
                if (UpstreamProtocol.isGoodResponse(resp)) {
                    const elapsed = @as(u32, @intCast(@max(1, timer.nowMs() - start)));
                    self.rtt_tracker.recordSuccess(up_key, elapsed) catch {};
                    return resp;
                } else if (UpstreamProtocol.isAcceptableResponse(resp)) {
                    self.rtt_tracker.recordFailure(up_key) catch {};
                    if (fallback_resp == null) {
                        fallback_resp = resp;
                    } else {
                        self.allocator.free(resp);
                    }
                } else {
                    self.rtt_tracker.recordFailure(up_key) catch {};
                    self.allocator.free(resp);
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
    pub fn resolveAllMode(
        self: *UpstreamPoolManager,
        query: []const u8,
        targets: []const UpstreamProtocol,
        is_udp: bool,
    ) !?[]u8 {
        return self.resolveAllModeInner(query, targets, is_udp, self.timeout_ms, true);
    }

    fn resolveAllModeInner(
        self: *UpstreamPoolManager,
        query: []const u8,
        targets: []const UpstreamProtocol,
        is_udp: bool,
        timeout_ms: u64,
        record_rtt: bool,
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
                .timeout_ms = timeout_ms,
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
            if (elapsed >= @as(i64, @intCast(timeout_ms))) break;
            const remaining_ms = @as(u64, @intCast(@as(i64, @intCast(timeout_ms)) - elapsed));

            var pfd = [_]std.posix.pollfd{
                .{ .fd = wake_fd, .events = std.posix.POLL.IN, .revents = 0 },
            };

            const poll_res = std.posix.poll(&pfd, @intCast(@min(remaining_ms, std.math.maxInt(i32)))) catch |err| {
                if (err == error.Interrupted) continue;
                break;
            };
            if (poll_res == 0) break;

            var drain_buf: [8]u8 = undefined;
            _ = std.posix.system.read(wake_fd, &drain_buf, 8);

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
                        var key_buf: [256]u8 = undefined;
                        const up_key = target.format(&key_buf) catch "unknown";

                        if (UpstreamProtocol.isGoodResponse(resp)) {
                            if (record_rtt) {
                                self.rtt_tracker.recordSuccess(up_key, shared.results[i].elapsed_ms) catch {};
                            }
                            winning_resp = resp;
                            shared.results[i].resp = null;
                            break;
                        } else if (UpstreamProtocol.isAcceptableResponse(resp)) {
                            if (record_rtt) {
                                self.rtt_tracker.recordFailure(up_key) catch {};
                            }
                            if (fallback_resp == null) {
                                fallback_resp = resp;
                                shared.results[i].resp = null;
                            } else {
                                self.allocator.free(resp);
                                shared.results[i].resp = null;
                            }
                        } else {
                            if (record_rtt) {
                                self.rtt_tracker.recordFailure(up_key) catch {};
                            }
                            self.allocator.free(resp);
                            shared.results[i].resp = null;
                        }
                    }
                }
            }
            shared.mutex.unlock();
        }

        shared.mutex.lock();
        shared.main_done.store(true, .release);
        shared.mutex.unlock();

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

    fn selectMuxForMark(self: *UpstreamPoolManager, is_ipv6: bool, per_up_mark: ?u32) ?*udp_mux.UdpMultiplexer {
        // Only bypass the shared UdpMultiplexer when a per-upstream mark explicitly differs from out_mark.
        if (per_up_mark) |pm| {
            if (self.out_mark == null or self.out_mark.? != pm) {
                return null;
            }
        }
        return if (is_ipv6) self.udp_mux_v6 else self.udp_mux_v4;
    }

    /// Resolve query over a single upstream endpoint.
    pub fn resolveSingleUpstream(
        self: *UpstreamPoolManager,
        query: []const u8,
        up: UpstreamProtocol,
        is_udp: bool,
        timeout_ms: u64,
    ) !?[]u8 {
        try checkProtocolEnabled(up);

        var up_opts = up.options();
        const per_up_mark = up_opts.mark;
        const effective_mark = per_up_mark orelse self.out_mark;
        up_opts.mark = effective_mark;

        if (!up_opts.cert_verify) {
            up_opts.cert_verify = self.options.cert_verify;
        }
        if (up_opts.ca_certs == null) {
            up_opts.ca_certs = self.options.ca_certs;
        }
        if (up_opts.user_agent == null) {
            up_opts.user_agent = self.options.user_agent;
        }

        const resp_opt: ?[]u8 = switch (up) {
            .udp => |u| blk: {
                const mux = self.selectMuxForMark(u.addr == .ip6, per_up_mark);
                break :blk try transport.resolveViaUdp(query, u.addr, mux, effective_mark, timeout_ms, self.allocator);
            },
            .tcp => |t| try transport.resolveViaTcp(query, t.addr, self.conn_pool, effective_mark, timeout_ms, self.allocator),
            .udp_and_tcp => |ut| blk: {
                if (is_udp) {
                    const mux = self.selectMuxForMark(ut.addr == .ip6, per_up_mark);
                    const udp_res = try transport.resolveViaUdp(query, ut.addr, mux, effective_mark, timeout_ms, self.allocator);
                    if (udp_res) |resp| {
                        if (UpstreamProtocol.isTruncated(resp)) {
                            self.allocator.free(resp);
                            break :blk try transport.resolveViaTcp(query, ut.addr, self.conn_pool, effective_mark, timeout_ms, self.allocator);
                        }
                        break :blk resp;
                    }
                    break :blk null;
                } else {
                    break :blk try transport.resolveViaTcp(query, ut.addr, self.conn_pool, effective_mark, timeout_ms, self.allocator);
                }
            },
            .dot => |d| blk: {
                const target_addr = d.addr orelse (try self.resolveHostname(d.hostname, d.port, up_opts.bootstrap)) orelse return null;
                break :blk try self.dot_pool.resolve(self.allocator, query, target_addr, d.hostname, up_opts, timeout_ms);
            },
            .doh => |h| blk: {
                var resolved_ip_opt: ?net.IpAddress = null;
                if (std.Uri.parse(h.url)) |uri| {
                    if (uri.host) |h_comp| {
                        const host_str = switch (h_comp) {
                            .raw => |r| r,
                            .percent_encoded => |p| p,
                        };
                        const is_https = std.mem.startsWith(u8, h.url, "https://");
                        const default_p: u16 = if (is_https) transport.DEFAULT_DOH_PORT else transport.DEFAULT_HTTP_PORT;
                        const port_num: u16 = uri.port orelse default_p;
                        resolved_ip_opt = self.resolveHostname(host_str, port_num, up_opts.bootstrap) catch null;
                    }
                } else |_| {}
                break :blk try self.doh_pool.resolveWithIp(self.allocator, h.url, resolved_ip_opt, query, up_opts, timeout_ms);
            },
            .doq => |q| blk: {
                const target_addr = q.addr orelse (try self.resolveHostname(q.hostname, q.port, up_opts.bootstrap)) orelse return null;
                if (self.quic_pool) |qp| {
                    break :blk try qp.resolveDoq(self.allocator, query, target_addr, q.hostname, up_opts, timeout_ms);
                } else {
                    break :blk try quic_client.resolveViaDoq(self.allocator, query, target_addr, q.hostname, up_opts, timeout_ms);
                }
            },
            .doh_h3 => |h3| blk: {
                var resolved_ip_opt: ?net.IpAddress = null;
                if (std.Uri.parse(h3.url)) |uri| {
                    if (uri.host) |h_comp| {
                        const host_str = switch (h_comp) {
                            .raw => |r| r,
                            .percent_encoded => |p| p,
                        };
                        const port_num: u16 = uri.port orelse 443;
                        resolved_ip_opt = self.resolveHostname(host_str, port_num, up_opts.bootstrap) catch null;
                    }
                } else |_| {}
                if (self.quic_pool) |qp| {
                    break :blk try qp.resolveDoh3(self.allocator, query, h3.url, resolved_ip_opt, up_opts, timeout_ms);
                } else {
                    break :blk try quic_client.resolveViaDoh3(self.allocator, query, h3.url, up_opts, timeout_ms);
                }
            },
        };

        if (resp_opt) |resp| {
            if (!transport.validateUpstreamResponse(query, resp)) {
                self.allocator.free(resp);
                return null;
            }
            return resp;
        }
        return null;
    }

    fn pickRandomIpFromResponse(resp: []const u8, port: u16, seed: u64) ?net.IpAddress {
        const CollectCtx = struct {
            ips: [16]net.IpAddress = undefined,
            count: usize = 0,
            port: u16,

            pub fn cb(ctx: *@This(), ip: dns.IpAddr) bool {
                if (ctx.count >= ctx.ips.len) return false;
                ctx.ips[ctx.count] = switch (ip) {
                    .v4 => |b| net.IpAddress{ .ip4 = .{ .bytes = b, .port = ctx.port } },
                    .v6 => |b| net.IpAddress{ .ip6 = .{ .bytes = b, .port = ctx.port } },
                };
                ctx.count += 1;
                return true;
            }
        };

        var collect = CollectCtx{ .port = port };
        _ = dns.parser.forEachIp(resp, &collect, CollectCtx.cb);
        if (collect.count == 0) return null;
        if (collect.count == 1) return collect.ips[0];

        var prng = std.Random.DefaultPrng.init(seed);
        const idx = prng.random().intRangeLessThan(usize, 0, collect.count);
        return collect.ips[idx];
    }

    /// Resolve a hostname to an IP address without calling getaddrinfo (preventing DNS resolution loops).
    /// Check order: IP literal -> hosts_inst -> dns_cache -> bootstrap / fallback_upstreams (UDP/TCP only).
    pub fn resolveHostname(
        self: *UpstreamPoolManager,
        hostname: []const u8,
        port: u16,
        bootstrap: ?[]const u8,
    ) anyerror!?net.IpAddress {
        var host_only = hostname;
        var effective_port = port;

        // Strip IPv6 brackets [2001:db8::1]:53 or [2001:db8::1]
        if (host_only.len > 0 and host_only[0] == '[') {
            if (std.mem.indexOfScalar(u8, host_only, ']')) |close| {
                if (host_only.len > close + 1 and host_only[close + 1] == ':') {
                    if (utils.parsePort(host_only[close + 2 ..])) |p| {
                        effective_port = p;
                    }
                }
                host_only = host_only[1..close];
            }
        } else if (std.mem.indexOfScalar(u8, host_only, ':')) |colon| {
            if (std.mem.lastIndexOfScalar(u8, host_only, ':') == colon) {
                if (utils.parsePort(host_only[colon + 1 ..])) |p| {
                    effective_port = p;
                    host_only = host_only[0..colon];
                }
            }
        }

        // 1. Check if IP literal
        if (net.IpAddress.parse(host_only, effective_port)) |ip| {
            return ip;
        } else |_| {}

        host_only = std.mem.trim(u8, host_only, " \t\r\n");
        const domain_clean = std.mem.trimEnd(u8, host_only, ".");
        if (domain_clean.len == 0) return null;

        // 2. Check hosts_inst
        if (self.hosts_inst) |h| {
            var ips: [4]@import("../hosts.zig").IpAddr = undefined;
            const n_v4 = h.getIps(domain_clean, 1, &ips);
            if (n_v4 > 0) {
                switch (ips[0]) {
                    .v4 => |b| return net.IpAddress{ .ip4 = .{ .bytes = b, .port = effective_port } },
                    .v6 => |b| return net.IpAddress{ .ip6 = .{ .bytes = b, .port = effective_port } },
                }
            }
            const n_v6 = h.getIps(domain_clean, 28, &ips);
            if (n_v6 > 0) {
                switch (ips[0]) {
                    .v4 => |b| return net.IpAddress{ .ip4 = .{ .bytes = b, .port = effective_port } },
                    .v6 => |b| return net.IpAddress{ .ip6 = .{ .bytes = b, .port = effective_port } },
                }
            }
        }

        const rand_seed: u64 = @as(u64, @bitCast(timer.nowMs())) ^ @as(u64, @intFromPtr(&domain_clean));

        // 3. Check dns_cache
        if (self.dns_cache) |c| {
            var key_buf: [260]u8 = undefined;
            if (std.fmt.bufPrint(&key_buf, "{s}:1", .{domain_clean})) |key| {
                if (try c.getCloned(self.allocator, key)) |cached| {
                    defer cached.deinit(self.allocator);
                    if (pickRandomIpFromResponse(cached.dataSlice(), effective_port, rand_seed)) |resolved| {
                        return resolved;
                    }
                }
            } else |_| {}

            if (std.fmt.bufPrint(&key_buf, "{s}:28", .{domain_clean})) |key| {
                if (try c.getCloned(self.allocator, key)) |cached| {
                    defer cached.deinit(self.allocator);
                    if (pickRandomIpFromResponse(cached.dataSlice(), effective_port, rand_seed)) |resolved| {
                        return resolved;
                    }
                }
            } else |_| {}
        }

        // 4. Collect thread-safe plain UDP/TCP bootstrap/fallback targets
        var targets_list: std.ArrayList(UpstreamProtocol) = .empty;
        defer targets_list.deinit(self.allocator);
        var use_all_mode = false;

        if (bootstrap) |bs| {
            if (transport.parseUpstream(bs)) |parsed_bs| {
                if (isPlainDnsProtocol(parsed_bs)) {
                    try targets_list.append(self.allocator, parsed_bs);
                }
            }
        }
        if (targets_list.items.len == 0) {
            self.lock.lock();
            use_all_mode = self.fallback_all_mode;
            for (self.fallback_upstreams.items) |fb| {
                if (isPlainDnsProtocol(fb)) {
                    try targets_list.append(self.allocator, fb);
                }
            }
            self.lock.unlock();
        }

        if (targets_list.items.len == 0) return null;

        if (!use_all_mode and targets_list.items.len > 1) {
            var prng = std.Random.DefaultPrng.init(rand_seed);
            prng.random().shuffle(UpstreamProtocol, targets_list.items);
        }

        var q_buf: [512]u8 = undefined;
        const rand_id: u16 = @truncate(rand_seed);
        const query_types = [_]u16{ 1, 28 }; // A, then AAAA

        for (query_types) |qtype| {
            const txid: u16 = if (qtype == 1) rand_id else rand_id +% 1;
            const q_pkt = dns.builder.buildQuery(domain_clean, qtype, txid, &q_buf) orelse continue;

            if (use_all_mode and targets_list.items.len > 1) {
                if (self.resolveAllModeInner(q_pkt, targets_list.items, true, 2000, false) catch null) |resp| {
                    defer self.allocator.free(resp);
                    if (pickRandomIpFromResponse(resp, effective_port, rand_seed)) |resolved_ip| {
                        const ttl = @max(dns.parser.getMinTtl(resp), 60);
                        if (self.dns_cache) |c| {
                            var kbuf: [260]u8 = undefined;
                            if (std.fmt.bufPrint(&kbuf, "{s}:{d}", .{ domain_clean, qtype })) |key| {
                                c.insert(key, resp, ttl) catch {};
                            } else |_| {}
                        }
                        return resolved_ip;
                    }
                }
            } else {
                for (targets_list.items) |target| {
                    if (self.resolveSingleUpstream(q_pkt, target, true, 2000) catch null) |resp| {
                        defer self.allocator.free(resp);
                        if (pickRandomIpFromResponse(resp, effective_port, rand_seed)) |resolved_ip| {
                            const ttl = @max(dns.parser.getMinTtl(resp), 60);
                            if (self.dns_cache) |c| {
                                var kbuf: [260]u8 = undefined;
                                if (std.fmt.bufPrint(&kbuf, "{s}:{d}", .{ domain_clean, qtype })) |key| {
                                    c.insert(key, resp, ttl) catch {};
                                } else |_| {}
                            }
                            return resolved_ip;
                        }
                    }
                }
            }
        }

        return null;
    }

    /// Prune idle or dead connections across TCP, DoH, DoT, and QUIC pools.
    pub fn pruneIdle(self: *UpstreamPoolManager) usize {
        var total: usize = self.conn_pool.pruneIdle();
        total += self.doh_pool.pruneIdle();
        total += self.dot_pool.pruneIdle();
        if (self.quic_pool) |qp| {
            qp.pruneIdle(self.options.quic_idle_timeout_ms);
        }
        return total;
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

test "pool: feature guards reject disabled TLS/QUIC and non-UDP/TCP fallback" {
    const allocator = std.testing.allocator;
    const mgr = try UpstreamPoolManager.init(allocator, .{});
    defer mgr.deinit();

    const dot_up = transport.parseUpstream("tls://1.1.1.1:853").?;
    const doh_up = transport.parseUpstream("https://dns.google/dns-query").?;
    const doq_up = transport.parseUpstream("doq://dns.adguard-dns.com:853").?;
    const h3_up = transport.parseUpstream("h3://dns.google/dns-query").?;

    // Non-UDP/TCP fallback is always rejected to prevent circular resolution
    try std.testing.expectError(error.InvalidFallbackProtocol, mgr.addFallbackUpstream(dot_up));
    try std.testing.expectError(error.InvalidFallbackProtocol, mgr.addFallbackUpstream(doh_up));
    try std.testing.expectError(error.InvalidFallbackProtocol, mgr.addFallbackUpstream(doq_up));
    try std.testing.expectError(error.InvalidFallbackProtocol, mgr.addFallbackUpstream(h3_up));

    if (!build_options.enable_tls) {
        try std.testing.expectError(error.TlsDisabled, mgr.addGroupUpstream(Tag.Direct, dot_up));
        try std.testing.expectError(error.TlsDisabled, mgr.addGroupUpstream(Tag.Direct, doh_up));
    }
    if (!build_options.enable_quic) {
        try std.testing.expectError(error.QuicDisabled, mgr.addGroupUpstream(Tag.Direct, doq_up));
        try std.testing.expectError(error.QuicDisabled, mgr.addGroupUpstream(Tag.Direct, h3_up));
    }
}

test "pool: sequential resolution with loopback mock" {
    const allocator = std.testing.allocator;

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

    try mgr.addGroupUpstream(Tag.Proxy, up1);
    const up_blackhole = transport.parseUpstream("192.0.2.1:5353").?;
    try mgr.addGroupUpstream(Tag.Proxy, up_blackhole);

    mgr.setGroupAllMode(Tag.Proxy, true);

    const dummy_query = [_]u8{ 0x56, 0x78, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
    const t0 = timer.nowMs();
    const resp = try mgr.resolve(&dummy_query, Tag.Proxy, true);
    const elapsed = timer.nowMs() - t0;
    try std.testing.expect(resp != null);
    defer allocator.free(resp.?);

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

test "pool: resolveHostname resolves IP literal and fallback DNS without getaddrinfo" {
    const allocator = std.testing.allocator;
    const mgr = try UpstreamPoolManager.init(allocator, .{ .timeout_ms = 500 });
    defer mgr.deinit();

    // 1. IP literal parsing works without fallback
    const ip_lit = try mgr.resolveHostname("1.1.1.1", 53, null);
    try std.testing.expect(ip_lit != null);
    try std.testing.expectEqual(@as(u16, 53), ip_lit.?.ip4.port);
    try std.testing.expectEqual([4]u8{ 1, 1, 1, 1 }, ip_lit.?.ip4.bytes);

    // 2. Hostname with no hosts and no fallback returns null (getaddrinfo loop removed)
    const no_fb = try mgr.resolveHostname("localhost", 853, null);
    try std.testing.expect(no_fb == null);

    // 3. Configure mock loopback fallback UDP DNS server answering dns.example -> 93.184.216.34 (TTL=10, clamped to 60)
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
    var blen: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in);
    _ = std.posix.system.getsockname(fd, @as(*std.posix.sockaddr, @ptrCast(&bound)), &blen);
    const fb_port = std.mem.bigToNative(u16, bound.port);

    const FallbackMock = struct {
        fn run(lfd: std.posix.system.fd_t) void {
            var qbuf: [512]u8 = undefined;
            var csa: utils.SockAddr = undefined;
            var clen: std.posix.socklen_t = @sizeOf(utils.SockAddr);
            const n = std.posix.system.recvfrom(lfd, &qbuf, qbuf.len, 0, &csa.any, &clen);
            if (std.posix.errno(n) != .SUCCESS or n < 12) return;
            const qlen: usize = @intCast(n);

            var rbuf: [512]u8 = undefined;
            @memcpy(rbuf[0..qlen], qbuf[0..qlen]);
            rbuf[2] = 0x81;
            rbuf[3] = 0x80; // QR=1, NOERROR
            rbuf[6] = 0x00;
            rbuf[7] = 0x01; // ANCOUNT=1
            // Answer RR: pointer 0xC00C, Type A (1), Class IN (1), TTL=10s, RDLENGTH=4, 93.184.216.34
            const ans = [_]u8{
                0xC0, 0x0C,
                0x00, 0x01,
                0x00, 0x01,
                0x00, 0x00,
                0x00, 0x0A,
                0x00, 0x04,
                93,   184,
                216,  34,
            };
            @memcpy(rbuf[qlen .. qlen + ans.len], &ans);
            _ = std.posix.system.sendto(lfd, &rbuf, qlen + ans.len, 0, &csa.any, clen);
        }
    };
    const fb_thread = try std.Thread.spawn(.{}, FallbackMock.run, .{fd});
    defer fb_thread.join();

    const my_cache = try cache_mod.DnsCache.init(allocator, 100, 60, 50, 60);
    defer my_cache.deinit();
    mgr.setBootstrapSources(null, my_cache);

    var fb_str_buf: [64]u8 = undefined;
    const fb_str = try std.fmt.bufPrint(&fb_str_buf, "127.0.0.1:{d}", .{fb_port});
    try mgr.addFallbackUpstream(transport.parseUpstream(fb_str).?);

    const resolved = try mgr.resolveHostname("dns.example:8443", 853, null);
    try std.testing.expect(resolved != null);
    try std.testing.expectEqual([4]u8{ 93, 184, 216, 34 }, resolved.?.ip4.bytes);
    try std.testing.expectEqual(@as(u16, 8443), resolved.?.ip4.port);

    // Cached entry should persist cleanly with TTL >= 60
    const cached = (try my_cache.getCloned(allocator, "dns.example:1")).?;
    defer cached.deinit(allocator);
}

test "pool: resolve returns error.NoUpstreamsAvailable when group has no upstreams" {
    const allocator = std.testing.allocator;
    const mgr = try UpstreamPoolManager.init(allocator, .{});
    defer mgr.deinit();

    const up_fb = transport.parseUpstream("1.1.1.1:53").?;
    try mgr.addFallbackUpstream(up_fb);

    const dummy_query = [_]u8{ 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
    try std.testing.expectError(error.NoUpstreamsAvailable, mgr.resolve(&dummy_query, Tag.Direct, true));
}

test "pool: resolveHostname uses hosts_inst and dns_cache" {
    const allocator = std.testing.allocator;
    const mgr = try UpstreamPoolManager.init(allocator, .{});
    defer mgr.deinit();

    var my_hosts = hosts_mod.Hosts.init(allocator);
    defer my_hosts.deinit();
    try my_hosts.addRecord("custom.local", .{ .v4 = [4]u8{ 10, 0, 0, 1 } });

    const my_cache = try cache_mod.DnsCache.init(allocator, 100, 60, 50, 60);
    defer my_cache.deinit();

    mgr.setBootstrapSources(&my_hosts, my_cache);

    const hosts_ip = try mgr.resolveHostname("custom.local", 53, null);
    try std.testing.expect(hosts_ip != null);
    try std.testing.expectEqual([4]u8{ 10, 0, 0, 1 }, hosts_ip.?.ip4.bytes);
    try std.testing.expectEqual(@as(u16, 53), hosts_ip.?.ip4.port);
}

test "pool: resolveSingle dispatches to DoH upstream" {
    const allocator = std.testing.allocator;

    const sock_rc = std.posix.system.socket(std.posix.AF.INET, std.posix.SOCK.STREAM, 0);
    try std.testing.expect(std.posix.errno(sock_rc) == .SUCCESS);
    const listen_fd: std.posix.system.fd_t = @intCast(sock_rc);
    defer _ = std.posix.system.close(listen_fd);

    var sa = std.posix.sockaddr.in{
        .family = std.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    try std.posix.setsockopt(listen_fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEADDR, std.mem.asBytes(&@as(c_int, 1)));
    const bind_rc = std.posix.system.bind(listen_fd, @as(*std.posix.sockaddr, @ptrCast(&sa)), @sizeOf(std.posix.sockaddr.in));
    try std.testing.expect(std.posix.errno(bind_rc) == .SUCCESS);
    const listen_rc = std.posix.system.listen(listen_fd, 5);
    try std.testing.expect(std.posix.errno(listen_rc) == .SUCCESS);

    var bound_sa: std.posix.sockaddr.in = undefined;
    var bound_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in);
    _ = std.posix.system.getsockname(listen_fd, @as(*std.posix.sockaddr, @ptrCast(&bound_sa)), &bound_len);
    const port = std.mem.bigToNative(u16, bound_sa.port);

    const MockDoh = struct {
        fn run(lfd: std.posix.system.fd_t) void {
            const client_rc = std.posix.system.accept(lfd, null, null);
            if (std.posix.errno(client_rc) != .SUCCESS) return;
            const cfd: std.posix.system.fd_t = @intCast(client_rc);
            defer _ = std.posix.system.close(cfd);

            var req_buf: [1024]u8 = undefined;
            const n_read = std.posix.system.read(cfd, &req_buf, req_buf.len);
            if (n_read <= 0) return;

            const req = req_buf[0..@intCast(n_read)];
            if (std.mem.indexOf(u8, req, "POST") == null) return;
            if (std.mem.indexOf(u8, req, "application/dns-message") == null) return;

            const http_resp = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 12\r\nConnection: close\r\n\r\n\x42\x42\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00";
            _ = std.posix.system.write(cfd, http_resp, http_resp.len);
        }
    };

    const thread = try std.Thread.spawn(.{}, MockDoh.run, .{listen_fd});
    defer thread.join();

    const mgr = try UpstreamPoolManager.init(allocator, .{});
    defer mgr.deinit();

    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/dns-query", .{port});

    const up_doh = UpstreamProtocol{
        .doh = .{
            .url = url,
            .opts = .{},
        },
    };

    const dummy_query = [_]u8{ 0x42, 0x42, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
    const resp = try mgr.resolveSingleUpstream(&dummy_query, up_doh, true, 1000);
    try std.testing.expect(resp != null);
    defer allocator.free(resp.?);

    try std.testing.expectEqual(@as(usize, 12), resp.?.len);
    try std.testing.expectEqual(@as(u8, 0x42), resp.?[0]);
    try std.testing.expectEqual(@as(u8, 0x42), resp.?[1]);
    try std.testing.expect(UpstreamProtocol.isGoodResponse(resp.?));
}

test "pool: UpstreamPoolManager init, pruneIdle, and clean deinit" {
    const allocator = std.testing.allocator;

    const mgr = try UpstreamPoolManager.init(allocator, .{
        .max_conns_per_upstream = 4,
        .idle_timeout_ms = 3000,
        .h3_profile = "low",
        .quic_idle_timeout_ms = 15000,
        .socket_buffer_size = 131072,
    });
    defer mgr.deinit();

    const pruned = mgr.pruneIdle();
    try std.testing.expectEqual(@as(usize, 0), pruned);
    try std.testing.expect(mgr.conn_pool.max_conns_per_upstream == 4);
}
