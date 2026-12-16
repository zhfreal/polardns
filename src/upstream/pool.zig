//! Upstream group management (direct, proxy, fallback bootstrap resolver, custom groups, all-mode racing).

const std = @import("std");
const os_compat = @import("../os_compat.zig");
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
const linux = os_compat.linux;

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
    user_agent: []const u8 = "PolarDNS/1.24.0",
    rtt_samples: u32 = 9,
    rtt_failure_penalty: u32 = 1000,
    h3_profile: ?[]const u8 = null,
    h3_low_memory: bool = false,
    quic_idle_timeout_ms: u64 = 30000,
    socket_buffer_size: usize = 65536,
    thread_stack_size: usize = 512 * 1024,
};

const enable_upstream_quic: bool = if (@hasDecl(build_options, "enable_upstream_h3")) build_options.enable_upstream_h3 else build_options.enable_quic;

fn formatProtocolKey(item: UpstreamProtocol, buf: []u8) []const u8 {
    return item.format(buf) catch "unknown";
}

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
            if (!enable_upstream_quic) return error.QuicDisabled;
        },
        .udp, .tcp, .udp_and_tcp => {},
    }
}

const MAX_RACE_WORKERS: usize = 32;
const RACE_WAKE_POOL_CAP: usize = 32;

const RaceTaskFn = *const fn (ctx: *anyopaque) void;

const RaceTaskItem = struct {
    func: RaceTaskFn,
    ctx: *anyopaque,
};

threadlocal var in_race_worker: bool = false;

/// Bounded lazy worker thread pool for all_mode / repeat_times racing.
const RaceWorkerPool = struct {
    allocator: std.mem.Allocator,
    threads: [MAX_RACE_WORKERS]?std.Thread = @splat(null),
    worker_count: usize = 0,
    spawning_workers: usize = 0,
    busy_workers: usize = 0,
    max_queue_len: usize = 4096,
    notify_fd: os_compat.posix.system.fd_t,
    stop_fd: os_compat.posix.system.fd_t,
    lock: timer.SpinLock = .{},
    queue: std.ArrayListUnmanaged(RaceTaskItem) = .empty,
    head: usize = 0,
    running: std.atomic.Value(bool) = .init(true),
    stack_size: usize,

    fn init(allocator: std.mem.Allocator, stack_size: usize) !RaceWorkerPool {
        const n_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (os_compat.posix.errno(n_rc) != .SUCCESS) return error.EventFdCreateFailed;
        const notify_fd: os_compat.posix.system.fd_t = @intCast(n_rc);
        errdefer _ = os_compat.posix.system.close(notify_fd);

        const s_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (os_compat.posix.errno(s_rc) != .SUCCESS) return error.EventFdCreateFailed;
        const stop_fd: os_compat.posix.system.fd_t = @intCast(s_rc);

        return .{
            .allocator = allocator,
            .notify_fd = notify_fd,
            .stop_fd = stop_fd,
            .stack_size = @max(stack_size, 64 * 1024),
        };
    }

    fn deinit(self: *RaceWorkerPool) void {
        self.running.store(false, .release);
        const one: u64 = 1;
        _ = os_compat.posix.system.write(self.stop_fd, std.mem.asBytes(&one).ptr, 8);

        while (true) {
            self.lock.lock();
            const sp = self.spawning_workers;
            self.lock.unlock();
            if (sp == 0) break;
            _ = os_compat.posix.system.sched_yield();
        }

        self.lock.lock();
        const spawned = self.worker_count;
        self.lock.unlock();

        for (0..spawned) |i| {
            if (self.threads[i]) |t| {
                t.join();
                self.threads[i] = null;
            }
        }

        // Drain any remaining unstarted tasks safely
        while (true) {
            var item_opt: ?RaceTaskItem = null;
            self.lock.lock();
            if (self.head < self.queue.items.len) {
                item_opt = self.queue.items[self.head];
                self.head += 1;
            }
            self.lock.unlock();
            const item = item_opt orelse break;
            item.func(item.ctx);
        }

        self.lock.lock();
        self.queue.deinit(self.allocator);
        self.head = 0;
        self.lock.unlock();

        _ = os_compat.posix.system.close(self.notify_fd);
        _ = os_compat.posix.system.close(self.stop_fd);
    }

    fn isHighLoad(self: *RaceWorkerPool) bool {
        self.lock.lock();
        defer self.lock.unlock();
        const queued = self.queue.items.len - self.head;
        return self.busy_workers + queued >= MAX_RACE_WORKERS / 2;
    }

    fn submit(self: *RaceWorkerPool, func: RaceTaskFn, ctx: *anyopaque) !void {
        var need_spawn = false;
        {
            self.lock.lock();
            defer self.lock.unlock();
            if (!self.running.load(.acquire)) return error.PoolStopped;
            const queued_before = self.queue.items.len - self.head;
            if (queued_before >= self.max_queue_len) return error.QueueFull;
            try self.queue.append(self.allocator, .{ .func = func, .ctx = ctx });
            const queued = self.queue.items.len - self.head;
            const total_workers = self.worker_count + self.spawning_workers;
            if (self.busy_workers + queued > total_workers and total_workers < MAX_RACE_WORKERS) {
                self.spawning_workers += 1;
                need_spawn = true;
            }
        }

        if (need_spawn) {
            if (std.Thread.spawn(.{ .stack_size = self.stack_size }, workerLoop, .{self})) |t| {
                self.lock.lock();
                if (self.worker_count < MAX_RACE_WORKERS) {
                    self.threads[self.worker_count] = t;
                    self.worker_count += 1;
                } else {
                    t.detach();
                }
                self.spawning_workers -= 1;
                self.lock.unlock();
            } else |spawn_err| {
                self.lock.lock();
                self.spawning_workers -= 1;
                if (self.worker_count == 0) {
                    var removed = false;
                    var idx = self.queue.items.len;
                    while (idx > self.head) {
                        idx -= 1;
                        if (self.queue.items[idx].ctx == ctx) {
                            _ = self.queue.orderedRemove(idx);
                            removed = true;
                            break;
                        }
                    }
                    self.lock.unlock();
                    if (removed) return spawn_err;
                } else {
                    self.lock.unlock();
                }
            }
        }

        const one: u64 = 1;
        _ = os_compat.posix.system.write(self.notify_fd, std.mem.asBytes(&one).ptr, 8);
    }

    fn workerLoop(self: *RaceWorkerPool) void {
        while (self.running.load(.acquire)) {
            var job_opt: ?RaceTaskItem = null;
            var has_more = false;
            {
                self.lock.lock();
                defer self.lock.unlock();
                if (self.head < self.queue.items.len) {
                    job_opt = self.queue.items[self.head];
                    self.head += 1;
                    self.busy_workers += 1;
                    if (self.head == self.queue.items.len) {
                        self.head = 0;
                        if (self.queue.capacity > 128) {
                            self.queue.shrinkAndFree(self.allocator, 0);
                        } else {
                            self.queue.items.len = 0;
                        }
                    } else {
                        has_more = true;
                        if (self.head >= 64 and self.head * 2 >= self.queue.items.len) {
                            const rem = self.queue.items.len - self.head;
                            std.mem.copyForwards(RaceTaskItem, self.queue.items[0..rem], self.queue.items[self.head..]);
                            self.queue.items.len = rem;
                            self.head = 0;
                        }
                    }
                }
            }

            if (job_opt) |job| {
                if (has_more) {
                    const one: u64 = 1;
                    _ = os_compat.posix.system.write(self.notify_fd, std.mem.asBytes(&one).ptr, 8);
                }
                {
                    in_race_worker = true;
                    defer in_race_worker = false;
                    job.func(job.ctx);
                }
                self.lock.lock();
                if (self.busy_workers > 0) self.busy_workers -= 1;
                self.lock.unlock();
                continue;
            }

            var pfds = [_]os_compat.posix.pollfd{
                .{ .fd = self.notify_fd, .events = os_compat.posix.POLL.IN, .revents = 0 },
                .{ .fd = self.stop_fd, .events = os_compat.posix.POLL.IN, .revents = 0 },
            };
            const poll_res = os_compat.posix.poll(&pfds, -1) catch continue;
            if (poll_res > 0) {
                if ((pfds[1].revents & (os_compat.posix.POLL.IN | os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP | os_compat.posix.POLL.NVAL)) != 0) {
                    break;
                }
                if ((pfds[0].revents & os_compat.posix.POLL.IN) != 0) {
                    var drain: u64 = 0;
                    while (true) {
                        const r_rc = os_compat.posix.system.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);
                        const r_err = os_compat.posix.errno(r_rc);
                        if (r_err == .INTR) continue;
                        if (r_err == .AGAIN or r_err != .SUCCESS or r_rc <= 0) break;
                    }
                }
            }
        }
    }
};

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
    repeat_times: std.atomic.Value(u8),
    active_race_threads: std.atomic.Value(usize),
    shutting_down: std.atomic.Value(bool) = .init(false),
    race_pool: RaceWorkerPool,
    wake_pool_lock: timer.SpinLock = .{},
    wake_pool: [RACE_WAKE_POOL_CAP]os_compat.posix.system.fd_t = undefined,
    wake_pool_len: usize = 0,
    lock: timer.SpinLock,

    fn resolveHostnameBridge(ctx: ?*anyopaque, host: []const u8, port: u16, bootstrap: ?[]const u8, timeout_ms: u64) ?net.IpAddress {
        const self: *UpstreamPoolManager = @ptrCast(@alignCast(ctx orelse return null));
        return self.resolveHostname(host, port, bootstrap, timeout_ms) catch null;
    }

    fn resolveHostnameQuicBridge(ctx: ?*anyopaque, host: []const u8, port: u16, bootstrap: ?[]const u8, timeout_ms: u64) ?net.IpAddress {
        const self: *UpstreamPoolManager = @ptrCast(@alignCast(ctx orelse return null));
        return self.resolveHostname(host, port, bootstrap, timeout_ms) catch null;
    }

    pub fn init(allocator: std.mem.Allocator, opt: PoolOptions) !*UpstreamPoolManager {
        const conn_pool = try allocator.create(connection_pool.ConnectionPool);
        errdefer allocator.destroy(conn_pool);
        conn_pool.* = connection_pool.ConnectionPool.initWithOptions(
            allocator,
            opt.max_conns_per_upstream,
            opt.idle_timeout_ms,
            opt.enable_keepalive,
        );
        errdefer conn_pool.deinit();

        const mux_buf_size = if (opt.socket_buffer_size > 0) opt.socket_buffer_size else 65536;
        const mux_v4 = udp_mux.UdpMultiplexer.init(allocator, false, mux_buf_size, opt.out_mark) catch |err| blk: {
            if (err != error.AddressFamilyNotSupported) {
                std.debug.print("Warning: IPv4 UdpMultiplexer.init failed: {}\n", .{err});
            }
            break :blk null;
        };
        errdefer if (mux_v4) |m| m.deinit();
        const mux_v6 = udp_mux.UdpMultiplexer.init(allocator, true, mux_buf_size, opt.out_mark) catch |err| blk: {
            if (err != error.AddressFamilyNotSupported) {
                std.debug.print("Warning: IPv6 UdpMultiplexer.init failed: {}\n", .{err});
            }
            break :blk null;
        };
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
        if (enable_upstream_quic) {
            const limits = quic_client.H3ResourceLimits.fromProfile(opt.h3_profile, opt.h3_low_memory);
            quic_pool = try quic_client.QuicClientPool.initWithOptions(
                allocator,
                limits,
                opt.max_conns_per_upstream,
                opt.quic_idle_timeout_ms,
            );
        }
        errdefer if (quic_pool) |qp| qp.deinit();

        var race_pool = try RaceWorkerPool.init(allocator, opt.thread_stack_size);
        errdefer race_pool.deinit();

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
            .repeat_times = .init(@min(16, @max(1, opt.repeat_times))),
            .active_race_threads = .init(0),
            .race_pool = race_pool,
            .lock = .{},
        };

        self.doh_pool.setHostResolver(self, resolveHostnameBridge);
        if (self.quic_pool) |qp| {
            qp.setHostResolver(self, resolveHostnameQuicBridge);
        }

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

    fn acquireWakeFd(self: *UpstreamPoolManager) !os_compat.posix.system.fd_t {
        {
            self.wake_pool_lock.lock();
            defer self.wake_pool_lock.unlock();
            if (self.wake_pool_len > 0) {
                self.wake_pool_len -= 1;
                return self.wake_pool[self.wake_pool_len];
            }
        }
        const w_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (os_compat.posix.errno(w_rc) != .SUCCESS) return error.EventFdCreateFailed;
        return @intCast(w_rc);
    }

    fn releaseWakeFd(self: *UpstreamPoolManager, w_fd: os_compat.posix.system.fd_t) void {
        var drain: u64 = 0;
        var i: usize = 0;
        var drained = false;
        while (i < 16) {
            const rc = os_compat.posix.system.read(w_fd, std.mem.asBytes(&drain).ptr, 8);
            const err = os_compat.posix.errno(rc);
            if (err == .INTR) continue;
            if (err == .AGAIN) {
                drained = true;
                break;
            }
            if (err != .SUCCESS or rc <= 0) break;
            i += 1;
        }
        if (!drained) {
            _ = os_compat.posix.system.close(w_fd);
            return;
        }
        self.wake_pool_lock.lock();
        if (self.wake_pool_len < RACE_WAKE_POOL_CAP) {
            self.wake_pool[self.wake_pool_len] = w_fd;
            self.wake_pool_len += 1;
            self.wake_pool_lock.unlock();
            return;
        }
        self.wake_pool_lock.unlock();
        _ = os_compat.posix.system.close(w_fd);
    }

    pub fn deinit(self: *UpstreamPoolManager) void {
        self.shutting_down.store(true, .release);
        self.race_pool.deinit();

        self.wake_pool_lock.lock();
        for (self.wake_pool[0..self.wake_pool_len]) |w_fd| {
            _ = os_compat.posix.system.close(w_fd);
        }
        self.wake_pool_len = 0;
        self.wake_pool_lock.unlock();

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
                    errdefer new_group.deinit(self.allocator);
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
        self.repeat_times.store(@min(16, @max(1, repeat_times)), .release);
    }

    /// Resolve a DNS query through the upstreams assigned to `group_tag`.
    pub fn resolve(
        self: *UpstreamPoolManager,
        query: []const u8,
        group_tag: Tag,
        is_udp: bool,
    ) !?[]u8 {
        return self.resolveCancel(query, group_tag, is_udp, null);
    }

    pub fn resolveCancel(
        self: *UpstreamPoolManager,
        query: []const u8,
        group_tag: Tag,
        is_udp: bool,
        cancel: ?udp_mux.CancelSignal,
    ) !?[]u8 {
        if (cancel) |cs| {
            if (cs.isCancelled()) return null;
        }
        if (self.shutting_down.load(.acquire)) return null;
        var stack_targets: [16]UpstreamProtocol = undefined;
        var heap_targets: ?[]UpstreamProtocol = null;
        defer if (heap_targets) |ht| self.allocator.free(ht);
        var targets_slice: []UpstreamProtocol = &.{};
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
                const items = grp.upstreams.items;
                if (items.len <= stack_targets.len) {
                    @memcpy(stack_targets[0..items.len], items);
                    targets_slice = stack_targets[0..items.len];
                } else {
                    const ht = try self.allocator.dupe(UpstreamProtocol, items);
                    heap_targets = ht;
                    targets_slice = ht;
                }
            }
        }

        if (targets_slice.len == 0) return error.NoUpstreamsAvailable;

        if (all_mode and targets_slice.len > 1) {
            return self.resolveAllModeCancel(query, targets_slice, is_udp, cancel);
        } else {
            return self.resolveSequentialCancel(query, targets_slice, is_udp, cancel);
        }
    }

    /// Sequential resolution: sorts upstreams by estimated RTT and attempts each in order.
    pub fn resolveSequential(
        self: *UpstreamPoolManager,
        query: []const u8,
        targets: []UpstreamProtocol,
        is_udp: bool,
    ) !?[]u8 {
        return self.resolveSequentialCancel(query, targets, is_udp, null);
    }

    pub fn resolveSequentialCancel(
        self: *UpstreamPoolManager,
        query: []const u8,
        targets: []UpstreamProtocol,
        is_udp: bool,
        cancel: ?udp_mux.CancelSignal,
    ) !?[]u8 {
        var stack_sorted: [16]UpstreamProtocol = undefined;
        var heap_sorted: ?[]UpstreamProtocol = null;
        defer if (heap_sorted) |hs| self.allocator.free(hs);

        const sorted: []UpstreamProtocol = if (targets.len <= stack_sorted.len) blk: {
            @memcpy(stack_sorted[0..targets.len], targets);
            break :blk stack_sorted[0..targets.len];
        } else blk: {
            const hs = try self.allocator.dupe(UpstreamProtocol, targets);
            heap_sorted = hs;
            break :blk hs;
        };

        if (sorted.len > 1) {
            const seed: u64 = @as(u64, @bitCast(timer.nowMs())) ^ @as(u64, @intFromPtr(sorted.ptr));
            var prng = std.Random.DefaultPrng.init(seed);
            self.rtt_tracker.sortByRttWithBuf(UpstreamProtocol, sorted, formatProtocolKey, prng.random());
        }

        var fallback_resp: ?[]u8 = null;
        defer if (fallback_resp) |fb| self.allocator.free(fb);

        const total_start = timer.nowMs();
        const total_budget_ms: u64 = if (self.timeout_ms > 0) self.timeout_ms else 5000;
        var servfail_count: usize = 0;

        for (sorted, 0..) |up, idx| {
            if (cancel) |cs| {
                if (cs.isCancelled()) break;
            }
            if (self.shutting_down.load(.acquire)) break;

            const elapsed_total_i64 = timer.nowMs() - total_start;
            if (idx > 0 and elapsed_total_i64 >= @as(i64, @intCast(total_budget_ms))) break;
            const remaining_budget_ms: u64 = if (elapsed_total_i64 <= 0)
                total_budget_ms
            else if (@as(u64, @intCast(elapsed_total_i64)) >= total_budget_ms)
                0
            else
                total_budget_ms - @as(u64, @intCast(elapsed_total_i64));
            if (remaining_budget_ms == 0) break;

            const remaining_attempts = sorted.len - idx;
            const attempt_timeout_ms: u64 = if (remaining_attempts == 1)
                remaining_budget_ms
            else
                @max(1, (remaining_budget_ms + 1) / 2);

            var key_buf: [512]u8 = undefined;
            const up_key = up.format(&key_buf) catch "unknown";

            var measured_rtt: u32 = 0;
            const start = timer.nowMs();
            var skip_failure_penalty = false;
            var was_cancelled = false;
            const res: ?[]u8 = if (self.repeat_times.load(.acquire) > 1)
                self.resolveAllModeInner(query, &[_]UpstreamProtocol{up}, is_udp, attempt_timeout_ms, false, &measured_rtt, cancel) catch |err| blk: {
                    if (err == error.Cancelled) was_cancelled = true;
                    if (err == error.ConnectionLimitReached) skip_failure_penalty = true;
                    break :blk null;
                }
            else
                self.resolveSingleUpstreamMeasuredCancel(query, up, is_udp, attempt_timeout_ms, &measured_rtt, cancel) catch |err| blk: {
                    if (err == error.Cancelled) was_cancelled = true;
                    if (err == error.ConnectionLimitReached) skip_failure_penalty = true;
                    break :blk null;
                };

            if (was_cancelled) break;

            if (res) |resp| {
                if (UpstreamProtocol.isGoodResponse(resp)) {
                    const elapsed = if (measured_rtt > 0) measured_rtt else @as(u32, @intCast(@max(1, timer.nowMs() - start)));
                    self.rtt_tracker.recordSuccess(up_key, elapsed) catch {};
                    return resp;
                } else if (UpstreamProtocol.isAcceptableResponse(resp)) {
                    const is_tc = UpstreamProtocol.isTruncated(resp);
                    const is_servfail = !is_tc and resp.len >= 4 and (resp[3] & 0x0F) == 2;
                    if (!is_tc) {
                        self.rtt_tracker.recordFailure(up_key) catch {};
                    }
                    if (fallback_resp == null) {
                        fallback_resp = resp;
                    } else {
                        self.allocator.free(resp);
                    }
                    if (is_servfail) {
                        servfail_count += 1;
                        // Two distinct upstreams confirmed SERVFAIL; avoid wasting time on remaining upstreams.
                        if (servfail_count >= 2) break;
                    }
                } else {
                    self.rtt_tracker.recordFailure(up_key) catch {};
                    self.allocator.free(resp);
                }
            } else if (!skip_failure_penalty) {
                self.rtt_tracker.recordFailure(up_key) catch {};
            }
        }

        if (fallback_resp) |fb| {
            fallback_resp = null;
            return fb;
        }

        return null;
    }

    const RaceWorkerResult = struct {
        resp: ?[]u8 = null,
        elapsed_ms: u32 = 0,
        done: bool = false,
        consumed: bool = false,
    };

    const TargetRaceState = struct {
        rtt_recorded: bool = false,
        remaining: usize = 0,
        submitted: bool = false,
        attempted: bool = false,
        got_tc: bool = false,
    };

    const SharedRaceState = struct {
        allocator: std.mem.Allocator,
        manager: *UpstreamPoolManager,
        query_copy: []u8,
        targets_copy: []UpstreamProtocol,
        results: []RaceWorkerResult,
        target_states: []TargetRaceState,
        inline_results: [16]RaceWorkerResult = undefined,
        inline_target_states: [16]TargetRaceState = undefined,
        inline_targets: [16]UpstreamProtocol = undefined,
        inline_contexts: [16]RaceWorkerContext = undefined,
        heap_results: bool = false,
        heap_target_states: bool = false,
        heap_targets: bool = false,
        ref_count: std.atomic.Value(usize),
        main_done: std.atomic.Value(bool),
        cancel_flag: std.atomic.Value(bool) = .init(false),
        cancel_deadline_ms: os_compat.Atomic64(i64) = .init(std.math.maxInt(i64)),
        parent_cancel: ?udp_mux.CancelSignal = null,
        wake_fd: os_compat.posix.system.fd_t,
        mutex: timer.SpinLock,

        pub fn create(
            allocator: std.mem.Allocator,
            manager: *UpstreamPoolManager,
            q: []const u8,
            t_slice: []const UpstreamProtocol,
            worker_count: usize,
            w_fd: os_compat.posix.system.fd_t,
            parent_cancel: ?udp_mux.CancelSignal,
        ) !*@This() {
            const state = try allocator.create(@This());
            errdefer allocator.destroy(state);

            const dupe_q = try allocator.dupe(u8, q);
            errdefer allocator.free(dupe_q);

            const init_dl = if (parent_cancel) |pc| pc.deadline_ms.load(.acquire) else std.math.maxInt(i64);

            state.* = .{
                .allocator = allocator,
                .manager = manager,
                .query_copy = dupe_q,
                .targets_copy = undefined,
                .results = undefined,
                .target_states = undefined,
                .heap_results = (worker_count > 16),
                .heap_target_states = (t_slice.len > 16),
                .heap_targets = (t_slice.len > 16),
                .ref_count = .init(worker_count + 1),
                .main_done = .init(false),
                .cancel_flag = .init(false),
                .cancel_deadline_ms = .init(init_dl),
                .parent_cancel = parent_cancel,
                .wake_fd = w_fd,
                .mutex = .{},
            };

            if (state.heap_targets) {
                state.targets_copy = try allocator.dupe(UpstreamProtocol, t_slice);
            } else {
                @memcpy(state.inline_targets[0..t_slice.len], t_slice);
                state.targets_copy = state.inline_targets[0..t_slice.len];
            }
            errdefer if (state.heap_targets) allocator.free(state.targets_copy);

            if (state.heap_results) {
                state.results = try allocator.alloc(RaceWorkerResult, worker_count);
            } else {
                state.results = state.inline_results[0..worker_count];
            }
            errdefer if (state.heap_results) allocator.free(state.results);
            for (state.results) |*r| r.* = .{};

            if (state.heap_target_states) {
                state.target_states = try allocator.alloc(TargetRaceState, t_slice.len);
            } else {
                state.target_states = state.inline_target_states[0..t_slice.len];
            }
            for (state.target_states) |*ts| ts.* = .{};

            return state;
        }

        pub fn release(self_state: *@This()) void {
            if (self_state.ref_count.fetchSub(1, .acq_rel) == 1) {
                self_state.allocator.free(self_state.query_copy);
                if (self_state.heap_targets) self_state.allocator.free(self_state.targets_copy);
                for (self_state.results) |r| {
                    if (r.resp) |buf| {
                        self_state.allocator.free(buf);
                    }
                }
                if (self_state.heap_results) self_state.allocator.free(self_state.results);
                if (self_state.heap_target_states) self_state.allocator.free(self_state.target_states);
                self_state.manager.releaseWakeFd(self_state.wake_fd);
                const alloc = self_state.allocator;
                alloc.destroy(self_state);
            }
        }
    };

    const RaceWorkerContext = struct {
        shared: *SharedRaceState,
        target_idx: usize,
        is_udp: bool,
        timeout_ms: u64,
        worker_id: usize,
        record_rtt: bool,
        heap_allocated: bool = true,

        pub fn runAny(raw_ctx: *anyopaque) void {
            const ctx: *@This() = @ptrCast(@alignCast(raw_ctx));
            ctx.run();
        }

        pub fn run(ctx: *@This()) void {
            const shared = ctx.shared;
            const manager = shared.manager;
            const alloc = shared.allocator;
            const is_heap = ctx.heap_allocated;
            defer {
                if (is_heap) alloc.destroy(ctx);
                shared.release();
                _ = manager.active_race_threads.fetchSub(1, .release);
            }

            // Shared cancellation: skip upstream I/O if winner already arrived or caller timed out/cancelled
            const parent_cancelled = if (shared.parent_cancel) |pc| pc.isCancelled() else false;
            if (shared.main_done.load(.acquire) or shared.cancel_flag.load(.acquire) or parent_cancelled) {
                shared.mutex.lock();
                const ts = &shared.target_states[ctx.target_idx];
                if (ts.remaining > 0) {
                    ts.remaining -= 1;
                }
                if (ctx.record_rtt and
                    ts.attempted and
                    ts.remaining == 0 and
                    !ts.rtt_recorded and
                    !ts.got_tc)
                {
                    var key_buf: [512]u8 = undefined;
                    if (shared.targets_copy[ctx.target_idx].format(&key_buf)) |up_key| {
                        manager.rtt_tracker.recordFailure(up_key) catch {};
                    } else |_| {}
                    ts.rtt_recorded = true;
                }
                shared.results[ctx.worker_id].done = true;
                shared.mutex.unlock();
                return;
            }

            {
                shared.mutex.lock();
                shared.target_states[ctx.target_idx].attempted = true;
                shared.mutex.unlock();
            }

            var exchange_rtt: u32 = 0;
            const start = timer.nowMs();
            const cancel_sig = udp_mux.CancelSignal{
                .cancelled = &shared.cancel_flag,
                .deadline_ms = &shared.cancel_deadline_ms,
                .cancel_fd = if (shared.parent_cancel) |pc| pc.cancel_fd else -1,
            };
            const resp = manager.resolveSingleUpstreamMeasuredCancel(
                shared.query_copy,
                shared.targets_copy[ctx.target_idx],
                ctx.is_udp,
                ctx.timeout_ms,
                &exchange_rtt,
                cancel_sig,
            ) catch null;
            const elapsed: u32 = if (exchange_rtt > 0) exchange_rtt else @as(u32, @intCast(@max(1, timer.nowMs() - start)));

            var should_wake = false;
            {
                shared.mutex.lock();
                defer shared.mutex.unlock();

                const ts = &shared.target_states[ctx.target_idx];
                if (ts.remaining > 0) {
                    ts.remaining -= 1;
                }

                if (ctx.record_rtt and !ts.rtt_recorded) {
                    var key_buf: [512]u8 = undefined;
                    if (shared.targets_copy[ctx.target_idx].format(&key_buf)) |up_key| {
                        if (resp) |r| {
                            if (UpstreamProtocol.isGoodResponse(r)) {
                                manager.rtt_tracker.recordSuccess(up_key, elapsed) catch {};
                                ts.rtt_recorded = true;
                            } else if (UpstreamProtocol.isTruncated(r)) {
                                // Do not penalize TC=1 fallback response as an upstream failure
                                ts.got_tc = true;
                            } else if (ts.remaining == 0 and !ts.got_tc) {
                                manager.rtt_tracker.recordFailure(up_key) catch {};
                                ts.rtt_recorded = true;
                            }
                        } else if (ts.remaining == 0 and !ts.got_tc) {
                            manager.rtt_tracker.recordFailure(up_key) catch {};
                            ts.rtt_recorded = true;
                        }
                    } else |_| {}
                }

                if (!shared.main_done.load(.acquire) and resp != null) {
                    shared.results[ctx.worker_id].resp = resp;
                    shared.results[ctx.worker_id].elapsed_ms = elapsed;
                    shared.results[ctx.worker_id].done = true;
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
                _ = os_compat.posix.system.write(shared.wake_fd, std.mem.asBytes(&val).ptr, 8);
            }
        }
    };

    /// All-mode racing: queries all upstreams concurrently and takes the fastest good response.
    pub fn resolveAllMode(
        self: *UpstreamPoolManager,
        query: []const u8,
        targets: []const UpstreamProtocol,
        is_udp: bool,
    ) !?[]u8 {
        return self.resolveAllModeCancel(query, targets, is_udp, null);
    }

    pub fn resolveAllModeCancel(
        self: *UpstreamPoolManager,
        query: []const u8,
        targets: []const UpstreamProtocol,
        is_udp: bool,
        cancel: ?udp_mux.CancelSignal,
    ) !?[]u8 {
        return self.resolveAllModeInner(query, targets, is_udp, self.timeout_ms, true, null, cancel);
    }

    fn resolveAllModeInner(
        self: *UpstreamPoolManager,
        query: []const u8,
        targets: []const UpstreamProtocol,
        is_udp: bool,
        timeout_ms: u64,
        record_rtt: bool,
        out_winning_rtt_ms: ?*u32,
        cancel: ?udp_mux.CancelSignal,
    ) !?[]u8 {
        if (targets.len == 0) return null;
        if (cancel) |cs| {
            if (cs.isCancelled()) return null;
        }

        const repeats: usize = @max(1, self.repeat_times.load(.acquire));
        const total_workers = targets.len * repeats;

        const wake_fd = self.acquireWakeFd() catch return null;
        var wake_handed_off = false;
        errdefer if (!wake_handed_off) {
            self.releaseWakeFd(wake_fd);
        };

        const shared = try SharedRaceState.create(self.allocator, self, query, targets, total_workers, wake_fd, cancel);
        wake_handed_off = true;

        for (shared.target_states) |*ts| {
            ts.remaining = repeats;
        }

        var submitted_count: usize = 0;
        for (0..total_workers) |i| {
            const target_idx = i % targets.len;
            const use_inline = (i < shared.inline_contexts.len);
            const ctx = if (use_inline)
                &shared.inline_contexts[i]
            else
                self.allocator.create(RaceWorkerContext) catch {
                    {
                        shared.mutex.lock();
                        const ts = &shared.target_states[target_idx];
                        if (ts.remaining > 0) ts.remaining -= 1;
                        if (record_rtt and ts.remaining == 0 and ts.attempted and !ts.rtt_recorded and !ts.got_tc) {
                            var key_buf: [512]u8 = undefined;
                            if (shared.targets_copy[target_idx].format(&key_buf)) |up_key| {
                                self.rtt_tracker.recordFailure(up_key) catch {};
                            } else |_| {}
                            ts.rtt_recorded = true;
                        }
                        shared.mutex.unlock();
                    }
                    _ = shared.ref_count.fetchSub(1, .release);
                    continue;
                };
            ctx.* = .{
                .shared = shared,
                .target_idx = target_idx,
                .is_udp = is_udp,
                .timeout_ms = timeout_ms,
                .worker_id = i,
                .record_rtt = record_rtt,
                .heap_allocated = !use_inline,
            };
            _ = self.active_race_threads.fetchAdd(1, .release);
            self.race_pool.submit(RaceWorkerContext.runAny, ctx) catch {
                {
                    shared.mutex.lock();
                    const ts = &shared.target_states[target_idx];
                    if (ts.remaining > 0) ts.remaining -= 1;
                    if (record_rtt and ts.remaining == 0 and ts.attempted and !ts.rtt_recorded and !ts.got_tc) {
                        var key_buf: [512]u8 = undefined;
                        if (shared.targets_copy[target_idx].format(&key_buf)) |up_key| {
                            self.rtt_tracker.recordFailure(up_key) catch {};
                        } else |_| {}
                        ts.rtt_recorded = true;
                    }
                    shared.mutex.unlock();
                }
                _ = self.active_race_threads.fetchSub(1, .release);
                _ = shared.ref_count.fetchSub(1, .release);
                if (!use_inline) self.allocator.destroy(ctx);
                continue;
            };
            {
                shared.mutex.lock();
                shared.target_states[target_idx].submitted = true;
                shared.mutex.unlock();
            }
            submitted_count += 1;
        }

        if (submitted_count == 0) {
            shared.release();
            return null;
        }

        var winning_resp: ?[]u8 = null;
        var winning_rtt_ms: u32 = 0;
        var fallback_resp: ?[]u8 = null;
        var completed_count: usize = 0;

        const start_time = timer.nowMs();

        while (completed_count < submitted_count and winning_resp == null) {
            if (cancel) |cs| {
                if (cs.isCancelled()) break;
            }
            const now = timer.nowMs();
            const elapsed = now - start_time;
            if (elapsed >= @as(i64, @intCast(timeout_ms))) break;
            const remaining_ms = @as(u64, @intCast(@as(i64, @intCast(timeout_ms)) - elapsed));
            const wait_cap_ms: u64 = if (cancel != null) @min(remaining_ms, 150) else remaining_ms;
            const wait_ms: i32 = @intCast(@min(wait_cap_ms, std.math.maxInt(i32)));

            const parent_c_fd = if (cancel) |cs| cs.cancel_fd else -1;
            var pfds = [_]os_compat.posix.pollfd{
                .{ .fd = wake_fd, .events = os_compat.posix.POLL.IN, .revents = 0 },
                .{ .fd = parent_c_fd, .events = os_compat.posix.POLL.IN, .revents = 0 },
            };
            const nfds: usize = if (parent_c_fd >= 0) 2 else 1;

            const poll_res = os_compat.posix.poll(pfds[0..nfds], wait_ms) catch |err| {
                if (err == error.Interrupted) continue;
                break;
            };
            if (cancel) |cs| {
                if (cs.isCancelled()) break;
            }
            if (nfds == 2 and (pfds[1].revents & (os_compat.posix.POLL.IN | os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP | os_compat.posix.POLL.NVAL) != 0)) {
                break;
            }
            if (pfds[0].revents & (os_compat.posix.POLL.ERR | os_compat.posix.POLL.HUP | os_compat.posix.POLL.NVAL) != 0) {
                break;
            }
            if (poll_res == 0) continue;

            var drain_buf: [8]u8 = undefined;
            while (true) {
                const r_rc = os_compat.posix.system.read(wake_fd, &drain_buf, 8);
                const r_err = os_compat.posix.errno(r_rc);
                if (r_err == .INTR) continue;
                if (r_err == .AGAIN or r_err != .SUCCESS or r_rc <= 0) break;
            }

            shared.mutex.lock();
            for (0..total_workers) |i| {
                if (shared.results[i].done and !shared.results[i].consumed) {
                    shared.results[i].consumed = true;
                    completed_count += 1;

                    if (shared.results[i].resp) |resp| {
                        if (UpstreamProtocol.isGoodResponse(resp)) {
                            winning_resp = resp;
                            winning_rtt_ms = shared.results[i].elapsed_ms;
                            shared.results[i].resp = null;
                            break;
                        } else if (UpstreamProtocol.isAcceptableResponse(resp)) {
                            if (fallback_resp == null) {
                                fallback_resp = resp;
                                shared.results[i].resp = null;
                            } else {
                                self.allocator.free(resp);
                                shared.results[i].resp = null;
                            }
                        } else {
                            self.allocator.free(resp);
                            shared.results[i].resp = null;
                        }
                    }
                }
            }
            shared.mutex.unlock();
        }

        shared.mutex.lock();
        if (winning_resp == null) {
            for (0..total_workers) |i| {
                if (shared.results[i].done and !shared.results[i].consumed) {
                    shared.results[i].consumed = true;
                    completed_count += 1;

                    if (shared.results[i].resp) |resp| {
                        if (UpstreamProtocol.isGoodResponse(resp)) {
                            winning_resp = resp;
                            winning_rtt_ms = shared.results[i].elapsed_ms;
                            shared.results[i].resp = null;
                            break;
                        } else if (UpstreamProtocol.isAcceptableResponse(resp)) {
                            if (fallback_resp == null) {
                                fallback_resp = resp;
                                shared.results[i].resp = null;
                            } else {
                                self.allocator.free(resp);
                                shared.results[i].resp = null;
                            }
                        } else {
                            self.allocator.free(resp);
                            shared.results[i].resp = null;
                        }
                    }
                }
            }
        }
        if (winning_resp == null and record_rtt) {
            for (0..targets.len) |t_idx| {
                const ts = &shared.target_states[t_idx];
                if (ts.submitted and !ts.rtt_recorded and !ts.got_tc) {
                    var key_buf: [512]u8 = undefined;
                    if (targets[t_idx].format(&key_buf)) |up_key| {
                        self.rtt_tracker.recordFailure(up_key) catch {};
                    } else |_| {}
                    ts.rtt_recorded = true;
                }
            }
        }

        if (winning_resp) |win| {
            // Grant a 150ms grace period under normal load so second finisher can update its RTT;
            // under high worker pool pressure cancel losers immediately to reclaim threads/FDs.
            if (self.race_pool.isHighLoad()) {
                shared.cancel_flag.store(true, .release);
                shared.cancel_deadline_ms.store(0, .release);
            } else {
                shared.cancel_deadline_ms.store(timer.nowMs() + 150, .release);
            }
            shared.main_done.store(true, .release);
            shared.mutex.unlock();

            if (out_winning_rtt_ms) |p| p.* = winning_rtt_ms;
            if (fallback_resp) |fb| self.allocator.free(fb);
            shared.release();
            return win;
        }

        // On failure/timeout: cancel immediately
        shared.cancel_flag.store(true, .release);
        shared.cancel_deadline_ms.store(0, .release);
        shared.main_done.store(true, .release);
        shared.mutex.unlock();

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
        return self.resolveSingleUpstreamMeasured(query, up, is_udp, timeout_ms, null);
    }

    /// Resolve query over a single upstream endpoint and optionally report pure exchange RTT in ms.
    pub fn resolveSingleUpstreamMeasured(
        self: *UpstreamPoolManager,
        query: []const u8,
        up: UpstreamProtocol,
        is_udp: bool,
        timeout_ms: u64,
        out_exchange_rtt_ms: ?*u32,
    ) !?[]u8 {
        return self.resolveSingleUpstreamMeasuredCancel(query, up, is_udp, timeout_ms, out_exchange_rtt_ms, null);
    }

    pub fn resolveSingleUpstreamMeasuredCancel(
        self: *UpstreamPoolManager,
        query: []const u8,
        up: UpstreamProtocol,
        is_udp: bool,
        timeout_ms: u64,
        out_exchange_rtt_ms: ?*u32,
        cancel: ?udp_mux.CancelSignal,
    ) !?[]u8 {
        if (cancel) |cs| {
            if (cs.isCancelled()) return null;
        }
        try checkProtocolEnabled(up);

        var up_opts = up.options();
        const per_up_mark = up_opts.mark;
        const effective_mark = per_up_mark orelse self.out_mark;
        up_opts.mark = effective_mark;

        if (!up_opts.cert_verify_set) {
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
                const t0 = timer.nowMs();
                const r = try transport.resolveViaUdpCancel(query, u.addr, mux, effective_mark, timeout_ms, self.allocator, cancel);
                if (r != null) {
                    if (out_exchange_rtt_ms) |p| p.* = @intCast(@max(1, timer.nowMs() - t0));
                }
                break :blk r;
            },
            .tcp => |t| try transport.resolveViaTcpMeasuredCancel(query, t.addr, self.conn_pool, effective_mark, timeout_ms, self.allocator, out_exchange_rtt_ms, cancel),
            .udp_and_tcp => |ut| blk: {
                if (is_udp) {
                    const mux = self.selectMuxForMark(ut.addr == .ip6, per_up_mark);
                    const t0 = timer.nowMs();
                    const udp_res = try transport.resolveViaUdpCancel(query, ut.addr, mux, effective_mark, timeout_ms, self.allocator, cancel);
                    if (udp_res) |resp| {
                        if (UpstreamProtocol.isTruncated(resp)) {
                            const spent_ms: u64 = @intCast(@max(0, timer.nowMs() - t0));
                            if (spent_ms < timeout_ms) {
                                const rem_timeout_ms = timeout_ms - spent_ms;
                                if (transport.resolveViaTcpMeasuredCancel(query, ut.addr, self.conn_pool, effective_mark, rem_timeout_ms, self.allocator, out_exchange_rtt_ms, cancel) catch null) |tcp_resp| {
                                    self.allocator.free(resp);
                                    break :blk tcp_resp;
                                }
                            }
                            if (out_exchange_rtt_ms) |p| p.* = @intCast(@max(1, timer.nowMs() - t0));
                            break :blk resp;
                        }
                        if (out_exchange_rtt_ms) |p| p.* = @intCast(@max(1, timer.nowMs() - t0));
                        break :blk resp;
                    }
                    break :blk null;
                } else {
                    break :blk try transport.resolveViaTcpMeasuredCancel(query, ut.addr, self.conn_pool, effective_mark, timeout_ms, self.allocator, out_exchange_rtt_ms, cancel);
                }
            },
            .dot => |d| blk: {
                if (!build_options.enable_tls) return error.TlsDisabled;
                const t0 = timer.nowMs();
                const target_addr = d.addr orelse (try self.resolveHostnameCancel(d.hostname, d.port, up_opts.bootstrap, timeout_ms, cancel)) orelse return null;
                const rem_timeout_ms: u64 = if (d.addr == null) r: {
                    const spent_ms: u64 = @intCast(@max(0, timer.nowMs() - t0));
                    if (spent_ms >= timeout_ms) return null;
                    break :r timeout_ms - spent_ms;
                } else timeout_ms;
                break :blk try self.dot_pool.resolveMeasuredCancel(self.allocator, query, target_addr, d.hostname, up_opts, rem_timeout_ms, out_exchange_rtt_ms, cancel);
            },
            .doh => |h| try self.doh_pool.resolveWithIpMeasuredCancel(self.allocator, h.url, null, query, up_opts, timeout_ms, out_exchange_rtt_ms, cancel),
            .doq => |q| blk: {
                if (!enable_upstream_quic) return error.QuicDisabled;
                const t0 = timer.nowMs();
                const target_addr = q.addr orelse (try self.resolveHostnameCancel(q.hostname, q.port, up_opts.bootstrap, timeout_ms, cancel)) orelse return null;
                const rem_timeout_ms: u64 = if (q.addr == null) r: {
                    const spent_ms: u64 = @intCast(@max(0, timer.nowMs() - t0));
                    if (spent_ms >= timeout_ms) return null;
                    break :r timeout_ms - spent_ms;
                } else timeout_ms;
                if (self.quic_pool) |qp| {
                    break :blk try qp.resolveDoqMeasuredCancel(self.allocator, query, target_addr, q.hostname, up_opts, rem_timeout_ms, out_exchange_rtt_ms, cancel);
                } else {
                    break :blk try quic_client.resolveViaDoqCancel(self.allocator, query, target_addr, q.hostname, up_opts, rem_timeout_ms, cancel);
                }
            },
            .doh_h3 => |h3| blk: {
                if (!enable_upstream_quic) return error.QuicDisabled;
                if (self.quic_pool) |qp| {
                    break :blk try qp.resolveDoh3MeasuredCancel(self.allocator, query, h3.url, null, up_opts, timeout_ms, out_exchange_rtt_ms, cancel);
                } else {
                    break :blk try quic_client.resolveViaDoh3Cancel(self.allocator, query, h3.url, up_opts, timeout_ms, cancel);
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

    fn cacheBootstrapResponse(
        dns_cache: ?*cache_mod.DnsCache,
        resp: []u8,
        lower_domain: []const u8,
        qtype: u16,
    ) void {
        const c = dns_cache orelse return;
        if (UpstreamProtocol.isTruncated(resp)) return;

        const min_ttl_clamp = @max(c.getMinTtl() orelse 0, 60);
        const max_ttl_clamp = c.getMaxTtl() orelse std.math.maxInt(u32);
        dns.builder.normalizeTtlInPlace(resp, min_ttl_clamp, max_ttl_clamp);
        const ttl = @max(dns.parser.getMinTtl(resp), 60);
        var kbuf: [260]u8 = undefined;
        if (std.fmt.bufPrint(&kbuf, "{s}:{d}", .{ lower_domain, qtype })) |key| {
            c.insert(key, resp, ttl) catch {};
        } else |_| {}
    }

    fn pickRandomIpFromResponse(resp: []const u8, port: u16, seed: u64) ?net.IpAddress {
        const CollectCtx = struct {
            ips: [16]net.IpAddress = undefined,
            count: usize = 0,
            port: u16,

            pub fn cb(ctx: *@This(), ip: dns.IpAddr) bool {
                if (ctx.count >= ctx.ips.len) return true;
                ctx.ips[ctx.count] = switch (ip) {
                    .v4 => |b| net.IpAddress{ .ip4 = .{ .bytes = b, .port = ctx.port } },
                    .v6 => |b| net.IpAddress{ .ip6 = .{ .bytes = b, .port = ctx.port } },
                };
                ctx.count += 1;
                return ctx.count >= ctx.ips.len;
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
        timeout_ms: u64,
    ) anyerror!?net.IpAddress {
        return self.resolveHostnameCancel(hostname, port, bootstrap, timeout_ms, null);
    }

    pub fn resolveHostnameCancel(
        self: *UpstreamPoolManager,
        hostname: []const u8,
        port: u16,
        bootstrap: ?[]const u8,
        timeout_ms: u64,
        cancel: ?udp_mux.CancelSignal,
    ) anyerror!?net.IpAddress {
        if (cancel) |cs| {
            if (cs.isCancelled()) return null;
        }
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

        const hosts_ptr, const cache_ptr = blk: {
            self.lock.lock();
            defer self.lock.unlock();
            break :blk .{ self.hosts_inst, self.dns_cache };
        };

        // 2. Check hosts_inst
        if (hosts_ptr) |h| {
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

        var lower_buf: [256]u8 = undefined;
        const lower_len = @min(domain_clean.len, lower_buf.len);
        for (domain_clean[0..lower_len], 0..) |c, i| {
            lower_buf[i] = std.ascii.toLower(c);
        }
        const lower_domain = lower_buf[0..lower_len];

        // 3. Check dns_cache
        var stale_fallback_ip: ?net.IpAddress = null;
        if (cache_ptr) |c| {
            var key_buf: [280]u8 = undefined;
            const probe_keys = [_][]const u8{ "{s}:1", "{s}:1:do0", "{s}:28", "{s}:28:do0" };
            inline for (probe_keys) |fmt_str| {
                if (std.fmt.bufPrint(&key_buf, fmt_str, .{lower_domain})) |key| {
                    if (try c.getCloned(self.allocator, key)) |cached| {
                        defer cached.deinit(self.allocator);
                        if (pickRandomIpFromResponse(cached.dataSlice(), effective_port, rand_seed)) |resolved| {
                            if (cached == .stale) {
                                if (stale_fallback_ip == null) stale_fallback_ip = resolved;
                            } else {
                                return resolved;
                            }
                        }
                    }
                } else |_| {}
            }
        }

        // 4. Collect thread-safe plain UDP/TCP bootstrap/fallback targets on stack (zero heap)
        var targets_buf: [16]UpstreamProtocol = undefined;
        var targets_len: usize = 0;
        var use_all_mode = false;

        if (bootstrap) |bs| {
            if (transport.parseUpstream(bs)) |parsed_bs| {
                if (isPlainDnsProtocol(parsed_bs)) {
                    targets_buf[0] = parsed_bs;
                    targets_len = 1;
                }
            }
        }
        if (targets_len == 0) {
            self.lock.lock();
            defer self.lock.unlock();
            use_all_mode = self.fallback_all_mode;
            for (self.fallback_upstreams.items) |fb| {
                if (isPlainDnsProtocol(fb) and targets_len < targets_buf.len) {
                    targets_buf[targets_len] = fb;
                    targets_len += 1;
                }
            }
        }

        if (targets_len == 0) return stale_fallback_ip;
        const targets_slice = targets_buf[0..targets_len];

        const effective_timeout_ms: u64 = if (timeout_ms > 0) timeout_ms else @max(self.options.timeout_ms, 2000);
        const deadline_ms = timer.nowMs() + @as(i64, @intCast(@min(effective_timeout_ms, std.math.maxInt(i32))));
        const effective_all_mode = use_all_mode and !in_race_worker;
        var q_buf: [512]u8 = undefined;
        const rand_id: u16 = @truncate(rand_seed);
        const query_types = [_]u16{ 1, 28 }; // A, then AAAA

        for (query_types) |qtype| {
            if (cancel) |cs| {
                if (cs.isCancelled()) break;
            }
            const rem_qtype = deadline_ms - timer.nowMs();
            if (rem_qtype <= 0) break;

            if (!effective_all_mode and targets_slice.len > 1) {
                var prng = std.Random.DefaultPrng.init(rand_seed ^ qtype);
                self.rtt_tracker.sortByRttWithBuf(UpstreamProtocol, targets_slice, formatProtocolKey, prng.random());
            }

            const txid: u16 = if (qtype == 1) rand_id else rand_id +% 1;
            const q_pkt = dns.builder.buildQuery(domain_clean, qtype, txid, &q_buf) orelse continue;

            if (effective_all_mode and targets_slice.len > 1) {
                const rem_all = deadline_ms - timer.nowMs();
                if (rem_all <= 0) break;
                if (self.resolveAllModeInner(q_pkt, targets_slice, true, @intCast(rem_all), true, null, cancel) catch null) |resp| {
                    defer self.allocator.free(resp);
                    if (pickRandomIpFromResponse(resp, effective_port, rand_seed)) |resolved_ip| {
                        cacheBootstrapResponse(cache_ptr, resp, lower_domain, qtype);
                        return resolved_ip;
                    }
                }
            } else {
                for (targets_slice) |target| {
                    if (cancel) |cs| {
                        if (cs.isCancelled()) return stale_fallback_ip;
                    }
                    const rem_target = deadline_ms - timer.nowMs();
                    if (rem_target <= 0) return stale_fallback_ip;
                    var key_buf: [512]u8 = undefined;
                    const up_key = target.format(&key_buf) catch "unknown";
                    var measured_rtt: u32 = 0;
                    const start = timer.nowMs();
                    if (self.resolveSingleUpstreamMeasuredCancel(q_pkt, target, true, @intCast(rem_target), &measured_rtt, cancel) catch null) |resp| {
                        defer self.allocator.free(resp);
                        if (pickRandomIpFromResponse(resp, effective_port, rand_seed)) |resolved_ip| {
                            const elapsed = if (measured_rtt > 0) measured_rtt else @as(u32, @intCast(@max(1, timer.nowMs() - start)));
                            self.rtt_tracker.recordSuccess(up_key, elapsed) catch {};
                            cacheBootstrapResponse(cache_ptr, resp, lower_domain, qtype);
                            return resolved_ip;
                        } else if (UpstreamProtocol.isGoodResponse(resp)) {
                            const elapsed = if (measured_rtt > 0) measured_rtt else @as(u32, @intCast(@max(1, timer.nowMs() - start)));
                            self.rtt_tracker.recordSuccess(up_key, elapsed) catch {};
                            // Valid NODATA / NXDOMAIN for this qtype; proceed immediately to next qtype without querying remaining fallback servers
                            break;
                        } else if (!UpstreamProtocol.isTruncated(resp)) {
                            self.rtt_tracker.recordFailure(up_key) catch {};
                        }
                    } else {
                        self.rtt_tracker.recordFailure(up_key) catch {};
                    }
                }
            }
        }

        return stale_fallback_ip;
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
    if (!enable_upstream_quic) {
        try std.testing.expectError(error.QuicDisabled, mgr.addGroupUpstream(Tag.Direct, doq_up));
        try std.testing.expectError(error.QuicDisabled, mgr.addGroupUpstream(Tag.Direct, h3_up));
    }
}

test "pool: sequential resolution with loopback mock" {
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
    _ = os_compat.posix.system.bind(server_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&sa_in)), @sizeOf(os_compat.posix.sockaddr.in));

    var bound_sa: os_compat.posix.sockaddr.in = undefined;
    var bound_len: os_compat.posix.socklen_t = @sizeOf(os_compat.posix.sockaddr.in);
    _ = os_compat.posix.system.getsockname(server_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&bound_sa)), &bound_len);
    const server_port = std.mem.bigToNative(u16, bound_sa.port);

    const Responder = struct {
        fn run(fd: os_compat.posix.system.fd_t) void {
            var buf: [512]u8 = undefined;
            var client_sa: utils.SockAddr = undefined;
            var client_len: os_compat.posix.socklen_t = @sizeOf(utils.SockAddr);

            const n = os_compat.posix.system.recvfrom(fd, &buf, buf.len, 0, &client_sa.any, &client_len);
            if (os_compat.posix.errno(n) != .SUCCESS) return;

            if (n >= 12) {
                buf[2] |= 0x80;
                buf[3] = 0x80; // NOERROR, RA=1
            }
            _ = os_compat.posix.system.sendto(fd, &buf, @intCast(n), 0, &client_sa.any, client_len);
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

    const s1_rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.DGRAM, 0);
    const fd1: os_compat.posix.system.fd_t = @intCast(s1_rc);
    defer _ = os_compat.posix.system.close(fd1);

    var sa1 = os_compat.posix.sockaddr.in{
        .family = os_compat.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    _ = os_compat.posix.system.bind(fd1, @as(*os_compat.posix.sockaddr, @ptrCast(&sa1)), @sizeOf(os_compat.posix.sockaddr.in));
    var bound1: os_compat.posix.sockaddr.in = undefined;
    var len1: os_compat.posix.socklen_t = @sizeOf(os_compat.posix.sockaddr.in);
    _ = os_compat.posix.system.getsockname(fd1, @as(*os_compat.posix.sockaddr, @ptrCast(&bound1)), &len1);
    const port1 = std.mem.bigToNative(u16, bound1.port);

    const FastResp = struct {
        fn run(fd: os_compat.posix.system.fd_t) void {
            var buf: [512]u8 = undefined;
            var client_sa: utils.SockAddr = undefined;
            var client_len: os_compat.posix.socklen_t = @sizeOf(utils.SockAddr);

            const n = os_compat.posix.system.recvfrom(fd, &buf, buf.len, 0, &client_sa.any, &client_len);
            if (os_compat.posix.errno(n) != .SUCCESS) return;

            if (n >= 12) {
                buf[2] |= 0x80;
                buf[3] = 0x80;
            }
            _ = os_compat.posix.system.sendto(fd, &buf, @intCast(n), 0, &client_sa.any, client_len);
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

    const s_rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.DGRAM, 0);
    const fd: os_compat.posix.system.fd_t = @intCast(s_rc);
    defer _ = os_compat.posix.system.close(fd);

    var sa = os_compat.posix.sockaddr.in{
        .family = os_compat.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    _ = os_compat.posix.system.bind(fd, @as(*os_compat.posix.sockaddr, @ptrCast(&sa)), @sizeOf(os_compat.posix.sockaddr.in));
    var bound: os_compat.posix.sockaddr.in = undefined;
    var len: os_compat.posix.socklen_t = @sizeOf(os_compat.posix.sockaddr.in);
    _ = os_compat.posix.system.getsockname(fd, @as(*os_compat.posix.sockaddr, @ptrCast(&bound)), &len);
    const port = std.mem.bigToNative(u16, bound.port);

    const DupReceiver = struct {
        fn run(listen_fd: os_compat.posix.system.fd_t) void {
            var buf: [512]u8 = undefined;
            var client_sa: utils.SockAddr = undefined;
            var client_len: os_compat.posix.socklen_t = @sizeOf(utils.SockAddr);

            var count: usize = 0;
            while (count < 2) {
                const n = os_compat.posix.system.recvfrom(listen_fd, &buf, buf.len, 0, &client_sa.any, &client_len);
                if (os_compat.posix.errno(n) != .SUCCESS) break;
                count += 1;
                if (n >= 12) {
                    buf[2] |= 0x80;
                    buf[3] = 0x80;
                }
                _ = os_compat.posix.system.sendto(listen_fd, &buf, @intCast(n), 0, &client_sa.any, client_len);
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
    const ip_lit = try mgr.resolveHostname("1.1.1.1", 53, null, 2000);
    try std.testing.expect(ip_lit != null);
    try std.testing.expectEqual(@as(u16, 53), ip_lit.?.ip4.port);
    try std.testing.expectEqual([4]u8{ 1, 1, 1, 1 }, ip_lit.?.ip4.bytes);

    // 2. Hostname with no hosts and no fallback returns null (getaddrinfo loop removed)
    const no_fb = try mgr.resolveHostname("localhost", 853, null, 2000);
    try std.testing.expect(no_fb == null);

    // 3. Configure mock loopback fallback UDP DNS server answering dns.example -> 93.184.216.34 (TTL=10, clamped to 60)
    const s_rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.DGRAM, 0);
    const fd: os_compat.posix.system.fd_t = @intCast(s_rc);
    defer _ = os_compat.posix.system.close(fd);
    var sa = os_compat.posix.sockaddr.in{
        .family = os_compat.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    _ = os_compat.posix.system.bind(fd, @as(*os_compat.posix.sockaddr, @ptrCast(&sa)), @sizeOf(os_compat.posix.sockaddr.in));
    var bound: os_compat.posix.sockaddr.in = undefined;
    var blen: os_compat.posix.socklen_t = @sizeOf(os_compat.posix.sockaddr.in);
    _ = os_compat.posix.system.getsockname(fd, @as(*os_compat.posix.sockaddr, @ptrCast(&bound)), &blen);
    const fb_port = std.mem.bigToNative(u16, bound.port);

    const FallbackMock = struct {
        fn run(lfd: os_compat.posix.system.fd_t) void {
            var qbuf: [512]u8 = undefined;
            var csa: utils.SockAddr = undefined;
            var clen: os_compat.posix.socklen_t = @sizeOf(utils.SockAddr);
            const n = os_compat.posix.system.recvfrom(lfd, &qbuf, qbuf.len, 0, &csa.any, &clen);
            if (os_compat.posix.errno(n) != .SUCCESS or n < 12) return;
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
            _ = os_compat.posix.system.sendto(lfd, &rbuf, qlen + ans.len, 0, &csa.any, clen);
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

    const resolved = try mgr.resolveHostname("dns.example:8443", 853, null, 2000);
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

    const hosts_ip = try mgr.resolveHostname("custom.local", 53, null, 2000);
    try std.testing.expect(hosts_ip != null);
    try std.testing.expectEqual([4]u8{ 10, 0, 0, 1 }, hosts_ip.?.ip4.bytes);
    try std.testing.expectEqual(@as(u16, 53), hosts_ip.?.ip4.port);
}

test "pool: resolveSingle dispatches to DoH upstream" {
    const allocator = std.testing.allocator;

    const sock_rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.STREAM, 0);
    try std.testing.expect(os_compat.posix.errno(sock_rc) == .SUCCESS);
    const listen_fd: os_compat.posix.system.fd_t = @intCast(sock_rc);
    defer _ = os_compat.posix.system.close(listen_fd);

    var sa = os_compat.posix.sockaddr.in{
        .family = os_compat.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    try os_compat.posix.setsockopt(listen_fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.REUSEADDR, std.mem.asBytes(&@as(c_int, 1)));
    const bind_rc = os_compat.posix.system.bind(listen_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&sa)), @sizeOf(os_compat.posix.sockaddr.in));
    try std.testing.expect(os_compat.posix.errno(bind_rc) == .SUCCESS);
    const listen_rc = os_compat.posix.system.listen(listen_fd, 5);
    try std.testing.expect(os_compat.posix.errno(listen_rc) == .SUCCESS);

    var bound_sa: os_compat.posix.sockaddr.in = undefined;
    var bound_len: os_compat.posix.socklen_t = @sizeOf(os_compat.posix.sockaddr.in);
    _ = os_compat.posix.system.getsockname(listen_fd, @as(*os_compat.posix.sockaddr, @ptrCast(&bound_sa)), &bound_len);
    const port = std.mem.bigToNative(u16, bound_sa.port);

    const MockDoh = struct {
        fn run(lfd: os_compat.posix.system.fd_t) void {
            const client_rc = os_compat.posix.system.accept(lfd, null, null);
            if (os_compat.posix.errno(client_rc) != .SUCCESS) return;
            const cfd: os_compat.posix.system.fd_t = @intCast(client_rc);
            defer _ = os_compat.posix.system.close(cfd);

            var req_buf: [1024]u8 = undefined;
            const n_read = os_compat.posix.system.read(cfd, &req_buf, req_buf.len);
            if (n_read <= 0) return;

            const req = req_buf[0..@intCast(n_read)];
            if (std.mem.indexOf(u8, req, "POST") == null) return;
            if (std.mem.indexOf(u8, req, "application/dns-message") == null) return;

            const http_resp = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 12\r\nConnection: close\r\n\r\n\x42\x42\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00";
            _ = os_compat.posix.system.write(cfd, http_resp, http_resp.len);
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

fn bindLoopbackUdpSocket() !struct { fd: os_compat.posix.system.fd_t, port: u16 } {
    const s_rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.DGRAM, 0);
    if (os_compat.posix.errno(s_rc) != .SUCCESS) return error.SocketCreateFailed;
    const fd: os_compat.posix.system.fd_t = @intCast(s_rc);
    errdefer _ = os_compat.posix.system.close(fd);

    var sa = os_compat.posix.sockaddr.in{
        .family = os_compat.posix.AF.INET,
        .port = 0,
        .addr = @as(u32, @bitCast([4]u8{ 127, 0, 0, 1 })),
    };
    const b_rc = os_compat.posix.system.bind(fd, @as(*os_compat.posix.sockaddr, @ptrCast(&sa)), @sizeOf(os_compat.posix.sockaddr.in));
    if (os_compat.posix.errno(b_rc) != .SUCCESS) return error.SocketBindFailed;

    var bound: os_compat.posix.sockaddr.in = undefined;
    var blen: os_compat.posix.socklen_t = @sizeOf(os_compat.posix.sockaddr.in);
    _ = os_compat.posix.system.getsockname(fd, @as(*os_compat.posix.sockaddr, @ptrCast(&bound)), &blen);
    return .{ .fd = fd, .port = std.mem.bigToNative(u16, bound.port) };
}

fn waitForRaceThreads(mgr: *UpstreamPoolManager) void {
    var wait_iters: usize = 0;
    while (mgr.active_race_threads.load(.acquire) > 0 and wait_iters < 500) : (wait_iters += 1) {
        const req = os_compat.posix.timespec{ .sec = 0, .nsec = 2_000_000 };
        _ = os_compat.posix.system.nanosleep(&req, null);
    }
}

test "pool: all_mode updates RTT for both 1st and 2nd finishers" {
    const allocator = std.testing.allocator;

    const s1 = try bindLoopbackUdpSocket();
    defer _ = os_compat.posix.system.close(s1.fd);
    const s2 = try bindLoopbackUdpSocket();
    defer _ = os_compat.posix.system.close(s2.fd);

    const DelayedResponder = struct {
        fn run(fd: os_compat.posix.system.fd_t, delay_ms: u64) void {
            var buf: [512]u8 = undefined;
            var csa: utils.SockAddr = undefined;
            var clen: os_compat.posix.socklen_t = @sizeOf(utils.SockAddr);
            const n = os_compat.posix.system.recvfrom(fd, &buf, buf.len, 0, &csa.any, &clen);
            if (os_compat.posix.errno(n) != .SUCCESS or n < 12) return;
            if (delay_ms > 0) {
                const req = os_compat.posix.timespec{
                    .sec = @intCast(delay_ms / 1000),
                    .nsec = @intCast((delay_ms % 1000) * 1_000_000),
                };
                _ = os_compat.posix.system.nanosleep(&req, null);
            }
            buf[2] |= 0x80;
            buf[3] = 0x80;
            _ = os_compat.posix.system.sendto(fd, &buf, @intCast(n), 0, &csa.any, clen);
        }
    };

    const t1 = try std.Thread.spawn(.{}, DelayedResponder.run, .{ s1.fd, 0 });
    defer t1.join();
    const t2 = try std.Thread.spawn(.{}, DelayedResponder.run, .{ s2.fd, 35 });
    defer t2.join();

    const mgr = try UpstreamPoolManager.init(allocator, .{ .timeout_ms = 500 });
    defer mgr.deinit();

    var b1: [64]u8 = undefined;
    var b2: [64]u8 = undefined;
    const up1 = transport.parseUpstream(try std.fmt.bufPrint(&b1, "127.0.0.1:{d}", .{s1.port})).?;
    const up2 = transport.parseUpstream(try std.fmt.bufPrint(&b2, "127.0.0.1:{d}", .{s2.port})).?;
    try mgr.addGroupUpstream(Tag.Direct, up1);
    try mgr.addGroupUpstream(Tag.Direct, up2);
    mgr.setGroupAllMode(Tag.Direct, true);

    var k1_buf: [128]u8 = undefined;
    var k2_buf: [128]u8 = undefined;
    const k1 = try up1.format(&k1_buf);
    const k2 = try up2.format(&k2_buf);

    // Pre-penalize both upstreams so recovery is clearly observable for both 1st and 2nd finishers
    try mgr.rtt_tracker.recordFailure(k1);
    try mgr.rtt_tracker.recordFailure(k2);
    try std.testing.expectEqual(@as(u32, 1010), mgr.rtt_tracker.getRtt(k1));
    try std.testing.expectEqual(@as(u32, 1010), mgr.rtt_tracker.getRtt(k2));

    const query = [_]u8{ 0x11, 0x22, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
    const resp = try mgr.resolve(&query, Tag.Direct, true);
    try std.testing.expect(resp != null);
    defer allocator.free(resp.?);
    try std.testing.expect(UpstreamProtocol.isGoodResponse(resp.?));

    waitForRaceThreads(mgr);
    try std.testing.expect(mgr.rtt_tracker.getRtt(k1) < 600);
    try std.testing.expect(mgr.rtt_tracker.getRtt(k2) < 600);
}

test "pool: all_mode records failure on timeout for spawned targets" {
    const allocator = std.testing.allocator;

    const s1 = try bindLoopbackUdpSocket();
    defer _ = os_compat.posix.system.close(s1.fd);
    const s2 = try bindLoopbackUdpSocket();
    defer _ = os_compat.posix.system.close(s2.fd);

    const mgr = try UpstreamPoolManager.init(allocator, .{ .timeout_ms = 50 });
    defer mgr.deinit();

    var b1: [64]u8 = undefined;
    var b2: [64]u8 = undefined;
    const up1 = transport.parseUpstream(try std.fmt.bufPrint(&b1, "127.0.0.1:{d}", .{s1.port})).?;
    const up2 = transport.parseUpstream(try std.fmt.bufPrint(&b2, "127.0.0.1:{d}", .{s2.port})).?;
    try mgr.addGroupUpstream(Tag.Direct, up1);
    try mgr.addGroupUpstream(Tag.Direct, up2);
    mgr.setGroupAllMode(Tag.Direct, true);

    var k1_buf: [128]u8 = undefined;
    var k2_buf: [128]u8 = undefined;
    const k1 = try up1.format(&k1_buf);
    const k2 = try up2.format(&k2_buf);

    const query = [_]u8{ 0x33, 0x44, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
    const resp = try mgr.resolve(&query, Tag.Direct, true);
    try std.testing.expect(resp == null);

    // Timed-out upstreams must be penalized immediately and not double-penalized when workers exit
    try std.testing.expectEqual(@as(u32, 1010), mgr.rtt_tracker.getRtt(k1));
    try std.testing.expectEqual(@as(u32, 1010), mgr.rtt_tracker.getRtt(k2));

    waitForRaceThreads(mgr);
    try std.testing.expectEqual(@as(u32, 1010), mgr.rtt_tracker.getRtt(k1));
    try std.testing.expectEqual(@as(u32, 1010), mgr.rtt_tracker.getRtt(k2));
}

test "pool: all_mode repeat_times > 1 deduplicates RTT updates on success and timeout" {
    const allocator = std.testing.allocator;

    const s_ok = try bindLoopbackUdpSocket();
    defer _ = os_compat.posix.system.close(s_ok.fd);
    const s_silent = try bindLoopbackUdpSocket();
    defer _ = os_compat.posix.system.close(s_silent.fd);

    const MultiResponder = struct {
        fn run(fd: os_compat.posix.system.fd_t) void {
            const deadline = timer.nowMs() + 150;
            while (timer.nowMs() < deadline) {
                var pfd = [_]os_compat.posix.pollfd{
                    .{ .fd = fd, .events = os_compat.posix.POLL.IN, .revents = 0 },
                };
                const pr = os_compat.posix.poll(&pfd, 20) catch break;
                if (pr <= 0) continue;
                var buf: [512]u8 = undefined;
                var csa: utils.SockAddr = undefined;
                var clen: os_compat.posix.socklen_t = @sizeOf(utils.SockAddr);
                const n = os_compat.posix.system.recvfrom(fd, &buf, buf.len, 0, &csa.any, &clen);
                if (os_compat.posix.errno(n) == .SUCCESS and n >= 12) {
                    buf[2] |= 0x80;
                    buf[3] = 0x80;
                    _ = os_compat.posix.system.sendto(fd, &buf, @intCast(n), 0, &csa.any, clen);
                }
            }
        }
    };

    const t_ok = try std.Thread.spawn(.{}, MultiResponder.run, .{s_ok.fd});
    defer t_ok.join();

    const mgr = try UpstreamPoolManager.init(allocator, .{
        .repeat_times = 3,
        .timeout_ms = 60,
    });
    defer mgr.deinit();

    var b_ok: [64]u8 = undefined;
    var b_si: [64]u8 = undefined;
    const up_ok = transport.parseUpstream(try std.fmt.bufPrint(&b_ok, "127.0.0.1:{d}", .{s_ok.port})).?;
    const up_si = transport.parseUpstream(try std.fmt.bufPrint(&b_si, "127.0.0.1:{d}", .{s_silent.port})).?;
    try mgr.addGroupUpstream(Tag.Direct, up_ok);
    try mgr.addGroupUpstream(Tag.Direct, up_si);
    mgr.setGroupAllMode(Tag.Direct, true);

    var k_ok_buf: [128]u8 = undefined;
    var k_si_buf: [128]u8 = undefined;
    const k_ok = try up_ok.format(&k_ok_buf);
    const k_si = try up_si.format(&k_si_buf);

    // Pre-penalize s_ok once (1010ms): a single fast recovery produces ~404ms,
    // whereas 2 or 3 duplicate updates would drop it below 350ms.
    try mgr.rtt_tracker.recordFailure(k_ok);

    const query = [_]u8{ 0x55, 0x66, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
    const resp = try mgr.resolve(&query, Tag.Direct, true);
    try std.testing.expect(resp != null);
    defer allocator.free(resp.?);
    try std.testing.expect(UpstreamProtocol.isGoodResponse(resp.?));

    waitForRaceThreads(mgr);
    const rtt_ok = mgr.rtt_tracker.getRtt(k_ok);
    try std.testing.expect(rtt_ok >= 380 and rtt_ok <= 460);
    // Silent upstream penalized once (1010), not 3 times (3010)
    try std.testing.expectEqual(@as(u32, 1010), mgr.rtt_tracker.getRtt(k_si));
}

test "pool: resolveHostname sequential fallback sorts by RTT and records RTT" {
    const allocator = std.testing.allocator;

    const s_bad = try bindLoopbackUdpSocket();
    defer _ = os_compat.posix.system.close(s_bad.fd);
    const s_good = try bindLoopbackUdpSocket();
    defer _ = os_compat.posix.system.close(s_good.fd);

    const MockServers = struct {
        fn runServfail(fd: os_compat.posix.system.fd_t) void {
            var qbuf: [512]u8 = undefined;
            var csa: utils.SockAddr = undefined;
            var clen: os_compat.posix.socklen_t = @sizeOf(utils.SockAddr);
            const n = os_compat.posix.system.recvfrom(fd, &qbuf, qbuf.len, 0, &csa.any, &clen);
            if (os_compat.posix.errno(n) != .SUCCESS or n < 12) return;
            qbuf[2] = 0x81;
            qbuf[3] = 0x82; // SERVFAIL
            _ = os_compat.posix.system.sendto(fd, &qbuf, @intCast(n), 0, &csa.any, clen);
        }

        fn runSuccess(fd: os_compat.posix.system.fd_t) void {
            var qbuf: [512]u8 = undefined;
            var csa: utils.SockAddr = undefined;
            var clen: os_compat.posix.socklen_t = @sizeOf(utils.SockAddr);
            // Answer two sequential resolveHostname calls
            for (0..2) |_| {
                const n = os_compat.posix.system.recvfrom(fd, &qbuf, qbuf.len, 0, &csa.any, &clen);
                if (os_compat.posix.errno(n) != .SUCCESS or n < 12) return;
                const qlen: usize = @intCast(n);
                var rbuf: [512]u8 = undefined;
                @memcpy(rbuf[0..qlen], qbuf[0..qlen]);
                rbuf[2] = 0x81;
                rbuf[3] = 0x80;
                rbuf[6] = 0x00;
                rbuf[7] = 0x01;
                const ans = [_]u8{ 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 93, 184, 216, 34 };
                @memcpy(rbuf[qlen .. qlen + ans.len], &ans);
                _ = os_compat.posix.system.sendto(fd, &rbuf, qlen + ans.len, 0, &csa.any, clen);
            }
        }
    };

    const t_bad = try std.Thread.spawn(.{}, MockServers.runServfail, .{s_bad.fd});
    defer t_bad.join();
    const t_good = try std.Thread.spawn(.{}, MockServers.runSuccess, .{s_good.fd});
    defer t_good.join();

    const mgr = try UpstreamPoolManager.init(allocator, .{ .timeout_ms = 500 });
    defer mgr.deinit();

    var b_bad: [64]u8 = undefined;
    var b_good: [64]u8 = undefined;
    const up_bad = transport.parseUpstream(try std.fmt.bufPrint(&b_bad, "127.0.0.1:{d}", .{s_bad.port})).?;
    const up_good = transport.parseUpstream(try std.fmt.bufPrint(&b_good, "127.0.0.1:{d}", .{s_good.port})).?;
    try mgr.addFallbackUpstream(up_bad);
    try mgr.addFallbackUpstream(up_good);

    var k_bad_buf: [128]u8 = undefined;
    var k_good_buf: [128]u8 = undefined;
    const k_bad = try up_bad.format(&k_bad_buf);
    const k_good = try up_good.format(&k_good_buf);

    // Seed s_bad with slightly lower RTT than s_good so s_bad is deterministically tried first
    try mgr.rtt_tracker.recordSuccess(k_bad, 5);
    try mgr.rtt_tracker.recordSuccess(k_good, 25);

    const ip1 = try mgr.resolveHostname("first.example", 853, null, 2000);
    try std.testing.expect(ip1 != null);
    try std.testing.expectEqual([4]u8{ 93, 184, 216, 34 }, ip1.?.ip4.bytes);

    // s_bad returned SERVFAIL -> penalized; s_good succeeded -> RTT dropped
    try std.testing.expect(mgr.rtt_tracker.getRtt(k_bad) > 500);
    try std.testing.expect(mgr.rtt_tracker.getRtt(k_good) < 25);

    // Second lookup must sort s_good first and succeed without touching s_bad
    const ip2 = try mgr.resolveHostname("second.example", 853, null, 2000);
    try std.testing.expect(ip2 != null);
    try std.testing.expectEqual([4]u8{ 93, 184, 216, 34 }, ip2.?.ip4.bytes);
}

test "pool: TC=1 fallback is not penalized and fallback_all_mode records RTT" {
    const allocator = std.testing.allocator;

    const s_tc = try bindLoopbackUdpSocket();
    defer _ = os_compat.posix.system.close(s_tc.fd);

    const TcResponder = struct {
        fn run(fd: os_compat.posix.system.fd_t) void {
            var buf: [512]u8 = undefined;
            var csa: utils.SockAddr = undefined;
            var clen: os_compat.posix.socklen_t = @sizeOf(utils.SockAddr);
            const n = os_compat.posix.system.recvfrom(fd, &buf, buf.len, 0, &csa.any, &clen);
            if (os_compat.posix.errno(n) != .SUCCESS or n < 12) return;
            buf[2] = 0x83; // QR=1, TC=1
            buf[3] = 0x80; // NOERROR
            _ = os_compat.posix.system.sendto(fd, &buf, @intCast(n), 0, &csa.any, clen);
        }
    };
    const t_tc = try std.Thread.spawn(.{}, TcResponder.run, .{s_tc.fd});
    defer t_tc.join();

    const mgr = try UpstreamPoolManager.init(allocator, .{ .timeout_ms = 300 });
    defer mgr.deinit();

    var b_tc: [64]u8 = undefined;
    const up_tc = transport.parseUpstream(try std.fmt.bufPrint(&b_tc, "udp://127.0.0.1:{d}", .{s_tc.port})).?;
    try mgr.addGroupUpstream(Tag.Direct, up_tc);
    var k_tc_buf: [128]u8 = undefined;
    const k_tc = try up_tc.format(&k_tc_buf);

    const q = [_]u8{ 0xaa, 0xbb, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
    const resp = try mgr.resolve(&q, Tag.Direct, true);
    try std.testing.expect(resp != null);
    defer allocator.free(resp.?);
    try std.testing.expect(UpstreamProtocol.isTruncated(resp.?));
    // TC=1 must NOT apply +1000ms failure penalty
    try std.testing.expectEqual(rtt.DEFAULT_UNMEASURED_RTT_MS, mgr.rtt_tracker.getRtt(k_tc));

    // Verify fallback_all_mode records RTT on success
    const s_fb1 = try bindLoopbackUdpSocket();
    defer _ = os_compat.posix.system.close(s_fb1.fd);
    const s_fb2 = try bindLoopbackUdpSocket();
    defer _ = os_compat.posix.system.close(s_fb2.fd);

    const FbResponder = struct {
        fn run(fd: os_compat.posix.system.fd_t) void {
            var qbuf: [512]u8 = undefined;
            var csa: utils.SockAddr = undefined;
            var clen: os_compat.posix.socklen_t = @sizeOf(utils.SockAddr);
            const n = os_compat.posix.system.recvfrom(fd, &qbuf, qbuf.len, 0, &csa.any, &clen);
            if (os_compat.posix.errno(n) != .SUCCESS or n < 12) return;
            const qlen: usize = @intCast(n);
            var rbuf: [512]u8 = undefined;
            @memcpy(rbuf[0..qlen], qbuf[0..qlen]);
            rbuf[2] = 0x81;
            rbuf[3] = 0x80;
            rbuf[6] = 0x00;
            rbuf[7] = 0x01;
            const ans = [_]u8{ 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 1, 2, 3, 4 };
            @memcpy(rbuf[qlen .. qlen + ans.len], &ans);
            _ = os_compat.posix.system.sendto(fd, &rbuf, qlen + ans.len, 0, &csa.any, clen);
        }
    };
    const t_fb1 = try std.Thread.spawn(.{}, FbResponder.run, .{s_fb1.fd});
    defer t_fb1.join();

    var b1: [64]u8 = undefined;
    var b2: [64]u8 = undefined;
    const up_fb1 = transport.parseUpstream(try std.fmt.bufPrint(&b1, "127.0.0.1:{d}", .{s_fb1.port})).?;
    const up_fb2 = transport.parseUpstream(try std.fmt.bufPrint(&b2, "127.0.0.1:{d}", .{s_fb2.port})).?;
    try mgr.addFallbackUpstream(up_fb1);
    try mgr.addFallbackUpstream(up_fb2);
    mgr.setFallbackAllMode(true);

    var k1_buf: [128]u8 = undefined;
    const k1 = try up_fb1.format(&k1_buf);
    try mgr.rtt_tracker.recordFailure(k1); // 1010ms

    const resolved_ip = try mgr.resolveHostname("fb.example", 853, null, 2000);
    try std.testing.expect(resolved_ip != null);
    try std.testing.expectEqual([4]u8{ 1, 2, 3, 4 }, resolved_ip.?.ip4.bytes);
    waitForRaceThreads(mgr);
    // fallback_all_mode must have recorded success and recovered k1 below 600ms
    try std.testing.expect(mgr.rtt_tracker.getRtt(k1) < 600);
}

test "pool: resolveHostname checks :1:do0 and :28:do0 cache keys" {
    const allocator = std.testing.allocator;
    const mgr = try UpstreamPoolManager.init(allocator, .{ .timeout_ms = 300 });
    defer mgr.deinit();

    const c = try cache_mod.DnsCache.initWithLimits(allocator, 100, 1024 * 1024, 0, null, 10, null, null);
    defer c.deinit();
    mgr.setBootstrapSources(null, c);

    var resp_buf: [128]u8 = undefined;
    const qname = "\x06testdo\x07example\x00";
    const header = [_]u8{ 0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0 };
    @memcpy(resp_buf[0..12], &header);
    @memcpy(resp_buf[12 .. 12 + qname.len], qname);
    var offset: usize = 12 + qname.len;
    resp_buf[offset] = 0x00;
    resp_buf[offset + 1] = 0x01;
    resp_buf[offset + 2] = 0x00;
    resp_buf[offset + 3] = 0x01;
    offset += 4;
    const ans = [_]u8{ 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 1, 2, 3, 4 };
    @memcpy(resp_buf[offset .. offset + ans.len], &ans);
    offset += ans.len;

    // Insert under "testdo.example:1:do0"
    try c.insert("testdo.example:1:do0", resp_buf[0..offset], 60);

    const resolved = try mgr.resolveHostname("testdo.example", 53, null, 1000);
    try std.testing.expect(resolved != null);
    try std.testing.expectEqual([4]u8{ 1, 2, 3, 4 }, resolved.?.ip4.bytes);
}

test "pool: CancelSignal cancels resolveCancel and resolveSingleUpstreamMeasuredCancel" {
    const allocator = std.testing.allocator;
    const mgr = try UpstreamPoolManager.init(allocator, .{ .timeout_ms = 300 });
    defer mgr.deinit();

    var cancel_val = std.atomic.Value(bool).init(true);
    var dl_val = os_compat.Atomic64(i64).init(std.math.maxInt(i64));
    const cancel = udp_mux.CancelSignal{
        .cancelled = &cancel_val,
        .deadline_ms = &dl_val,
    };

    var b: [64]u8 = undefined;
    const up = transport.parseUpstream(try std.fmt.bufPrint(&b, "udp://127.0.0.1:5353", .{})).?;
    try mgr.addGroupUpstream(Tag.Direct, up);

    const q = [_]u8{ 0xaa, 0xbb, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
    // With cancelled signal, resolveCancel must immediately return null without network activity
    const resp = try mgr.resolveCancel(&q, Tag.Direct, true, cancel);
    try std.testing.expectEqual(@as(?[]u8, null), resp);

    const resp_single = try mgr.resolveSingleUpstreamMeasuredCancel(&q, up, true, 300, null, cancel);
    try std.testing.expectEqual(@as(?[]u8, null), resp_single);
}

test "pool: resolveSequential bounds total timeout and stops early after 2 SERVFAILs" {
    const allocator = std.testing.allocator;

    const s1 = try bindLoopbackUdpSocket();
    defer _ = os_compat.posix.system.close(s1.fd);
    const s2 = try bindLoopbackUdpSocket();
    defer _ = os_compat.posix.system.close(s2.fd);
    const s3 = try bindLoopbackUdpSocket();
    defer _ = os_compat.posix.system.close(s3.fd);
    const s4 = try bindLoopbackUdpSocket();
    defer _ = os_compat.posix.system.close(s4.fd);

    const Shared = struct {
        hits: std.atomic.Value(usize) = .init(0),
        stop: std.atomic.Value(bool) = .init(false),
    };
    var shared = Shared{};

    const ServfailServer = struct {
        fn run(fd: os_compat.posix.system.fd_t, sh: *Shared) void {
            while (!sh.stop.load(.acquire)) {
                var pfd = [_]os_compat.posix.pollfd{.{ .fd = fd, .events = os_compat.posix.POLL.IN, .revents = 0 }};
                const pr = os_compat.posix.poll(&pfd, 20) catch break;
                if (pr <= 0) continue;
                var qbuf: [512]u8 = undefined;
                var csa: utils.SockAddr = undefined;
                var clen: os_compat.posix.socklen_t = @sizeOf(utils.SockAddr);
                const n = os_compat.posix.system.recvfrom(fd, &qbuf, qbuf.len, 0, &csa.any, &clen);
                if (os_compat.posix.errno(n) != .SUCCESS or n < 12) continue;
                _ = sh.hits.fetchAdd(1, .acq_rel);
                var ts = os_compat.posix.timespec{ .sec = 0, .nsec = 40 * 1_000_000 };
                _ = os_compat.posix.system.nanosleep(&ts, null);
                qbuf[2] = 0x81;
                qbuf[3] = 0x82; // SERVFAIL
                _ = os_compat.posix.system.sendto(fd, &qbuf, @intCast(n), 0, &csa.any, clen);
            }
        }
    };

    const t1 = try std.Thread.spawn(.{}, ServfailServer.run, .{ s1.fd, &shared });
    const t2 = try std.Thread.spawn(.{}, ServfailServer.run, .{ s2.fd, &shared });
    const t3 = try std.Thread.spawn(.{}, ServfailServer.run, .{ s3.fd, &shared });
    const t4 = try std.Thread.spawn(.{}, ServfailServer.run, .{ s4.fd, &shared });
    defer {
        shared.stop.store(true, .release);
        t1.join();
        t2.join();
        t3.join();
        t4.join();
    }

    const mgr = try UpstreamPoolManager.init(allocator, .{ .timeout_ms = 400 });
    defer mgr.deinit();

    var b1: [64]u8 = undefined;
    var b2: [64]u8 = undefined;
    var b3: [64]u8 = undefined;
    var b4: [64]u8 = undefined;
    try mgr.addGroupUpstream(Tag.Proxy, transport.parseUpstream(try std.fmt.bufPrint(&b1, "udp://127.0.0.1:{d}", .{s1.port})).?);
    try mgr.addGroupUpstream(Tag.Proxy, transport.parseUpstream(try std.fmt.bufPrint(&b2, "udp://127.0.0.1:{d}", .{s2.port})).?);
    try mgr.addGroupUpstream(Tag.Proxy, transport.parseUpstream(try std.fmt.bufPrint(&b3, "udp://127.0.0.1:{d}", .{s3.port})).?);
    try mgr.addGroupUpstream(Tag.Proxy, transport.parseUpstream(try std.fmt.bufPrint(&b4, "udp://127.0.0.1:{d}", .{s4.port})).?);

    const q = [_]u8{ 0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
    const t0 = timer.nowMs();
    const resp = try mgr.resolve(&q, Tag.Proxy, true);
    const elapsed = timer.nowMs() - t0;

    try std.testing.expect(resp != null);
    defer allocator.free(resp.?);
    try std.testing.expectEqual(@as(u8, 2), resp.?[3] & 0x0F); // SERVFAIL
    // Must stop after 2 SERVFAIL responses instead of hitting all 4 upstreams.
    try std.testing.expectEqual(@as(usize, 2), shared.hits.load(.acquire));
    try std.testing.expect(elapsed < 350);
}

test "pool: resolveSequential shares timeout budget so silent first upstream does not starve second" {
    const allocator = std.testing.allocator;

    const s_silent = try bindLoopbackUdpSocket();
    defer _ = os_compat.posix.system.close(s_silent.fd);
    const s_ok = try bindLoopbackUdpSocket();
    defer _ = os_compat.posix.system.close(s_ok.fd);

    const OkServer = struct {
        fn run(fd: os_compat.posix.system.fd_t) void {
            var pfd = [_]os_compat.posix.pollfd{.{ .fd = fd, .events = os_compat.posix.POLL.IN, .revents = 0 }};
            if ((os_compat.posix.poll(&pfd, 1000) catch 0) <= 0) return;
            var qbuf: [512]u8 = undefined;
            var csa: utils.SockAddr = undefined;
            var clen: os_compat.posix.socklen_t = @sizeOf(utils.SockAddr);
            const n = os_compat.posix.system.recvfrom(fd, &qbuf, qbuf.len, 0, &csa.any, &clen);
            if (os_compat.posix.errno(n) != .SUCCESS or n < 12) return;
            qbuf[2] = 0x81;
            qbuf[3] = 0x80; // NOERROR
            _ = os_compat.posix.system.sendto(fd, &qbuf, @intCast(n), 0, &csa.any, clen);
        }
    };

    const t_ok = try std.Thread.spawn(.{}, OkServer.run, .{s_ok.fd});
    defer t_ok.join();

    const mgr = try UpstreamPoolManager.init(allocator, .{ .timeout_ms = 200 });
    defer mgr.deinit();

    var b1: [64]u8 = undefined;
    var b2: [64]u8 = undefined;
    const up_silent = transport.parseUpstream(try std.fmt.bufPrint(&b1, "udp://127.0.0.1:{d}", .{s_silent.port})).?;
    const up_ok = transport.parseUpstream(try std.fmt.bufPrint(&b2, "udp://127.0.0.1:{d}", .{s_ok.port})).?;
    try mgr.addGroupUpstream(Tag.Proxy, up_silent);
    try mgr.addGroupUpstream(Tag.Proxy, up_ok);

    // Seed s_silent with lower RTT so it is tried first.
    var k1_buf: [128]u8 = undefined;
    var k2_buf: [128]u8 = undefined;
    try mgr.rtt_tracker.recordSuccess(try up_silent.format(&k1_buf), 5);
    try mgr.rtt_tracker.recordSuccess(try up_ok.format(&k2_buf), 30);

    const q = [_]u8{ 0x56, 0x78, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
    const t0 = timer.nowMs();
    const resp = try mgr.resolve(&q, Tag.Proxy, true);
    const elapsed = timer.nowMs() - t0;

    try std.testing.expect(resp != null);
    defer allocator.free(resp.?);
    try std.testing.expect(UpstreamProtocol.isGoodResponse(resp.?));
    try std.testing.expect(elapsed < 250);
}
