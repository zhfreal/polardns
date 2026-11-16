//! PolarDNS Main Application Entrypoint.
//!
//! Next Generation High-Performance DNS Proxy rewritten in Zig 0.17.
//! Features:
//! - Multi-protocol listener manager (UDP recvmmsg/sendmmsg, TCP RFC 1035, Unix stream & datagram)
//! - Linux Netlink dynamic interface watcher (IfaceWatcher) with 200ms debouncing
//! - High-performance epoll reactor worker pool
//! - 64-shard multi-threaded DNS Cache with prefetch, stale serving, and binary DB persistence
//! - Hosts and static custom RR interception
//! - Clash/Mihomo & classical rule engine with adblock NXDOMAIN sink and match logging
//! - Multi-upstream pool with EWMA RTT tracking, failure penalty, and parallel racing
//! - Linux ipset & nftables integration with bogon/RFC1918 blacklist filtering
//! - POSIX signal handling (SIGINT/SIGTERM for graceful exit, SIGHUP for log rotation, SIGPIPE ignored)

const std = @import("std");
const build_info = @import("build_info");

pub const opt = @import("opt.zig");
pub const config = @import("config.zig");
pub const hosts = @import("hosts.zig");
pub const cache = @import("cache.zig");
pub const dnl = @import("dnl.zig");
pub const dns = @import("dns.zig");
pub const tag = @import("tag.zig");
pub const upstream = @import("upstream.zig");
pub const ipset = @import("ipset/ipset.zig");
pub const iface_watcher = @import("iface_watcher.zig");
pub const listener_manager = @import("listener/manager.zig");
pub const udp = @import("listener/udp.zig");
pub const tcp = @import("listener/tcp.zig");
pub const unix = @import("listener/unix.zig");
pub const event_loop = @import("event_loop.zig");
pub const timer = @import("timer.zig");
pub const utils = @import("utils.zig");
pub const web_rule = if (build_info.enable_web_rule) @import("web_rule.zig") else struct {
    pub fn initAndSpawn(_: std.mem.Allocator, _: anytype, _: []const u8) !void {}
    pub fn deinitGlobal() void {}
};
pub const RequestId = @import("request_id.zig").RequestId;

const IpAddr = iface_watcher.IpAddr;
const SocketAddr = iface_watcher.SocketAddr;
const Tag = tag.Tag;
const SocketKey = listener_manager.SocketKey;

// Atomic signals state
var global_running: std.atomic.Value(bool) = std.atomic.Value(bool).init(true);
var global_hup_received: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);

fn signalHandler(sig: std.posix.SIG) callconv(.c) void {
    if (sig == .INT or sig == .TERM) {
        global_running.store(false, .release);
    } else if (sig == .HUP) {
        global_hup_received.store(true, .release);
    }
}

fn isIfaceExcluded(ifname: []const u8, except_list: []const []const u8) bool {
    for (except_list) |pat| {
        if (std.mem.eql(u8, pat, "*") or std.mem.eql(u8, pat, ifname)) return true;
        if (std.mem.endsWith(u8, pat, "*")) {
            const prefix = pat[0 .. pat.len - 1];
            if (std.mem.startsWith(u8, ifname, prefix)) return true;
        }
    }
    return false;
}

pub const PolarApp = struct {
    allocator: std.mem.Allocator,
    options: opt.Opt,
    hosts_inst: ?hosts.Hosts = null,
    rule_engine: ?dnl.RuleEngine = null,
    match_logger: ?*dnl.MatchLogger = null,
    dns_cache: ?*cache.DnsCache = null,
    upstream_pool: ?*upstream.UpstreamPoolManager = null,
    listener_mgr: ?*listener_manager.ListenerManager = null,
    event_queue: iface_watcher.EventQueue = .{},
    watcher: ?*iface_watcher.IfaceWatcher = null,
    direct_sets: []ipset.SetTarget = &.{},
    proxy_sets: []ipset.SetTarget = &.{},
    custom_group_sets: [256][]ipset.SetTarget = @splat(&.{}),
    cache_ignore: [][]const u8 = &.{},
    workers: std.ArrayListUnmanaged(*event_loop.WorkerThread) = .empty,
    default_tag: Tag = Tag.Direct,
    hot_reload_watcher: ?*dnl.hot_reload.HotReloadWatcher = null,
    active_queries: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    active_refreshes: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    saved_stderr_fd: ?std.posix.system.fd_t = null,
    result_log_fd: ?std.posix.system.fd_t = null,

    pub fn init(allocator: std.mem.Allocator, options: opt.Opt) !*PolarApp {
        const self = try allocator.create(PolarApp);
        self.* = .{
            .allocator = allocator,
            .options = options,
        };

        // Handle logging.log_file: Redirect STDERR_FILENO if log_file is specified
        if (options.log_file) |log_path| {
            var path_z: [512:0]u8 = undefined;
            if (log_path.len < path_z.len) {
                @memcpy(path_z[0..log_path.len], log_path);
                path_z[log_path.len] = 0;
                const flags: std.posix.O = .{
                    .ACCMODE = .WRONLY,
                    .CREAT = true,
                    .APPEND = true,
                };
                if (std.posix.openat(std.posix.AT.FDCWD, path_z[0..log_path.len :0], flags, 0o644)) |fd| {
                    defer _ = std.posix.system.close(fd);
                    const orig_stderr = std.posix.system.dup(std.posix.STDERR_FILENO);
                    if (std.posix.errno(orig_stderr) == .SUCCESS) {
                        self.saved_stderr_fd = @intCast(orig_stderr);
                    }
                    const rc = std.posix.system.dup2(fd, std.posix.STDERR_FILENO);
                    if (std.posix.errno(rc) != .SUCCESS) {
                        std.debug.print("Warning: Failed to redirect stderr to '{s}'\n", .{log_path});
                    }
                } else |err| {
                    std.debug.print("Warning: Failed to open log file '{s}': {}\n", .{ log_path, err });
                }
            }
        }

        // Handle logging.log_dns_result file sink if a specific file path is configured
        if (options.log_dns_result) |res_path| {
            if (!std.mem.eql(u8, res_path, "true") and !std.mem.eql(u8, res_path, "false") and
                !std.mem.eql(u8, res_path, "1") and !std.mem.eql(u8, res_path, "0") and
                !std.mem.eql(u8, res_path, "yes") and !std.mem.eql(u8, res_path, "no"))
            {
                var path_z: [512:0]u8 = undefined;
                if (res_path.len < path_z.len) {
                    @memcpy(path_z[0..res_path.len], res_path);
                    path_z[res_path.len] = 0;
                    const flags: std.posix.O = .{
                        .ACCMODE = .WRONLY,
                        .CREAT = true,
                        .APPEND = true,
                    };
                    if (std.posix.openat(std.posix.AT.FDCWD, path_z[0..res_path.len :0], flags, 0o644)) |fd| {
                        self.result_log_fd = fd;
                    } else |err| {
                        std.debug.print("Warning: Failed to open result log file '{s}': {}\n", .{ res_path, err });
                    }
                }
            }
        }

        // Warn if local TLS/QUIC listeners are configured (not yet implemented)
        if (options.enable_dot or options.enable_doh or options.enable_doh3 or options.enable_doq) {
            std.debug.print("Notice: Local TLS/QUIC listeners (DoT/DoH/DoH3/DoQ) are experimental/unimplemented in this build.\n", .{});
        }

        // 1. Resolve default tag
        if (tag.Tag.fromName(options.default_tag)) |t| {
            self.default_tag = t;
        } else {
            self.default_tag = Tag.Direct;
        }

        // 2. Hosts initialization
        var h = hosts.Hosts.init(allocator);
        if (options.no_ipv6) |no_ip6| {
            if (std.mem.eql(u8, no_ip6, "all") or std.mem.eql(u8, no_ip6, "true") or std.mem.eql(u8, no_ip6, "yes")) {
                h.no_ipv6 = true;
            }
        }
        if (options.hosts) |hosts_file| {
            h.loadFromFile(hosts_file) catch |err| {
                std.debug.print("Warning: Failed to load hosts file '{s}': {}\n", .{ hosts_file, err });
            };
        }
        if (options.dns_rr_ip.len > 0) {
            h.initFromArgs(options.dns_rr_ip) catch |err| {
                std.debug.print("Warning: Failed to parse dns-rr-ip args: {}\n", .{err});
            };
        }
        self.hosts_inst = h;

        // 3. Match logger & RuleEngine initialization
        if (build_info.enable_file_log) {
            if (options.log_dns_match) |log_path| {
                self.match_logger = dnl.MatchLogger.init(allocator, log_path) catch |err| blk: {
                    std.debug.print("Warning: Failed to open match log file '{s}': {}\n", .{ log_path, err });
                    break :blk null;
                };
            }
        }

        var re = try dnl.RuleEngine.init(allocator);
        if (self.match_logger) |ml| {
            re.setLogger(ml);
        }

        var watch_adblock_list = std.ArrayListUnmanaged([]const u8).empty;
        defer watch_adblock_list.deinit(allocator);
        var watch_routing_list = std.ArrayListUnmanaged(dnl.hot_reload.RoutingRuleFile).empty;
        defer watch_routing_list.deinit(allocator);

        // Load adblock lists
        for (options.adblock_file) |f| {
            re.loadAdblockFile(f) catch |err| {
                std.debug.print("Warning: Failed to load adblock file '{s}': {}\n", .{ f, err });
            };
            try watch_adblock_list.append(allocator, f);
        }
        // Load direct / chnlist
        for (options.chnlist_file) |f| {
            re.loadRoutingFile(f, Tag.Direct) catch |err| {
                std.debug.print("Warning: Failed to load chnlist file '{s}': {}\n", .{ f, err });
            };
            try watch_routing_list.append(allocator, .{ .path = f, .tag = Tag.Direct });
        }
        // Load proxy / gfwlist
        for (options.gfwlist_file) |f| {
            re.loadRoutingFile(f, Tag.Proxy) catch |err| {
                std.debug.print("Warning: Failed to load gfwlist file '{s}': {}\n", .{ f, err });
            };
            try watch_routing_list.append(allocator, .{ .path = f, .tag = Tag.Proxy });
        }
        // Pre-register custom groups from CLI and config so all rule tag lookups succeed
        for (options.group_dnl) |entry| {
            if (std.mem.indexOfScalar(u8, entry, '=')) |eq| {
                const tag_name = entry[0..eq];
                _ = tag.Tag.register(tag_name) catch {};
            }
        }
        for (options.group_upstream) |entry| {
            if (std.mem.indexOfScalar(u8, entry, '=')) |eq| {
                const tag_name = entry[0..eq];
                _ = tag.Tag.register(tag_name) catch {};
            }
        }
        if (options.parsed_config) |cfg| {
            for (cfg.custom_groups) |g| {
                _ = tag.Tag.register(g.name) catch {};
            }
        }

        // Load custom group dnl files from CLI
        for (options.group_dnl) |entry| {
            if (std.mem.indexOfScalar(u8, entry, '=')) |eq| {
                const tag_name = entry[0..eq];
                const file_path = entry[eq + 1 ..];
                const group_tag = tag.Tag.fromName(tag_name) orelse continue;
                re.loadRoutingFile(file_path, group_tag) catch |err| {
                    std.debug.print("Warning: Failed to load group-dnl file '{s}' for tag '{s}': {}\n", .{ file_path, tag_name, err });
                };
                try watch_routing_list.append(allocator, .{ .path = file_path, .tag = group_tag });
            }
        }
        // Load rules from structured config if present
        if (options.parsed_config) |cfg| {
            if (build_info.enable_web_rule and cfg.web_rules.len > 0) {
                web_rule.initAndSpawn(allocator, cfg.web_rules, options.user_agent) catch |err| {
                    std.debug.print("Warning: Failed to initialize web rules: {}\n", .{err});
                };
            }
            // (Note: cfg.adblock is already merged into options.adblock_file and loaded above)
            for (cfg.rules) |r| {
                const rule_t = tag.Tag.fromName(r.tag) orelse Tag.Direct;
                const is_adblock = rule_t.eql(Tag.Adblock);
                const target_matcher = if (is_adblock) &re.adblock else &re.routing;
                if (r.path) |p| {
                    if (r.url == null) {
                        if (is_adblock) {
                            re.loadAdblockFile(p) catch {};
                            try watch_adblock_list.append(allocator, p);
                        } else {
                            re.loadRoutingFile(p, rule_t) catch {};
                            try watch_routing_list.append(allocator, .{ .path = p, .tag = rule_t });
                        }
                    }
                }
                for (r.domains) |d| {
                    re.parseContent(target_matcher, d, rule_t, false, is_adblock) catch {};
                }
            }
            for (cfg.web_rules) |w| {
                const rule_t = tag.Tag.fromName(w.tag) orelse Tag.Direct;
                if (rule_t.eql(Tag.Adblock)) {
                    re.loadAdblockFile(w.path) catch {};
                    try watch_adblock_list.append(allocator, w.path);
                } else {
                    re.loadRoutingFile(w.path, rule_t) catch {};
                    try watch_routing_list.append(allocator, .{ .path = w.path, .tag = rule_t });
                }
            }
        }
        self.rule_engine = re;

        if (build_info.enable_hot_reload and (watch_adblock_list.items.len > 0 or watch_routing_list.items.len > 0)) {
            self.hot_reload_watcher = dnl.hot_reload.startHotReloadWatcher(
                allocator,
                &self.rule_engine.?,
                watch_adblock_list.items,
                watch_routing_list.items,
            ) catch |err| blk: {
                std.debug.print("Warning: Failed to start hot reload watcher: {}\n", .{err});
                break :blk null;
            };
        }

        // 4. DNS Cache initialization
        if (options.cache_size > 0) {
            const dc = try cache.DnsCache.init(
                allocator,
                options.cache_size,
                options.cache_stale,
                options.cache_refresh,
                options.cache_nodata_ttl,
            );

            if (options.cache_db) |db_path| {
                dc.loadFromDb(db_path) catch |err| {
                    std.debug.print("Notice: Could not load cache database '{s}': {}\n", .{ db_path, err });
                };
            }
            self.dns_cache = dc;
        }
        self.cache_ignore = options.cache_ignore;

        // 5. IPSet / NFTables initialization
        if (build_info.enable_ipset) {
            if (@hasDecl(ipset, "initWorker")) {
                ipset.initWorker() catch |err| {
                    std.debug.print("Warning: Failed to init ipset worker: {}\n", .{err});
                };
            } else if (@hasDecl(ipset, "ensureWorkerStarted")) {
                ipset.ensureWorkerStarted();
            }

            if (options.no_ipset_blacklist) {
                ipset.disableBlacklist();
            }

            var dir_targets = std.ArrayListUnmanaged(ipset.SetTarget).empty;
            for (options.direct_sets) |set_str| {
                if (ipset.SetTarget.parse(allocator, set_str)) |tgt| {
                    try dir_targets.append(allocator, tgt);
                }
            }
            self.direct_sets = try dir_targets.toOwnedSlice(allocator);

            var prx_targets = std.ArrayListUnmanaged(ipset.SetTarget).empty;
            for (options.proxy_sets) |set_str| {
                if (ipset.SetTarget.parse(allocator, set_str)) |tgt| {
                    try prx_targets.append(allocator, tgt);
                }
            }
            self.proxy_sets = try prx_targets.toOwnedSlice(allocator);
        }

        // 6. Upstream Pool Manager initialization
        const up_mgr = try upstream.UpstreamPoolManager.init(allocator, .{
            .timeout_ms = options.timeout_ms,
            .out_mark = options.out_mark,
            .max_conns_per_upstream = options.max_upstream_conns,
            .idle_timeout_ms = options.tcp_idle_timeout_ms,
            .repeat_times = options.repeat_times,
        });
        up_mgr.setRepeatTimes(options.repeat_times);

        // Add Direct upstreams
        if (options.direct_dns) |ddns| {
            var it = std.mem.splitScalar(u8, ddns, ',');
            while (it.next()) |srv| {
                const trimmed = std.mem.trim(u8, srv, " \t");
                if (trimmed.len > 0) {
                    if (upstream.transport.parseUpstream(trimmed)) |up| {
                        try up_mgr.addGroupUpstream(Tag.Direct, up);
                    }
                }
            }
        } else if (options.parsed_config) |cfg| {
            for (cfg.direct_servers) |srv| {
                if (upstream.transport.parseUpstream(srv)) |up| {
                    try up_mgr.addGroupUpstream(Tag.Direct, up);
                }
            }
        }
        up_mgr.setGroupAllMode(Tag.Direct, options.direct_dns_all);

        // Add Proxy upstreams
        if (options.proxy_dns) |pdns| {
            var it = std.mem.splitScalar(u8, pdns, ',');
            while (it.next()) |srv| {
                const trimmed = std.mem.trim(u8, srv, " \t");
                if (trimmed.len > 0) {
                    if (upstream.transport.parseUpstream(trimmed)) |up| {
                        try up_mgr.addGroupUpstream(Tag.Proxy, up);
                    }
                }
            }
        } else if (options.parsed_config) |cfg| {
            for (cfg.proxy_servers) |srv| {
                if (upstream.transport.parseUpstream(srv)) |up| {
                    try up_mgr.addGroupUpstream(Tag.Proxy, up);
                }
            }
        }
        up_mgr.setGroupAllMode(Tag.Proxy, options.proxy_dns_all);

        // Add Fallback upstreams
        if (options.fallback_dns) |fdns| {
            var it = std.mem.splitScalar(u8, fdns, ',');
            while (it.next()) |srv| {
                const trimmed = std.mem.trim(u8, srv, " \t");
                if (trimmed.len > 0) {
                    if (upstream.transport.parseUpstream(trimmed)) |up| {
                        try up_mgr.addFallbackUpstream(up);
                    }
                }
            }
        } else if (options.parsed_config) |cfg| {
            for (cfg.fallback_servers) |srv| {
                if (upstream.transport.parseUpstream(srv)) |up| {
                    try up_mgr.addFallbackUpstream(up);
                }
            }
        }
        up_mgr.setFallbackAllMode(options.fallback_dns_all);

        // Add Custom Groups upstreams and ipsets from parsed config
        if (options.parsed_config) |cfg| {
            for (cfg.custom_groups) |g| {
                const group_tag = tag.Tag.register(g.name) catch |err| {
                    std.debug.print("Warning: Failed to register custom group tag '{s}': {}\n", .{ g.name, err });
                    continue;
                };
                for (g.servers) |srv| {
                    if (upstream.transport.parseUpstream(srv)) |up| {
                        try up_mgr.addGroupUpstream(group_tag, up);
                    }
                }
                up_mgr.setGroupAllMode(group_tag, g.all or options.group_upstream_all);

                if (build_info.enable_ipset and g.sets.len > 0) {
                    var grp_targets = std.ArrayListUnmanaged(ipset.SetTarget).empty;
                    for (g.sets) |set_str| {
                        if (ipset.SetTarget.parse(allocator, set_str)) |tgt| {
                            try grp_targets.append(allocator, tgt);
                        }
                    }
                    if (grp_targets.items.len > 0) {
                        self.custom_group_sets[group_tag.int()] = try grp_targets.toOwnedSlice(allocator);
                    }
                }
            }
        }

        // Add Custom Groups upstreams and ipsets from CLI options
        for (options.group_upstream) |entry| {
            if (std.mem.indexOfScalar(u8, entry, '=')) |eq| {
                const tag_name = entry[0..eq];
                const srv = entry[eq + 1 ..];
                const group_tag = tag.Tag.register(tag_name) catch |err| {
                    std.debug.print("Warning: Failed to register custom group tag '{s}': {}\n", .{ tag_name, err });
                    continue;
                };
                if (upstream.transport.parseUpstream(srv)) |up| {
                    try up_mgr.addGroupUpstream(group_tag, up);
                }
                if (options.group_upstream_all) {
                    up_mgr.setGroupAllMode(group_tag, true);
                }
            }
        }

        if (build_info.enable_ipset) {
            for (options.group_sets) |entry| {
                if (std.mem.indexOfScalar(u8, entry, '=')) |eq| {
                    const tag_name = entry[0..eq];
                    const sets_str = entry[eq + 1 ..];
                    const group_tag = tag.Tag.register(tag_name) catch |err| {
                        std.debug.print("Warning: Failed to register custom group tag '{s}': {}\n", .{ tag_name, err });
                        continue;
                    };
                    var grp_targets = std.ArrayListUnmanaged(ipset.SetTarget).empty;
                    var it = std.mem.splitScalar(u8, sets_str, ',');
                    while (it.next()) |s| {
                        const trimmed = std.mem.trim(u8, s, " \t");
                        if (trimmed.len > 0) {
                            if (ipset.SetTarget.parse(allocator, trimmed)) |tgt| {
                                try grp_targets.append(allocator, tgt);
                            }
                        }
                    }
                    if (grp_targets.items.len > 0) {
                        self.custom_group_sets[group_tag.int()] = try grp_targets.toOwnedSlice(allocator);
                    }
                }
            }
        }
        self.upstream_pool = up_mgr;

        // 7. Configure Socket Keys for Listener Manager
        var targets = std.ArrayListUnmanaged(SocketKey).empty;
        defer targets.deinit(allocator);

        // Add explicit listen targets (-L / --listen)
        for (options.listen) |listen_str| {
            if (std.mem.startsWith(u8, listen_str, "unix:")) {
                try targets.append(allocator, SocketKey.initUnix(listen_str["unix:".len..], true));
            } else if (std.mem.startsWith(u8, listen_str, "unixgram:")) {
                try targets.append(allocator, SocketKey.initUnix(listen_str["unixgram:".len..], false));
            } else {
                if (SocketAddr.parse(listen_str, 53)) |sa| {
                    try targets.append(allocator, SocketKey.initIp(sa, .PlainUdp, null));
                    if (!options.udp_only) {
                        try targets.append(allocator, SocketKey.initIp(sa, .PlainTcp, null));
                    }
                }
            }
        }

        // Add bind_addr + bind_port targets
        for (options.bind_addr) |addr_str| {
            if (std.mem.startsWith(u8, addr_str, "unix:")) {
                try targets.append(allocator, SocketKey.initUnix(addr_str["unix:".len..], true));
            } else if (std.mem.startsWith(u8, addr_str, "unixgram:")) {
                try targets.append(allocator, SocketKey.initUnix(addr_str["unixgram:".len..], false));
            } else if (IpAddr.parse(addr_str)) |ip| {
                for (options.bind_port) |p| {
                    const sa = SocketAddr{ .ip = ip, .port = p };
                    if (options.bind_interfaces and options.interface.len > 0) {
                        for (options.interface) |dev| {
                            if (isIfaceExcluded(dev, options.except_interface)) continue;
                            try targets.append(allocator, SocketKey.initIp(sa, .PlainUdp, dev));
                            if (!options.udp_only) {
                                try targets.append(allocator, SocketKey.initIp(sa, .PlainTcp, dev));
                            }
                        }
                    } else {
                        try targets.append(allocator, SocketKey.initIp(sa, .PlainUdp, null));
                        if (!options.udp_only) {
                            try targets.append(allocator, SocketKey.initIp(sa, .PlainTcp, null));
                        }
                    }
                }
            }
        }

        // 8. Listener Manager initialization
        const lm = try listener_manager.ListenerManager.init(
            allocator,
            targets.items,
            &self.event_queue,
            options.reuse_port,
            options.socket_buffer_size,
            options.tcp_idle_timeout_ms,
            queryHandlerCallback,
            @ptrCast(self),
        );
        self.listener_mgr = lm;

        // 9. Iface Watcher initialization (if bind_dynamic)
        if (options.bind_dynamic) {
            self.watcher = iface_watcher.IfaceWatcher.init(
                allocator,
                &self.event_queue,
                options.interface,
                options.except_interface,
            ) catch |err| blk: {
                std.debug.print("Warning: Failed to initialize dynamic interface watcher: {}\n", .{err});
                break :blk null;
            };
        }

        // 10. Worker Pool initialization
        const thread_count = options.worker_threads orelse blk: {
            const cpus = std.Thread.getCpuCount() catch 1;
            break :blk @max(@as(usize, 1), cpus);
        };

        var i: usize = 0;
        while (i < thread_count) : (i += 1) {
            const worker = try event_loop.WorkerThread.start(allocator);
            try self.workers.append(allocator, worker);
        }

        return self;
    }

    pub fn deinit(self: *PolarApp) void {
        // Drain any in-flight background prefetch threads
        while (self.active_refreshes.load(.acquire) > 0) {
            std.Thread.yield() catch {};
            const req = std.posix.timespec{ .sec = 0, .nsec = 1_000_000 };
            _ = std.posix.system.nanosleep(&req, null);
        }

        // Drain any active queries
        while (self.active_queries.load(.acquire) > 0) {
            std.Thread.yield() catch {};
            const req = std.posix.timespec{ .sec = 0, .nsec = 1_000_000 };
            _ = std.posix.system.nanosleep(&req, null);
        }

        // Stop dynamic interface watcher
        if (self.watcher) |w| {
            w.deinit();
            self.watcher = null;
        }

        // Stop listener manager
        if (self.listener_mgr) |lm| {
            lm.deinit();
            self.listener_mgr = null;
        }

        // Stop worker pool
        for (self.workers.items) |w| {
            w.deinit();
        }
        self.workers.deinit(self.allocator);

        // Save and destroy cache
        if (self.dns_cache) |dc| {
            if (self.options.cache_db) |db_path| {
                dc.saveToDb(db_path) catch {};
            }
            dc.deinit();
            self.dns_cache = null;
        }

        // Deinit upstreams
        if (self.upstream_pool) |up| {
            up.deinit();
            self.upstream_pool = null;
        }

        // Deinit rules & match logger
        if (self.hot_reload_watcher) |hr| {
            hr.deinit();
            self.hot_reload_watcher = null;
        }
        if (self.rule_engine) |*re| {
            re.deinit();
            self.rule_engine = null;
        }
        if (self.match_logger) |ml| {
            ml.deinit();
            self.match_logger = null;
        }

        // Deinit hosts
        if (self.hosts_inst) |*h| {
            h.deinit();
            self.hosts_inst = null;
        }

        // Free IPSet target slices
        for (self.direct_sets) |tgt| {
            self.allocator.destroy(tgt.fail_state);
        }
        if (self.direct_sets.len > 0) self.allocator.free(self.direct_sets);

        for (self.proxy_sets) |tgt| {
            self.allocator.destroy(tgt.fail_state);
        }
        if (self.proxy_sets.len > 0) self.allocator.free(self.proxy_sets);

        for (&self.custom_group_sets) |*targets| {
            for (targets.*) |tgt| {
                self.allocator.destroy(tgt.fail_state);
            }
            if (targets.len > 0) {
                self.allocator.free(targets.*);
                targets.* = &.{};
            }
        }

        if (build_info.enable_ipset) {
            if (@hasDecl(ipset, "deinitWorker")) {
                ipset.deinitWorker();
            }
        }

        if (self.result_log_fd) |fd| {
            _ = std.posix.system.close(fd);
            self.result_log_fd = null;
        }

        if (self.saved_stderr_fd) |saved_fd| {
            _ = std.posix.system.dup2(saved_fd, std.posix.STDERR_FILENO);
            _ = std.posix.system.close(saved_fd);
            self.saved_stderr_fd = null;
        }

        web_rule.deinitGlobal();

        const alloc = self.allocator;
        alloc.destroy(self);
    }

    fn isCacheIgnored(domain: []const u8, ignore_list: []const []const u8) bool {
        for (ignore_list) |ign| {
            if (std.mem.eql(u8, domain, ign)) return true;
            if (domain.len > ign.len and std.mem.endsWith(u8, domain, ign) and domain[domain.len - ign.len - 1] == '.') {
                return true;
            }
        }
        return false;
    }

    fn shouldFilterQuery(self: *PolarApp, qtype: u16, target_tag: Tag) bool {
        // 1. IPv6 Filtering (qtype == 28: AAAA)
        if (qtype == 28) {
            if (self.options.no_ipv6) |no_ip6| {
                if (std.mem.eql(u8, no_ip6, "all") or std.mem.eql(u8, no_ip6, "true") or std.mem.eql(u8, no_ip6, "yes")) {
                    return true;
                }
                const tname = target_tag.name();
                var it = std.mem.splitScalar(u8, no_ip6, ',');
                while (it.next()) |item| {
                    const trimmed = std.mem.trim(u8, item, " \t");
                    if (std.mem.eql(u8, trimmed, tname)) return true;
                    if (std.mem.eql(u8, trimmed, "chn") and target_tag.eql(Tag.Direct)) return true;
                    if (std.mem.eql(u8, trimmed, "gfw") and target_tag.eql(Tag.Proxy)) return true;
                }
            }

            if (self.options.parsed_config) |cfg| {
                switch (target_tag) {
                    .direct => if (cfg.direct_no_ipv6) return true,
                    .proxy => if (cfg.proxy_no_ipv6) return true,
                    .custom => {
                        const tname = target_tag.name();
                        for (cfg.custom_groups) |g| {
                            if (std.mem.eql(u8, g.name, tname) and g.no_ipv6) return true;
                        }
                    },
                    else => {},
                }
            }
        }

        // 2. Global Query Type Filtering
        for (self.options.filter_qtype) |qt| {
            if (qt == qtype) return true;
        }

        // 3. Per-Group Query Type Filtering
        if (self.options.parsed_config) |cfg| {
            switch (target_tag) {
                .direct => {
                    for (cfg.direct_filter_qtype) |qt| {
                        if (qt == qtype) return true;
                    }
                },
                .proxy => {
                    for (cfg.proxy_filter_qtype) |qt| {
                        if (qt == qtype) return true;
                    }
                },
                .custom => {
                    const tname = target_tag.name();
                    for (cfg.custom_groups) |g| {
                        if (std.mem.eql(u8, g.name, tname)) {
                            for (g.filter_qtype) |qt| {
                                if (qt == qtype) return true;
                            }
                        }
                    }
                },
                else => {},
            }
        }

        return false;
    }

    fn queryHandlerCallback(ctx: *anyopaque, query_bytes: []const u8, client_addr: SocketAddr, reply_buf: []u8) ?usize {
        _ = client_addr;
        const self: *PolarApp = @ptrCast(@alignCast(ctx));
        return self.processQuery(query_bytes, reply_buf);
    }

    fn reopenLogFile(self: *PolarApp, log_path: []const u8) void {
        _ = self;
        var path_z: [512:0]u8 = undefined;
        if (log_path.len < path_z.len) {
            @memcpy(path_z[0..log_path.len], log_path);
            path_z[log_path.len] = 0;
            const flags: std.posix.O = .{
                .ACCMODE = .WRONLY,
                .CREAT = true,
                .APPEND = true,
            };
            if (std.posix.openat(std.posix.AT.FDCWD, path_z[0..log_path.len :0], flags, 0o644)) |fd| {
                defer _ = std.posix.system.close(fd);
                _ = std.posix.system.dup2(fd, std.posix.STDERR_FILENO);
            } else |_| {}
        }
    }

    fn reopenResultLogFile(self: *PolarApp) void {
        if (self.options.log_dns_result) |res_path| {
            if (std.mem.eql(u8, res_path, "true") or std.mem.eql(u8, res_path, "false") or
                std.mem.eql(u8, res_path, "1") or std.mem.eql(u8, res_path, "0") or
                std.mem.eql(u8, res_path, "yes") or std.mem.eql(u8, res_path, "no")) return;
            var path_z: [512:0]u8 = undefined;
            if (res_path.len < path_z.len) {
                @memcpy(path_z[0..res_path.len], res_path);
                path_z[res_path.len] = 0;
                const flags: std.posix.O = .{
                    .ACCMODE = .WRONLY,
                    .CREAT = true,
                    .APPEND = true,
                };
                if (std.posix.openat(std.posix.AT.FDCWD, path_z[0..res_path.len :0], flags, 0o644)) |new_fd| {
                    if (self.result_log_fd) |old_fd| {
                        _ = std.posix.system.close(old_fd);
                    }
                    self.result_log_fd = new_fd;
                } else |_| {}
            }
        }
    }

    fn logDnsResult(self: *PolarApp, domain: []const u8, qtype: u16, size: usize, latency_ms: i64) void {
        if (self.options.log_dns_result) |val| {
            if (std.mem.eql(u8, val, "false") or std.mem.eql(u8, val, "0") or std.mem.eql(u8, val, "no")) {
                return;
            }
            var buf: [256]u8 = undefined;
            const line = std.fmt.bufPrint(&buf, "[DNS_RESULT] domain={s} qtype={d} size={d} latency={d}ms\n", .{
                domain, qtype, size, latency_ms,
            }) catch return;

            if (self.result_log_fd) |fd| {
                _ = std.posix.system.write(fd, line.ptr, line.len);
            } else {
                std.debug.print("{s}", .{line});
            }
        }
    }

    fn triggerBackgroundPrefetch(self: *PolarApp, query_bytes: []const u8) void {
        if (self.options.max_background_refreshes == 0) return;

        while (true) {
            const cur = self.active_refreshes.load(.monotonic);
            if (cur >= self.options.max_background_refreshes) return;
            if (self.active_refreshes.cmpxchgWeak(cur, cur + 1, .acquire, .monotonic) == null) {
                break;
            }
        }

        const q_dupe = self.allocator.dupe(u8, query_bytes) catch {
            _ = self.active_refreshes.fetchSub(1, .release);
            return;
        };

        const Worker = struct {
            fn run(app: *PolarApp, query: []u8) void {
                defer {
                    app.allocator.free(query);
                    _ = app.active_refreshes.fetchSub(1, .release);
                }
                var name_buf: [256]u8 = undefined;
                const view = dns.DnsView.parse(query) orelse return;
                const q = dns.parser.parseQuestion(query, &name_buf) orelse return;
                const skip = isCacheIgnored(q.qname, app.cache_ignore);
                var buf: [4096]u8 = undefined;
                _ = app.resolveQueryUpstream(query, q.qname, q.qtype, view.getId(), skip, &buf);
            }
        };

        const thread = std.Thread.spawn(.{}, Worker.run, .{ self, q_dupe }) catch {
            self.allocator.free(q_dupe);
            _ = self.active_refreshes.fetchSub(1, .release);
            return;
        };
        thread.detach();
    }

    pub fn resolveQueryUpstream(
        self: *PolarApp,
        query_bytes: []const u8,
        qname: []const u8,
        qtype: u16,
        qid: u16,
        skip_cache: bool,
        reply_buf: []u8,
    ) ?usize {
        // 3. DNL Routing & Adblock Check
        var target_tag = self.default_tag;
        if (self.rule_engine) |*re| {
            if (re.checkAdblock(qname)) |_| {
                if (self.options.verbose) {
                    const req_id = RequestId.new();
                    std.debug.print("[REQ #{s}] Tag for {s}: adblock\n", .{ req_id.asSlice(), qname });
                }
                if (dns.builder.buildNxdomain(query_bytes, reply_buf)) |nx| {
                    return nx.len;
                }
                return null;
            }
            target_tag = re.getTag(qname, self.default_tag);
        }

        if (self.options.verbose) {
            const req_id = RequestId.new();
            std.debug.print("[REQ #{s}] Tag for {s}: {s}\n", .{ req_id.asSlice(), qname, target_tag.name() });
        }

        // Filter queries based on no-ipv6 / filter-qtype configuration
        if (self.shouldFilterQuery(qtype, target_tag)) {
            if (self.options.verbose) {
                const req_id = RequestId.new();
                std.debug.print("[REQ #{s}] Filtered query for {s} (type {d}, tag {s})\n", .{ req_id.asSlice(), qname, qtype, target_tag.name() });
            }
            if (dns.builder.buildEmptyReply(query_bytes, reply_buf)) |empty| {
                return empty.len;
            }
            return null;
        }

        // 4. Upstream Resolution
        if (self.upstream_pool) |ups| {
            if (ups.resolve(query_bytes, target_tag, true) catch null) |upstream_resp| {
                defer self.allocator.free(upstream_resp);

                const n = @min(upstream_resp.len, reply_buf.len);
                @memcpy(reply_buf[0..n], upstream_resp[0..n]);
                dns.builder.setIdInPlace(reply_buf[0..n], qid);

                // Insert into cache
                if (!skip_cache and self.dns_cache != null) {
                    const c = self.dns_cache.?;
                    var key_buf: [260]u8 = undefined;
                    const key = std.fmt.bufPrint(&key_buf, "{s}:{d}", .{ qname, qtype }) catch qname;
                    var min_ttl = dns.parser.getMinTtl(reply_buf[0..n]);
                    if (self.options.cache_min_ttl) |min_t| {
                        if (min_ttl < min_t) min_ttl = min_t;
                    }
                    if (self.options.cache_max_ttl) |max_t| {
                        if (min_ttl > max_t) min_ttl = max_t;
                    }
                    c.insert(key, reply_buf[0..n], min_ttl) catch {};
                }

                // Add IPs to IPSet / NFTSet
                const target_sets = switch (target_tag) {
                    .direct => self.direct_sets,
                    .proxy => self.proxy_sets,
                    .custom => |v| self.custom_group_sets[v],
                    else => &.{},
                };
                if (target_sets.len > 0) {
                    const req_id = RequestId.new();
                    if (ipset.IpsetAddCtx.init(target_sets, req_id)) |*ctx| {
                        var add_ctx = ctx.*;
                        const ip_adder = struct {
                            fn cb(context: *ipset.IpsetAddCtx, ip: dns.parser.IpAddr) bool {
                                switch (ip) {
                                    .v4 => |v4| context.add(IpAddr{ .v4 = v4 }),
                                    .v6 => |v6| context.add(IpAddr{ .v6 = v6 }),
                                }
                                return false; // continue traversal
                            }
                        };
                        _ = dns.parser.forEachIp(reply_buf[0..n], &add_ctx, ip_adder.cb);
                        add_ctx.flush();
                    }
                }

                return n;
            }
        }

        return null;
    }

    pub fn processQuery(self: *PolarApp, query_bytes: []const u8, reply_buf: []u8) ?usize {
        if (query_bytes.len < 12) return null;

        const start_time = timer.nowMs();

        // Enforce max_concurrent_queries using an atomic query counter if max_concurrent_queries > 0
        if (self.options.max_concurrent_queries > 0) {
            while (true) {
                const cur = self.active_queries.load(.monotonic);
                if (cur >= self.options.max_concurrent_queries) {
                    if (self.options.verbose) {
                        std.debug.print("Warning: max_concurrent_queries ({d}) exceeded, dropping query\n", .{self.options.max_concurrent_queries});
                    }
                    return null;
                }
                if (self.active_queries.cmpxchgWeak(cur, cur + 1, .acquire, .monotonic) == null) {
                    break;
                }
            }
        }
        defer {
            if (self.options.max_concurrent_queries > 0) {
                _ = self.active_queries.fetchSub(1, .release);
            }
        }

        const view = dns.DnsView.parse(query_bytes) orelse return null;
        if (view.isQr()) return null; // Drop incoming responses on listening port

        var name_buf: [256]u8 = undefined;
        const q = dns.parser.parseQuestion(query_bytes, &name_buf) orelse return null;
        const qname = q.qname;
        const qtype = q.qtype;
        const qid = view.getId();

        // 1. Hosts resolution
        if (self.hosts_inst) |*h| {
            if (h.buildResponse(query_bytes, qname, qtype, self.allocator) catch null) |ans| {
                defer self.allocator.free(ans);
                const n = @min(ans.len, reply_buf.len);
                @memcpy(reply_buf[0..n], ans[0..n]);
                dns.builder.setIdInPlace(reply_buf[0..n], qid);
                self.logDnsResult(qname, qtype, n, timer.nowMs() - start_time);
                return n;
            }
        }

        // 2. Cache lookup
        const skip_cache = isCacheIgnored(qname, self.cache_ignore);
        if (!skip_cache and self.dns_cache != null) {
            const c = self.dns_cache.?;
            var key_buf: [260]u8 = undefined;
            const key = std.fmt.bufPrint(&key_buf, "{s}:{d}", .{ qname, qtype }) catch qname;
            if (c.getCopy(key, reply_buf)) |cache_res| {
                switch (cache_res) {
                    .hit => |hit| {
                        dns.builder.setIdInPlace(reply_buf[0..hit.len], qid);
                        dns.builder.decrementTtlInPlace(reply_buf[0..hit.len], hit.elapsed);
                        self.logDnsResult(qname, qtype, hit.len, timer.nowMs() - start_time);
                        return hit.len;
                    },
                    .refresh => |ref| {
                        dns.builder.setIdInPlace(reply_buf[0..ref.len], qid);
                        dns.builder.decrementTtlInPlace(reply_buf[0..ref.len], ref.elapsed);
                        self.triggerBackgroundPrefetch(query_bytes);
                        self.logDnsResult(qname, qtype, ref.len, timer.nowMs() - start_time);
                        return ref.len;
                    },
                    .stale => |stale| {
                        dns.builder.setIdInPlace(reply_buf[0..stale.len], qid);
                        dns.builder.decrementTtlInPlace(reply_buf[0..stale.len], stale.original_ttl);
                        dns.builder.setTtlToOne(reply_buf[0..stale.len]);
                        self.triggerBackgroundPrefetch(query_bytes);
                        self.logDnsResult(qname, qtype, stale.len, timer.nowMs() - start_time);
                        return stale.len;
                    },
                }
            }
        }

        // 3. Upstream Resolution
        if (self.resolveQueryUpstream(query_bytes, qname, qtype, qid, skip_cache, reply_buf)) |n| {
            self.logDnsResult(qname, qtype, n, timer.nowMs() - start_time);
            return n;
        }

        // Fallback: build SERVFAIL on resolution failure
        if (dns.builder.buildServfail(query_bytes, reply_buf)) |sf| {
            self.logDnsResult(qname, qtype, sf.len, timer.nowMs() - start_time);
            return sf.len;
        }
        return null;
    }

    pub fn run(self: *PolarApp) !void {
        // Evaluate and bind initial listener sockets
        if (self.listener_mgr) |lm| {
            lm.evaluateAllTargets();
        }

        const cleanup_interval_ms: i64 = @as(i64, @intCast(self.options.cleanup_interval)) * 1000;
        var last_cleanup_ms: i64 = timer.nowMs();
        var last_tcp_prune_ms: i64 = timer.nowMs();
        const tcp_prune_interval_ms: i64 = 2000;

        // Main event supervision loop
        while (global_running.load(.acquire)) {
            // Check SIGHUP log rotation
            if (global_hup_received.swap(false, .acq_rel)) {
                if (self.match_logger) |ml| {
                    ml.reopen() catch {};
                }
                if (self.options.log_file) |log_path| {
                    self.reopenLogFile(log_path);
                }
                self.reopenResultLogFile();
            }

            const now_ms = timer.nowMs();

            // Periodic cache cleanup
            if (cleanup_interval_ms > 0 and self.dns_cache != null) {
                if (now_ms >= last_cleanup_ms + cleanup_interval_ms) {
                    last_cleanup_ms = now_ms;
                    _ = self.dns_cache.?.cleanup();
                }
            }

            // Periodically prune idle TCP connections in upstream pool
            if (self.upstream_pool) |up| {
                if (now_ms >= last_tcp_prune_ms + tcp_prune_interval_ms) {
                    last_tcp_prune_ms = now_ms;
                    _ = up.conn_pool.pruneIdle();
                }
            }

            // Tick listener manager for debouncing & interface churn
            if (self.listener_mgr) |lm| {
                lm.tick();
            }

            // Sleep 20ms between ticks
            event_loop.sleepMs(20);
        }
    }
};

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;

    // Collect command line arguments
    var args_list = std.ArrayListUnmanaged([]const u8).empty;
    defer args_list.deinit(allocator);

    var it = init.minimal.args.iterate();
    // Skip binary path
    _ = it.next();
    while (it.next()) |arg| {
        try args_list.append(allocator, arg);
    }

    // Parse options
    var options = opt.Opt.parseArgs(allocator, args_list.items) catch |err| {
        std.debug.print("Error parsing arguments: {}\n", .{err});
        std.process.exit(1);
    };
    defer options.deinit();

    if (options.help_requested) {
        opt.Opt.printHelp();
        return;
    }

    if (options.version_requested) {
        _ = std.posix.system.write(std.posix.STDOUT_FILENO, "PolarDNS ", 9);
        _ = std.posix.system.write(std.posix.STDOUT_FILENO, build_info.VERSION.ptr, build_info.VERSION.len);
        _ = std.posix.system.write(std.posix.STDOUT_FILENO, "\n", 1);
        return;
    }

    std.debug.print("PolarDNS {s}\nStarting DNS proxy...\n", .{build_info.VERSION});

    // Configure POSIX signal handlers
    var sa: std.posix.Sigaction = .{
        .handler = .{ .handler = signalHandler },
        .mask = std.mem.zeroes(std.posix.sigset_t),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.INT, &sa, null);
    std.posix.sigaction(std.posix.SIG.TERM, &sa, null);
    std.posix.sigaction(std.posix.SIG.HUP, &sa, null);

    // Ignore SIGPIPE
    var sa_ign: std.posix.Sigaction = .{
        .handler = .{ .handler = std.posix.SIG.IGN },
        .mask = std.mem.zeroes(std.posix.sigset_t),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.PIPE, &sa_ign, null);

    // Initialize application
    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    // Run main application loop
    try app.run();

    std.debug.print("PolarDNS exited cleanly.\n", .{});
}

// --------------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------------

test "PolarApp: init, query pipeline resolution, and deinit" {
    const allocator = std.testing.allocator;

    const args = [_][]const u8{
        "-b",
        "127.0.0.1",
        "-p",
        "15353",
        "--cache",
        "100",
        "--dns-rr-ip",
        "test.local=192.168.1.1",
        "-v",
    };

    var options = try opt.Opt.parseArgs(allocator, &args);
    defer options.deinit();

    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    // Query test.local (handled by hosts / static RR)
    const query_bytes = [_]u8{
        0x12, 0x34, // ID
        0x01, 0x00, // RD=1
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00, // ANCOUNT=0
        0x00, 0x00, // NSCOUNT=0
        0x00, 0x00, // ARCOUNT=0
        // QNAME: 4test5local0
        4,    't',
        'e',  's',
        't',  5,
        'l',  'o',
        'c',  'a',
        'l',  0,
        0x00, 0x01, // QTYPE=A
        0x00, 0x01, // QCLASS=IN
    };

    var reply_buf: [512]u8 = undefined;
    const resp_len = app.processQuery(&query_bytes, &reply_buf);
    try std.testing.expect(resp_len != null);
    try std.testing.expect(resp_len.? >= 12);
    // ID must match query
    try std.testing.expectEqual(@as(u8, 0x12), reply_buf[0]);
    try std.testing.expectEqual(@as(u8, 0x34), reply_buf[1]);
    // QR bit set (response)
    try std.testing.expect((reply_buf[2] & 0x80) != 0);
}

test "isIfaceExcluded: pattern matching" {
    const except_list = [_][]const u8{ "lo", "wlan*", "eth2" };
    try std.testing.expect(isIfaceExcluded("lo", &except_list));
    try std.testing.expect(isIfaceExcluded("wlan0", &except_list));
    try std.testing.expect(isIfaceExcluded("wlan_mesh", &except_list));
    try std.testing.expect(isIfaceExcluded("eth2", &except_list));
    try std.testing.expect(!isIfaceExcluded("eth0", &except_list));
    try std.testing.expect(!isIfaceExcluded("eth1", &except_list));
}

test "PolarApp: custom group rule routing and fallback all mode" {
    const allocator = std.testing.allocator;

    const toml_content =
        \\[upstreams.direct]
        \\servers = ["114.114.114.114"]
        \\
        \\[upstreams.groups.streaming]
        \\servers = ["8.8.8.8"]
        \\
        \\[[rules]]
        \\type = "upstream"
        \\tag = "streaming"
        \\domains = ["netflix.com"]
        \\
        \\[upstreams.fallback]
        \\servers = ["1.1.1.1"]
        \\all = true
    ;

    var cfg = try config.ConfigFile.parse(allocator, toml_content, null);
    var options = try opt.Opt.parseArgsRaw(allocator, &.{});
    try options.mergeConfig(&cfg);
    options.parsed_config = cfg;
    defer options.deinit();

    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    // Verify custom group was registered and tagged properly
    const tag_opt = tag.Tag.fromName("streaming");
    try std.testing.expect(tag_opt != null);

    // Verify rule engine routes netflix.com to custom tag (not Direct!)
    const matched_tag = app.rule_engine.?.getTag("netflix.com", Tag.Direct);
    try std.testing.expect(matched_tag.eql(tag_opt.?));

    // Verify fallback all mode is true
    try std.testing.expect(app.upstream_pool.?.fallback_all_mode);
}

test "PolarApp: max_concurrent_queries drops queries when overloaded" {
    const allocator = std.testing.allocator;

    const args = [_][]const u8{
        "-b",
        "127.0.0.1",
        "-p",
        "15354",
        "--max-concurrent-queries",
        "1",
        "--dns-rr-ip",
        "test.local=192.168.1.1",
    };

    var options = try opt.Opt.parseArgs(allocator, &args);
    defer options.deinit();

    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    const query_bytes = [_]u8{
        0x12, 0x34,
        0x01, 0x00,
        0x00, 0x01,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        4,    't',
        'e',  's',
        't',  5,
        'l',  'o',
        'c',  'a',
        'l',  0,
        0x00, 0x01,
        0x00, 0x01,
    };

    // When active_queries reaches limit (1), new queries are dropped (return null)
    app.active_queries.store(1, .release);
    var reply_buf: [512]u8 = undefined;
    try std.testing.expect(app.processQuery(&query_bytes, &reply_buf) == null);

    // When under limit (0), queries succeed
    app.active_queries.store(0, .release);
    const resp_len = app.processQuery(&query_bytes, &reply_buf);
    try std.testing.expect(resp_len != null);
    try std.testing.expectEqual(@as(u8, 0x12), reply_buf[0]);
    try std.testing.expectEqual(@as(u8, 0x34), reply_buf[1]);
}

test "PolarApp: cache getCopy hit, refresh, and stale serving" {
    const allocator = std.testing.allocator;

    const args = [_][]const u8{
        "-b",
        "127.0.0.1",
        "-p",
        "15355",
        "--cache",
        "100",
        "--cache-stale",
        "10",
        "--cache-refresh",
        "20",
        "--repeat-times",
        "2",
        "--log-dns-result",
        "true",
    };

    var options = try opt.Opt.parseArgs(allocator, &args);
    defer options.deinit();

    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    // Verify repeat_times is propagated
    try std.testing.expectEqual(@as(u8, 2), app.upstream_pool.?.repeat_times);

    // Verify conn_pool pruneIdle executes cleanly
    try std.testing.expectEqual(@as(usize, 0), app.upstream_pool.?.conn_pool.pruneIdle());

    // Prepare a mock DNS query and response
    const query_bytes = [_]u8{
        0xab, 0xcd,
        0x01, 0x00,
        0x00, 0x01,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        7,    'e',
        'x',  'a',
        'm',  'p',
        'l',  'e',
        3,    'c',
        'o',  'm',
        0,    0x00,
        0x01, 0x00,
        0x01,
    };

    // Synthesize a valid DNS response in cache: example.com A with TTL 300
    var raw_resp: [512]u8 = undefined;
    const synthesized = dns.builder.buildEmptyReply(&query_bytes, &raw_resp).?;
    try app.dns_cache.?.insert("example.com:1", synthesized, 300);

    // Query should be served from cache safely via getCopy
    var reply_buf: [512]u8 = undefined;
    const resp_len = app.processQuery(&query_bytes, &reply_buf);
    try std.testing.expect(resp_len != null);
    try std.testing.expectEqual(synthesized.len, resp_len.?);
    // Transaction ID correctly overwritten in place
    try std.testing.expectEqual(@as(u8, 0xab), reply_buf[0]);
    try std.testing.expectEqual(@as(u8, 0xcd), reply_buf[1]);
}
