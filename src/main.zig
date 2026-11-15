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
    workers: std.ArrayListUnmanaged(*event_loop.WorkerThread) = .empty,
    default_tag: Tag = Tag.Direct,
    hot_reload_watcher: ?*dnl.hot_reload.HotReloadWatcher = null,

    pub fn init(allocator: std.mem.Allocator, options: opt.Opt) !*PolarApp {
        const self = try allocator.create(PolarApp);
        self.* = .{
            .allocator = allocator,
            .options = options,
        };

        // 1. Resolve default tag
        if (tag.Tag.fromName(options.default_tag)) |t| {
            self.default_tag = t;
        } else {
            self.default_tag = Tag.Direct;
        }

        // 2. Hosts initialization
        var h = hosts.Hosts.init(allocator);
        if (options.no_ipv6 != null) {
            h.no_ipv6 = true;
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
        // Load rules from structured config if present
        if (options.parsed_config) |cfg| {
            if (build_info.enable_web_rule and cfg.web_rules.len > 0) {
                web_rule.initAndSpawn(allocator, cfg.web_rules, options.user_agent) catch |err| {
                    std.debug.print("Warning: Failed to initialize web rules: {}\n", .{err});
                };
            }
            for (cfg.adblock) |f| {
                re.loadAdblockFile(f) catch |err| {
                    std.debug.print("Warning: Failed to load adblock file from config '{s}': {}\n", .{ f, err });
                };
                try watch_adblock_list.append(allocator, f);
            }
            for (cfg.rules) |r| {
                const rule_t = tag.Tag.fromName(r.tag) orelse Tag.Direct;
                const is_adblock = rule_t.eql(Tag.Adblock);
                const target_matcher = if (is_adblock) &re.adblock else &re.routing;
                if (r.path) |p| {
                    if (is_adblock) {
                        re.loadAdblockFile(p) catch {};
                        try watch_adblock_list.append(allocator, p);
                    } else {
                        re.loadRoutingFile(p, rule_t) catch {};
                        try watch_routing_list.append(allocator, .{ .path = p, .tag = rule_t });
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

        // 5. IPSet / NFTables initialization
        if (build_info.enable_ipset) {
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
            .max_conns_per_upstream = 16,
            .idle_timeout_ms = options.tcp_idle_timeout_ms,
        });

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
                    const iface_opt = if (options.bind_interfaces and options.interface.len > 0) options.interface[0] else null;
                    try targets.append(allocator, SocketKey.initIp(sa, .PlainUdp, iface_opt));
                    if (!options.udp_only) {
                        try targets.append(allocator, SocketKey.initIp(sa, .PlainTcp, iface_opt));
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
            65536,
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

        web_rule.deinitGlobal();

        const alloc = self.allocator;
        alloc.destroy(self);
    }

    fn queryHandlerCallback(ctx: *anyopaque, query_bytes: []const u8, client_addr: SocketAddr, reply_buf: []u8) ?usize {
        _ = client_addr;
        const self: *PolarApp = @ptrCast(@alignCast(ctx));
        return self.processQuery(query_bytes, reply_buf);
    }

    pub fn processQuery(self: *PolarApp, query_bytes: []const u8, reply_buf: []u8) ?usize {
        if (query_bytes.len < 12) return null;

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
                return n;
            }
        }

        // 2. Cache lookup
        if (self.dns_cache) |c| {
            var key_buf: [260]u8 = undefined;
            const key = std.fmt.bufPrint(&key_buf, "{s}:{d}", .{ qname, qtype }) catch qname;
            const status = c.get(key);
            switch (status) {
                .hit => |hit_entry| {
                    if (hit_entry.data.len <= reply_buf.len) {
                        @memcpy(reply_buf[0..hit_entry.data.len], hit_entry.data);
                        dns.builder.setIdInPlace(reply_buf[0..hit_entry.data.len], qid);
                        _ = dns.builder.decrementTtlInPlace(reply_buf[0..hit_entry.data.len], hit_entry.elapsed);
                        return hit_entry.data.len;
                    }
                },
                .refresh => |ref_entry| {
                    if (ref_entry.data.len <= reply_buf.len) {
                        @memcpy(reply_buf[0..ref_entry.data.len], ref_entry.data);
                        dns.builder.setIdInPlace(reply_buf[0..ref_entry.data.len], qid);
                        _ = dns.builder.decrementTtlInPlace(reply_buf[0..ref_entry.data.len], ref_entry.elapsed);
                        return ref_entry.data.len;
                    }
                },
                .stale => |stale_entry| {
                    if (stale_entry.data.len <= reply_buf.len) {
                        @memcpy(reply_buf[0..stale_entry.data.len], stale_entry.data);
                        dns.builder.setIdInPlace(reply_buf[0..stale_entry.data.len], qid);
                        dns.builder.setTtlToOne(reply_buf[0..stale_entry.data.len]);
                        return stale_entry.data.len;
                    }
                },
                .miss => {},
            }
        }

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

        // 4. Upstream Resolution
        if (self.upstream_pool) |ups| {
            if (ups.resolve(query_bytes, target_tag, true) catch null) |upstream_resp| {
                defer self.allocator.free(upstream_resp);

                const n = @min(upstream_resp.len, reply_buf.len);
                @memcpy(reply_buf[0..n], upstream_resp[0..n]);
                dns.builder.setIdInPlace(reply_buf[0..n], qid);

                // Insert into cache
                if (self.dns_cache) |c| {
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
                    else => self.direct_sets,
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

        // Fallback: build SERVFAIL on resolution failure
        if (dns.builder.buildServfail(query_bytes, reply_buf)) |sf| {
            return sf.len;
        }
        return null;
    }

    pub fn run(self: *PolarApp) !void {
        // Evaluate and bind initial listener sockets
        if (self.listener_mgr) |lm| {
            lm.evaluateAllTargets();
        }

        // Main event supervision loop
        while (global_running.load(.acquire)) {
            // Check SIGHUP log rotation
            if (global_hup_received.swap(false, .acq_rel)) {
                if (self.match_logger) |ml| {
                    ml.reopen() catch {};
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
        4, 't', 'e', 's', 't',
        5, 'l', 'o', 'c', 'a', 'l',
        0,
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

