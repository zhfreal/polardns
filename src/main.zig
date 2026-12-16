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
const os_compat = @import("os_compat.zig");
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
pub const tls_server = @import("listener/tls_server.zig");
pub const quic_server = @import("listener/quic_server.zig");
pub const event_loop = @import("event_loop.zig");
pub const timer = @import("timer.zig");
pub const utils = @import("utils.zig");
pub const web_rule = if (build_info.enable_web_rule) @import("web_rule.zig") else struct {
    pub const RefreshCallback = *const fn (ctx: ?*anyopaque, tag: []const u8, path: []const u8) void;
    pub fn initAndSpawn(_: std.mem.Allocator, _: anytype, _: []const u8) !void {}
    pub fn setOnRefresh(_: ?*anyopaque, _: ?RefreshCallback) void {}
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
var global_wake_fd: std.atomic.Value(i32) = std.atomic.Value(i32).init(-1);

fn wakeFromSignal() void {
    const fd = global_wake_fd.load(.acquire);
    if (fd >= 0) {
        const one: u64 = 1;
        _ = os_compat.posix.system.write(fd, std.mem.asBytes(&one).ptr, 8);
    }
}

fn sanitizeLogName(raw: []const u8, out: *[256]u8) []const u8 {
    const n = @min(raw.len, out.len);
    for (raw[0..n], 0..) |c, i| {
        out[i] = if (c < 0x20 or c == 0x7F) '?' else c;
    }
    return out[0..n];
}

const ShutdownState = enum(u8) { running, stopping, stopped };

const LogLevel = enum(u8) {
    err = 0,
    warn = 1,
    info = 2,
    debug = 3,
};

fn parseLogLevel(lvl_opt: ?[]const u8, verbose: bool) LogLevel {
    if (verbose) return .debug;
    const lvl = lvl_opt orelse return .info;
    if (std.ascii.eqlIgnoreCase(lvl, "error") or std.ascii.eqlIgnoreCase(lvl, "err")) return .err;
    if (std.ascii.eqlIgnoreCase(lvl, "warn") or std.ascii.eqlIgnoreCase(lvl, "warning")) return .warn;
    if (std.ascii.eqlIgnoreCase(lvl, "info")) return .info;
    if (std.ascii.eqlIgnoreCase(lvl, "debug") or std.ascii.eqlIgnoreCase(lvl, "trace")) return .debug;
    return .info;
}

fn isBoolLiteral(s: []const u8) bool {
    return std.ascii.eqlIgnoreCase(s, "true") or std.ascii.eqlIgnoreCase(s, "false") or
        std.mem.eql(u8, s, "1") or std.mem.eql(u8, s, "0") or
        std.ascii.eqlIgnoreCase(s, "yes") or std.ascii.eqlIgnoreCase(s, "no");
}

fn isFalseLiteral(s: []const u8) bool {
    return std.ascii.eqlIgnoreCase(s, "false") or std.mem.eql(u8, s, "0") or std.ascii.eqlIgnoreCase(s, "no");
}

fn nowUtcSecs() u64 {
    var ts: os_compat.posix.timespec = undefined;
    _ = os_compat.posix.system.clock_gettime(.REALTIME, &ts);
    if (ts.sec < 0) return 0;
    return @intCast(ts.sec);
}

fn getLogRotationBucket(period_opt: ?[]const u8, now_secs: u64) ?u64 {
    const period = period_opt orelse return null;
    if (std.ascii.eqlIgnoreCase(period, "minutely")) return now_secs / 60;
    if (std.ascii.eqlIgnoreCase(period, "hourly")) return now_secs / 3600;
    if (std.ascii.eqlIgnoreCase(period, "daily")) return now_secs / 86400;
    if (std.ascii.eqlIgnoreCase(period, "never")) return null;
    return null;
}

fn parseRuleLine(raw_line: []const u8) ?struct { file: []const u8, tag: []const u8 } {
    var line = raw_line;
    if (std.mem.indexOfScalar(u8, line, '#')) |hash_idx| {
        line = line[0..hash_idx];
    }
    line = std.mem.trim(u8, line, " \t\r\n");
    if (line.len == 0) return null;

    const sep_idx = std.mem.lastIndexOfScalar(u8, line, '@') orelse std.mem.lastIndexOfScalar(u8, line, ',') orelse return null;
    const file = std.mem.trim(u8, line[0..sep_idx], " \t\r\n");
    const tag_name = std.mem.trim(u8, line[sep_idx + 1 ..], " \t\r\n");
    if (file.len == 0 or tag_name.len == 0) return null;
    return .{ .file = file, .tag = tag_name };
}

fn resolveRulePath(
    allocator: std.mem.Allocator,
    file_spec: []const u8,
    workspace: ?[]const u8,
    fallback_dir: []const u8,
) ![]u8 {
    if (std.mem.startsWith(u8, file_spec, "inline:base64:") or std.mem.eql(u8, file_spec, "-")) {
        return allocator.dupe(u8, file_spec);
    }
    if (config.isAbsolutePath(file_spec)) {
        return allocator.dupe(u8, file_spec);
    }
    if (workspace) |ws| {
        const trimmed_ws = std.mem.trimEnd(u8, ws, "/\\");
        if (trimmed_ws.len > 0 and std.mem.startsWith(u8, file_spec, trimmed_ws)) {
            return allocator.dupe(u8, file_spec);
        }
    }
    const base_dir = workspace orelse fallback_dir;
    if (base_dir.len == 0 or std.mem.eql(u8, base_dir, ".")) {
        return allocator.dupe(u8, file_spec);
    }
    const trimmed_base = std.mem.trimEnd(u8, base_dir, "/\\");
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ trimmed_base, file_spec });
}

fn isAllOrTrue(s: []const u8) bool {
    return std.ascii.eqlIgnoreCase(s, "all") or
        std.ascii.eqlIgnoreCase(s, "true") or
        std.ascii.eqlIgnoreCase(s, "yes") or
        std.mem.eql(u8, s, "1") or
        std.ascii.eqlIgnoreCase(s, "on");
}

fn appendStrUnique(
    allocator: std.mem.Allocator,
    list: *std.ArrayListUnmanaged([]const u8),
    val: []const u8,
) !void {
    for (list.items) |existing| {
        if (std.mem.eql(u8, existing, val)) return;
    }
    try list.append(allocator, val);
}

fn splitTagEntry(entry: []const u8) ?struct { tag: []const u8, val: []const u8 } {
    for (entry, 0..) |c, idx| {
        if (c == '=' or c == ':') {
            return .{ .tag = entry[0..idx], .val = entry[idx + 1 ..] };
        }
    }
    return null;
}

fn isWildcardAddr(ip: IpAddr) bool {
    return switch (ip) {
        .v4 => |v4| std.mem.allEqual(u8, &v4, 0),
        .v6 => |v6| std.mem.allEqual(u8, &v6, 0),
    };
}

fn readFileAlloc(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    const path_z = try allocator.dupeSentinel(u8, path, 0);
    defer allocator.free(path_z);

    const res = os_compat.linux.open(path_z.ptr, .{ .ACCMODE = .RDONLY }, 0);
    const signed_res: isize = @bitCast(res);
    if (signed_res < 0) return error.FileNotFound;
    const fd: i32 = @intCast(signed_res);
    defer _ = os_compat.linux.close(fd);

    var content = std.ArrayListUnmanaged(u8).empty;
    errdefer content.deinit(allocator);

    var chunk: [4096]u8 = undefined;
    while (true) {
        const rc = os_compat.linux.read(fd, &chunk, chunk.len);
        const n_signed: isize = @bitCast(rc);
        if (n_signed < 0) {
            if (os_compat.linux.errno(rc) == .INTR) continue;
            return error.ReadFailed;
        }
        if (n_signed == 0) break;
        const n: usize = @intCast(n_signed);
        try content.appendSlice(allocator, chunk[0..n]);
    }

    return try content.toOwnedSlice(allocator);
}

fn posixSignalHandler(sig: std.posix.SIG) callconv(.c) void {
    if (sig == .INT or sig == .TERM) {
        global_running.store(false, .release);
    } else if (sig == .HUP) {
        global_hup_received.store(true, .release);
    }
    wakeFromSignal();
}

const WinCtrl = struct {
    extern "kernel32" fn SetConsoleCtrlHandler(HandlerRoutine: ?*const fn (dwCtrlType: u32) callconv(.winapi) c_int, Add: c_int) callconv(.winapi) c_int;
};

fn winConsoleCtrlHandler(ctrl_type: u32) callconv(.winapi) c_int {
    _ = ctrl_type;
    global_running.store(false, .release);
    wakeFromSignal();
    return 1;
}

fn winSignalHandler(sig: c_int) callconv(.c) void {
    if (sig == 2 or sig == 15) {
        global_running.store(false, .release);
        wakeFromSignal();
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

const ProtoPortSpec = struct {
    proto: listener_manager.ProtocolKind,
    ports: []const u16,
};

fn buildEffectiveIfaces(
    allocator: std.mem.Allocator,
    ifaces: []const []const u8,
    except_ifaces: []const []const u8,
) !std.ArrayListUnmanaged([]const u8) {
    var result = std.ArrayListUnmanaged([]const u8).empty;
    errdefer result.deinit(allocator);
    if (ifaces.len > 0) {
        const lo_name = if (os_compat.is_macos) "lo0" else "lo";
        var has_lo = false;
        for (ifaces) |dev| {
            try result.append(allocator, dev);
            if (std.mem.eql(u8, dev, lo_name)) has_lo = true;
        }
        if (!has_lo and !isIfaceExcluded(lo_name, except_ifaces)) {
            try result.append(allocator, lo_name);
        }
    }
    return result;
}

fn appendSocketKeyUnique(
    allocator: std.mem.Allocator,
    targets: *std.ArrayListUnmanaged(SocketKey),
    key: SocketKey,
) !void {
    for (targets.items) |existing| {
        if (existing.eql(key)) return;
    }
    try targets.append(allocator, key);
}

fn appendIpProtoTargets(
    allocator: std.mem.Allocator,
    targets: *std.ArrayListUnmanaged(SocketKey),
    addr_strs: []const []const u8,
    allow_unix: bool,
    specs: []const ProtoPortSpec,
    no_ll: bool,
    bind_ifaces: bool,
    bind_dyn: bool,
    initial_addrs: ?[]const iface_watcher.NetEvent,
    effective_ifaces: []const []const u8,
    except_ifaces: []const []const u8,
) !void {
    for (addr_strs) |addr_str| {
        if (allow_unix and std.mem.startsWith(u8, addr_str, "unix:")) {
            try appendSocketKeyUnique(allocator, targets, SocketKey.initUnix(addr_str["unix:".len..], true));
            continue;
        }
        if (allow_unix and std.mem.startsWith(u8, addr_str, "unixgram:")) {
            try appendSocketKeyUnique(allocator, targets, SocketKey.initUnix(addr_str["unixgram:".len..], false));
            continue;
        }

        var ip: IpAddr = undefined;
        var scope_id: ?u32 = null;
        var override_port: ?u16 = null;
        if (IpAddr.parse(addr_str)) |parsed_ip| {
            ip = parsed_ip;
        } else if (SocketAddr.parse(addr_str, 0)) |sa0| {
            ip = sa0.ip;
            scope_id = sa0.scope_id;
            if (sa0.port != 0) {
                override_port = sa0.port;
            } else if (SocketAddr.parse(addr_str, 1)) |sa1| {
                // Distinguish explicit :0 port (skip) from port-omitted %scope address
                if (sa1.port == 0) continue;
            } else {
                continue;
            }
        } else {
            continue;
        }

        if (no_ll and ip.isIpv6LinkLocal()) continue;

        var expanded_any = false;
        if (isWildcardAddr(ip) and (bind_ifaces or bind_dyn) and initial_addrs != null) {
            for (initial_addrs.?) |ev| {
                switch (ev) {
                    .AddressAdded => |add| {
                        if (add.is_deprecated) continue;
                        if (no_ll and add.addr.isIpv6LinkLocal()) continue;
                        if (add.addr.isIpv4() != ip.isIpv4()) continue;
                        const dev = add.getIface();
                        if (isIfaceExcluded(dev, except_ifaces)) continue;
                        if (effective_ifaces.len > 0 and !utils.isInterfaceAllowed(dev, effective_ifaces)) continue;
                        expanded_any = true;
                        const iface_arg: ?[]const u8 = if (bind_ifaces) dev else null;
                        const ll_scope: ?u32 = if (add.addr.isIpv6LinkLocal() and add.ifindex > 0) add.ifindex else null;
                        for (specs) |spec| {
                            var single_port_buf: [1]u16 = undefined;
                            const ports: []const u16 = if (override_port) |op| blk: {
                                single_port_buf[0] = op;
                                break :blk single_port_buf[0..1];
                            } else spec.ports;
                            for (ports) |p| {
                                try appendSocketKeyUnique(allocator, targets, SocketKey.initIp(.{ .ip = add.addr, .port = p, .scope_id = ll_scope }, spec.proto, iface_arg));
                            }
                        }
                    },
                    else => {},
                }
            }
        }

        if (!expanded_any) {
            // For non-wildcard explicit IP with bind_ifaces, find its owning interface instead of binding all
            var owning_iface: ?[]const u8 = null;
            if (bind_ifaces and !isWildcardAddr(ip) and initial_addrs != null) {
                for (initial_addrs.?) |ev| {
                    switch (ev) {
                        .AddressAdded => |add| {
                            if (add.addr.eql(ip)) {
                                const dev = add.getIface();
                                if (!isIfaceExcluded(dev, except_ifaces)) {
                                    if (effective_ifaces.len == 0 or utils.isInterfaceAllowed(dev, effective_ifaces)) {
                                        owning_iface = dev;
                                    }
                                }
                                break;
                            }
                        },
                        else => {},
                    }
                }
            }

            for (specs) |spec| {
                var single_port_buf: [1]u16 = undefined;
                const ports: []const u16 = if (override_port) |op| blk: {
                    single_port_buf[0] = op;
                    break :blk single_port_buf[0..1];
                } else spec.ports;
                for (ports) |p| {
                    const sa = SocketAddr{ .ip = ip, .port = p, .scope_id = scope_id };
                    if (bind_ifaces and isWildcardAddr(ip) and effective_ifaces.len > 0) {
                        for (effective_ifaces) |dev| {
                            if (isIfaceExcluded(dev, except_ifaces)) continue;
                            try appendSocketKeyUnique(allocator, targets, SocketKey.initIp(sa, spec.proto, dev));
                        }
                    } else {
                        try appendSocketKeyUnique(allocator, targets, SocketKey.initIp(sa, spec.proto, owning_iface));
                    }
                }
            }
        }
    }
}

pub const PolarApp = struct {
    allocator: std.mem.Allocator,
    options: opt.Opt,
    shutdown_state: std.atomic.Value(ShutdownState) = .init(.running),
    log_level: LogLevel = .info,
    active_log_file_path: ?[]const u8 = null,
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
    no_ipv6_tags: [256]bool = @splat(false),
    group_filter_qtype: [256][]const u16 = @splat(&.{}),
    cache_ignore: [][]const u8 = &.{},
    workers: ?*event_loop.WorkerPool = null,
    prefetch_pool: ?*event_loop.TaskWorkerPool = null,
    maintenance_pool: ?*event_loop.TaskWorkerPool = null,
    maintenance_pool_lock: std.Io.Mutex = .init,
    maintenance_timer_ids: [4]timer.TimerId = @splat(0),
    maintenance_timer_count: usize = 0,
    default_tag: Tag = Tag.Direct,
    hot_reload_watcher: ?*dnl.hot_reload.HotReloadWatcher = null,
    active_queries: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    active_refreshes: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    refresh_inflight_lock: timer.SpinLock = .{},
    refresh_inflight: std.StringHashMapUnmanaged(i64) = .empty,
    saved_stderr_fd: ?os_compat.posix.system.fd_t = null,
    result_log_fd: std.atomic.Value(os_compat.posix.system.fd_t) = .init(-1),
    log_dns_result_enabled: std.atomic.Value(bool) = .init(false),
    has_result_log_file: bool = false,
    has_ipset_targets: bool = false,
    last_log_rotate_bucket: u64 = 0,
    log_rotate_lock: std.Io.Mutex = .init,
    cleanup_running: std.atomic.Value(bool) = .init(false),
    probe_running: std.atomic.Value(bool) = .init(false),
    prune_running: std.atomic.Value(bool) = .init(false),
    log_rotate_running: std.atomic.Value(bool) = .init(false),
    last_drop_warn_ms: os_compat.Atomic64(i64) = .init(-5000),
    last_backoff_sweep_ms: i64 = 0,
    wake_event_fd: i32 = -1,
    shutdown_cancel_flag: std.atomic.Value(bool) = .init(false),
    shutdown_cancel_deadline: os_compat.Atomic64(i64) = .init(std.math.maxInt(i64)),
    shutdown_cancel_fd: i32 = -1,

    pub fn wakeMainLoop(self: *PolarApp) void {
        if (self.wake_event_fd >= 0) {
            const one: u64 = 1;
            _ = os_compat.posix.system.write(self.wake_event_fd, std.mem.asBytes(&one).ptr, 8);
        }
    }

    fn shouldLog(self: *const PolarApp, level: LogLevel) bool {
        return @backingInt(self.log_level) >= @backingInt(level);
    }

    fn effectiveThreadStackSize(self: *const PolarApp) usize {
        return if (self.options.thread_stack_size > 0)
            @max(self.options.thread_stack_size, event_loop.MIN_STACK_SIZE)
        else
            512 * 1024;
    }

    fn hasMultipleUpstreams(self: *const PolarApp) bool {
        const pool = self.upstream_pool orelse return false;
        pool.lock.lock();
        defer pool.lock.unlock();

        if (pool.direct_group.upstreams.items.len > 1) return true;
        if (pool.proxy_group.upstreams.items.len > 1) return true;
        if (pool.fallback_upstreams.items.len > 1) return true;
        var git = pool.custom_groups.valueIterator();
        while (git.next()) |cg| {
            if (cg.upstreams.items.len > 1) return true;
        }
        return false;
    }

    fn checkUpstreamProtocolEnabled(up: upstream.UpstreamProtocol) !void {
        switch (up) {
            .dot => if (!build_info.enable_tls) {
                std.debug.print("Error: DoT upstream (tls://) is configured, but TLS support is disabled in this build (rebuild with -Dtls=true).\n", .{});
                return error.TlsSupportDisabled;
            },
            .doh => |h| if (std.mem.startsWith(u8, h.url, "https://") and !build_info.enable_tls) {
                std.debug.print("Error: HTTPS DoH upstream ({s}) is configured, but TLS support is disabled in this build (rebuild with -Dtls=true).\n", .{h.url});
                return error.TlsSupportDisabled;
            },
            .doq, .doh_h3 => if (!build_info.enable_upstream_h3) {
                std.debug.print("Error: QUIC/DoH3/DoQ upstream is configured, but upstream QUIC support is disabled in this build (rebuild with -Dquic=true).\n", .{});
                return error.QuicSupportDisabled;
            },
            else => {},
        }
    }

    fn checkUpstreamStringEnabled(srv_raw: []const u8) !void {
        const srv = std.mem.trim(u8, srv_raw, " \t");
        if (srv.len == 0) return;
        if (upstream.transport.parseUpstream(srv)) |up| {
            try checkUpstreamProtocolEnabled(up);
        }
    }

    pub fn validateCompileTimeOptions(options: opt.Opt) !void {
        if (options.enable_dot and !build_info.enable_server_dot) {
            std.debug.print("Error: DoT listener is configured, but DoT server support is disabled in this build (rebuild with -Dtls=true).\n", .{});
            return error.TlsSupportDisabled;
        }
        if (options.enable_doh and !build_info.enable_server_doh) {
            std.debug.print("Error: DoH listener is configured, but DoH server support is disabled in this build (rebuild with -Dtls=true).\n", .{});
            return error.TlsSupportDisabled;
        }
        if ((options.enable_doh3 or options.enable_doq) and !build_info.enable_server_h3) {
            std.debug.print("Error: DoH3/DoQ listeners are configured, but QUIC server support is disabled in this build (rebuild with -Dquic=true).\n", .{});
            return error.QuicSupportDisabled;
        }

        if (options.direct_dns) |ddns| {
            var it = std.mem.splitScalar(u8, ddns, ',');
            while (it.next()) |srv| try checkUpstreamStringEnabled(srv);
        } else if (options.parsed_config) |cfg| {
            for (cfg.direct_servers) |srv| try checkUpstreamStringEnabled(srv);
        }

        if (options.proxy_dns) |pdns| {
            var it = std.mem.splitScalar(u8, pdns, ',');
            while (it.next()) |srv| try checkUpstreamStringEnabled(srv);
        } else if (options.parsed_config) |cfg| {
            for (cfg.proxy_servers) |srv| try checkUpstreamStringEnabled(srv);
        }

        if (options.fallback_dns) |fdns| {
            var it = std.mem.splitScalar(u8, fdns, ',');
            while (it.next()) |srv| try checkUpstreamStringEnabled(srv);
        } else if (options.parsed_config) |cfg| {
            for (cfg.fallback_servers) |srv| try checkUpstreamStringEnabled(srv);
        }

        if (options.parsed_config) |cfg| {
            for (cfg.custom_groups) |g| {
                for (g.servers) |srv| try checkUpstreamStringEnabled(srv);
            }
        }

        for (options.group_upstream) |entry| {
            if (splitTagEntry(entry)) |kv| {
                var it = std.mem.splitScalar(u8, kv.val, ',');
                while (it.next()) |srv| try checkUpstreamStringEnabled(srv);
            }
        }
    }

    pub fn validateCompileTimeFeatures(self: *const PolarApp) !void {
        try validateCompileTimeOptions(self.options);
        if (self.upstream_pool) |pool| {
            pool.lock.lock();
            defer pool.lock.unlock();

            for (pool.direct_group.upstreams.items) |u| try checkUpstreamProtocolEnabled(u);
            for (pool.proxy_group.upstreams.items) |u| try checkUpstreamProtocolEnabled(u);
            for (pool.fallback_upstreams.items) |u| try checkUpstreamProtocolEnabled(u);
            var git = pool.custom_groups.valueIterator();
            while (git.next()) |cg| {
                for (cg.upstreams.items) |u| try checkUpstreamProtocolEnabled(u);
            }
        }
    }

    pub fn init(allocator: std.mem.Allocator, options: opt.Opt) !*PolarApp {
        const self = try allocator.create(PolarApp);
        const eff_period: ?[]const u8 = options.log_rotation_period orelse if (options.log_dir != null) "daily" else null;
        self.* = .{
            .allocator = allocator,
            .options = options,
            .log_level = parseLogLevel(options.log_level, options.verbose),
            .log_dns_result_enabled = .init(if (options.log_dns_result) |val| !isFalseLiteral(val) else false),
            .last_log_rotate_bucket = getLogRotationBucket(eff_period, nowUtcSecs()) orelse 0,
        };
        errdefer self.deinit();

        const ev_rc = os_compat.linux.eventfd(0, os_compat.linux.EFD.CLOEXEC | os_compat.linux.EFD.NONBLOCK);
        if (os_compat.linux.errno(ev_rc) == .SUCCESS) {
            self.wake_event_fd = @intCast(ev_rc);
        }

        const cancel_rc = os_compat.linux.eventfd(0, os_compat.linux.EFD.CLOEXEC | os_compat.linux.EFD.NONBLOCK);
        if (os_compat.linux.errno(cancel_rc) == .SUCCESS) {
            self.shutdown_cancel_fd = @intCast(cancel_rc);
        }

        // Configure global runtime worker count & thread stack size for listeners and task pools
        event_loop.setRuntimeConfig(options.worker_threads, self.effectiveThreadStackSize());

        // Handle logging.log_file or logging.log_dir: Redirect STDERR_FILENO (gated by enable_file_log)
        if (options.log_file != null or options.log_dir != null) {
            if (build_info.enable_file_log) {
                const candidate_log_path: ?[]u8 = if (options.log_file) |log_path|
                    allocator.dupe(u8, log_path) catch null
                else if (options.log_dir) |log_dir| blk: {
                    const trimmed_dir = std.mem.trimEnd(u8, log_dir, "/\\");
                    if (trimmed_dir.len > 0) {
                        break :blk std.fmt.allocPrint(allocator, "{s}/polardns.log", .{trimmed_dir}) catch null;
                    } else if (log_dir.len > 0) {
                        break :blk allocator.dupe(u8, "/polardns.log") catch null;
                    }
                    break :blk null;
                } else null;

                if (candidate_log_path) |log_path| {
                    var installed = false;
                    defer if (!installed) allocator.free(log_path);

                    cache.cache.makePath(log_path) catch {};
                    if (allocator.dupeSentinel(u8, log_path, 0)) |path_z| {
                        defer allocator.free(path_z);
                        const flags: os_compat.posix.O = .{
                            .ACCMODE = .WRONLY,
                            .CREAT = true,
                            .APPEND = true,
                            .CLOEXEC = true,
                        };
                        if (os_compat.posix.openat(os_compat.posix.AT.FDCWD, path_z, flags, 0o644)) |fd| {
                            defer if (fd != os_compat.posix.STDERR_FILENO) {
                                _ = os_compat.posix.system.close(fd);
                            };
                            const F_DUPFD_CLOEXEC: i32 = if (@hasDecl(os_compat.posix.F, "DUPFD_CLOEXEC")) @intCast(os_compat.posix.F.DUPFD_CLOEXEC) else 1030;
                            const orig_stderr = if (comptime !os_compat.is_windows)
                                os_compat.posix.system.fcntl(os_compat.posix.STDERR_FILENO, F_DUPFD_CLOEXEC, @as(usize, 0))
                            else
                                os_compat.posix.system.dup(os_compat.posix.STDERR_FILENO);
                            const saved_orig: ?os_compat.posix.system.fd_t = if (os_compat.posix.errno(orig_stderr) == .SUCCESS)
                                @intCast(orig_stderr)
                            else if (comptime !os_compat.is_windows) blk_dup: {
                                const fb = os_compat.posix.system.dup(os_compat.posix.STDERR_FILENO);
                                if (os_compat.posix.errno(fb) == .SUCCESS) {
                                    const s: os_compat.posix.system.fd_t = @intCast(fb);
                                    _ = os_compat.posix.system.fcntl(s, os_compat.posix.F.SETFD, @as(usize, 1));
                                    break :blk_dup s;
                                }
                                break :blk_dup null;
                            } else null;
                            const rc = os_compat.dup2(fd, os_compat.posix.STDERR_FILENO);
                            if (os_compat.posix.errno(rc) == .SUCCESS) {
                                self.saved_stderr_fd = saved_orig;
                                self.active_log_file_path = log_path;
                                installed = true;
                            } else {
                                if (saved_orig) |sfd| {
                                    _ = os_compat.posix.system.close(sfd);
                                }
                                if (self.shouldLog(.warn)) {
                                    std.debug.print("Warning: Failed to redirect stderr to '{s}'\n", .{log_path});
                                }
                            }
                        } else |err| {
                            if (self.shouldLog(.warn)) {
                                std.debug.print("Warning: Failed to open log file '{s}': {}\n", .{ log_path, err });
                            }
                        }
                    } else |_| {}
                }
            } else if (self.shouldLog(.warn)) {
                std.debug.print("Warning: File logging is disabled at compile time (rebuild without -Dlean=true). Ignoring log_file/log_dir.\n", .{});
            }
        }

        // Handle logging.log_dns_result file sink if a specific file path is configured (gated by enable_file_log)
        if (options.log_dns_result) |res_path| {
            if (!isBoolLiteral(res_path)) {
                if (build_info.enable_file_log) {
                    self.has_result_log_file = true;
                    cache.cache.makePath(res_path) catch {};
                    if (allocator.dupeSentinel(u8, res_path, 0)) |path_z| {
                        defer allocator.free(path_z);
                        const flags: os_compat.posix.O = .{
                            .ACCMODE = .WRONLY,
                            .CREAT = true,
                            .APPEND = true,
                        };
                        if (os_compat.posix.openat(os_compat.posix.AT.FDCWD, path_z, flags, 0o644)) |fd| {
                            self.result_log_fd.store(fd, .release);
                        } else |err| {
                            self.log_dns_result_enabled.store(false, .release);
                            if (self.shouldLog(.warn)) {
                                std.debug.print("Warning: Failed to open result log file '{s}': {}\n", .{ res_path, err });
                            }
                        }
                    } else |_| {
                        self.log_dns_result_enabled.store(false, .release);
                    }
                } else {
                    self.log_dns_result_enabled.store(false, .release);
                    if (self.shouldLog(.warn)) {
                        std.debug.print("Warning: File logging is disabled at compile time. Ignoring log_dns_result path '{s}'.\n", .{res_path});
                    }
                }
            }
        }

        // Warn only if TLS/QUIC listeners are enabled without compile-time support (run/main fail fast)
        if (options.enable_dot and !build_info.enable_server_dot and self.shouldLog(.warn)) {
            std.debug.print("Warning: DoT listener is configured, but server DoT support is disabled in this build (rebuild with -Dtls=true).\n", .{});
        }
        if (options.enable_doh and !build_info.enable_server_doh and self.shouldLog(.warn)) {
            std.debug.print("Warning: DoH listener is configured, but server DoH support is disabled in this build (rebuild with -Dtls=true).\n", .{});
        }
        if ((options.enable_doh3 or options.enable_doq) and !build_info.enable_server_h3 and self.shouldLog(.warn)) {
            std.debug.print("Warning: DoH3/DoQ listeners are configured, but server HTTP/3/QUIC support is disabled in this build (rebuild with -Dquic=true).\n", .{});
        }

        // 1. Resolve default tag (register custom default tag if needed)
        _ = tag.Tag.register(options.default_tag) catch {};
        if (tag.Tag.fromName(options.default_tag)) |t| {
            self.default_tag = t;
        } else {
            self.default_tag = Tag.Direct;
        }

        // 2. Hosts initialization
        var h = hosts.Hosts.init(allocator);
        if (options.no_ipv6) |no_ip6| {
            if (isAllOrTrue(no_ip6)) {
                h.no_ipv6 = true;
            }
        }
        if (options.hosts) |hosts_file| {
            h.loadFromFile(hosts_file) catch |err| {
                if (self.shouldLog(.warn)) {
                    std.debug.print("Warning: Failed to load hosts file '{s}': {}\n", .{ hosts_file, err });
                }
            };
        }
        if (options.dns_rr_ip.len > 0) {
            h.initFromArgs(options.dns_rr_ip) catch |err| {
                if (self.shouldLog(.warn)) {
                    std.debug.print("Warning: Failed to parse dns-rr-ip args: {}\n", .{err});
                }
            };
        }
        h.freeze();
        self.hosts_inst = h;

        // 3. Match logger & RuleEngine initialization
        if (build_info.enable_file_log) {
            if (options.log_dns_match) |log_path| {
                self.match_logger = dnl.MatchLogger.init(allocator, log_path) catch |err| blk: {
                    if (self.shouldLog(.warn)) {
                        std.debug.print("Warning: Failed to open match log file '{s}': {}\n", .{ log_path, err });
                    }
                    break :blk null;
                };
            }
        }

        var re = try dnl.RuleEngine.init(allocator);
        errdefer if (self.rule_engine == null) {
            re.setLogger(null);
            re.deinit();
        };
        re.adblock.setStorePatterns(self.match_logger != null);
        re.routing.setStorePatterns(self.match_logger != null);
        if (self.match_logger) |ml| {
            re.setLogger(ml);
        }

        const OrderedWatchItem = union(enum) {
            adblock_file: []const u8,
            adblock_domains: []const []const u8,
            routing_file: dnl.hot_reload.RoutingRuleFile,
            routing_inline: dnl.hot_reload.InlineRule,
        };
        var manifest_owned_paths = std.ArrayListUnmanaged([]u8).empty;
        defer {
            for (manifest_owned_paths.items) |p| allocator.free(p);
            manifest_owned_paths.deinit(allocator);
        }
        var ordered_watch = std.ArrayListUnmanaged(OrderedWatchItem).empty;
        defer ordered_watch.deinit(allocator);
        var seen_adblock = std.ArrayListUnmanaged([]const u8).empty;
        defer seen_adblock.deinit(allocator);
        var seen_routing_paths = std.ArrayListUnmanaged([]const u8).empty;
        defer seen_routing_paths.deinit(allocator);
        var has_watch_files = false;

        const recordAdblockFile = struct {
            fn add(
                alloc: std.mem.Allocator,
                seen: *std.ArrayListUnmanaged([]const u8),
                ordered: *std.ArrayListUnmanaged(OrderedWatchItem),
                has_files: *bool,
                path: []const u8,
            ) !void {
                for (seen.items) |existing| {
                    if (std.mem.eql(u8, existing, path)) return;
                }
                try seen.append(alloc, path);
                try ordered.append(alloc, .{ .adblock_file = path });
                has_files.* = true;
            }
        }.add;

        const recordRoutingFile = struct {
            fn add(
                alloc: std.mem.Allocator,
                seen_paths: *std.ArrayListUnmanaged([]const u8),
                ordered: *std.ArrayListUnmanaged(OrderedWatchItem),
                has_files: *bool,
                path: []const u8,
                rule_tag: Tag,
            ) !void {
                try appendStrUnique(alloc, seen_paths, path);
                for (ordered.items) |item| {
                    switch (item) {
                        .routing_file => |rf| {
                            if (rf.tag.eql(rule_tag) and std.mem.eql(u8, rf.path, path)) return;
                        },
                        else => {},
                    }
                }
                try ordered.append(alloc, .{ .routing_file = .{ .path = path, .tag = rule_tag } });
                has_files.* = true;
            }
        }.add;

        // Pre-register custom groups from CLI and config so all rule tag lookups succeed
        for (options.groups) |gname| {
            _ = tag.Tag.register(gname) catch {};
        }
        for (options.group_dnl) |entry| {
            if (splitTagEntry(entry)) |kv| {
                _ = tag.Tag.register(kv.tag) catch {};
            }
        }
        for (options.group_upstream) |entry| {
            if (splitTagEntry(entry)) |kv| {
                _ = tag.Tag.register(kv.tag) catch {};
            }
        }
        for (options.group_sets) |entry| {
            if (splitTagEntry(entry)) |kv| {
                _ = tag.Tag.register(kv.tag) catch {};
            }
        }
        if (options.parsed_config) |cfg| {
            for (cfg.custom_groups) |g| {
                _ = tag.Tag.register(g.name) catch {};
            }
        }

        // Initialize web rules BEFORE loading rules so missing/stale files are fetched first
        if (options.parsed_config) |cfg| {
            if (build_info.enable_web_rule and cfg.web_rules.len > 0) {
                web_rule.initAndSpawn(allocator, cfg.web_rules, options.user_agent) catch |err| {
                    if (self.shouldLog(.warn)) {
                        std.debug.print("Warning: Failed to initialize web rules: {}\n", .{err});
                    }
                };
            }
        }

        // Load adblock lists in exact declaration order (remote web_rules have already been fetched above)
        for (options.adblock_file) |entry| {
            var it = std.mem.splitScalar(u8, entry, ',');
            while (it.next()) |raw_f| {
                const f = std.mem.trim(u8, raw_f, " \t");
                if (f.len == 0) continue;
                re.loadAdblockFile(f) catch |err| {
                    if (self.shouldLog(.warn)) {
                        std.debug.print("Warning: Failed to load adblock file '{s}': {}\n", .{ f, err });
                    }
                };
                try recordAdblockFile(allocator, &seen_adblock, &ordered_watch, &has_watch_files, f);
            }
        }

        // Load routing rules: --upstream-rule disables legacy --chnlist-file/--gfwlist-file/--group-dnl
        const has_upstream_rules = options.has_upstream_rule or options.upstream_rule_files.len > 0;
        const upstream_entries = if (options.upstream_rule_entries.len > 0) options.upstream_rule_entries else options.upstream_rule_files;

        if (has_upstream_rules) {
            for (upstream_entries) |rule_entry| {
                const parsed_direct: ?struct { file: []const u8, tag: []const u8 } = blk: {
                    if (std.mem.indexOfScalar(u8, rule_entry, '@') != null) {
                        if (parseRuleLine(rule_entry)) |r| break :blk .{ .file = r.file, .tag = r.tag };
                    }
                    const has_win_drive = rule_entry.len >= 2 and std.ascii.isAlphabetic(rule_entry[0]) and rule_entry[1] == ':';
                    if (!std.mem.startsWith(u8, rule_entry, "inline:") and !has_win_drive) {
                        if (splitTagEntry(rule_entry)) |kv| {
                            const f = std.mem.trim(u8, kv.val, " \t\r\n");
                            const t = std.mem.trim(u8, kv.tag, " \t\r\n");
                            if (f.len > 0 and t.len > 0) break :blk .{ .file = f, .tag = t };
                        }
                    }
                    if (parseRuleLine(rule_entry)) |r| break :blk .{ .file = r.file, .tag = r.tag };
                    break :blk null;
                };

                if (parsed_direct) |direct_rule| {
                    var f_it = std.mem.splitScalar(u8, direct_rule.file, ',');
                    while (f_it.next()) |raw_f| {
                        const f = std.mem.trim(u8, raw_f, " \t\r\n");
                        if (f.len == 0) continue;

                        const resolved_spec = try resolveRulePath(allocator, f, options.workspace, ".");
                        manifest_owned_paths.append(allocator, resolved_spec) catch |err| {
                            allocator.free(resolved_spec);
                            return err;
                        };

                        _ = tag.Tag.register(direct_rule.tag) catch {};
                        const rule_tag = tag.Tag.fromName(direct_rule.tag) orelse continue;

                        if (rule_tag.eql(Tag.Adblock)) {
                            re.loadAdblockFile(resolved_spec) catch |err| {
                                if (self.shouldLog(.warn)) {
                                    std.debug.print("Warning: Failed to load adblock upstream-rule '{s}': {}\n", .{ resolved_spec, err });
                                }
                            };
                            try recordAdblockFile(allocator, &seen_adblock, &ordered_watch, &has_watch_files, resolved_spec);
                        } else {
                            re.loadRoutingFile(resolved_spec, rule_tag) catch |err| {
                                if (self.shouldLog(.warn)) {
                                    std.debug.print("Warning: Failed to load routing upstream-rule '{s}': {}\n", .{ resolved_spec, err });
                                }
                            };
                            try recordRoutingFile(allocator, &seen_routing_paths, &ordered_watch, &has_watch_files, resolved_spec, rule_tag);
                        }
                    }
                } else {
                    const resolved_manifest = try resolveRulePath(allocator, rule_entry, options.workspace, ".");
                    defer allocator.free(resolved_manifest);
                    const manifest_dir = std.fs.path.dirname(resolved_manifest) orelse ".";

                    const manifest_content = readFileAlloc(allocator, resolved_manifest) catch |err| {
                        if (self.shouldLog(.warn)) {
                            std.debug.print("Warning: Failed to read upstream rule manifest '{s}': {}\n", .{ resolved_manifest, err });
                        }
                        continue;
                    };
                    defer allocator.free(manifest_content);

                    var line_it = std.mem.splitScalar(u8, manifest_content, '\n');
                    while (line_it.next()) |raw_line| {
                        const parsed_line = parseRuleLine(raw_line) orelse continue;

                        _ = tag.Tag.register(parsed_line.tag) catch {};
                        const rule_tag = tag.Tag.fromName(parsed_line.tag) orelse continue;

                        const resolved_spec = try resolveRulePath(allocator, parsed_line.file, options.workspace, manifest_dir);
                        manifest_owned_paths.append(allocator, resolved_spec) catch |err| {
                            allocator.free(resolved_spec);
                            return err;
                        };

                        if (rule_tag.eql(Tag.Adblock)) {
                            re.loadAdblockFile(resolved_spec) catch |err| {
                                if (self.shouldLog(.warn)) {
                                    std.debug.print("Warning: Failed to load adblock manifest entry '{s}': {}\n", .{ resolved_spec, err });
                                }
                            };
                            try recordAdblockFile(allocator, &seen_adblock, &ordered_watch, &has_watch_files, resolved_spec);
                        } else {
                            re.loadRoutingFile(resolved_spec, rule_tag) catch |err| {
                                if (self.shouldLog(.warn)) {
                                    std.debug.print("Warning: Failed to load routing manifest entry '{s}': {}\n", .{ resolved_spec, err });
                                }
                            };
                            try recordRoutingFile(allocator, &seen_routing_paths, &ordered_watch, &has_watch_files, resolved_spec, rule_tag);
                        }
                    }
                }
            }
        } else {
            // Legacy priority: group_dnl first, then gfwlist/chnlist ordered by chnlist_first (-M)
            for (options.group_dnl) |entry| {
                if (splitTagEntry(entry)) |kv| {
                    const group_tag = tag.Tag.fromName(kv.tag) orelse continue;
                    var f_it = std.mem.splitScalar(u8, kv.val, ',');
                    while (f_it.next()) |raw_f| {
                        const f = std.mem.trim(u8, raw_f, " \t");
                        if (f.len == 0) continue;
                        if (group_tag.eql(Tag.Adblock)) {
                            re.loadAdblockFile(f) catch |err| {
                                if (self.shouldLog(.warn)) {
                                    std.debug.print("Warning: Failed to load adblock group-dnl '{s}': {}\n", .{ f, err });
                                }
                            };
                            try recordAdblockFile(allocator, &seen_adblock, &ordered_watch, &has_watch_files, f);
                        } else {
                            re.loadRoutingFile(f, group_tag) catch |err| {
                                if (self.shouldLog(.warn)) {
                                    std.debug.print("Warning: Failed to load group-dnl file '{s}' for tag '{s}': {}\n", .{ f, kv.tag, err });
                                }
                            };
                            try recordRoutingFile(allocator, &seen_routing_paths, &ordered_watch, &has_watch_files, f, group_tag);
                        }
                    }
                }
            }

            const loadChnFn = struct {
                fn load(
                    app: *PolarApp,
                    alloc: std.mem.Allocator,
                    engine: *dnl.RuleEngine,
                    seen_paths: *std.ArrayListUnmanaged([]const u8),
                    ordered: *std.ArrayListUnmanaged(OrderedWatchItem),
                    has_files: *bool,
                    files: []const []const u8,
                    record_fn: *const fn (std.mem.Allocator, *std.ArrayListUnmanaged([]const u8), *std.ArrayListUnmanaged(OrderedWatchItem), *bool, []const u8, Tag) anyerror!void,
                ) !void {
                    for (files) |entry| {
                        var f_it = std.mem.splitScalar(u8, entry, ',');
                        while (f_it.next()) |raw_f| {
                            const f = std.mem.trim(u8, raw_f, " \t");
                            if (f.len == 0) continue;
                            engine.loadRoutingFile(f, Tag.Direct) catch |err| {
                                if (app.shouldLog(.warn)) {
                                    std.debug.print("Warning: Failed to load chnlist file '{s}': {}\n", .{ f, err });
                                }
                            };
                            try record_fn(alloc, seen_paths, ordered, has_files, f, Tag.Direct);
                        }
                    }
                }
            }.load;

            const loadGfwFn = struct {
                fn load(
                    app: *PolarApp,
                    alloc: std.mem.Allocator,
                    engine: *dnl.RuleEngine,
                    seen_paths: *std.ArrayListUnmanaged([]const u8),
                    ordered: *std.ArrayListUnmanaged(OrderedWatchItem),
                    has_files: *bool,
                    files: []const []const u8,
                    record_fn: *const fn (std.mem.Allocator, *std.ArrayListUnmanaged([]const u8), *std.ArrayListUnmanaged(OrderedWatchItem), *bool, []const u8, Tag) anyerror!void,
                ) !void {
                    for (files) |entry| {
                        var f_it = std.mem.splitScalar(u8, entry, ',');
                        while (f_it.next()) |raw_f| {
                            const f = std.mem.trim(u8, raw_f, " \t");
                            if (f.len == 0) continue;
                            engine.loadRoutingFile(f, Tag.Proxy) catch |err| {
                                if (app.shouldLog(.warn)) {
                                    std.debug.print("Warning: Failed to load gfwlist file '{s}': {}\n", .{ f, err });
                                }
                            };
                            try record_fn(alloc, seen_paths, ordered, has_files, f, Tag.Proxy);
                        }
                    }
                }
            }.load;

            if (options.chnlist_first) {
                try loadChnFn(self, allocator, &re, &seen_routing_paths, &ordered_watch, &has_watch_files, options.chnlist_file, recordRoutingFile);
                try loadGfwFn(self, allocator, &re, &seen_routing_paths, &ordered_watch, &has_watch_files, options.gfwlist_file, recordRoutingFile);
            } else {
                try loadGfwFn(self, allocator, &re, &seen_routing_paths, &ordered_watch, &has_watch_files, options.gfwlist_file, recordRoutingFile);
                try loadChnFn(self, allocator, &re, &seen_routing_paths, &ordered_watch, &has_watch_files, options.chnlist_file, recordRoutingFile);
            }
        }

        // Load rules from structured config if present (preserving exact top-to-bottom declaration priority)
        if (options.parsed_config) |cfg| {
            if (cfg.adblock_domains.len > 0) {
                try ordered_watch.append(allocator, .{ .adblock_domains = cfg.adblock_domains });
                for (cfg.adblock_domains) |d| {
                    re.parseContent(&re.adblock, d, Tag.Adblock, false, true) catch |err| {
                        if (self.shouldLog(.warn)) {
                            std.debug.print("Warning: Failed to parse inline adblock domain '{s}': {}\n", .{ d, err });
                        }
                    };
                }
            }

            if (!has_upstream_rules) {
                for (cfg.rules) |r| {
                    if (r.rule_type == .Default) continue;
                    _ = tag.Tag.register(r.tag) catch {};
                    const rule_t = tag.Tag.fromName(r.tag) orelse Tag.Direct;
                    const is_adblock = rule_t.eql(Tag.Adblock);
                    const target_matcher = if (is_adblock) &re.adblock else &re.routing;
                    if (r.path) |p| {
                        if (is_adblock) {
                            re.loadAdblockFile(p) catch |err| {
                                if (self.shouldLog(.warn)) {
                                    std.debug.print("Warning: Failed to load adblock rule file '{s}': {}\n", .{ p, err });
                                }
                            };
                            try recordAdblockFile(allocator, &seen_adblock, &ordered_watch, &has_watch_files, p);
                        } else {
                            re.loadRoutingFile(p, rule_t) catch |err| {
                                if (self.shouldLog(.warn)) {
                                    std.debug.print("Warning: Failed to load routing rule file '{s}': {}\n", .{ p, err });
                                }
                            };
                            try recordRoutingFile(allocator, &seen_routing_paths, &ordered_watch, &has_watch_files, p, rule_t);
                        }
                    }
                    if (r.domains.len > 0) {
                        if (is_adblock) {
                            try ordered_watch.append(allocator, .{ .adblock_domains = r.domains });
                        } else {
                            try ordered_watch.append(allocator, .{ .routing_inline = .{ .domains = r.domains, .tag = rule_t } });
                        }
                        for (r.domains) |d| {
                            re.parseContent(target_matcher, d, rule_t, false, is_adblock) catch |err| {
                                if (self.shouldLog(.warn)) {
                                    std.debug.print("Warning: Failed to parse inline rule domain '{s}': {}\n", .{ d, err });
                                }
                            };
                        }
                    }
                }
            }

            // Fallback for any standalone web_rules not already loaded via options.adblock_file or cfg.rules
            for (cfg.web_rules) |w| {
                _ = tag.Tag.register(w.tag) catch {};
                const rule_t = tag.Tag.fromName(w.tag) orelse Tag.Direct;
                const is_adblock = rule_t.eql(Tag.Adblock);
                if (w.path.len > 0) {
                    if (is_adblock) {
                        var already_loaded = false;
                        for (seen_adblock.items) |existing| {
                            if (std.mem.eql(u8, existing, w.path)) {
                                already_loaded = true;
                                break;
                            }
                        }
                        if (!already_loaded) {
                            re.loadAdblockFile(w.path) catch |err| {
                                if (self.shouldLog(.warn)) {
                                    std.debug.print("Warning: Failed to load adblock web_rule file '{s}': {}\n", .{ w.path, err });
                                }
                            };
                            try recordAdblockFile(allocator, &seen_adblock, &ordered_watch, &has_watch_files, w.path);
                        }
                    } else if (!has_upstream_rules) {
                        var already_loaded = false;
                        for (seen_routing_paths.items) |existing| {
                            if (std.mem.eql(u8, existing, w.path)) {
                                already_loaded = true;
                                break;
                            }
                        }
                        if (!already_loaded) {
                            re.loadRoutingFile(w.path, rule_t) catch |err| {
                                if (self.shouldLog(.warn)) {
                                    std.debug.print("Warning: Failed to load routing web_rule file '{s}': {}\n", .{ w.path, err });
                                }
                            };
                            try recordRoutingFile(allocator, &seen_routing_paths, &ordered_watch, &has_watch_files, w.path, rule_t);
                        }
                    }
                }
            }
        }
        re.adblock.compact();
        re.routing.compact();
        self.rule_engine = re;

        if (has_watch_files and (build_info.enable_hot_reload or (build_info.enable_web_rule and options.parsed_config != null and options.parsed_config.?.web_rules.len > 0))) {
            if (dnl.hot_reload.HotReloadWatcher.initEmpty(allocator, &self.rule_engine.?)) |hr| {
                self.hot_reload_watcher = hr;
                for (ordered_watch.items) |item| {
                    switch (item) {
                        .adblock_file => |p| hr.addAdblockFile(p) catch |err| {
                            if (self.shouldLog(.warn)) {
                                std.debug.print("Warning: Failed to watch adblock file '{s}': {}\n", .{ p, err });
                            }
                        },
                        .adblock_domains => |ds| hr.addInlineAdblockDomains(ds) catch |err| {
                            if (self.shouldLog(.warn)) {
                                std.debug.print("Warning: Failed to register inline adblock domains for hot reload: {}\n", .{err});
                            }
                        },
                        .routing_file => |rf| hr.addRoutingFile(rf.path, rf.tag) catch |err| {
                            if (self.shouldLog(.warn)) {
                                std.debug.print("Warning: Failed to watch routing file '{s}': {}\n", .{ rf.path, err });
                            }
                        },
                        .routing_inline => |ir| hr.addInlineRoutingRule(ir) catch |err| {
                            if (self.shouldLog(.warn)) {
                                std.debug.print("Warning: Failed to register inline routing rule for hot reload: {}\n", .{err});
                            }
                        },
                    }
                }
            } else |err| {
                if (self.shouldLog(.warn)) {
                    std.debug.print("Warning: Failed to start hot reload watcher: {}\n", .{err});
                }
            }
        }

        // 4. DNS Cache initialization (with min/max TTL clamps)
        if (options.cache_size > 0) {
            const dc = try cache.DnsCache.initWithClamps(
                allocator,
                options.cache_size,
                options.cache_stale,
                options.cache_refresh,
                options.cache_nodata_ttl,
                options.cache_min_ttl,
                options.cache_max_ttl,
            );

            if (options.cache_db) |db_path| {
                dc.loadFromDb(db_path) catch |err| {
                    if (self.shouldLog(.info)) {
                        std.debug.print("Notice: Could not load cache database '{s}': {}\n", .{ db_path, err });
                    }
                };
            }
            self.dns_cache = dc;
        }
        self.cache_ignore = options.cache_ignore;

        // Register hot-reload callback and start watcher after dns_cache is initialized
        // to avoid startup data race and missed cache invalidation
        if (self.hot_reload_watcher) |hr| {
            hr.setOnReload(@ptrCast(self), onRulesHotReload);
            if (build_info.enable_hot_reload) {
                hr.start() catch |err| {
                    if (self.shouldLog(.warn)) {
                        std.debug.print("Warning: Failed to start hot reload watcher thread: {}\n", .{err});
                    }
                };
            }
        }

        // Register web-rule refresh callback after dns_cache is initialized to avoid startup data race
        if (options.parsed_config) |cfg| {
            if (build_info.enable_web_rule and cfg.web_rules.len > 0) {
                web_rule.setOnRefresh(@ptrCast(self), onWebRuleRefresh);
            }
        }

        // 5. IPSet / NFTables initialization
        if (build_info.enable_ipset) {
            if (options.no_ipset_blacklist) {
                ipset.disableBlacklist();
            }

            var dir_targets = std.ArrayListUnmanaged(ipset.SetTarget).empty;
            errdefer {
                for (dir_targets.items) |tgt| allocator.destroy(tgt.fail_state);
                dir_targets.deinit(allocator);
            }
            for (options.direct_sets) |set_str| {
                if (ipset.SetTarget.parse(allocator, set_str)) |tgt| {
                    dir_targets.append(allocator, tgt) catch |err| {
                        allocator.destroy(tgt.fail_state);
                        return err;
                    };
                }
            }
            self.direct_sets = try dir_targets.toOwnedSlice(allocator);

            var prx_targets = std.ArrayListUnmanaged(ipset.SetTarget).empty;
            errdefer {
                for (prx_targets.items) |tgt| allocator.destroy(tgt.fail_state);
                prx_targets.deinit(allocator);
            }
            for (options.proxy_sets) |set_str| {
                if (ipset.SetTarget.parse(allocator, set_str)) |tgt| {
                    prx_targets.append(allocator, tgt) catch |err| {
                        allocator.destroy(tgt.fail_state);
                        return err;
                    };
                }
            }
            self.proxy_sets = try prx_targets.toOwnedSlice(allocator);
        }

        // 6. Upstream Pool Manager initialization
        const upstream_idle_timeout_ms: u64 = if (!options.tcp_idle_timeout_ms_explicit and options.rtt_probe_interval > 0)
            @max(@as(u64, options.tcp_idle_timeout_ms), (options.rtt_probe_interval *| 1000) +| 5000)
        else
            options.tcp_idle_timeout_ms;
        const up_mgr = try upstream.UpstreamPoolManager.init(allocator, .{
            .timeout_ms = options.timeout_ms,
            .out_mark = options.out_mark,
            .max_conns_per_upstream = options.max_upstream_conns,
            .idle_timeout_ms = upstream_idle_timeout_ms,
            .quic_idle_timeout_ms = options.quic_idle_timeout_ms,
            .socket_buffer_size = options.socket_buffer_size,
            .h3_profile = options.h3_profile,
            .h3_low_memory = options.h3_low_memory,
            .repeat_times = options.repeat_times,
            .cert_verify = options.cert_verify,
            .ca_certs = options.ca_certs,
            .user_agent = options.user_agent,
            .rtt_samples = options.rtt_samples,
            .rtt_failure_penalty = options.rtt_failure_penalty,
            .thread_stack_size = self.effectiveThreadStackSize(),
        });
        self.upstream_pool = up_mgr;
        up_mgr.setRepeatTimes(options.repeat_times);
        up_mgr.setBootstrapSources(if (self.hosts_inst != null) &self.hosts_inst.? else null, self.dns_cache);

        // Add Direct upstreams (default: 114.114.114.114 if omitted)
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
        } else if (options.parsed_config != null and options.parsed_config.?.direct_servers.len > 0) {
            for (options.parsed_config.?.direct_servers) |srv| {
                if (upstream.transport.parseUpstream(srv)) |up| {
                    try up_mgr.addGroupUpstream(Tag.Direct, up);
                }
            }
        } else {
            if (upstream.transport.parseUpstream("114.114.114.114")) |up| {
                try up_mgr.addGroupUpstream(Tag.Direct, up);
            }
        }
        up_mgr.setGroupAllMode(Tag.Direct, options.direct_dns_all);

        // Add Proxy upstreams (default: 8.8.8.8 if omitted)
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
        } else if (options.parsed_config != null and options.parsed_config.?.proxy_servers.len > 0) {
            for (options.parsed_config.?.proxy_servers) |srv| {
                if (upstream.transport.parseUpstream(srv)) |up| {
                    try up_mgr.addGroupUpstream(Tag.Proxy, up);
                }
            }
        } else {
            if (upstream.transport.parseUpstream("8.8.8.8")) |up| {
                try up_mgr.addGroupUpstream(Tag.Proxy, up);
            }
        }
        up_mgr.setGroupAllMode(Tag.Proxy, options.proxy_dns_all);

        // Add Fallback upstreams (bootstrap DNS resolvers; UDP/TCP only, default: 114.114.114.114 if omitted)
        const addValidFallback = struct {
            fn add(mgr: *upstream.UpstreamPoolManager, srv: []const u8, app: *PolarApp) !void {
                if (upstream.transport.parseUpstream(srv)) |up| {
                    switch (up) {
                        .udp, .tcp, .udp_and_tcp => try mgr.addFallbackUpstream(up),
                        else => if (app.shouldLog(.warn)) {
                            std.debug.print("Warning: Ignoring unsupported --fallback-dns upstream '{s}' (only UDP/TCP IP literals supported).\n", .{srv});
                        },
                    }
                }
            }
        }.add;

        if (options.fallback_dns) |fdns| {
            var it = std.mem.splitScalar(u8, fdns, ',');
            while (it.next()) |srv| {
                const trimmed = std.mem.trim(u8, srv, " \t");
                if (trimmed.len > 0) {
                    try addValidFallback(up_mgr, trimmed, self);
                }
            }
        } else if (options.parsed_config != null and options.parsed_config.?.fallback_servers.len > 0) {
            for (options.parsed_config.?.fallback_servers) |srv| {
                try addValidFallback(up_mgr, srv, self);
            }
        } else {
            try addValidFallback(up_mgr, "114.114.114.114", self);
        }
        up_mgr.setFallbackAllMode(options.fallback_dns_all);

        // Add Custom Groups upstreams and ipsets from parsed config
        if (options.parsed_config) |cfg| {
            for (cfg.custom_groups) |g| {
                const group_tag = tag.Tag.register(g.name) catch |err| {
                    if (self.shouldLog(.warn)) {
                        std.debug.print("Warning: Failed to register custom group tag '{s}': {}\n", .{ g.name, err });
                    }
                    continue;
                };
                for (g.servers) |srv| {
                    if (upstream.transport.parseUpstream(srv)) |up| {
                        try up_mgr.addGroupUpstream(group_tag, up);
                    }
                }
                const group_all = if (@hasField(config.UpstreamGroupConfig, "all_explicit"))
                    (if (g.all_explicit) g.all else options.group_upstream_all)
                else if (@TypeOf(g.all) == ?bool)
                    (g.all orelse options.group_upstream_all)
                else
                    (g.all or options.group_upstream_all);
                up_mgr.setGroupAllMode(group_tag, group_all);

                if (build_info.enable_ipset and g.sets.len > 0) {
                    var grp_targets = std.ArrayListUnmanaged(ipset.SetTarget).empty;
                    errdefer {
                        for (grp_targets.items) |tgt| allocator.destroy(tgt.fail_state);
                        grp_targets.deinit(allocator);
                    }
                    const existing = self.custom_group_sets[group_tag.int()];
                    if (existing.len > 0) {
                        try grp_targets.appendSlice(allocator, existing);
                        self.custom_group_sets[group_tag.int()] = &.{};
                        allocator.free(existing);
                    }
                    for (g.sets) |set_str| {
                        if (ipset.SetTarget.parse(allocator, set_str)) |tgt| {
                            grp_targets.append(allocator, tgt) catch |err| {
                                allocator.destroy(tgt.fail_state);
                                return err;
                            };
                        }
                    }
                    if (grp_targets.items.len > 0) {
                        self.custom_group_sets[group_tag.int()] = try grp_targets.toOwnedSlice(allocator);
                    }
                }
            }
        }

        // Add Custom Groups upstreams and ipsets from CLI options (supports '=' and ':')
        for (options.group_upstream) |entry| {
            if (splitTagEntry(entry)) |kv| {
                const group_tag = tag.Tag.register(kv.tag) catch |err| {
                    if (self.shouldLog(.warn)) {
                        std.debug.print("Warning: Failed to register custom group tag '{s}': {}\n", .{ kv.tag, err });
                    }
                    continue;
                };
                var it = std.mem.splitScalar(u8, kv.val, ',');
                while (it.next()) |srv_raw| {
                    const srv = std.mem.trim(u8, srv_raw, " \t");
                    if (srv.len > 0) {
                        if (upstream.transport.parseUpstream(srv)) |up| {
                            try up_mgr.addGroupUpstream(group_tag, up);
                        }
                    }
                }
                var has_explicit_false = false;
                if (options.parsed_config) |cfg| {
                    for (cfg.custom_groups) |g| {
                        if (std.mem.eql(u8, g.name, kv.tag) and g.all_explicit and !g.all) {
                            has_explicit_false = true;
                            break;
                        }
                    }
                }
                if (options.group_upstream_all and !has_explicit_false) {
                    up_mgr.setGroupAllMode(group_tag, true);
                }
            }
        }

        if (build_info.enable_ipset) {
            for (options.group_sets) |entry| {
                if (splitTagEntry(entry)) |kv| {
                    const group_tag = tag.Tag.register(kv.tag) catch |err| {
                        if (self.shouldLog(.warn)) {
                            std.debug.print("Warning: Failed to register custom group tag '{s}': {}\n", .{ kv.tag, err });
                        }
                        continue;
                    };
                    var grp_targets = std.ArrayListUnmanaged(ipset.SetTarget).empty;
                    errdefer {
                        for (grp_targets.items) |tgt| allocator.destroy(tgt.fail_state);
                        grp_targets.deinit(allocator);
                    }
                    const existing = self.custom_group_sets[group_tag.int()];
                    if (existing.len > 0) {
                        try grp_targets.appendSlice(allocator, existing);
                        self.custom_group_sets[group_tag.int()] = &.{};
                        allocator.free(existing);
                    }
                    var it = std.mem.splitScalar(u8, kv.val, ',');
                    while (it.next()) |s| {
                        const trimmed = std.mem.trim(u8, s, " \t");
                        if (trimmed.len > 0) {
                            if (ipset.SetTarget.parse(allocator, trimmed)) |tgt| {
                                grp_targets.append(allocator, tgt) catch |err| {
                                    allocator.destroy(tgt.fail_state);
                                    return err;
                                };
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

        if (build_info.enable_ipset) {
            var any_sets = self.direct_sets.len > 0 or self.proxy_sets.len > 0;
            if (!any_sets) {
                for (self.custom_group_sets) |sets| {
                    if (sets.len > 0) {
                        any_sets = true;
                        break;
                    }
                }
            }
            self.has_ipset_targets = any_sets;
            if (any_sets) {
                if (@hasDecl(ipset, "initWorker")) {
                    ipset.initWorker() catch |err| {
                        if (self.shouldLog(.warn)) {
                            std.debug.print("Warning: Failed to init ipset worker: {}\n", .{err});
                        }
                    };
                } else if (@hasDecl(ipset, "ensureWorkerStarted")) {
                    ipset.ensureWorkerStarted();
                }
            }
        }

        if (comptime !@import("builtin").is_test) {
            if (self.shouldLog(.warn)) {
                const checker = struct {
                    fn isUnverified(up: upstream.UpstreamProtocol, global_verify: bool) bool {
                        const is_enc = switch (up) {
                            .dot, .doq, .doh_h3 => true,
                            .doh => |doh_ep| std.ascii.startsWithIgnoreCase(doh_ep.url, "https://"),
                            else => false,
                        };
                        if (!is_enc) return false;
                        const o = up.options();
                        return if (o.cert_verify_set) !o.cert_verify else !global_verify;
                    }
                };
                var any_unverified = false;
                up_mgr.lock.lock();
                defer up_mgr.lock.unlock();
                for (up_mgr.direct_group.upstreams.items) |u| {
                    if (checker.isUnverified(u, options.cert_verify)) {
                        any_unverified = true;
                        break;
                    }
                }
                if (!any_unverified) {
                    for (up_mgr.proxy_group.upstreams.items) |u| {
                        if (checker.isUnverified(u, options.cert_verify)) {
                            any_unverified = true;
                            break;
                        }
                    }
                }
                if (!any_unverified) {
                    for (up_mgr.fallback_upstreams.items) |u| {
                        if (checker.isUnverified(u, options.cert_verify)) {
                            any_unverified = true;
                            break;
                        }
                    }
                }
                if (!any_unverified) {
                    var git = up_mgr.custom_groups.valueIterator();
                    while (git.next()) |cg| {
                        for (cg.upstreams.items) |u| {
                            if (checker.isUnverified(u, options.cert_verify)) {
                                any_unverified = true;
                                break;
                            }
                        }
                        if (any_unverified) break;
                    }
                }
                if (any_unverified) {
                    std.debug.print("Warning: Encrypted upstreams configured without TLS certificate verification (cert_verify = false); set #ca= or cert_verify = true to prevent MITM attacks.\n", .{});
                }
            }
        }

        // Precompute tag-ID-indexed filter tables (O(1) hot-path lookup without Tag.name())
        if (options.no_ipv6) |no_ip6| {
            if (isAllOrTrue(no_ip6)) {
                @memset(&self.no_ipv6_tags, true);
            } else {
                var it = std.mem.splitScalar(u8, no_ip6, ',');
                while (it.next()) |item| {
                    const raw_trimmed = std.mem.trim(u8, item, " \t");
                    const trimmed = if (raw_trimmed.len >= 4 and std.ascii.eqlIgnoreCase(raw_trimmed[0..4], "tag:"))
                        std.mem.trim(u8, raw_trimmed[4..], " \t")
                    else
                        raw_trimmed;
                    if (trimmed.len == 0) continue;
                    if (tag.Tag.fromNameIgnoreCase(trimmed)) |t| {
                        self.no_ipv6_tags[t.int()] = true;
                    }
                }
            }
        }
        if (options.parsed_config) |cfg| {
            if (cfg.direct_no_ipv6) self.no_ipv6_tags[tag.TAG_DIRECT] = true;
            if (cfg.proxy_no_ipv6) self.no_ipv6_tags[tag.TAG_PROXY] = true;
            self.group_filter_qtype[tag.TAG_DIRECT] = cfg.direct_filter_qtype;
            self.group_filter_qtype[tag.TAG_PROXY] = cfg.proxy_filter_qtype;
            for (cfg.custom_groups) |g| {
                if (tag.Tag.fromName(g.name)) |gt| {
                    if (g.no_ipv6) self.no_ipv6_tags[gt.int()] = true;
                    self.group_filter_qtype[gt.int()] = g.filter_qtype;
                }
            }
        }

        // 7. Configure Socket Keys for Listener Manager
        var targets = std.ArrayListUnmanaged(SocketKey).empty;
        defer targets.deinit(allocator);

        // Automatically include loopback "lo" when explicit interfaces are specified (unless excluded)
        var effective_ifaces = try buildEffectiveIfaces(allocator, options.interface, options.except_interface);
        defer effective_ifaces.deinit(allocator);

        const tls_ifaces_raw = if (options.tls_interface.len > 0) options.tls_interface else options.interface;
        const tls_except = if (options.tls_except_interface.len > 0) options.tls_except_interface else options.except_interface;
        var effective_tls_ifaces = try buildEffectiveIfaces(allocator, tls_ifaces_raw, tls_except);
        defer effective_tls_ifaces.deinit(allocator);

        const any_tls_enabled = options.enable_dot or options.enable_doh or options.enable_doh3 or options.enable_doq;
        const tls_has_override = options.tls_bind_addr.len > 0 or options.tls_interface.len > 0 or
            options.tls_except_interface.len > 0 or options.tls_bind_interfaces or options.tls_bind_dynamic;
        const tls_bind_ifaces = if (options.tls_bind_interfaces) true else if (!tls_has_override) options.bind_interfaces else false;
        const tls_bind_dyn = if (options.tls_bind_dynamic) true else if (!tls_has_override) options.bind_dynamic else false;

        const should_expand_plain = effective_ifaces.items.len > 0 or options.bind_interfaces or options.bind_dynamic;
        const should_expand_tls = any_tls_enabled and (effective_tls_ifaces.items.len > 0 or tls_bind_ifaces or tls_bind_dyn);
        const need_initial_addrs = should_expand_plain or should_expand_tls;
        const initial_addrs: ?[]iface_watcher.NetEvent = if (need_initial_addrs)
            iface_watcher.queryInitialAddresses(allocator) catch null
        else
            null;
        defer if (initial_addrs) |ia| allocator.free(ia);

        // Add explicit listen targets (-L / --listen)
        for (options.listen) |listen_str| {
            if (std.mem.startsWith(u8, listen_str, "unix:")) {
                try appendSocketKeyUnique(allocator, &targets, SocketKey.initUnix(listen_str["unix:".len..], true));
            } else if (std.mem.startsWith(u8, listen_str, "unixgram:")) {
                try appendSocketKeyUnique(allocator, &targets, SocketKey.initUnix(listen_str["unixgram:".len..], false));
            } else {
                if (SocketAddr.parse(listen_str, 53)) |sa| {
                    if (options.no_ipv6_link_local and sa.ip.isIpv6LinkLocal()) continue;
                    try appendSocketKeyUnique(allocator, &targets, SocketKey.initIp(sa, .PlainUdp, null));
                    if (!options.udp_only) {
                        try appendSocketKeyUnique(allocator, &targets, SocketKey.initIp(sa, .PlainTcp, null));
                    }
                }
            }
        }

        // Add plain bind_addr + bind_port targets (also process unix:/unixgram: in bind_addr even if bind_port is empty when -L is set)
        if (options.bind_port.len > 0 or options.bind_addr.len > 0) {
            var plain_specs_buf: [2]ProtoPortSpec = undefined;
            var plain_specs_len: usize = 0;
            plain_specs_buf[plain_specs_len] = .{ .proto = .PlainUdp, .ports = options.bind_port };
            plain_specs_len += 1;
            if (!options.udp_only) {
                plain_specs_buf[plain_specs_len] = .{ .proto = .PlainTcp, .ports = options.bind_port };
                plain_specs_len += 1;
            }
            try appendIpProtoTargets(
                allocator,
                &targets,
                options.bind_addr,
                true,
                plain_specs_buf[0..plain_specs_len],
                options.no_ipv6_link_local,
                options.bind_interfaces,
                options.bind_dynamic,
                initial_addrs,
                effective_ifaces.items,
                options.except_interface,
            );

            var has_explicit_wildcard_plain = false;
            for (options.bind_addr) |addr_str| {
                if (IpAddr.parse(addr_str)) |ip| {
                    if (isWildcardAddr(ip)) {
                        has_explicit_wildcard_plain = true;
                        break;
                    }
                } else if (SocketAddr.parse(addr_str, 0)) |sa| {
                    if (isWildcardAddr(sa.ip)) {
                        has_explicit_wildcard_plain = true;
                        break;
                    }
                }
            }

            if (should_expand_plain and !has_explicit_wildcard_plain and initial_addrs != null) {
                for (initial_addrs.?) |ev| {
                    switch (ev) {
                        .AddressAdded => |add| {
                            if (add.is_deprecated) continue;
                            if (options.no_ipv6_link_local and add.addr.isIpv6LinkLocal()) continue;
                            const dev = add.getIface();
                            if (isIfaceExcluded(dev, options.except_interface)) continue;
                            if (effective_ifaces.items.len > 0 and !utils.isInterfaceAllowed(dev, effective_ifaces.items)) continue;
                            const iface_arg: ?[]const u8 = if (options.bind_interfaces) dev else null;
                            const ll_scope: ?u32 = if (add.addr.isIpv6LinkLocal() and add.ifindex > 0) add.ifindex else null;
                            for (plain_specs_buf[0..plain_specs_len]) |spec| {
                                for (spec.ports) |p| {
                                    try appendSocketKeyUnique(allocator, &targets, SocketKey.initIp(.{ .ip = add.addr, .port = p, .scope_id = ll_scope }, spec.proto, iface_arg));
                                }
                            }
                        },
                        else => {},
                    }
                }
            }
        }

        // Add TLS / QUIC listener targets ([listeners.tls])
        if (any_tls_enabled) {
            const tls_addrs: []const []const u8 = if (options.tls_bind_addr.len > 0)
                options.tls_bind_addr
            else if (options.bind_addr.len > 0)
                options.bind_addr
            else
                &[_][]const u8{"127.0.0.1"};

            const tls_no_ll = options.no_tls_ipv6_link_local or options.no_ipv6_link_local;
            const default_dot_ports = [_]u16{853};
            const default_doh_ports = [_]u16{443};

            var tls_specs_buf: [4]ProtoPortSpec = undefined;
            var tls_specs_len: usize = 0;
            if (options.enable_dot) {
                tls_specs_buf[tls_specs_len] = .{
                    .proto = .DoT,
                    .ports = if (options.dot_port.len > 0) options.dot_port else &default_dot_ports,
                };
                tls_specs_len += 1;
            }
            if (options.enable_doh) {
                tls_specs_buf[tls_specs_len] = .{
                    .proto = .DoH,
                    .ports = if (options.doh_port.len > 0) options.doh_port else &default_doh_ports,
                };
                tls_specs_len += 1;
            }
            if (options.enable_doh3) {
                tls_specs_buf[tls_specs_len] = .{
                    .proto = .DoH3,
                    .ports = if (options.doh3_port.len > 0) options.doh3_port else &default_doh_ports,
                };
                tls_specs_len += 1;
            }
            if (options.enable_doq) {
                tls_specs_buf[tls_specs_len] = .{
                    .proto = .DoQ,
                    .ports = if (options.doq_port.len > 0) options.doq_port else &default_dot_ports,
                };
                tls_specs_len += 1;
            }

            try appendIpProtoTargets(
                allocator,
                &targets,
                tls_addrs,
                false,
                tls_specs_buf[0..tls_specs_len],
                tls_no_ll,
                tls_bind_ifaces,
                tls_bind_dyn,
                initial_addrs,
                effective_tls_ifaces.items,
                tls_except,
            );

            var has_explicit_wildcard_tls = false;
            for (tls_addrs) |addr_str| {
                if (IpAddr.parse(addr_str)) |ip| {
                    if (isWildcardAddr(ip)) {
                        has_explicit_wildcard_tls = true;
                        break;
                    }
                } else if (SocketAddr.parse(addr_str, 0)) |sa| {
                    if (isWildcardAddr(sa.ip)) {
                        has_explicit_wildcard_tls = true;
                        break;
                    }
                }
            }

            if (should_expand_tls and !has_explicit_wildcard_tls and initial_addrs != null) {
                for (initial_addrs.?) |ev| {
                    switch (ev) {
                        .AddressAdded => |add| {
                            if (add.is_deprecated) continue;
                            if (tls_no_ll and add.addr.isIpv6LinkLocal()) continue;
                            const dev = add.getIface();
                            if (isIfaceExcluded(dev, tls_except)) continue;
                            if (effective_tls_ifaces.items.len > 0 and !utils.isInterfaceAllowed(dev, effective_tls_ifaces.items)) continue;
                            const iface_arg: ?[]const u8 = if (tls_bind_ifaces) dev else null;
                            const ll_scope: ?u32 = if (add.addr.isIpv6LinkLocal() and add.ifindex > 0) add.ifindex else null;
                            for (tls_specs_buf[0..tls_specs_len]) |spec| {
                                for (spec.ports) |p| {
                                    try appendSocketKeyUnique(allocator, &targets, SocketKey.initIp(.{ .ip = add.addr, .port = p, .scope_id = ll_scope }, spec.proto, iface_arg));
                                }
                            }
                        },
                        else => {},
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
            options.max_client_connections,
            queryHandlerCallback,
            @ptrCast(self),
        );
        errdefer if (self.listener_mgr == null) lm.deinit();
        lm.setTlsConfig(.{
            .cert_file = options.cert_file,
            .key_file = options.key_file,
            .cert_pairs = options.cert_pairs,
            .strict_sni = options.strict_sni,
            .enable_tls12 = options.enable_tls12,
            .doh_path = options.doh_path,
            .h3_profile = options.h3_profile,
            .h3_low_memory = options.h3_low_memory,
        }, options.quic_idle_timeout_ms);

        var dyn_allow_v4 = false;
        var dyn_allow_v6 = false;
        for (options.bind_addr) |s| {
            if (IpAddr.parse(s)) |ip| {
                if (ip.isIpv4()) dyn_allow_v4 = true else dyn_allow_v6 = true;
            } else if (SocketAddr.parse(s, 0)) |sa| {
                if (sa.ip.isIpv4()) dyn_allow_v4 = true else dyn_allow_v6 = true;
            }
        }
        if (any_tls_enabled) {
            for (options.tls_bind_addr) |s| {
                if (IpAddr.parse(s)) |ip| {
                    if (ip.isIpv4()) dyn_allow_v4 = true else dyn_allow_v6 = true;
                } else if (SocketAddr.parse(s, 0)) |sa| {
                    if (sa.ip.isIpv4()) dyn_allow_v4 = true else dyn_allow_v6 = true;
                }
            }
        }
        if (effective_ifaces.items.len > 0 or (!dyn_allow_v4 and !dyn_allow_v6)) {
            dyn_allow_v4 = true;
            dyn_allow_v6 = true;
        }
        try lm.setDynamicConfig(.{
            .bind_dynamic = options.bind_dynamic or effective_ifaces.items.len > 0,
            .tls_bind_dynamic = any_tls_enabled and (tls_bind_dyn or effective_tls_ifaces.items.len > 0),
            .bind_interfaces = options.bind_interfaces,
            .tls_bind_interfaces = any_tls_enabled and tls_bind_ifaces,
            .interfaces = effective_ifaces.items,
            .except_interfaces = options.except_interface,
            .tls_interfaces = effective_tls_ifaces.items,
            .tls_except_interfaces = tls_except,
            .no_ipv6_link_local = options.no_ipv6_link_local,
            .no_tls_ipv6_link_local = options.no_tls_ipv6_link_local,
            .allow_ipv4 = dyn_allow_v4,
            .allow_ipv6 = dyn_allow_v6,
        });
        self.listener_mgr = lm;

        // 9. Iface Watcher initialization (if bind_dynamic or tls_bind_dynamic or interface list specified)
        const plain_dyn = options.bind_dynamic or effective_ifaces.items.len > 0;
        const tls_dyn = any_tls_enabled and (tls_bind_dyn or effective_tls_ifaces.items.len > 0);
        if (plain_dyn or tls_dyn) {
            var watch_ifaces = std.ArrayListUnmanaged([]const u8).empty;
            defer watch_ifaces.deinit(allocator);
            var watch_except = std.ArrayListUnmanaged([]const u8).empty;
            defer watch_except.deinit(allocator);

            const plain_watches_all = plain_dyn and effective_ifaces.items.len == 0;
            const tls_watches_all = tls_dyn and effective_tls_ifaces.items.len == 0;
            if (!plain_watches_all and !tls_watches_all) {
                if (plain_dyn) {
                    for (effective_ifaces.items) |dev| try watch_ifaces.append(allocator, dev);
                }
                if (tls_dyn) {
                    for (effective_tls_ifaces.items) |dev| try watch_ifaces.append(allocator, dev);
                }
            }
            if (plain_dyn and tls_dyn) {
                for (options.except_interface) |pat| {
                    for (tls_except) |tpat| {
                        if (std.mem.eql(u8, pat, tpat)) {
                            try appendStrUnique(allocator, &watch_except, pat);
                            break;
                        }
                    }
                }
            } else if (plain_dyn) {
                for (options.except_interface) |pat| try appendStrUnique(allocator, &watch_except, pat);
            } else if (tls_dyn) {
                for (tls_except) |pat| try appendStrUnique(allocator, &watch_except, pat);
            }

            self.watcher = iface_watcher.IfaceWatcher.init(
                allocator,
                &self.event_queue,
                watch_ifaces.items,
                watch_except.items,
            ) catch |err| blk: {
                if (self.shouldLog(.warn)) {
                    std.debug.print("Warning: Failed to initialize dynamic interface watcher: {}\n", .{err});
                }
                break :blk null;
            };
        }

        // 10. Worker Pool initialization (only spawn when explicitly configured > 0)
        const thread_count = options.worker_threads orelse 0;
        if (thread_count > 0) {
            self.workers = try event_loop.WorkerPool.init(allocator, thread_count);
        }

        return self;
    }

    fn waitWithWakeTimeout(self: *PolarApp, timeout_ms: u32) void {
        if (self.wake_event_fd >= 0) {
            var pfd = [1]os_compat.linux.pollfd{.{
                .fd = self.wake_event_fd,
                .events = os_compat.linux.POLL.IN,
                .revents = 0,
            }};
            const rc = os_compat.linux.poll(&pfd, 1, @intCast(timeout_ms));
            if (rc > 0 and (pfd[0].revents & os_compat.linux.POLL.IN) != 0) {
                var drain_buf: [8]u8 = undefined;
                _ = os_compat.posix.system.read(self.wake_event_fd, &drain_buf, 8);
            }
        } else {
            const req = os_compat.posix.timespec{
                .sec = @intCast(timeout_ms / 1000),
                .nsec = @intCast((timeout_ms % 1000) * 1_000_000),
            };
            _ = os_compat.posix.system.nanosleep(&req, null);
        }
    }

    pub fn deinit(self: *PolarApp) void {
        if (self.shutdown_state.cmpxchgStrong(.running, .stopping, .seq_cst, .seq_cst) != null) {
            return;
        }
        global_running.store(false, .release);
        self.shutdown_cancel_flag.store(true, .release);
        if (self.shutdown_cancel_fd >= 0) {
            const one: u64 = 1;
            _ = os_compat.posix.system.write(self.shutdown_cancel_fd, std.mem.asBytes(&one).ptr, 8);
        }
        if (self.upstream_pool) |up| {
            up.shutting_down.store(true, .release);
        }
        self.wakeMainLoop();

        // Stop dynamic interface watcher first
        if (self.watcher) |w| {
            w.deinit();
            self.watcher = null;
        }

        // Stop listener manager so no new queries enter
        if (self.listener_mgr) |lm| {
            lm.deinit();
            self.listener_mgr = null;
        }

        // Stop worker pool (cancel maintenance timers first)
        self.stopMaintenanceTimers();
        if (self.workers) |w| {
            w.deinit();
            self.workers = null;
        }

        // Drain any active queries before draining background refreshes
        while (self.active_queries.load(.acquire) > 0) {
            std.Thread.yield() catch {};
            self.waitWithWakeTimeout(5);
        }

        // Drain any in-flight background prefetch tasks, then join prefetch worker pool
        while (self.active_refreshes.load(.acquire) > 0) {
            std.Thread.yield() catch {};
            self.waitWithWakeTimeout(5);
        }
        if (self.prefetch_pool) |pp| {
            pp.deinit();
            self.prefetch_pool = null;
        }

        // Wait for any active background cache cleanup, upstream probe, connection prune, or log rotation before destroying pools
        while (self.cleanup_running.load(.acquire) or self.probe_running.load(.acquire) or self.prune_running.load(.acquire) or self.log_rotate_running.load(.acquire)) {
            std.Thread.yield() catch {};
            self.waitWithWakeTimeout(5);
        }
        {
            const io = std.Io.Threaded.global_single_threaded.io();
            self.maintenance_pool_lock.lockUncancelable(io);
            const mp_opt = self.maintenance_pool;
            self.maintenance_pool = null;
            self.maintenance_pool_lock.unlock(io);
            if (mp_opt) |mp| mp.deinit();
        }

        // Stop IPSet background worker before destroying target fail_state pointers
        if (build_info.enable_ipset) {
            if (@hasDecl(ipset, "deinitWorker")) {
                ipset.deinitWorker();
            }
        }

        // Stop web rule worker and hot reload watcher before destroying cache/rule_engine
        web_rule.setOnRefresh(null, null);
        web_rule.deinitGlobal();

        if (self.hot_reload_watcher) |hr| {
            hr.setOnReload(null, null);
            hr.deinit();
            self.hot_reload_watcher = null;
        }

        // Deinit upstreams first: stop workers and clear bootstrap cache/hosts pointers
        if (self.upstream_pool) |up| {
            up.setBootstrapSources(null, null);
            up.deinit();
            self.upstream_pool = null;
        }

        // Save and destroy cache
        if (self.dns_cache) |dc| {
            if (self.options.cache_db) |db_path| {
                dc.saveToDb(db_path) catch {};
            }
            dc.deinit();
            self.dns_cache = null;
        }

        // Deinit rules & match logger
        if (self.rule_engine) |*re| {
            re.setLogger(null);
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

        const old_res_fd = self.result_log_fd.swap(-1, .acq_rel);
        if (old_res_fd >= 0) {
            _ = os_compat.posix.system.close(old_res_fd);
        }

        if (self.saved_stderr_fd) |saved_fd| {
            _ = os_compat.dup2(saved_fd, os_compat.posix.STDERR_FILENO);
            _ = os_compat.posix.system.close(saved_fd);
            self.saved_stderr_fd = null;
        }

        if (self.wake_event_fd >= 0) {
            _ = os_compat.linux.close(self.wake_event_fd);
            self.wake_event_fd = -1;
        }
        if (self.shutdown_cancel_fd >= 0) {
            _ = os_compat.linux.close(self.shutdown_cancel_fd);
            self.shutdown_cancel_fd = -1;
        }

        // Drain refresh_inflight map
        self.refresh_inflight_lock.lock();
        var rit = self.refresh_inflight.keyIterator();
        while (rit.next()) |k| {
            self.allocator.free(k.*);
        }
        self.refresh_inflight.deinit(self.allocator);
        self.refresh_inflight_lock.unlock();

        if (self.active_log_file_path) |p| {
            self.allocator.free(p);
            self.active_log_file_path = null;
        }

        tag.resetCustomTags();
        self.shutdown_state.store(.stopped, .release);

        const alloc = self.allocator;
        alloc.destroy(self);
    }

    fn isCacheIgnored(domain: []const u8, ignore_list: []const []const u8) bool {
        const clean_domain = std.mem.trimEnd(u8, domain, ".");
        for (ignore_list) |raw_ign| {
            const ign = std.mem.trimEnd(u8, raw_ign, ".");
            if (ign.len == 0) continue;
            if (std.ascii.eqlIgnoreCase(clean_domain, ign)) return true;
            if (clean_domain.len > ign.len and
                clean_domain[clean_domain.len - ign.len - 1] == '.' and
                std.ascii.eqlIgnoreCase(clean_domain[clean_domain.len - ign.len ..], ign))
            {
                return true;
            }
        }
        return false;
    }

    fn shouldFilterQuery(self: *const PolarApp, qtype: u16, target_tag: Tag) bool {
        const tag_id = target_tag.int();
        // 1. IPv6 Filtering (qtype == 28: AAAA)
        if (qtype == 28 and self.no_ipv6_tags[tag_id]) {
            return true;
        }

        // 2. Per-Group Query Type Filtering
        for (self.group_filter_qtype[tag_id]) |qt| {
            if (qt == qtype) return true;
        }

        return false;
    }

    fn queryHandlerCallback(ctx: *anyopaque, query_bytes: []const u8, client_addr: SocketAddr, is_udp: bool, reply_buf: []u8) ?usize {
        _ = client_addr;
        const self: *PolarApp = @ptrCast(@alignCast(ctx));
        return self.processQuery(query_bytes, is_udp, reply_buf);
    }

    fn reopenLogFileLocked(self: *PolarApp, log_path: []const u8) void {
        const path_z = self.allocator.dupeSentinel(u8, log_path, 0) catch return;
        defer self.allocator.free(path_z);
        const flags: os_compat.posix.O = .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .APPEND = true,
            .CLOEXEC = true,
        };
        if (os_compat.posix.openat(os_compat.posix.AT.FDCWD, path_z, flags, 0o644)) |fd| {
            defer if (fd != os_compat.posix.STDERR_FILENO) {
                _ = os_compat.posix.system.close(fd);
            };
            _ = os_compat.dup2(fd, os_compat.posix.STDERR_FILENO);
        } else |_| {}
    }

    fn reopenLogFile(self: *PolarApp, log_path: []const u8) void {
        if (!build_info.enable_file_log) return;
        const io = std.Io.Threaded.global_single_threaded.io();
        self.log_rotate_lock.lockUncancelable(io);
        defer self.log_rotate_lock.unlock(io);
        self.reopenLogFileLocked(log_path);
    }

    fn rotateFilesAtPath(self: *PolarApp, log_path: []const u8) void {
        const max_files = self.options.log_max_files;
        if (max_files <= 1) return;
        var idx: usize = max_files - 1;
        while (idx >= 1) : (idx -= 1) {
            const src_z = (if (idx == 1)
                std.fmt.allocPrintSentinel(self.allocator, "{s}", .{log_path}, 0)
            else
                std.fmt.allocPrintSentinel(self.allocator, "{s}.{d}", .{ log_path, idx - 1 }, 0)) catch continue;
            defer self.allocator.free(src_z);

            const dst_z = std.fmt.allocPrintSentinel(self.allocator, "{s}.{d}", .{ log_path, idx }, 0) catch continue;
            defer self.allocator.free(dst_z);

            _ = os_compat.linux.rename(src_z.ptr, dst_z.ptr);
            if (idx == 1) break;
        }
    }

    fn isFdSizeDue(fd: os_compat.posix.system.fd_t, max_size: u64) bool {
        if (max_size == 0) return false;
        if (comptime @import("builtin").os.tag == .linux and @sizeOf(usize) == 4) {
            var end_off: os_compat.linux.off_t = 0;
            const rc = os_compat.linux.llseek(fd, 0, &end_off, 2); // SEEK_END = 2
            return rc == 0 and end_off >= 0 and @as(u64, @intCast(end_off)) >= max_size;
        }
        const pos_rc = os_compat.linux.lseek(fd, 0, 2); // SEEK_END
        const pos_signed: isize = @bitCast(pos_rc);
        return pos_signed >= 0 and @as(u64, @intCast(pos_signed)) >= max_size;
    }

    fn reopenResultLogFileLocked(self: *PolarApp) void {
        if (self.options.log_dns_result) |res_path| {
            if (isBoolLiteral(res_path)) return;
            const path_z = self.allocator.dupeSentinel(u8, res_path, 0) catch return;
            defer self.allocator.free(path_z);
            const flags: os_compat.posix.O = .{
                .ACCMODE = .WRONLY,
                .CREAT = true,
                .APPEND = true,
                .CLOEXEC = true,
            };
            if (os_compat.posix.openat(os_compat.posix.AT.FDCWD, path_z, flags, 0o644)) |new_fd| {
                const old_fd = self.result_log_fd.load(.acquire);
                if (old_fd >= 0) {
                    _ = os_compat.dup2(new_fd, old_fd);
                    if (!os_compat.is_windows) {
                        _ = os_compat.posix.system.fcntl(old_fd, os_compat.posix.F.SETFD, @as(usize, 1));
                    }
                    if (new_fd != old_fd) _ = os_compat.posix.system.close(new_fd);
                } else {
                    self.result_log_fd.store(new_fd, .release);
                }
                self.log_dns_result_enabled.store(true, .release);
            } else |_| {}
        }
    }

    fn checkLogRotation(self: *PolarApp) void {
        if (!build_info.enable_file_log) return;
        if (self.active_log_file_path == null and !self.has_result_log_file and self.match_logger == null) return;

        const io = std.Io.Threaded.global_single_threaded.io();
        self.log_rotate_lock.lockUncancelable(io);
        defer self.log_rotate_lock.unlock(io);

        const max_size: u64 = if (self.options.log_rotation_size > 0)
            self.options.log_rotation_size
        else if (self.options.log_dir != null)
            10 * 1024 * 1024
        else
            0;
        const eff_period: ?[]const u8 = self.options.log_rotation_period orelse if (self.options.log_dir != null) "daily" else null;

        var period_due = false;
        if (getLogRotationBucket(eff_period, nowUtcSecs())) |bucket| {
            if (bucket != self.last_log_rotate_bucket) {
                self.last_log_rotate_bucket = bucket;
                period_due = true;
            }
        }

        if (self.match_logger) |ml| {
            ml.checkAndRotate(max_size, period_due, self.options.log_max_files);
        }

        if (self.active_log_file_path) |log_path| {
            if (period_due or isFdSizeDue(os_compat.posix.STDERR_FILENO, max_size)) {
                if (os_compat.is_windows) {
                    if (self.saved_stderr_fd) |saved_fd| {
                        _ = os_compat.dup2(saved_fd, os_compat.posix.STDERR_FILENO);
                    }
                }
                self.rotateFilesAtPath(log_path);
                self.reopenLogFileLocked(log_path);
            }
        }

        if (self.has_result_log_file) {
            const res_fd = self.result_log_fd.load(.acquire);
            if (res_fd < 0) {
                self.reopenResultLogFileLocked();
            } else if (self.options.log_dns_result) |res_path| {
                if (!isBoolLiteral(res_path)) {
                    if (period_due or isFdSizeDue(res_fd, max_size)) {
                        if (os_compat.is_windows) {
                            const closed_fd = self.result_log_fd.swap(-1, .acq_rel);
                            if (closed_fd >= 0) {
                                _ = os_compat.posix.system.close(closed_fd);
                            }
                        }
                        self.rotateFilesAtPath(res_path);
                        self.reopenResultLogFileLocked();
                    }
                }
            }
        }
    }

    fn reopenResultLogFile(self: *PolarApp) void {
        if (!build_info.enable_file_log) return;
        const io = std.Io.Threaded.global_single_threaded.io();
        self.log_rotate_lock.lockUncancelable(io);
        defer self.log_rotate_lock.unlock(io);
        self.reopenResultLogFileLocked();
    }

    fn logDnsResult(self: *PolarApp, domain: []const u8, qtype: u16, size: usize, latency_ms: i64) void {
        if (self.options.log_dns_result) |val| {
            if (isFalseLiteral(val)) {
                return;
            }
            var san_buf: [256]u8 = undefined;
            const san_domain = sanitizeLogName(domain, &san_buf);
            var buf: [384]u8 = undefined;
            const line = std.fmt.bufPrint(&buf, "[DNS_RESULT] domain={s} qtype={d} size={d} latency={d}ms\n", .{
                san_domain, qtype, size, latency_ms,
            }) catch return;

            if (isBoolLiteral(val)) {
                std.debug.print("{s}", .{line});
            } else {
                const fd = self.result_log_fd.load(.acquire);
                if (fd >= 0) {
                    _ = os_compat.posix.system.write(fd, line.ptr, line.len);
                }
            }
        }
    }

    fn populateIpsetForReply(self: *PolarApp, reply_bytes: []const u8, target_tag: Tag, req_id: RequestId) void {
        if (!build_info.enable_ipset) return;
        const target_sets = switch (target_tag) {
            .direct => self.direct_sets,
            .proxy => self.proxy_sets,
            .custom => |v| self.custom_group_sets[v],
            else => &.{},
        };
        if (target_sets.len == 0) return;

        const filter_v6 = self.shouldFilterQuery(28, target_tag);
        if (ipset.IpsetAddCtx.init(target_sets, req_id)) |*ctx| {
            const IpWalkState = struct {
                add_ctx: ipset.IpsetAddCtx,
                skip_v6: bool,
            };
            var walk = IpWalkState{
                .add_ctx = ctx.*,
                .skip_v6 = filter_v6,
            };
            const ip_adder = struct {
                fn cb(state: *IpWalkState, ip: dns.parser.IpAddr) bool {
                    switch (ip) {
                        .v4 => |v4| state.add_ctx.add(IpAddr{ .v4 = v4 }),
                        .v6 => |v6| if (!state.skip_v6) state.add_ctx.add(IpAddr{ .v6 = v6 }),
                    }
                    return false; // continue traversal
                }
            };
            _ = dns.parser.forEachIp(reply_bytes, &walk, ip_adder.cb);
            walk.add_ctx.flush();
        }
    }

    fn truncateIfNeeded(query_bytes: []const u8, reply_buf: []u8, len: usize, is_udp: bool) usize {
        if (!is_udp) return len;
        const max_payload: usize = dns.parser.getEdnsMaxPayload(query_bytes);
        if (len <= max_payload) return len;
        if (dns.builder.buildTc(query_bytes, reply_buf)) |tc| {
            return tc.len;
        }
        const out_len = @min(len, @min(max_payload, reply_buf.len));
        if (out_len >= 12) {
            reply_buf[2] |= 0x02; // Ensure TC=1 on fallback truncation
        }
        return out_len;
    }

    fn onRulesHotReload(ctx: ?*anyopaque, _: bool, _: bool) void {
        const self: *PolarApp = @ptrCast(@alignCast(ctx orelse return));
        if (self.shutdown_state.load(.acquire) != .running) return;
        if (self.dns_cache) |dc| {
            dc.clear();
        }
    }

    fn onWebRuleRefresh(ctx: ?*anyopaque, tag_name: []const u8, file_path: []const u8) void {
        const self: *PolarApp = @ptrCast(@alignCast(ctx orelse return));
        if (self.shutdown_state.load(.acquire) != .running) return;
        if (self.hot_reload_watcher) |hr| {
            if (hr.isActivelyWatching(file_path)) {
                return;
            }
            const is_adblock = if (tag.Tag.fromName(tag_name)) |t| t.eql(Tag.Adblock) else false;
            if (is_adblock) {
                hr.reloadAdblock() catch {};
            } else {
                hr.reloadRouting() catch {};
            }
            return;
        }
        if (self.dns_cache) |dc| {
            dc.clear();
        }
    }

    pub fn formatCacheKey(query_bytes: []const u8, qname: []const u8, qtype: u16, out_buf: []u8) ?[]const u8 {
        return formatCacheKeyWithTag(query_bytes, qname, qtype, Tag.Direct, out_buf);
    }

    pub fn formatCacheKeyWithTag(query_bytes: []const u8, qname: []const u8, qtype: u16, target_tag: Tag, out_buf: []u8) ?[]const u8 {
        var lower_buf: [256]u8 = undefined;
        const n = @min(qname.len, lower_buf.len);
        for (qname[0..n], 0..) |c, i| {
            lower_buf[i] = std.ascii.toLower(c);
        }
        return formatCacheKeyLowered(query_bytes, lower_buf[0..n], qtype, target_tag, out_buf);
    }

    fn formatCacheKeyLowered(query_bytes: []const u8, lower_qname: []const u8, qtype: u16, target_tag: Tag, out_buf: []u8) ?[]const u8 {
        const opt_rec_opt = if (query_bytes.len >= 12 and std.mem.readInt(u16, query_bytes[10..12], .big) > 0)
            dns.parser.parseOpt(query_bytes)
        else
            null;
        return formatCacheKeyWithOptLowered(query_bytes, lower_qname, qtype, target_tag, opt_rec_opt, out_buf);
    }

    fn formatCacheKeyWithOptLowered(query_bytes: []const u8, lower_qname: []const u8, qtype: u16, target_tag: Tag, opt_rec_opt: ?dns.parser.OptRecord, out_buf: []u8) ?[]const u8 {
        const cd_bit = query_bytes.len >= 4 and (query_bytes[3] & 0x10) != 0;
        const ad_bit = query_bytes.len >= 4 and (query_bytes[3] & 0x20) != 0;
        const qclass: u16 = blk: {
            if (query_bytes.len >= 12 and std.mem.readInt(u16, query_bytes[4..6], .big) >= 1) {
                if (dns.parser.skipName(query_bytes, 12)) |name_end| {
                    if (name_end + 4 <= query_bytes.len) {
                        break :blk std.mem.readInt(u16, query_bytes[name_end + 2 ..][0..2], .big);
                    }
                }
            }
            break :blk 1;
        };

        var pos: usize = 0;
        const base = std.fmt.bufPrint(out_buf[pos..], "{s}:{d}", .{ lower_qname, qtype }) catch return null;
        pos += base.len;

        if (qclass != 1) {
            const c_part = std.fmt.bufPrint(out_buf[pos..], ":c{d}", .{qclass}) catch return null;
            pos += c_part.len;
        }
        if (cd_bit) {
            const cd_part = std.fmt.bufPrint(out_buf[pos..], ":cd1", .{}) catch return null;
            pos += cd_part.len;
        }
        if (ad_bit) {
            const ad_part = std.fmt.bufPrint(out_buf[pos..], ":ad1", .{}) catch return null;
            pos += ad_part.len;
        }
        if (target_tag.int() != tag.TAG_DIRECT) {
            const tag_part = std.fmt.bufPrint(out_buf[pos..], ":t{d}", .{target_tag.int()}) catch return null;
            pos += tag_part.len;
        }

        if (opt_rec_opt) |opt_rec| {
            if (opt_rec.ecs) |ecs| {
                var masked_addr: [16]u8 = @splat(0);
                const max_bytes: usize = @min(
                    if (ecs.family == 1) @as(usize, 4) else if (ecs.family == 2) @as(usize, 16) else @as(usize, ecs.address_len),
                    masked_addr.len,
                );
                const max_bits: u16 = @intCast(max_bytes * 8);
                const prefix_bits: u16 = @min(@as(u16, ecs.source_prefix_len), max_bits);
                const needed_bytes: usize = @intCast((prefix_bits + 7) / 8);
                const copy_len = @min(@as(usize, ecs.address_len), needed_bytes);
                if (copy_len > 0) {
                    @memcpy(masked_addr[0..copy_len], ecs.address[0..copy_len]);
                }
                if (needed_bytes > 0) {
                    const rem_bits: u3 = @intCast(prefix_bits % 8);
                    if (rem_bits > 0) {
                        masked_addr[needed_bytes - 1] &= ~(@as(u8, 0xFF) >> rem_bits);
                    }
                }
                const ecs_part = std.fmt.bufPrint(
                    out_buf[pos..],
                    ":do{d}:ecs{d}/{d}/{x}",
                    .{
                        @intFromBool(opt_rec.do_bit),
                        ecs.family,
                        prefix_bits,
                        masked_addr[0..needed_bytes],
                    },
                ) catch return null;
                pos += ecs_part.len;
                return out_buf[0..pos];
            }
            const do_part = std.fmt.bufPrint(out_buf[pos..], ":do{d}", .{@intFromBool(opt_rec.do_bit)}) catch return null;
            pos += do_part.len;
        }
        return out_buf[0..pos];
    }

    const PREFETCH_FAILURE_BACKOFF_MS: i64 = 5000;

    const PrefetchTask = struct {
        app: *PolarApp,
        query: []u8,
        key_owned: []u8,
        tag_res: Tag,
        req_id: RequestId,

        fn run(task: *PrefetchTask) void {
            const app = task.app;
            const query = task.query;
            const key_owned = task.key_owned;
            const tag_res = task.tag_res;
            const rid = task.req_id;
            app.allocator.destroy(task);

            var succeeded = false;
            var apply_backoff = false;
            defer {
                if (succeeded or !apply_backoff) {
                    app.releaseInflightKey(key_owned);
                } else {
                    app.backoffInflightKey(key_owned, PREFETCH_FAILURE_BACKOFF_MS);
                }
                app.allocator.free(query);
                _ = app.active_refreshes.fetchSub(1, .release);
            }

            if (app.shutdown_state.load(.acquire) != .running) return;

            var name_buf: [256]u8 = undefined;
            const view = dns.DnsView.parse(query) orelse return;
            const q = dns.parser.parseQuestion(query, &name_buf) orelse return;
            const skip = isCacheIgnored(q.qname, app.cache_ignore);

            if (app.resolveQueryUpstreamWithKey(query, q.qname, q.qtype, view.getId(), tag_res, true, skip, rid, null, key_owned) != null) {
                succeeded = true;
            } else {
                apply_backoff = true;
            }
        }

        fn taskEntry(ctx: *anyopaque) void {
            const task: *PrefetchTask = @ptrCast(@alignCast(ctx));
            PrefetchTask.run(task);
        }
    };

    fn releaseInflightKey(self: *PolarApp, key_owned: []u8) void {
        self.refresh_inflight_lock.lock();
        if (self.refresh_inflight.fetchRemove(key_owned)) |kv| {
            self.allocator.free(kv.key);
        } else {
            self.allocator.free(key_owned);
        }
        if (self.refresh_inflight.count() == 0 and self.refresh_inflight.capacity() > 64) {
            self.refresh_inflight.clearAndFree(self.allocator);
        }
        self.refresh_inflight_lock.unlock();
    }

    fn backoffInflightKey(self: *PolarApp, key_owned: []u8, backoff_ms: i64) void {
        const until_ms = timer.nowMs() + backoff_ms;
        self.refresh_inflight_lock.lock();
        defer self.refresh_inflight_lock.unlock();
        if (self.refresh_inflight.getPtr(key_owned)) |val_ptr| {
            val_ptr.* = until_ms;
        } else {
            self.allocator.free(key_owned);
        }
    }

    fn sweepExpiredBackoffKeysLocked(self: *PolarApp, now_ms: i64) void {
        while (true) {
            var expired_buf: [64][]const u8 = undefined;
            var expired_len: usize = 0;
            var it = self.refresh_inflight.iterator();
            while (it.next()) |entry| {
                if (entry.value_ptr.* > 0 and now_ms >= entry.value_ptr.*) {
                    expired_buf[expired_len] = entry.key_ptr.*;
                    expired_len += 1;
                    if (expired_len == expired_buf.len) break;
                }
            }
            if (expired_len == 0) break;
            for (expired_buf[0..expired_len]) |k| {
                if (self.refresh_inflight.fetchRemove(k)) |kv| {
                    self.allocator.free(kv.key);
                }
            }
            if (expired_len < expired_buf.len) break;
        }
        if (self.refresh_inflight.count() == 0 and self.refresh_inflight.capacity() > 64) {
            self.refresh_inflight.clearAndFree(self.allocator);
        }
    }

    fn triggerBackgroundPrefetch(
        self: *PolarApp,
        query_bytes: []const u8,
        qname: []const u8,
        qtype: u16,
        target_tag: Tag,
        req_id: RequestId,
    ) void {
        self.triggerBackgroundPrefetchWithKey(query_bytes, qname, qtype, target_tag, req_id, null);
    }

    fn triggerBackgroundPrefetchWithKey(
        self: *PolarApp,
        query_bytes: []const u8,
        qname: []const u8,
        qtype: u16,
        target_tag: Tag,
        req_id: RequestId,
        precomputed_key: ?[]const u8,
    ) void {
        if (self.options.max_background_refreshes == 0) return;
        if (self.shutdown_state.load(.acquire) != .running) return;

        var key_buf: [512]u8 = undefined;
        const key_slice = precomputed_key orelse (formatCacheKeyWithTag(query_bytes, qname, qtype, target_tag, &key_buf) orelse return);

        var inflight_key: []u8 = undefined;
        {
            const now_ms = timer.nowMs();
            self.refresh_inflight_lock.lock();
            defer self.refresh_inflight_lock.unlock();
            if (self.refresh_inflight.getEntry(key_slice)) |entry| {
                if (entry.value_ptr.* == 0 or now_ms < entry.value_ptr.*) return;
                if (self.refresh_inflight.fetchRemove(key_slice)) |kv| {
                    self.allocator.free(kv.key);
                }
            }
            if (now_ms - self.last_backoff_sweep_ms >= 5000) {
                self.last_backoff_sweep_ms = now_ms;
                self.sweepExpiredBackoffKeysLocked(now_ms);
            }
            if (self.refresh_inflight.count() >= 4096) return;
            inflight_key = self.allocator.dupe(u8, key_slice) catch return;
            self.refresh_inflight.put(self.allocator, inflight_key, 0) catch {
                self.allocator.free(inflight_key);
                return;
            };
        }

        while (true) {
            const cur = self.active_refreshes.load(.monotonic);
            if (cur >= self.options.max_background_refreshes) {
                self.releaseInflightKey(inflight_key);
                return;
            }
            if (self.active_refreshes.cmpxchgWeak(cur, cur + 1, .acquire, .monotonic) == null) {
                break;
            }
        }

        if (self.shutdown_state.load(.acquire) != .running) {
            self.releaseInflightKey(inflight_key);
            _ = self.active_refreshes.fetchSub(1, .release);
            return;
        }

        const q_dupe = self.allocator.dupe(u8, query_bytes) catch {
            self.releaseInflightKey(inflight_key);
            _ = self.active_refreshes.fetchSub(1, .release);
            return;
        };

        const task = self.allocator.create(PrefetchTask) catch {
            self.allocator.free(q_dupe);
            self.releaseInflightKey(inflight_key);
            _ = self.active_refreshes.fetchSub(1, .release);
            return;
        };
        task.* = .{
            .app = self,
            .query = q_dupe,
            .key_owned = inflight_key,
            .tag_res = target_tag,
            .req_id = req_id,
        };

        var pool_opt: ?*event_loop.TaskWorkerPool = null;
        var shutting_down = false;
        var need_create_pool = false;
        {
            self.refresh_inflight_lock.lock();
            defer self.refresh_inflight_lock.unlock();
            if (self.shutdown_state.load(.acquire) != .running) {
                shutting_down = true;
            } else if (self.prefetch_pool) |pp| {
                pool_opt = pp;
            } else {
                need_create_pool = true;
            }
        }

        if (!shutting_down and need_create_pool) {
            const pool_threads = @max(1, @min(self.options.max_background_refreshes, 4));
            const new_pool = event_loop.TaskWorkerPool.init(self.allocator, pool_threads) catch null;
            var extra_pool: ?*event_loop.TaskWorkerPool = null;
            {
                self.refresh_inflight_lock.lock();
                defer self.refresh_inflight_lock.unlock();
                if (self.shutdown_state.load(.acquire) != .running) {
                    shutting_down = true;
                    extra_pool = new_pool;
                } else if (self.prefetch_pool) |existing| {
                    pool_opt = existing;
                    extra_pool = new_pool;
                } else {
                    self.prefetch_pool = new_pool;
                    pool_opt = new_pool;
                }
            }
            if (extra_pool) |ep| ep.deinit();
        }

        if (shutting_down) {
            self.allocator.destroy(task);
            self.allocator.free(q_dupe);
            self.releaseInflightKey(inflight_key);
            _ = self.active_refreshes.fetchSub(1, .release);
            return;
        }

        if (pool_opt) |pp| {
            if (pp.submit(PrefetchTask.taskEntry, @ptrCast(task))) |_| {
                return;
            } else |_| {}
        }

        // Drop prefetch if pool queue is saturated or pool creation failed; never spawn unbounded detached threads
        self.allocator.destroy(task);
        self.allocator.free(q_dupe);
        self.releaseInflightKey(inflight_key);
        _ = self.active_refreshes.fetchSub(1, .release);
    }

    pub fn resolveQueryUpstream(
        self: *PolarApp,
        query_bytes: []const u8,
        qname: []const u8,
        qtype: u16,
        qid: u16,
        target_tag: Tag,
        is_udp: bool,
        skip_cache: bool,
        req_id: RequestId,
        reply_buf: []u8,
    ) ?usize {
        return self.resolveQueryUpstreamWithKey(query_bytes, qname, qtype, qid, target_tag, is_udp, skip_cache, req_id, reply_buf, null);
    }

    fn resolveQueryUpstreamWithKey(
        self: *PolarApp,
        query_bytes: []const u8,
        qname: []const u8,
        qtype: u16,
        qid: u16,
        target_tag: Tag,
        is_udp: bool,
        skip_cache: bool,
        req_id: RequestId,
        reply_buf: ?[]u8,
        precomputed_key: ?[]const u8,
    ) ?usize {
        return self.resolveQueryUpstreamWithOptKey(query_bytes, qname, qtype, qid, target_tag, is_udp, skip_cache, req_id, reply_buf, precomputed_key, null);
    }

    fn resolveQueryUpstreamWithOptKey(
        self: *PolarApp,
        query_bytes: []const u8,
        qname: []const u8,
        qtype: u16,
        qid: u16,
        target_tag: Tag,
        is_udp: bool,
        skip_cache: bool,
        req_id: RequestId,
        reply_buf: ?[]u8,
        precomputed_key: ?[]const u8,
        precomputed_opt: ??dns.parser.OptRecord,
    ) ?usize {
        if (target_tag.eql(Tag.Adblock)) {
            const rbuf = reply_buf orelse return 0;
            if (dns.builder.buildNxdomain(query_bytes, rbuf)) |nx| {
                return truncateIfNeeded(query_bytes, rbuf, nx.len, is_udp);
            }
            return null;
        }

        // Upstream Resolution
        if (self.upstream_pool) |ups| {
            const cache_gen: u64 = if (self.dns_cache) |dc| dc.getGeneration() else 0;
            const cancel_sig = upstream.udp_mux.CancelSignal{
                .cancelled = &self.shutdown_cancel_flag,
                .deadline_ms = &self.shutdown_cancel_deadline,
                .cancel_fd = self.shutdown_cancel_fd,
            };
            if (ups.resolveCancel(query_bytes, target_tag, is_udp, cancel_sig) catch null) |upstream_resp| {
                defer self.allocator.free(upstream_resp);

                dns.builder.setIdInPlace(upstream_resp, qid);
                dns.builder.restoreQuestionCaseInPlace(upstream_resp, query_bytes);

                const client_ad = query_bytes.len >= 4 and (query_bytes[3] & 0x20) != 0;
                const client_do = blk: {
                    const opt_rec_opt = precomputed_opt orelse if (query_bytes.len >= 12 and std.mem.readInt(u16, query_bytes[10..12], .big) > 0)
                        dns.parser.parseOpt(query_bytes)
                    else
                        null;
                    if (opt_rec_opt) |opt_rec| {
                        break :blk opt_rec.do_bit;
                    }
                    break :blk false;
                };
                if (!client_ad and !client_do and upstream_resp.len >= 4) {
                    upstream_resp[3] &= ~@as(u8, 0x20);
                }

                const resp_view = dns.DnsView.parse(upstream_resp) orelse return null;
                const query_is_cacheable_req = query_bytes.len >= 12 and
                    (((query_bytes[2] >> 3) & 0x0F) == dns.msg.OPCODE_QUERY) and
                    ((query_bytes[2] & 0x01) != 0) and
                    (std.mem.readInt(u16, query_bytes[4..6], .big) == 1);
                const is_cacheable = query_is_cacheable_req and resp_view.isCacheable();

                if (self.shouldLog(.debug)) {
                    var q_san: [256]u8 = undefined;
                    std.debug.print("[REQ #{s}] Resolved {s} (ID: {d}, RCODE: {d}, cacheable: {})\n", .{
                        req_id.asSlice(),
                        sanitizeLogName(qname, &q_san),
                        qid,
                        resp_view.getRcode(),
                        is_cacheable,
                    });
                }

                if (is_cacheable) {
                    const raw_ttl = dns.parser.getMinTtl(upstream_resp);
                    const is_negative = (resp_view.getAnCount() == 0);
                    var effective_ttl = raw_ttl;
                    // Apply cache_nodata_ttl for NODATA/NXDOMAIN responses without Answer RRs (including SOA TTL=0)
                    if (effective_ttl == 0 and is_negative) {
                        effective_ttl = self.options.cache_nodata_ttl;
                    }
                    if (effective_ttl > 0) {
                        if (self.options.cache_min_ttl) |min_t| {
                            if (effective_ttl < min_t) effective_ttl = min_t;
                        }
                        if (self.options.cache_max_ttl) |max_t| {
                            if (effective_ttl > max_t) effective_ttl = max_t;
                        }

                        const min_ttl_override = if (raw_ttl == 0 and is_negative)
                            @max(self.options.cache_min_ttl orelse 0, effective_ttl)
                        else
                            (self.options.cache_min_ttl orelse 0);
                        const max_ttl_override = self.options.cache_max_ttl orelse std.math.maxInt(u32);
                        dns.builder.normalizeTtlInPlace(upstream_resp, min_ttl_override, max_ttl_override);
                    }

                    // Insert full response into cache before any UDP TC=1 truncation
                    if (!skip_cache and self.dns_cache != null and (raw_ttl > 0 or (is_negative and effective_ttl > 0))) {
                        const c = self.dns_cache.?;
                        var key_buf: [512]u8 = undefined;
                        const key_opt = precomputed_key orelse formatCacheKeyWithTag(query_bytes, qname, qtype, target_tag, &key_buf);
                        if (key_opt) |key| {
                            _ = c.insertWithNegIfGen(key, upstream_resp, raw_ttl, is_negative, cache_gen) catch {};
                        }
                    }

                    // Populate IPSet / NFTSet synchronously only on fresh, cacheable, good responses
                    if (resp_view.isGood()) {
                        self.populateIpsetForReply(upstream_resp, target_tag, req_id);
                    }
                }

                const rbuf = reply_buf orelse return upstream_resp.len;

                if (upstream_resp.len <= rbuf.len) {
                    @memcpy(rbuf[0..upstream_resp.len], upstream_resp);
                    return truncateIfNeeded(query_bytes, rbuf, upstream_resp.len, is_udp);
                }

                // Caller's reply_buf is smaller than upstream_resp: synthesize TC=1 on UDP; fail on stream transports
                if (is_udp) {
                    if (dns.builder.buildTc(query_bytes, rbuf)) |tc| {
                        return tc.len;
                    }
                    const out_len = rbuf.len;
                    if (out_len >= 12) {
                        @memcpy(rbuf[0..out_len], upstream_resp[0..out_len]);
                        rbuf[2] |= 0x02;
                        return out_len;
                    }
                }
                return null;
            }
        }

        return null;
    }

    pub fn processQuery(self: *PolarApp, query_bytes: []const u8, is_udp: bool, reply_buf: []u8) ?usize {
        if (query_bytes.len < 12) return null;
        if (self.shutdown_state.load(.acquire) != .running) return null;

        const log_dns_result = self.log_dns_result_enabled.load(.acquire);
        const start_time: i64 = if (log_dns_result) timer.nowMs() else 0;

        // Fail fast on max_concurrent_queries saturation without blocking I/O threads
        if (self.options.max_concurrent_queries > 0) {
            while (true) {
                if (self.shutdown_state.load(.acquire) != .running) return null;
                const cur = self.active_queries.load(.monotonic);
                if (cur >= self.options.max_concurrent_queries) {
                    if (self.shouldLog(.warn)) {
                        const now_w = timer.nowMs();
                        const prev_w = self.last_drop_warn_ms.load(.monotonic);
                        if (now_w - prev_w >= 5000 and self.last_drop_warn_ms.cmpxchgStrong(prev_w, now_w, .acq_rel, .monotonic) == null) {
                            std.debug.print("Warning: max_concurrent_queries ({d}) exceeded, dropping query\n", .{self.options.max_concurrent_queries});
                        }
                    }
                    return null;
                }
                if (self.active_queries.cmpxchgWeak(cur, cur + 1, .acquire, .monotonic) == null) {
                    break;
                }
            }
        } else {
            _ = self.active_queries.fetchAdd(1, .acquire);
        }
        defer {
            const prev = self.active_queries.fetchSub(1, .release);
            if (prev == 1 and self.shutdown_state.load(.acquire) != .running) {
                self.wakeMainLoop();
            }
        }

        if (self.shutdown_state.load(.acquire) != .running) return null;

        const view = dns.DnsView.parseHeaderOnly(query_bytes) orelse return null;
        if (view.isQr()) return null; // Drop incoming responses on listening port

        var name_buf: [256]u8 = undefined;
        const q = dns.parser.parseQuestion(query_bytes, &name_buf) orelse return null;
        const qname = q.qname;
        const qtype = q.qtype;
        const qid = view.getId();
        var req_id = if (self.shouldLog(.debug)) RequestId.new() else RequestId.zero();

        var lower_buf: [256]u8 = undefined;
        const norm_opt = dnl.matcher.normalizeDomain(qname, &lower_buf);

        if (self.shouldLog(.debug)) {
            var q_san: [256]u8 = undefined;
            std.debug.print("[REQ #{s}] Query {s} (type {d}, ID {d}, udp={})\n", .{
                req_id.asSlice(),
                sanitizeLogName(qname, &q_san),
                qtype,
                qid,
                is_udp,
            });
        }

        // 1. Global query type filtering
        for (self.options.filter_qtype) |qt| {
            if (qt == qtype) {
                if (self.shouldLog(.debug)) {
                    var q_san: [256]u8 = undefined;
                    std.debug.print("[REQ #{s}] Filtered global qtype {d} for {s}\n", .{ req_id.asSlice(), qtype, sanitizeLogName(qname, &q_san) });
                }
                if (dns.builder.buildEmptyReply(query_bytes, reply_buf)) |empty| {
                    const out_len = truncateIfNeeded(query_bytes, reply_buf, empty.len, is_udp);
                    if (log_dns_result) self.logDnsResult(qname, qtype, out_len, timer.nowMs() - start_time);
                    return out_len;
                }
                return null;
            }
        }

        // 2. Hosts resolution (precedes per-tag no_ipv6 filtering; zero-heap via FixedBufferAllocator)
        if (norm_opt) |norm_qname| {
            if (self.hosts_inst) |*h| {
                var fba = std.heap.FixedBufferAllocator.init(reply_buf);
                if (h.buildResponseNormalized(query_bytes, norm_qname, qtype, fba.allocator())) |ans_opt| {
                    if (ans_opt) |ans| {
                        if (self.shouldLog(.debug)) {
                            std.debug.print("[REQ #{s}] Hosts match for {s}\n", .{ req_id.asSlice(), qname });
                        }
                        if (ans.ptr != reply_buf.ptr) {
                            std.mem.copyForwards(u8, reply_buf[0..ans.len], ans);
                        }
                        dns.builder.setIdInPlace(reply_buf[0..ans.len], qid);
                        const out_len = truncateIfNeeded(query_bytes, reply_buf, ans.len, is_udp);
                        if (log_dns_result) self.logDnsResult(qname, qtype, out_len, timer.nowMs() - start_time);
                        return out_len;
                    }
                } else |_| {
                    if (h.buildResponseNormalized(query_bytes, norm_qname, qtype, self.allocator) catch null) |ans_heap| {
                        defer self.allocator.free(ans_heap);
                        if (ans_heap.len <= reply_buf.len) {
                            @memcpy(reply_buf[0..ans_heap.len], ans_heap);
                            dns.builder.setIdInPlace(reply_buf[0..ans_heap.len], qid);
                            const out_len = truncateIfNeeded(query_bytes, reply_buf, ans_heap.len, is_udp);
                            if (log_dns_result) self.logDnsResult(qname, qtype, out_len, timer.nowMs() - start_time);
                            return out_len;
                        }
                        if (is_udp) {
                            if (dns.builder.buildTc(query_bytes, reply_buf)) |tc| {
                                if (log_dns_result) self.logDnsResult(qname, qtype, tc.len, timer.nowMs() - start_time);
                                return tc.len;
                            }
                        } else if (dns.builder.buildServfail(query_bytes, reply_buf)) |sf| {
                            if (log_dns_result) self.logDnsResult(qname, qtype, sf.len, timer.nowMs() - start_time);
                            return sf.len;
                        }
                        return null;
                    }
                }
            }
        }

        // 3. Adblock & DNL routing tag evaluation BEFORE cache lookup (using single domain normalization + single shared lock)
        var target_tag = self.default_tag;
        if (norm_opt) |norm_qname| {
            if (self.rule_engine) |*re| {
                const resolved = re.resolveNormalized(norm_qname, self.default_tag);
                if (resolved.is_adblock) {
                    if (self.shouldLog(.debug)) {
                        var q_san: [256]u8 = undefined;
                        std.debug.print("[REQ #{s}] Tag for {s}: adblock\n", .{ req_id.asSlice(), sanitizeLogName(qname, &q_san) });
                    }
                    if (dns.builder.buildNxdomain(query_bytes, reply_buf)) |nx| {
                        const out_len = truncateIfNeeded(query_bytes, reply_buf, nx.len, is_udp);
                        if (log_dns_result) self.logDnsResult(qname, qtype, out_len, timer.nowMs() - start_time);
                        return out_len;
                    }
                    return null;
                }
                target_tag = resolved.tag;
            }
        }

        if (self.shouldLog(.debug)) {
            var q_san: [256]u8 = undefined;
            std.debug.print("[REQ #{s}] Tag for {s}: {s}\n", .{ req_id.asSlice(), sanitizeLogName(qname, &q_san), target_tag.name() });
        }

        // 4. Tag.Adblock from [[rules]] or --default-tag short-circuits to NXDOMAIN
        if (target_tag.eql(Tag.Adblock)) {
            if (dns.builder.buildNxdomain(query_bytes, reply_buf)) |nx| {
                const out_len = truncateIfNeeded(query_bytes, reply_buf, nx.len, is_udp);
                if (log_dns_result) self.logDnsResult(qname, qtype, out_len, timer.nowMs() - start_time);
                return out_len;
            }
            return null;
        }

        // 5. Per-group query type and no_ipv6 filtering
        if (self.shouldFilterQuery(qtype, target_tag)) {
            if (self.shouldLog(.debug)) {
                std.debug.print("[REQ #{s}] Filtered query for {s} (type {d}, tag {s})\n", .{ req_id.asSlice(), qname, qtype, target_tag.name() });
            }
            if (dns.builder.buildEmptyReply(query_bytes, reply_buf)) |empty| {
                const out_len = truncateIfNeeded(query_bytes, reply_buf, empty.len, is_udp);
                if (log_dns_result) self.logDnsResult(qname, qtype, out_len, timer.nowMs() - start_time);
                return out_len;
            }
            return null;
        }

        if (self.has_ipset_targets and req_id.eql(RequestId.zero())) {
            req_id = RequestId.new();
        }

        // 6. Cache lookup (only reached for non-blocked, non-filtered queries; format key once)
        const norm_qname = norm_opt orelse blk: {
            const n = @min(qname.len, lower_buf.len);
            for (qname[0..n], 0..) |ch, idx| lower_buf[idx] = std.ascii.toLower(ch);
            break :blk lower_buf[0..n];
        };
        const skip_cache = isCacheIgnored(norm_qname, self.cache_ignore);
        const query_opt = if (std.mem.readInt(u16, query_bytes[10..12], .big) > 0)
            dns.parser.parseOpt(query_bytes)
        else
            null;
        var key_buf: [512]u8 = undefined;
        const cache_key_opt: ?[]const u8 = if (!skip_cache and self.dns_cache != null)
            formatCacheKeyWithOptLowered(query_bytes, norm_qname, qtype, target_tag, query_opt, &key_buf)
        else
            null;

        if (cache_key_opt) |key| {
            const c = self.dns_cache.?;
            switch (c.getCopyStatus(key, reply_buf)) {
                .hit => |cache_res| switch (cache_res) {
                    .hit => |hit| {
                        dns.builder.setIdInPlace(reply_buf[0..hit.len], qid);
                        dns.builder.restoreQuestionCaseInPlace(reply_buf[0..hit.len], query_bytes);
                        if (hit.elapsed > 0) {
                            dns.builder.decrementTtlInPlace(reply_buf[0..hit.len], hit.elapsed);
                        }
                        if (self.has_ipset_targets) {
                            if (dns.DnsView.parseHeaderOnly(reply_buf[0..hit.len])) |rv| {
                                if (rv.isGood()) {
                                    self.populateIpsetForReply(reply_buf[0..hit.len], target_tag, req_id);
                                }
                            }
                        }
                        if (self.shouldLog(.debug)) {
                            var q_san: [256]u8 = undefined;
                            std.debug.print("[REQ #{s}] Cache hit: {s} (age={d}s)\n", .{
                                req_id.asSlice(),
                                sanitizeLogName(qname, &q_san),
                                hit.elapsed,
                            });
                        }
                        const out_len = truncateIfNeeded(query_bytes, reply_buf, hit.len, is_udp);
                        if (log_dns_result) self.logDnsResult(qname, qtype, out_len, timer.nowMs() - start_time);
                        return out_len;
                    },
                    .refresh => |ref| {
                        dns.builder.setIdInPlace(reply_buf[0..ref.len], qid);
                        dns.builder.restoreQuestionCaseInPlace(reply_buf[0..ref.len], query_bytes);
                        if (ref.elapsed > 0) {
                            dns.builder.decrementTtlInPlace(reply_buf[0..ref.len], ref.elapsed);
                        }
                        if (self.has_ipset_targets) {
                            if (dns.DnsView.parseHeaderOnly(reply_buf[0..ref.len])) |rv| {
                                if (rv.isGood()) {
                                    self.populateIpsetForReply(reply_buf[0..ref.len], target_tag, req_id);
                                }
                            }
                        }
                        if (self.shouldLog(.debug)) {
                            var q_san: [256]u8 = undefined;
                            std.debug.print("[REQ #{s}] Cache hit (refreshing): {s}\n", .{ req_id.asSlice(), sanitizeLogName(qname, &q_san) });
                        }
                        self.triggerBackgroundPrefetchWithKey(query_bytes, norm_qname, qtype, target_tag, req_id, key);
                        const out_len = truncateIfNeeded(query_bytes, reply_buf, ref.len, is_udp);
                        if (log_dns_result) self.logDnsResult(qname, qtype, out_len, timer.nowMs() - start_time);
                        return out_len;
                    },
                    .stale => |stale| {
                        dns.builder.setIdInPlace(reply_buf[0..stale.len], qid);
                        dns.builder.restoreQuestionCaseInPlace(reply_buf[0..stale.len], query_bytes);
                        dns.builder.setTtlToOne(reply_buf[0..stale.len]);
                        if (self.has_ipset_targets) {
                            if (dns.DnsView.parseHeaderOnly(reply_buf[0..stale.len])) |rv| {
                                if (rv.isGood()) {
                                    self.populateIpsetForReply(reply_buf[0..stale.len], target_tag, req_id);
                                }
                            }
                        }
                        if (self.shouldLog(.debug)) {
                            var q_san: [256]u8 = undefined;
                            std.debug.print("[REQ #{s}] Cache hit (stale): {s}\n", .{ req_id.asSlice(), sanitizeLogName(qname, &q_san) });
                        }
                        self.triggerBackgroundPrefetchWithKey(query_bytes, norm_qname, qtype, target_tag, req_id, key);
                        const out_len = truncateIfNeeded(query_bytes, reply_buf, stale.len, is_udp);
                        if (log_dns_result) self.logDnsResult(qname, qtype, out_len, timer.nowMs() - start_time);
                        return out_len;
                    },
                },
                .too_small => |ts| {
                    if (ts == .refresh or ts == .stale) {
                        self.triggerBackgroundPrefetchWithKey(query_bytes, norm_qname, qtype, target_tag, req_id, key);
                    }
                    if (is_udp) {
                        if (dns.builder.buildTc(query_bytes, reply_buf)) |tc| {
                            if (log_dns_result) self.logDnsResult(qname, qtype, tc.len, timer.nowMs() - start_time);
                            return tc.len;
                        }
                    }
                },
                .miss => {},
            }
        }

        // 7. Upstream Resolution (reuse precomputed cache key and OPT record when available)
        if (self.resolveQueryUpstreamWithOptKey(query_bytes, norm_qname, qtype, qid, target_tag, is_udp, skip_cache or cache_key_opt == null, req_id, reply_buf, cache_key_opt, query_opt)) |n| {
            if (log_dns_result) self.logDnsResult(qname, qtype, n, timer.nowMs() - start_time);
            return n;
        }

        if (self.shouldLog(.debug)) {
            var q_san: [256]u8 = undefined;
            std.debug.print("[REQ #{s}] Resolution failed for {s}. Returning SERVFAIL.\n", .{ req_id.asSlice(), sanitizeLogName(qname, &q_san) });
        }

        // Fallback: build SERVFAIL on resolution failure
        if (dns.builder.buildServfail(query_bytes, reply_buf)) |sf| {
            const out_len = truncateIfNeeded(query_bytes, reply_buf, sf.len, is_udp);
            if (log_dns_result) self.logDnsResult(qname, qtype, out_len, timer.nowMs() - start_time);
            return out_len;
        }
        return null;
    }

    /// Active upstream health probing using concurrent `. NS IN` probes checking `isGoodResponse`.
    pub fn probeUpstreamHealth(self: *PolarApp) void {
        const pool = self.upstream_pool orelse return;

        // Gather all upstreams safely under pool.lock
        const MAX_STACK_TARGETS: usize = 32;
        var stack_targets: [MAX_STACK_TARGETS]upstream.UpstreamProtocol = undefined;
        var heap_targets = std.ArrayListUnmanaged(upstream.UpstreamProtocol).empty;
        defer heap_targets.deinit(self.allocator);
        var target_count: usize = 0;

        {
            pool.lock.lock();
            defer pool.lock.unlock();

            const appendTarget = struct {
                fn add(u: upstream.UpstreamProtocol, count: *usize, stack: *[MAX_STACK_TARGETS]upstream.UpstreamProtocol, heap: *std.ArrayListUnmanaged(upstream.UpstreamProtocol), alloc: std.mem.Allocator) void {
                    if (count.* < MAX_STACK_TARGETS and heap.items.len == 0) {
                        stack[count.*] = u;
                        count.* += 1;
                    } else {
                        if (heap.items.len == 0 and count.* > 0) {
                            heap.appendSlice(alloc, stack[0..count.*]) catch return;
                        }
                        heap.append(alloc, u) catch {};
                    }
                }
            }.add;

            for (pool.direct_group.upstreams.items) |u| appendTarget(u, &target_count, &stack_targets, &heap_targets, self.allocator);
            for (pool.proxy_group.upstreams.items) |u| appendTarget(u, &target_count, &stack_targets, &heap_targets, self.allocator);
            if (pool.fallback_upstreams.items.len > 1) {
                for (pool.fallback_upstreams.items) |u| appendTarget(u, &target_count, &stack_targets, &heap_targets, self.allocator);
            }
            var git = pool.custom_groups.valueIterator();
            while (git.next()) |cg| {
                for (cg.upstreams.items) |u| appendTarget(u, &target_count, &stack_targets, &heap_targets, self.allocator);
            }
        }

        const targets_slice = if (heap_targets.items.len > 0) heap_targets.items else stack_targets[0..target_count];
        if (targets_slice.len == 0) return;

        // Deduplicate upstream targets by formatted endpoint key
        var stack_unique: [MAX_STACK_TARGETS]upstream.UpstreamProtocol = undefined;
        var heap_unique = std.ArrayListUnmanaged(upstream.UpstreamProtocol).empty;
        defer heap_unique.deinit(self.allocator);
        var stack_keys: [MAX_STACK_TARGETS][128]u8 = undefined;
        var stack_key_lens: [MAX_STACK_TARGETS]usize = undefined;
        var heap_keys = std.ArrayListUnmanaged([]const u8).empty;
        defer {
            for (heap_keys.items) |k| self.allocator.free(k);
            heap_keys.deinit(self.allocator);
        }
        var unique_count: usize = 0;

        for (targets_slice) |u| {
            var buf: [128]u8 = undefined;
            const formatted = u.format(&buf) catch continue;
            var exists = false;
            if (heap_keys.items.len > 0) {
                for (heap_keys.items) |k| {
                    if (std.mem.eql(u8, k, formatted)) {
                        exists = true;
                        break;
                    }
                }
            } else {
                for (0..unique_count) |i| {
                    if (std.mem.eql(u8, stack_keys[i][0..stack_key_lens[i]], formatted)) {
                        exists = true;
                        break;
                    }
                }
            }
            if (!exists) {
                if (unique_count < MAX_STACK_TARGETS and heap_keys.items.len == 0) {
                    stack_unique[unique_count] = u;
                    const flen = @min(formatted.len, stack_keys[unique_count].len);
                    @memcpy(stack_keys[unique_count][0..flen], formatted[0..flen]);
                    stack_key_lens[unique_count] = flen;
                    unique_count += 1;
                } else {
                    if (heap_keys.items.len == 0 and unique_count > 0) {
                        var copy_ok = true;
                        for (0..unique_count) |i| {
                            const k = self.allocator.dupe(u8, stack_keys[i][0..stack_key_lens[i]]) catch {
                                copy_ok = false;
                                break;
                            };
                            heap_keys.append(self.allocator, k) catch {
                                self.allocator.free(k);
                                copy_ok = false;
                                break;
                            };
                            heap_unique.append(self.allocator, stack_unique[i]) catch {
                                _ = heap_keys.pop();
                                self.allocator.free(k);
                                copy_ok = false;
                                break;
                            };
                        }
                        if (!copy_ok) continue;
                    }
                    const duped = self.allocator.dupe(u8, formatted) catch continue;
                    heap_keys.append(self.allocator, duped) catch {
                        self.allocator.free(duped);
                        continue;
                    };
                    heap_unique.append(self.allocator, u) catch {
                        _ = heap_keys.pop();
                        self.allocator.free(duped);
                        continue;
                    };
                }
            }
        }

        const total_unique = if (heap_unique.items.len > 0) heap_unique.items.len else unique_count;
        if (total_unique == 0) return;

        const ProbeSlot = struct {
            pool: *upstream.UpstreamPoolManager,
            up: upstream.UpstreamProtocol,
            key: []const u8,
            query_buf: [64]u8 = undefined,
            query_len: usize = 0,
            timeout_ms: u64,
            latency_ms: ?u32 = null,

            fn run(slot: *@This()) void {
                if (slot.query_len == 0) return;
                const query = slot.query_buf[0..slot.query_len];
                const start = timer.nowMs();
                const res = slot.pool.resolveSingleUpstream(query, slot.up, true, slot.timeout_ms) catch null;
                if (res) |resp| {
                    defer slot.pool.allocator.free(resp);
                    if (upstream.UpstreamProtocol.isGoodResponse(resp)) {
                        const elapsed = timer.nowMs() - start;
                        slot.latency_ms = @as(u32, @intCast(@max(1, elapsed)));
                    }
                }
            }
        };

        const MAX_PROBE_BATCH: usize = 16;
        var batch_slots: [MAX_PROBE_BATCH]ProbeSlot = undefined;
        var batch_threads: [MAX_PROBE_BATCH]?std.Thread = undefined;
        const stack_sz = self.effectiveThreadStackSize();
        const probe_ts: u64 = @bitCast(timer.nowMs());

        var batch_start: usize = 0;
        while (batch_start < total_unique) {
            if (self.shutdown_state.load(.acquire) != .running) break;
            const batch_len = @min(MAX_PROBE_BATCH, total_unique - batch_start);
            var spawned_count: usize = 0;
            for (0..batch_len) |b_idx| {
                if (self.shutdown_state.load(.acquire) != .running) break;
                const idx = batch_start + b_idx;
                const up = if (heap_unique.items.len > 0) heap_unique.items[idx] else stack_unique[idx];
                const key_slice = if (heap_keys.items.len > 0) heap_keys.items[idx] else stack_keys[idx][0..stack_key_lens[idx]];
                batch_slots[b_idx] = .{
                    .pool = pool,
                    .up = up,
                    .key = key_slice,
                    .timeout_ms = self.options.rtt_probe_timeout_ms,
                };
                const txid: u16 = @truncate(@as(u64, 0x5432) +% idx +% probe_ts);
                if (dns.builder.buildProbeQuery(txid, &batch_slots[b_idx].query_buf)) |q_slice| {
                    batch_slots[b_idx].query_len = q_slice.len;
                }
                batch_threads[b_idx] = std.Thread.spawn(.{ .stack_size = stack_sz }, ProbeSlot.run, .{&batch_slots[b_idx]}) catch null;
                if (batch_threads[b_idx] == null) {
                    ProbeSlot.run(&batch_slots[b_idx]);
                }
                spawned_count = b_idx + 1;
            }

            for (batch_threads[0..spawned_count], 0..) |t_opt, b_idx| {
                if (t_opt) |t| t.join();
                if (batch_slots[b_idx].latency_ms) |lat| {
                    pool.rtt_tracker.recordSuccess(batch_slots[b_idx].key, lat) catch {};
                } else {
                    pool.rtt_tracker.recordFailure(batch_slots[b_idx].key) catch {};
                }
            }
            batch_start += batch_len;
        }
    }

    fn recordMaintenanceTimer(self: *PolarApp, id: timer.TimerId) void {
        if (self.maintenance_timer_count < self.maintenance_timer_ids.len) {
            self.maintenance_timer_ids[self.maintenance_timer_count] = id;
            self.maintenance_timer_count += 1;
        }
    }

    fn runLogRotationTask(ctx: *anyopaque) void {
        const self: *PolarApp = @ptrCast(@alignCast(ctx));
        defer {
            self.log_rotate_running.store(false, .release);
            if (self.shutdown_state.load(.acquire) != .running) self.wakeMainLoop();
        }
        if (self.shutdown_state.load(.acquire) != .running) return;
        self.checkLogRotation();
    }

    fn timerCheckLogRotation(ctx: ?*anyopaque) void {
        const self: *PolarApp = @ptrCast(@alignCast(ctx orelse return));
        if (self.shutdown_state.load(.acquire) != .running) return;
        if (self.log_rotate_running.cmpxchgStrong(false, true, .seq_cst, .seq_cst) != null) return;
        if (self.shutdown_state.load(.seq_cst) != .running) {
            self.log_rotate_running.store(false, .release);
            return;
        }
        if (self.ensureMaintenancePool()) |mp| {
            mp.submit(runLogRotationTask, @ptrCast(self)) catch {
                self.log_rotate_running.store(false, .release);
            };
        } else {
            self.log_rotate_running.store(false, .release);
        }
    }

    fn ensureMaintenancePool(self: *PolarApp) ?*event_loop.TaskWorkerPool {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.maintenance_pool_lock.lockUncancelable(io);
        defer self.maintenance_pool_lock.unlock(io);
        if (self.shutdown_state.load(.acquire) != .running) return null;
        if (self.maintenance_pool == null) {
            self.maintenance_pool = event_loop.TaskWorkerPool.init(self.allocator, 2) catch null;
        }
        return self.maintenance_pool;
    }

    fn runCacheCleanupTask(ctx: *anyopaque) void {
        const self: *PolarApp = @ptrCast(@alignCast(ctx));
        defer {
            self.cleanup_running.store(false, .release);
            if (self.shutdown_state.load(.acquire) != .running) self.wakeMainLoop();
        }
        if (self.shutdown_state.load(.acquire) != .running) return;
        if (self.dns_cache) |dc| {
            if (self.options.cleanup_interval > 0) {
                _ = dc.cleanup();
            }
            if (self.options.cache_db) |db_path| {
                dc.saveToDb(db_path) catch {};
            }
        }
    }

    fn timerCacheCleanup(ctx: ?*anyopaque) void {
        const self: *PolarApp = @ptrCast(@alignCast(ctx orelse return));
        if (self.shutdown_state.load(.acquire) != .running) return;
        if (self.cleanup_running.cmpxchgStrong(false, true, .seq_cst, .seq_cst) != null) return;
        if (self.shutdown_state.load(.seq_cst) != .running) {
            self.cleanup_running.store(false, .release);
            return;
        }
        if (self.ensureMaintenancePool()) |mp| {
            mp.submit(runCacheCleanupTask, @ptrCast(self)) catch {
                self.cleanup_running.store(false, .release);
            };
        } else {
            self.cleanup_running.store(false, .release);
        }
    }

    fn runPruneUpstreamsTask(ctx: *anyopaque) void {
        const self: *PolarApp = @ptrCast(@alignCast(ctx));
        defer {
            self.prune_running.store(false, .release);
            if (self.shutdown_state.load(.acquire) != .running) self.wakeMainLoop();
        }
        if (self.shutdown_state.load(.acquire) != .running) return;
        if (self.upstream_pool) |up| {
            _ = up.pruneIdle();
        }
    }

    fn timerPruneUpstreams(ctx: ?*anyopaque) void {
        const self: *PolarApp = @ptrCast(@alignCast(ctx orelse return));
        if (self.shutdown_state.load(.acquire) != .running) return;
        if (self.prune_running.cmpxchgStrong(false, true, .seq_cst, .seq_cst) != null) return;
        if (self.shutdown_state.load(.seq_cst) != .running) {
            self.prune_running.store(false, .release);
            return;
        }
        if (self.ensureMaintenancePool()) |mp| {
            mp.submit(runPruneUpstreamsTask, @ptrCast(self)) catch {
                self.prune_running.store(false, .release);
            };
        } else {
            self.prune_running.store(false, .release);
        }
    }

    fn runProbeHealthTask(ctx: *anyopaque) void {
        const self: *PolarApp = @ptrCast(@alignCast(ctx));
        defer {
            self.probe_running.store(false, .release);
            if (self.shutdown_state.load(.acquire) != .running) self.wakeMainLoop();
        }
        if (self.shutdown_state.load(.acquire) != .running) return;
        self.probeUpstreamHealth();
    }

    fn timerProbeHealth(ctx: ?*anyopaque) void {
        const self: *PolarApp = @ptrCast(@alignCast(ctx orelse return));
        if (self.shutdown_state.load(.acquire) != .running) return;
        if (self.probe_running.cmpxchgStrong(false, true, .seq_cst, .seq_cst) != null) return;
        if (self.shutdown_state.load(.seq_cst) != .running) {
            self.probe_running.store(false, .release);
            return;
        }
        if (self.ensureMaintenancePool()) |mp| {
            mp.submit(runProbeHealthTask, @ptrCast(self)) catch {
                self.probe_running.store(false, .release);
            };
        } else {
            self.probe_running.store(false, .release);
        }
    }

    /// Register periodic background maintenance timers on WorkerPool.loop when --worker-threads > 0.
    pub fn startMaintenanceTimers(self: *PolarApp) void {
        const w = self.workers orelse return;
        if (self.maintenance_timer_count > 0) return;

        if (self.active_log_file_path != null or self.has_result_log_file or self.match_logger != null) {
            if (w.loop.addPeriodic(1000, timerCheckLogRotation, self)) |id| {
                self.recordMaintenanceTimer(id);
            } else |_| {}
        }

        const cleanup_interval_ms: u64 = if (self.options.cleanup_interval > 0)
            @as(u64, self.options.cleanup_interval) *| 1000
        else if (self.options.cache_db != null)
            60_000
        else
            0;
        if (cleanup_interval_ms > 0 and self.dns_cache != null) {
            if (w.loop.addPeriodic(cleanup_interval_ms, timerCacheCleanup, self)) |id| {
                self.recordMaintenanceTimer(id);
            } else |_| {}
        }

        if (self.upstream_pool != null) {
            if (w.loop.addPeriodic(2000, timerPruneUpstreams, self)) |id| {
                self.recordMaintenanceTimer(id);
            } else |_| {}
        }

        const probe_interval_secs = self.options.rtt_probe_interval;
        if (probe_interval_secs > 0 and self.hasMultipleUpstreams()) {
            if (w.loop.addPeriodic(probe_interval_secs *| 1000, timerProbeHealth, self)) |id| {
                self.recordMaintenanceTimer(id);
            } else |_| {}
        }
    }

    /// Cancel registered periodic maintenance timers on WorkerPool.loop.
    pub fn stopMaintenanceTimers(self: *PolarApp) void {
        const w = self.workers orelse {
            self.maintenance_timer_count = 0;
            return;
        };
        for (self.maintenance_timer_ids[0..self.maintenance_timer_count]) |id| {
            _ = w.loop.cancelTimer(id);
        }
        self.maintenance_timer_count = 0;
    }

    pub fn runEventLoop(self: *PolarApp) !void {
        return self.run();
    }

    pub fn run(self: *PolarApp) !void {
        try self.validateCompileTimeFeatures();

        // Evaluate and bind initial listener sockets
        if (self.listener_mgr) |lm| {
            lm.evaluateAllTargets();
        }

        // Schedule periodic maintenance timers on worker reactor threads if configured
        const worker_timers_active = self.workers != null;
        if (worker_timers_active) {
            self.startMaintenanceTimers();
        }
        defer if (worker_timers_active) self.stopMaintenanceTimers();

        const max_i64_u64: u64 = @intCast(std.math.maxInt(i64));
        const cleanup_interval_ms: i64 = if (self.options.cleanup_interval > 0)
            @intCast(@min(@as(u64, self.options.cleanup_interval) *| 1000, max_i64_u64))
        else if (self.options.cache_db != null)
            60_000
        else
            0;
        var last_cleanup_ms: i64 = timer.nowMs();
        var last_tcp_prune_ms: i64 = timer.nowMs();
        const tcp_prune_interval_ms: i64 = 2000;

        const probe_interval_secs = self.options.rtt_probe_interval;
        const probe_interval_ms: i64 = if (probe_interval_secs > 0)
            @intCast(@min(@as(u64, probe_interval_secs) *| 1000, max_i64_u64))
        else
            0;
        var last_probe_ms: i64 = timer.nowMs();
        var last_log_check_ms: i64 = timer.nowMs();
        const has_multi_upstreams = self.hasMultipleUpstreams();

        // Main event supervision loop
        while (global_running.load(.acquire)) {
            // Check SIGHUP log rotation
            if (global_hup_received.swap(false, .acq_rel)) {
                if (self.match_logger) |ml| {
                    ml.reopen() catch {};
                }
                if (self.active_log_file_path) |log_path| {
                    self.reopenLogFile(log_path);
                }
                self.reopenResultLogFile();
            }

            if (!worker_timers_active) {
                const now_ms = timer.nowMs();

                // Periodic log file size rotation
                const LOG_ROTATE_CHECK_INTERVAL_MS: i64 = 1000;
                if ((self.active_log_file_path != null or self.has_result_log_file or self.match_logger != null) and now_ms - last_log_check_ms >= LOG_ROTATE_CHECK_INTERVAL_MS) {
                    last_log_check_ms = now_ms;
                    self.checkLogRotation();
                }

                // Periodic cache cleanup + DB persistence (dispatched off main loop)
                if (cleanup_interval_ms > 0 and self.dns_cache != null) {
                    if (now_ms - last_cleanup_ms >= cleanup_interval_ms) {
                        last_cleanup_ms = now_ms;
                        timerCacheCleanup(self);
                    }
                }

                // Periodically prune idle TCP/TLS/QUIC connections in upstream pool (dispatched off main loop)
                if (self.upstream_pool != null) {
                    if (now_ms - last_tcp_prune_ms >= tcp_prune_interval_ms) {
                        last_tcp_prune_ms = now_ms;
                        timerPruneUpstreams(self);
                    }
                }

                // Periodic active upstream health probing (only when any group has > 1 upstreams)
                if (probe_interval_ms > 0 and has_multi_upstreams) {
                    if (now_ms - last_probe_ms >= probe_interval_ms) {
                        last_probe_ms = now_ms;
                        timerProbeHealth(self);
                    }
                }
            }

            // Tick listener manager for debouncing & interface churn
            if (self.listener_mgr) |lm| {
                lm.tick();
            }

            // Compute next due timer wakeup (avoids 50Hz idle wakeup polling)
            var sleep_ms: u32 = if (self.watcher != null) 200 else 1000;
            if (!worker_timers_active) {
                const now_after = timer.nowMs();
                if (self.active_log_file_path != null or self.has_result_log_file or self.match_logger != null) {
                    const rem = 1000 -| @max(0, now_after - last_log_check_ms);
                    sleep_ms = @min(sleep_ms, @as(u32, @intCast(@max(1, rem))));
                }
                if (cleanup_interval_ms > 0 and self.dns_cache != null) {
                    const rem = cleanup_interval_ms -| @max(0, now_after - last_cleanup_ms);
                    sleep_ms = @min(sleep_ms, @as(u32, @intCast(@min(rem, @as(i64, sleep_ms)))));
                }
                if (self.upstream_pool != null) {
                    const rem = tcp_prune_interval_ms -| @max(0, now_after - last_tcp_prune_ms);
                    sleep_ms = @min(sleep_ms, @as(u32, @intCast(@min(rem, @as(i64, sleep_ms)))));
                }
                if (probe_interval_ms > 0 and has_multi_upstreams) {
                    const rem = probe_interval_ms -| @max(0, now_after - last_probe_ms);
                    sleep_ms = @min(sleep_ms, @as(u32, @intCast(@min(rem, @as(i64, sleep_ms)))));
                }
            }
            self.waitWithWakeTimeout(@max(sleep_ms, 1));
        }
    }
};

pub fn main(init: std.process.Init) !void {
    // Disable Transparent Huge Pages (PR_SET_THP_DISABLE = 41) on Linux to prevent RSS bloat
    _ = os_compat.linux.prctl(41, 1, 0, 0, 0);

    const allocator = init.gpa;

    // Collect command line arguments (cross-platform via iterateAllocator)
    var args_list = std.ArrayListUnmanaged([]const u8).empty;
    defer {
        for (args_list.items) |a| allocator.free(a);
        args_list.deinit(allocator);
    }

    var it = try init.minimal.args.iterateAllocator(allocator);
    defer it.deinit();
    // Skip binary path
    _ = it.next();
    while (it.next()) |arg| {
        try args_list.append(allocator, try allocator.dupe(u8, arg));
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
        _ = os_compat.posix.system.write(os_compat.posix.STDOUT_FILENO, "PolarDNS ", 9);
        _ = os_compat.posix.system.write(os_compat.posix.STDOUT_FILENO, build_info.VERSION.ptr, build_info.VERSION.len);
        _ = os_compat.posix.system.write(os_compat.posix.STDOUT_FILENO, "\n", 1);
        return;
    }

    std.debug.print("PolarDNS {s}\nStarting DNS proxy...\n", .{build_info.VERSION});

    // Configure OS signal handlers
    if (os_compat.is_windows) {
        _ = WinCtrl.SetConsoleCtrlHandler(winConsoleCtrlHandler, 1);
        const WinSig = struct {
            extern "c" fn signal(sig: c_int, func: *const fn (c_int) callconv(.c) void) ?*anyopaque;
        };
        _ = WinSig.signal(2, winSignalHandler); // SIGINT
        _ = WinSig.signal(15, winSignalHandler); // SIGTERM
    } else {
        var sa: std.posix.Sigaction = .{
            .handler = .{ .handler = posixSignalHandler },
            .mask = std.mem.zeroes(std.posix.sigset_t),
            .flags = 0,
        };
        std.posix.sigaction(std.posix.SIG.INT, &sa, null);
        std.posix.sigaction(std.posix.SIG.TERM, &sa, null);

        var sa_hup: std.posix.Sigaction = .{
            .handler = .{ .handler = posixSignalHandler },
            .mask = std.mem.zeroes(std.posix.sigset_t),
            .flags = std.posix.SA.RESTART,
        };
        std.posix.sigaction(std.posix.SIG.HUP, &sa_hup, null);

        // Ignore SIGPIPE
        var sa_ign: std.posix.Sigaction = .{
            .handler = .{ .handler = std.posix.SIG.IGN },
            .mask = std.mem.zeroes(std.posix.sigset_t),
            .flags = 0,
        };
        std.posix.sigaction(std.posix.SIG.PIPE, &sa_ign, null);
    }

    // Fail fast BEFORE PolarApp.init so disabled TLS/QUIC features exit cleanly with zero leaks
    PolarApp.validateCompileTimeOptions(options) catch {
        options.deinit();
        std.process.exit(1);
    };

    // Initialize application
    var app = PolarApp.init(allocator, options) catch |err| {
        std.debug.print("FATAL: PolarApp.init failed: {s}\n", .{@errorName(err)});
        if (@errorReturnTrace()) |trace| {
            std.debug.dumpErrorReturnTrace(trace);
        }
        return err;
    };
    global_wake_fd.store(app.wake_event_fd, .release);
    defer {
        global_wake_fd.store(-1, .release);
        app.deinit();
    }

    // Run main application loop
    app.run() catch |err| {
        std.debug.print("FATAL: app.run failed: {s}\n", .{@errorName(err)});
        if (@errorReturnTrace()) |trace| {
            std.debug.dumpErrorReturnTrace(trace);
        }
        return err;
    };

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
    const resp_len = app.processQuery(&query_bytes, true, &reply_buf);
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
    if (!build_info.enable_toml) return;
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
        "--queue-timeout-ms",
        "10",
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

    // When active_queries reaches limit (1), new queries are dropped after queue_timeout_ms (return null)
    app.active_queries.store(1, .release);
    var reply_buf: [512]u8 = undefined;
    try std.testing.expect(app.processQuery(&query_bytes, true, &reply_buf) == null);

    // When under limit (0), queries succeed
    app.active_queries.store(0, .release);
    const resp_len = app.processQuery(&query_bytes, true, &reply_buf);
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
    try std.testing.expectEqual(@as(u8, 2), app.upstream_pool.?.repeat_times.load(.acquire));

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
    const resp_len = app.processQuery(&query_bytes, true, &reply_buf);
    try std.testing.expect(resp_len != null);
    try std.testing.expectEqual(synthesized.len, resp_len.?);
    // Transaction ID correctly overwritten in place
    try std.testing.expectEqual(@as(u8, 0xab), reply_buf[0]);
    try std.testing.expectEqual(@as(u8, 0xcd), reply_buf[1]);
}

test "PolarApp: active upstream health probing updates RTT via rtt.probeAll" {
    const allocator = std.testing.allocator;

    const args = [_][]const u8{
        "-b",
        "127.0.0.1",
        "-p",
        "15356",
        "-c",
        "127.0.0.1:5300",
        "--rtt-probe-interval",
        "15",
        "--rtt-probe-timeout-ms",
        "50",
    };

    var options = try opt.Opt.parseArgs(allocator, &args);
    defer options.deinit();

    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    try std.testing.expectEqual(@as(u64, 15), app.options.rtt_probe_interval);
    try std.testing.expectEqual(@as(u64, 50), app.options.rtt_probe_timeout_ms);

    var key_buf: [64]u8 = undefined;
    const up_key = try app.upstream_pool.?.direct_group.upstreams.items[0].format(&key_buf);

    // Initial RTT is default unmeasured (10ms)
    try std.testing.expectEqual(upstream.rtt.DEFAULT_UNMEASURED_RTT_MS, app.upstream_pool.?.rtt_tracker.getRtt(up_key));

    // Run active probe (no server running at 127.0.0.1:5300, so it will fail and add failure penalty)
    app.probeUpstreamHealth();

    // RTT should have received failure penalty: 10 + 1000 = 1010ms
    try std.testing.expectEqual(@as(u32, 1010), app.upstream_pool.?.rtt_tracker.getRtt(up_key));
}

test "PolarApp: pipeline evaluates adblock and Tag.Adblock routing before cache" {
    if (!build_info.enable_toml) return;
    const allocator = std.testing.allocator;

    const toml_content =
        \\[cache]
        \\size = 100
        \\
        \\[[rules]]
        \\type = "upstream"
        \\tag = "adblock"
        \\domains = ["ads.example.com"]
    ;

    var cfg = try config.ConfigFile.parse(allocator, toml_content, null);
    var options = try opt.Opt.parseArgsRaw(allocator, &.{});
    try options.mergeConfig(&cfg);
    options.parsed_config = cfg;
    defer options.deinit();

    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    const query_bytes = [_]u8{
        0x44, 0x55,
        0x01, 0x00,
        0x00, 0x01,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        3,    'a',
        'd',  's',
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

    // Pre-populate cache with a stale NOERROR answer; routing Tag.Adblock must override cache
    var cached_buf: [512]u8 = undefined;
    const cached_resp = dns.builder.buildEmptyReply(&query_bytes, &cached_buf).?;
    try app.dns_cache.?.insert("ads.example.com:1", cached_resp, 300);

    var reply_buf: [512]u8 = undefined;
    const resp_len = app.processQuery(&query_bytes, true, &reply_buf);
    try std.testing.expect(resp_len != null);
    // RCODE must be 3 (NXDOMAIN), not 0 from cache
    try std.testing.expectEqual(@as(u8, 3), reply_buf[3] & 0x0f);
}

test "PolarApp: UDP oversized response truncated with TC=1 while TCP keeps full payload" {
    const allocator = std.testing.allocator;

    const args = [_][]const u8{
        "--cache",
        "100",
    };

    var options = try opt.Opt.parseArgs(allocator, &args);
    defer options.deinit();

    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    const query_bytes = [_]u8{
        0x77, 0x88,
        0x01, 0x00,
        0x00, 0x01,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        4,    'b',
        'i',  'g',
        'r',  4,
        't',  'e',
        's',  't',
        0,    0x00,
        0x01, 0x00,
        0x01,
    };

    // Insert a >512 byte synthetic cached response (without EDNS0 in query -> 512 limit)
    var big_resp: [700]u8 = undefined;
    @memset(&big_resp, 0);
    @memcpy(big_resp[0..query_bytes.len], &query_bytes);
    big_resp[2] = 0x81;
    big_resp[3] = 0x80;
    try app.dns_cache.?.insert("bigr.test:1", &big_resp, 300);

    // UDP query (is_udp = true) must truncate with TC=1 (bit 0x02 in byte 2)
    var udp_reply: [4096]u8 = undefined;
    const udp_len = app.processQuery(&query_bytes, true, &udp_reply);
    try std.testing.expect(udp_len != null);
    try std.testing.expect(udp_len.? <= 512);
    try std.testing.expect((udp_reply[2] & 0x02) != 0);

    // TCP query (is_udp = false) returns full 700-byte payload without TC=1
    var tcp_reply: [4096]u8 = undefined;
    const tcp_len = app.processQuery(&query_bytes, false, &tcp_reply);
    try std.testing.expect(tcp_len != null);
    try std.testing.expectEqual(@as(usize, 700), tcp_len.?);
    try std.testing.expect((tcp_reply[2] & 0x02) == 0);
}

test "PolarApp: TLS and QUIC listener targets respect tls_bind_addr and no_tls_ipv6_link_local" {
    if (!build_info.enable_toml) return;
    const allocator = std.testing.allocator;

    const toml_content =
        \\[listeners]
        \\bind_addr = ["127.0.0.1", "fe80::1"]
        \\bind_port = [5353]
        \\no_ipv6_link_local = false
        \\
        \\[listeners.tls]
        \\enable_dot = true
        \\dot_port = [8853]
        \\enable_doh = true
        \\doh_port = [8443]
        \\enable_doh3 = true
        \\doh3_port = [8444]
        \\enable_doq = true
        \\doq_port = [8854]
        \\tls_bind_addr = ["127.0.0.1", "fe80::2"]
        \\no_tls_ipv6_link_local = true
        \\enable_tls12 = true
        \\strict_sni = true
        \\doh_path = "/custom-dns"
    ;

    var cfg = try config.ConfigFile.parse(allocator, toml_content, null);
    var options = try opt.Opt.parseArgsRaw(allocator, &.{});
    try options.mergeConfig(&cfg);
    options.parsed_config = cfg;
    defer options.deinit();

    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    const lm = app.listener_mgr.?;
    try std.testing.expect(lm.tls_config.enable_tls12);
    try std.testing.expect(lm.tls_config.strict_sni);
    try std.testing.expectEqualStrings("/custom-dns", lm.tls_config.doh_path);

    var found_plain_v6_ll = false;
    var found_tls_v6_ll = false;
    var dot_count: usize = 0;
    var doh_count: usize = 0;
    var doh3_count: usize = 0;
    var doq_count: usize = 0;

    for (lm.targets.items) |t| {
        if (t.key.addr.ip.isIpv6LinkLocal()) {
            switch (t.key.protocol) {
                .PlainUdp, .PlainTcp => found_plain_v6_ll = true,
                .DoT, .DoH, .DoH3, .DoQ => found_tls_v6_ll = true,
                else => {},
            }
        }
        switch (t.key.protocol) {
            .DoT => {
                dot_count += 1;
                try std.testing.expectEqual(@as(u16, 8853), t.key.addr.port);
            },
            .DoH => {
                doh_count += 1;
                try std.testing.expectEqual(@as(u16, 8443), t.key.addr.port);
            },
            .DoH3 => {
                doh3_count += 1;
                try std.testing.expectEqual(@as(u16, 8444), t.key.addr.port);
            },
            .DoQ => {
                doq_count += 1;
                try std.testing.expectEqual(@as(u16, 8854), t.key.addr.port);
            },
            else => {},
        }
    }

    try std.testing.expect(found_plain_v6_ll);
    try std.testing.expect(!found_tls_v6_ll);
    try std.testing.expectEqual(@as(usize, 1), dot_count);
    try std.testing.expectEqual(@as(usize, 1), doh_count);
    try std.testing.expectEqual(@as(usize, 1), doh3_count);
    try std.testing.expectEqual(@as(usize, 1), doq_count);
}

test "PolarApp: worker_threads spawns reactor loop that executes periodic timers" {
    const allocator = std.testing.allocator;

    const args = [_][]const u8{
        "--worker-threads",
        "1",
        "--cache",
        "64",
    };

    var options = try opt.Opt.parseArgs(allocator, &args);
    defer options.deinit();

    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    try std.testing.expect(app.workers != null);

    // Register maintenance timers via helper and verify timer handles are tracked and cancellable
    app.startMaintenanceTimers();
    try std.testing.expect(app.maintenance_timer_count >= 2);
    defer app.stopMaintenanceTimers();

    // Register a fast 10ms periodic timer on app.workers.loop to confirm reactor threads fire callbacks
    const Counter = struct {
        hits: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        fn onTick(ctx: ?*anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            _ = self.hits.fetchAdd(1, .monotonic);
        }
    };
    var counter = Counter{};
    const tid = try app.workers.?.loop.addPeriodic(10, Counter.onTick, &counter);
    defer _ = app.workers.?.loop.cancelTimer(tid);

    var tries: usize = 0;
    while (counter.hits.load(.acquire) < 2 and tries < 50) : (tries += 1) {
        event_loop.sleepMs(10);
    }
    try std.testing.expect(counter.hits.load(.acquire) >= 2);
}

test "isCacheIgnored: case-insensitive and subdomain matching" {
    const ignores = [_][]const u8{ "example.com", "Internal.LAN." };
    try std.testing.expect(PolarApp.isCacheIgnored("Example.COM", &ignores));
    try std.testing.expect(PolarApp.isCacheIgnored("sub.EXAMPLE.com.", &ignores));
    try std.testing.expect(PolarApp.isCacheIgnored("db.internal.lan", &ignores));
    try std.testing.expect(!PolarApp.isCacheIgnored("notexample.com", &ignores));
}

test "parseRuleLine and resolveRulePath" {
    const allocator = std.testing.allocator;

    const r1 = parseRuleLine("  rules/direct.list @ direct # inline comment ").?;
    try std.testing.expectEqualStrings("rules/direct.list", r1.file);
    try std.testing.expectEqualStrings("direct", r1.tag);

    const r2 = parseRuleLine("ads.list,adblock#comment").?;
    try std.testing.expectEqualStrings("ads.list", r2.file);
    try std.testing.expectEqualStrings("adblock", r2.tag);

    try std.testing.expect(parseRuleLine("   # comment only") == null);
    try std.testing.expect(parseRuleLine("manifest_only.txt") == null);

    const p_ws = try resolveRulePath(allocator, "direct.txt", "/etc/polardns/", "/opt/rules");
    defer allocator.free(p_ws);
    try std.testing.expectEqualStrings("/etc/polardns/direct.txt", p_ws);

    const p_manifest = try resolveRulePath(allocator, "direct.txt", null, "/opt/rules/");
    defer allocator.free(p_manifest);
    try std.testing.expectEqualStrings("/opt/rules/direct.txt", p_manifest);

    const p_b64 = try resolveRulePath(allocator, "inline:base64:YWJj", "/etc/polardns", "/opt/rules");
    defer allocator.free(p_b64);
    try std.testing.expectEqualStrings("inline:base64:YWJj", p_b64);
}

test "getLogRotationBucket and truncateIfNeeded fallback TC=1" {
    try std.testing.expectEqual(@as(?u64, null), getLogRotationBucket(null, 7200));
    try std.testing.expectEqual(@as(?u64, null), getLogRotationBucket("never", 7200));
    try std.testing.expectEqual(@as(?u64, 120), getLogRotationBucket("minutely", 7200));
    try std.testing.expectEqual(@as(?u64, 2), getLogRotationBucket("HOURLY", 7200));
    try std.testing.expectEqual(@as(?u64, 1), getLogRotationBucket("Daily", 86400));

    // Non-UDP preserves lengths > 4096
    var dummy_q: [32]u8 = @splat(0);
    dummy_q[5] = 1;
    var large_reply: [6000]u8 = @splat(0);
    try std.testing.expectEqual(@as(usize, 5500), PolarApp.truncateIfNeeded(&dummy_q, &large_reply, 5500, false));

    // UDP fallback when reply_buf < query question end sets TC=1 on truncated buffer
    var tiny_buf: [16]u8 = @splat(0);
    const out_len = PolarApp.truncateIfNeeded(&dummy_q, &tiny_buf, 700, true);
    try std.testing.expectEqual(@as(usize, 16), out_len);
    try std.testing.expect((tiny_buf[2] & 0x02) != 0);
}

test "PolarApp: default upstreams, hasMultipleUpstreams, unix bind_addr with -L, and feature validation" {
    const allocator = std.testing.allocator;

    const args = [_][]const u8{
        "-L",
        "127.0.0.1:15357",
        "-b",
        "unix:/tmp/polardns-test-unix.sock",
    };
    var options = try opt.Opt.parseArgs(allocator, &args);
    defer options.deinit();

    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    // Defaults populated: 114.114.114.114, 8.8.8.8, 114.114.114.114
    try std.testing.expectEqual(@as(usize, 1), app.upstream_pool.?.direct_group.upstreams.items.len);
    try std.testing.expectEqual(@as(usize, 1), app.upstream_pool.?.proxy_group.upstreams.items.len);
    try std.testing.expectEqual(@as(usize, 1), app.upstream_pool.?.fallback_upstreams.items.len);
    try std.testing.expect(!app.hasMultipleUpstreams());

    // unix:/tmp/polardns-test-unix.sock must still be registered even though -L left bind_port empty
    var found_unix = false;
    for (app.listener_mgr.?.targets.items) |t| {
        if (t.key.protocol == .UnixStream) {
            if (t.key.getPath()) |p| {
                if (std.mem.eql(u8, p, "/tmp/polardns-test-unix.sock")) found_unix = true;
            }
        }
    }
    try std.testing.expect(found_unix);

    // Feature validation passes when no TLS/QUIC configured
    try app.validateCompileTimeFeatures();

    if (!build_info.enable_server_dot) {
        app.options.enable_dot = true;
        try std.testing.expectError(error.TlsSupportDisabled, app.validateCompileTimeFeatures());
        app.options.enable_dot = false;
    }
    if (!build_info.enable_server_h3) {
        app.options.enable_doq = true;
        try std.testing.expectError(error.QuicSupportDisabled, app.validateCompileTimeFeatures());
        app.options.enable_doq = false;
    }
}

test "PolarApp: validateCompileTimeOptions pre-init checks TLS/QUIC upstreams and init errdefer has no leaks" {
    const allocator = std.testing.allocator;

    if (!build_info.enable_tls) {
        const args_dot = [_][]const u8{ "-c", "tls://1.1.1.1:853" };
        var opts_dot = try opt.Opt.parseArgs(allocator, &args_dot);
        defer opts_dot.deinit();
        try std.testing.expectError(error.TlsSupportDisabled, PolarApp.validateCompileTimeOptions(opts_dot));

        // Even if PolarApp.init is called directly, errdefer cleans up without leaking
        try std.testing.expectError(error.TlsDisabled, PolarApp.init(allocator, opts_dot));

        const args_doh = [_][]const u8{ "-t", "https://1.1.1.1/dns-query" };
        var opts_doh = try opt.Opt.parseArgs(allocator, &args_doh);
        defer opts_doh.deinit();
        try std.testing.expectError(error.TlsSupportDisabled, PolarApp.validateCompileTimeOptions(opts_doh));
    }

    if (!build_info.enable_upstream_h3) {
        const args_doq = [_][]const u8{ "-t", "quic://dns.adguard-dns.com" };
        var opts_doq = try opt.Opt.parseArgs(allocator, &args_doq);
        defer opts_doq.deinit();
        try std.testing.expectError(error.QuicSupportDisabled, PolarApp.validateCompileTimeOptions(opts_doq));
        try std.testing.expectError(error.QuicDisabled, PolarApp.init(allocator, opts_doq));
    }
}

test "PolarApp: chnlist_first (-M) reverses chnlist vs gfwlist priority" {
    const allocator = std.testing.allocator;

    const chn_b64 = "inline:base64:ZXhhbXBsZS5jb20="; // "example.com"
    const gfw_b64 = "inline:base64:ZXhhbXBsZS5jb20="; // "example.com"

    // Default (chnlist_first = false): gfwlist loads first, wins over chnlist -> Proxy
    {
        const args = [_][]const u8{ "-m", chn_b64, "-g", gfw_b64 };
        var options = try opt.Opt.parseArgs(allocator, &args);
        defer options.deinit();
        var app = try PolarApp.init(allocator, options);
        defer app.deinit();
        try std.testing.expect(app.rule_engine.?.getTag("example.com", Tag.Direct).eql(Tag.Proxy));
    }

    // With -M (chnlist_first = true): chnlist loads first -> Direct
    {
        const args = [_][]const u8{ "-M", "-m", chn_b64, "-g", gfw_b64 };
        var options = try opt.Opt.parseArgs(allocator, &args);
        defer options.deinit();
        var app = try PolarApp.init(allocator, options);
        defer app.deinit();
        try std.testing.expect(app.rule_engine.?.getTag("example.com", Tag.Proxy).eql(Tag.Direct));
    }
}

test "PolarApp: resolveQueryUpstream skips caching SERVFAIL and normalizes TTL with nodata_ttl" {
    const allocator = std.testing.allocator;
    const posix = os_compat.posix;
    const linux = os_compat.linux;

    const sock_rc = linux.socket(posix.AF.INET, posix.SOCK.DGRAM | posix.SOCK.CLOEXEC, 0);
    const sock_signed: isize = @bitCast(sock_rc);
    try std.testing.expect(sock_signed >= 0);
    const fd: posix.fd_t = @intCast(sock_signed);
    defer _ = linux.close(fd);

    var bind_sa = posix.sockaddr.in{
        .family = posix.AF.INET,
        .port = 0,
        .addr = @bitCast([4]u8{ 127, 0, 0, 1 }),
    };
    try std.testing.expectEqual(@as(usize, 0), linux.bind(fd, @ptrCast(&bind_sa), @sizeOf(posix.sockaddr.in)));
    var sa_len: posix.socklen_t = @sizeOf(posix.sockaddr.in);
    try std.testing.expectEqual(@as(usize, 0), linux.getsockname(fd, @ptrCast(&bind_sa), &sa_len));
    const port = std.mem.bigToNative(u16, bind_sa.port);

    const ServerCtx = struct {
        fd: posix.fd_t,
        fn serve(ctx: *@This()) void {
            var qbuf: [512]u8 = undefined;
            var client_sa: posix.sockaddr.in = undefined;
            var client_len: posix.socklen_t = @sizeOf(posix.sockaddr.in);

            // Request 1: reply SERVFAIL (RCODE=2) -> must NOT be cached
            const n1 = linux.recvfrom(ctx.fd, &qbuf, qbuf.len, 0, @ptrCast(&client_sa), &client_len);
            const s1: isize = @bitCast(n1);
            if (s1 >= 12) {
                const len1: usize = @intCast(s1);
                var rbuf: [512]u8 = undefined;
                if (dns.builder.buildServfail(qbuf[0..len1], &rbuf)) |sf| {
                    _ = linux.sendto(ctx.fd, sf.ptr, sf.len, 0, @ptrCast(&client_sa), client_len);
                }
            }

            // Request 2: reply NOERROR with 1 A record TTL=5 -> clamped to cache_min_ttl=60
            client_len = @sizeOf(posix.sockaddr.in);
            const n2 = linux.recvfrom(ctx.fd, &qbuf, qbuf.len, 0, @ptrCast(&client_sa), &client_len);
            const s2: isize = @bitCast(n2);
            if (s2 >= 12) {
                const len2: usize = @intCast(s2);
                var rbuf: [512]u8 = undefined;
                const ips = [_]dns.parser.IpAddr{.{ .v4 = [4]u8{ 93, 184, 216, 34 } }};
                if (dns.builder.buildHostsReply(qbuf[0..len2], &ips, 5, &rbuf)) |ok| {
                    _ = linux.sendto(ctx.fd, ok.ptr, ok.len, 0, @ptrCast(&client_sa), client_len);
                }
            }
        }
    };

    var srv_ctx = ServerCtx{ .fd = fd };
    const srv_thread = try std.Thread.spawn(.{}, ServerCtx.serve, .{&srv_ctx});
    defer srv_thread.join();

    var upstream_arg_buf: [64]u8 = undefined;
    const upstream_arg = try std.fmt.bufPrint(&upstream_arg_buf, "udp://127.0.0.1:{d}", .{port});
    const args = [_][]const u8{
        "-c",
        upstream_arg,
        "--cache",
        "100",
        "--cache-min-ttl",
        "60",
    };
    var options = try opt.Opt.parseArgs(allocator, &args);
    defer options.deinit();

    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    var q_buf: [64]u8 = undefined;
    const q = dns.builder.buildQuery("ttlcheck.example", dns.TYPE_A, 0x1122, &q_buf).?;

    // 1. SERVFAIL response must be returned, but NOT cached
    var r1: [4096]u8 = undefined;
    const l1 = app.processQuery(q, true, &r1);
    try std.testing.expect(l1 != null);
    try std.testing.expectEqual(@as(u8, 2), r1[3] & 0x0f);
    var probe_buf: [4096]u8 = undefined;
    try std.testing.expect(app.dns_cache.?.getCopy("ttlcheck.example:1", &probe_buf) == null);

    // 2. NOERROR response with TTL=5 must have wire TTL normalized to 60 and be cached
    var r2: [4096]u8 = undefined;
    const l2 = app.processQuery(q, true, &r2);
    try std.testing.expect(l2 != null);
    try std.testing.expectEqual(@as(u8, 0), r2[3] & 0x0f);
    try std.testing.expectEqual(@as(u32, 60), dns.parser.getMinTtl(r2[0..l2.?]));
    try std.testing.expect(app.dns_cache.?.getCopy("ttlcheck.example:1", &probe_buf) != null);
}

test "PolarApp: cache key normalization, 0x20 case restoration, DO/ECS isolation, and positive TTL=0" {
    const allocator = std.testing.allocator;
    const posix = os_compat.posix;
    const linux = os_compat.linux;

    // 1. Test formatCacheKey for 0x20 lowercasing, DO bit, and ECS isolation
    var q_lower_buf: [64]u8 = undefined;
    const q_lower = dns.builder.buildQuery("example.com", dns.TYPE_A, 0x1001, &q_lower_buf).?;
    var q_mixed_buf: [64]u8 = undefined;
    const q_mixed = dns.builder.buildQuery("ExAmPlE.cOm", dns.TYPE_A, 0x1002, &q_mixed_buf).?;

    var k1_buf: [512]u8 = undefined;
    var k2_buf: [512]u8 = undefined;
    const k_lower = PolarApp.formatCacheKey(q_lower, "example.com", dns.TYPE_A, &k1_buf).?;
    const k_mixed = PolarApp.formatCacheKey(q_mixed, "ExAmPlE.cOm", dns.TYPE_A, &k2_buf).?;
    try std.testing.expectEqualStrings("example.com:1", k_lower);
    try std.testing.expectEqualStrings(k_lower, k_mixed);

    // Fail closed on NoSpaceLeft instead of truncating to bare qname
    var tiny_key_buf: [8]u8 = undefined;
    try std.testing.expect(PolarApp.formatCacheKey(q_lower, "example.com", dns.TYPE_A, &tiny_key_buf) == null);

    // Target tag isolation
    var k_proxy_buf: [512]u8 = undefined;
    const k_proxy = PolarApp.formatCacheKeyWithTag(q_lower, "example.com", dns.TYPE_A, Tag.Proxy, &k_proxy_buf).?;
    try std.testing.expectEqualStrings("example.com:1:t1", k_proxy);
    try std.testing.expect(!std.mem.eql(u8, k_lower, k_proxy));

    // Query with OPT DO=0 (ARCOUNT=1, OPT TTL=0) must differ from non-EDNS0
    var q_do0: [128]u8 = undefined;
    @memcpy(q_do0[0..q_lower.len], q_lower);
    q_do0[11] = 1; // ARCOUNT=1
    const opt_start = q_lower.len;
    q_do0[opt_start] = 0x00; // root
    std.mem.writeInt(u16, q_do0[opt_start + 1 ..][0..2], dns.TYPE_OPT, .big);
    std.mem.writeInt(u16, q_do0[opt_start + 3 ..][0..2], 1232, .big);
    std.mem.writeInt(u32, q_do0[opt_start + 5 ..][0..4], 0x0000_0000, .big); // DO=0
    std.mem.writeInt(u16, q_do0[opt_start + 9 ..][0..2], 0, .big); // RDLEN=0
    const q_do0_slice = q_do0[0 .. opt_start + 11];
    var k_do0_buf: [512]u8 = undefined;
    const k_do0 = PolarApp.formatCacheKey(q_do0_slice, "example.com", dns.TYPE_A, &k_do0_buf).?;
    try std.testing.expectEqualStrings("example.com:1:do0", k_do0);
    try std.testing.expect(!std.mem.eql(u8, k_do0, k_lower));

    // Query with OPT DO=1 (ARCOUNT=1, OPT TTL=0x00008000)
    var q_do1: [128]u8 = undefined;
    @memcpy(q_do1[0..q_lower.len], q_lower);
    q_do1[11] = 1; // ARCOUNT=1
    q_do1[opt_start] = 0x00; // root
    std.mem.writeInt(u16, q_do1[opt_start + 1 ..][0..2], dns.TYPE_OPT, .big);
    std.mem.writeInt(u16, q_do1[opt_start + 3 ..][0..2], 1232, .big);
    std.mem.writeInt(u32, q_do1[opt_start + 5 ..][0..4], 0x0000_8000, .big); // DO=1
    std.mem.writeInt(u16, q_do1[opt_start + 9 ..][0..2], 0, .big); // RDLEN=0
    const q_do1_slice = q_do1[0 .. opt_start + 11];

    var k_do1_buf: [512]u8 = undefined;
    const k_do1 = PolarApp.formatCacheKey(q_do1_slice, "ExAmPlE.cOm", dns.TYPE_A, &k_do1_buf).?;
    try std.testing.expectEqualStrings("example.com:1:do1", k_do1);

    // Queries with distinct ECS subnets produce distinct cache keys
    var q_ecs1: [128]u8 = undefined;
    @memcpy(q_ecs1[0..q_lower.len], q_lower);
    q_ecs1[11] = 1;
    q_ecs1[opt_start] = 0x00;
    std.mem.writeInt(u16, q_ecs1[opt_start + 1 ..][0..2], dns.TYPE_OPT, .big);
    std.mem.writeInt(u16, q_ecs1[opt_start + 3 ..][0..2], 1232, .big);
    std.mem.writeInt(u32, q_ecs1[opt_start + 5 ..][0..4], 0x0000_0000, .big); // DO=0
    std.mem.writeInt(u16, q_ecs1[opt_start + 9 ..][0..2], 11, .big); // RDLEN=11
    std.mem.writeInt(u16, q_ecs1[opt_start + 11 ..][0..2], 8, .big); // Option ECS
    std.mem.writeInt(u16, q_ecs1[opt_start + 13 ..][0..2], 7, .big); // OptLen=7
    std.mem.writeInt(u16, q_ecs1[opt_start + 15 ..][0..2], 1, .big); // Family IPv4
    q_ecs1[opt_start + 17] = 24; // source prefix
    q_ecs1[opt_start + 18] = 0; // scope prefix
    q_ecs1[opt_start + 19] = 192;
    q_ecs1[opt_start + 20] = 0;
    q_ecs1[opt_start + 21] = 2;
    const q_ecs1_slice = q_ecs1[0 .. opt_start + 22];

    var q_ecs2: [128]u8 = undefined;
    @memcpy(q_ecs2[0..q_ecs1_slice.len], q_ecs1_slice);
    q_ecs2[opt_start + 19] = 198;
    q_ecs2[opt_start + 20] = 51;
    q_ecs2[opt_start + 21] = 100;
    const q_ecs2_slice = q_ecs2[0..q_ecs1_slice.len];

    var k_ecs1_buf: [512]u8 = undefined;
    var k_ecs2_buf: [512]u8 = undefined;
    const k_ecs1 = PolarApp.formatCacheKey(q_ecs1_slice, "example.com", dns.TYPE_A, &k_ecs1_buf).?;
    const k_ecs2 = PolarApp.formatCacheKey(q_ecs2_slice, "example.com", dns.TYPE_A, &k_ecs2_buf).?;
    try std.testing.expect(!std.mem.eql(u8, k_ecs1, k_ecs2));
    try std.testing.expect(!std.mem.eql(u8, k_ecs1, k_lower));

    // Malformed truncated ECS (1-byte address for /24 < ceil(24/8)=3) is rejected by parseEcs per RFC 7871 §6
    var q_ecs_short: [128]u8 = undefined;
    @memcpy(q_ecs_short[0..q_lower.len], q_lower);
    q_ecs_short[11] = 1;
    q_ecs_short[opt_start] = 0x00;
    std.mem.writeInt(u16, q_ecs_short[opt_start + 1 ..][0..2], dns.TYPE_OPT, .big);
    std.mem.writeInt(u16, q_ecs_short[opt_start + 3 ..][0..2], 1232, .big);
    std.mem.writeInt(u32, q_ecs_short[opt_start + 5 ..][0..4], 0x0000_0000, .big);
    std.mem.writeInt(u16, q_ecs_short[opt_start + 9 ..][0..2], 9, .big); // RDLEN=9
    std.mem.writeInt(u16, q_ecs_short[opt_start + 11 ..][0..2], 8, .big);
    std.mem.writeInt(u16, q_ecs_short[opt_start + 13 ..][0..2], 5, .big); // OptLen=5 (4 + 1 addr byte)
    std.mem.writeInt(u16, q_ecs_short[opt_start + 15 ..][0..2], 1, .big);
    q_ecs_short[opt_start + 17] = 24;
    q_ecs_short[opt_start + 18] = 0;
    q_ecs_short[opt_start + 19] = 192;
    var k_short_buf: [512]u8 = undefined;
    const k_short = PolarApp.formatCacheKey(q_ecs_short[0 .. opt_start + 20], "example.com", dns.TYPE_A, &k_short_buf).?;
    try std.testing.expectEqualStrings("example.com:1:do0", k_short);

    // ECS canonical bit-masking on valid RFC 7871 lengths:
    // 4-byte 192.0.0.99/24 matches 3-byte 192.0.0/24; 192.0.15/20 masks to 192.0.0/20
    var q_ecs_zero: [128]u8 = undefined;
    @memcpy(q_ecs_zero[0..q_ecs1_slice.len], q_ecs1_slice);
    q_ecs_zero[opt_start + 21] = 0; // 192.0.0/24 (3 bytes)

    var q_ecs_padded: [128]u8 = undefined;
    @memcpy(q_ecs_padded[0..q_ecs1_slice.len], q_ecs1_slice);
    std.mem.writeInt(u16, q_ecs_padded[opt_start + 9 ..][0..2], 12, .big); // RDLEN=12
    std.mem.writeInt(u16, q_ecs_padded[opt_start + 13 ..][0..2], 8, .big); // OptLen=8 (4 + 4 addr bytes)
    q_ecs_padded[opt_start + 21] = 0;
    q_ecs_padded[opt_start + 22] = 99; // 192.0.0.99/24 (trailing host byte masked off)

    var q_ecs_mask20: [128]u8 = undefined;
    @memcpy(q_ecs_mask20[0..q_ecs1_slice.len], q_ecs1_slice);
    q_ecs_mask20[opt_start + 17] = 20;
    q_ecs_mask20[opt_start + 21] = 0x0F; // 192.0.15/20 -> masks low 4 bits to 192.0.0/20

    var k_zero_buf: [512]u8 = undefined;
    var k_padded_buf: [512]u8 = undefined;
    var k_mask20_buf: [512]u8 = undefined;
    const k_zero = PolarApp.formatCacheKey(q_ecs_zero[0..q_ecs1_slice.len], "example.com", dns.TYPE_A, &k_zero_buf).?;
    const k_padded = PolarApp.formatCacheKey(q_ecs_padded[0 .. opt_start + 23], "example.com", dns.TYPE_A, &k_padded_buf).?;
    const k_mask20 = PolarApp.formatCacheKey(q_ecs_mask20[0..q_ecs1_slice.len], "example.com", dns.TYPE_A, &k_mask20_buf).?;
    try std.testing.expectEqualStrings("example.com:1:do0:ecs1/24/c00000", k_zero);
    try std.testing.expectEqualStrings(k_zero, k_padded);
    try std.testing.expectEqualStrings("example.com:1:do0:ecs1/20/c00000", k_mask20);

    // 2. Test 0x20 cache hit + case restoration, and positive TTL=0 vs bare NODATA caching
    const sock_rc = linux.socket(posix.AF.INET, posix.SOCK.DGRAM | posix.SOCK.CLOEXEC, 0);
    const sock_signed: isize = @bitCast(sock_rc);
    try std.testing.expect(sock_signed >= 0);
    const fd: posix.fd_t = @intCast(sock_signed);
    defer _ = linux.close(fd);

    var bind_sa = posix.sockaddr.in{
        .family = posix.AF.INET,
        .port = 0,
        .addr = @bitCast([4]u8{ 127, 0, 0, 1 }),
    };
    try std.testing.expectEqual(@as(usize, 0), linux.bind(fd, @ptrCast(&bind_sa), @sizeOf(posix.sockaddr.in)));
    var sa_len: posix.socklen_t = @sizeOf(posix.sockaddr.in);
    try std.testing.expectEqual(@as(usize, 0), linux.getsockname(fd, @ptrCast(&bind_sa), &sa_len));
    const port = std.mem.bigToNative(u16, bind_sa.port);

    const ServerCtx = struct {
        fd: posix.fd_t,
        fn serve(ctx: *@This()) void {
            var qbuf: [512]u8 = undefined;
            var client_sa: posix.sockaddr.in = undefined;
            var client_len: posix.socklen_t = @sizeOf(posix.sockaddr.in);

            // Request 1: positive answer with TTL=0 -> must NOT be cached
            const n1 = linux.recvfrom(ctx.fd, &qbuf, qbuf.len, 0, @ptrCast(&client_sa), &client_len);
            const s1: isize = @bitCast(n1);
            if (s1 >= 12) {
                const len1: usize = @intCast(s1);
                var rbuf: [512]u8 = undefined;
                const ips = [_]dns.parser.IpAddr{.{ .v4 = [4]u8{ 1, 2, 3, 4 } }};
                if (dns.builder.buildHostsReply(qbuf[0..len1], &ips, 0, &rbuf)) |ok| {
                    _ = linux.sendto(ctx.fd, ok.ptr, ok.len, 0, @ptrCast(&client_sa), client_len);
                }
            }

            // Request 2: bare NODATA (ANCOUNT=0, NSCOUNT=0) -> MUST be cached with nodata_ttl
            client_len = @sizeOf(posix.sockaddr.in);
            const n2 = linux.recvfrom(ctx.fd, &qbuf, qbuf.len, 0, @ptrCast(&client_sa), &client_len);
            const s2: isize = @bitCast(n2);
            if (s2 >= 12) {
                const len2: usize = @intCast(s2);
                var rbuf: [512]u8 = undefined;
                if (dns.builder.buildEmptyReply(qbuf[0..len2], &rbuf)) |empty| {
                    _ = linux.sendto(ctx.fd, empty.ptr, empty.len, 0, @ptrCast(&client_sa), client_len);
                }
            }
        }
    };

    var srv_ctx = ServerCtx{ .fd = fd };
    const srv_thread = try std.Thread.spawn(.{}, ServerCtx.serve, .{&srv_ctx});
    defer srv_thread.join();

    var upstream_arg_buf: [64]u8 = undefined;
    const upstream_arg = try std.fmt.bufPrint(&upstream_arg_buf, "udp://127.0.0.1:{d}", .{port});
    const args = [_][]const u8{
        "-c",
        upstream_arg,
        "--cache",
        "100",
        "--cache-nodata-ttl",
        "45",
    };
    var options = try opt.Opt.parseArgs(allocator, &args);
    defer options.deinit();

    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    // Positive answer with TTL=0 is NOT cached
    var pos_q_buf: [64]u8 = undefined;
    const pos_q = dns.builder.buildQuery("ZeroTtl.Test", dns.TYPE_A, 0x3311, &pos_q_buf).?;
    var r_pos: [4096]u8 = undefined;
    const l_pos = app.processQuery(pos_q, true, &r_pos);
    try std.testing.expect(l_pos != null);
    var probe_buf: [4096]u8 = undefined;
    try std.testing.expect(app.dns_cache.?.getCopy("zerottl.test:1", &probe_buf) == null);

    // Bare NODATA is cached under lowercase key
    var nd_q_buf: [64]u8 = undefined;
    const nd_q = dns.builder.buildQuery("nodata.test", dns.TYPE_AAAA, 0x3322, &nd_q_buf).?;
    var r_nd: [4096]u8 = undefined;
    const l_nd = app.processQuery(nd_q, true, &r_nd);
    try std.testing.expect(l_nd != null);
    try std.testing.expect(app.dns_cache.?.getCopy("nodata.test:28", &probe_buf) != null);

    // Mixed-case cache hit restores 0x20 Question QNAME casing
    var cache_resp_buf: [128]u8 = undefined;
    const ips = [_]dns.parser.IpAddr{.{ .v4 = [4]u8{ 9, 9, 9, 9 } }};
    const cache_resp = dns.builder.buildHostsReply(q_lower, &ips, 300, &cache_resp_buf).?;
    try app.dns_cache.?.insert("example.com:1", cache_resp, 300);

    var r_mixed: [4096]u8 = undefined;
    const l_mixed = app.processQuery(q_mixed, true, &r_mixed);
    try std.testing.expect(l_mixed != null);
    var q_out_buf: [256]u8 = undefined;
    const q_out = dns.parser.parseQuestion(r_mixed[0..l_mixed.?], &q_out_buf).?;
    try std.testing.expectEqualStrings("ExAmPlE.cOm", q_out.qname);
}

test "PolarApp: hasMultipleUpstreams and probeUpstreamHealth include multiple fallback upstreams with distinct TXIDs" {
    const allocator = std.testing.allocator;
    const posix = os_compat.posix;
    const linux = os_compat.linux;

    const bindSock = struct {
        fn open() !struct { fd: posix.fd_t, port: u16 } {
            const rc = linux.socket(posix.AF.INET, posix.SOCK.DGRAM | posix.SOCK.CLOEXEC, 0);
            const signed: isize = @bitCast(rc);
            try std.testing.expect(signed >= 0);
            const fd: posix.fd_t = @intCast(signed);
            errdefer _ = linux.close(fd);

            var sa = posix.sockaddr.in{
                .family = posix.AF.INET,
                .port = 0,
                .addr = @bitCast([4]u8{ 127, 0, 0, 1 }),
            };
            try std.testing.expectEqual(@as(usize, 0), linux.bind(fd, @ptrCast(&sa), @sizeOf(posix.sockaddr.in)));
            var sa_len: posix.socklen_t = @sizeOf(posix.sockaddr.in);
            try std.testing.expectEqual(@as(usize, 0), linux.getsockname(fd, @ptrCast(&sa), &sa_len));
            return .{ .fd = fd, .port = std.mem.bigToNative(u16, sa.port) };
        }
    }.open;

    const s1 = try bindSock();
    defer _ = linux.close(s1.fd);
    const s2 = try bindSock();
    defer _ = linux.close(s2.fd);

    const ProbeResponder = struct {
        fd: posix.fd_t,
        txid: std.atomic.Value(u32) = .init(std.math.maxInt(u32)),

        fn serve(ctx: *@This()) void {
            var pfd = [_]linux.pollfd{.{ .fd = ctx.fd, .events = linux.POLL.IN, .revents = 0 }};
            const prc = linux.poll(&pfd, 1, 1000);
            const psigned: isize = @bitCast(prc);
            if (psigned <= 0) return;

            var qbuf: [256]u8 = undefined;
            var client_sa: posix.sockaddr.in = undefined;
            var client_len: posix.socklen_t = @sizeOf(posix.sockaddr.in);
            const n = linux.recvfrom(ctx.fd, &qbuf, qbuf.len, 0, @ptrCast(&client_sa), &client_len);
            const s: isize = @bitCast(n);
            if (s >= 12) {
                const len: usize = @intCast(s);
                ctx.txid.store(std.mem.readInt(u16, qbuf[0..2], .big), .release);
                var rbuf: [256]u8 = undefined;
                if (dns.builder.buildEmptyReply(qbuf[0..len], &rbuf)) |ok| {
                    _ = linux.sendto(ctx.fd, ok.ptr, ok.len, 0, @ptrCast(&client_sa), client_len);
                }
            }
        }
    };

    var r1 = ProbeResponder{ .fd = s1.fd };
    var r2 = ProbeResponder{ .fd = s2.fd };
    const t1 = try std.Thread.spawn(.{}, ProbeResponder.serve, .{&r1});
    const t2 = try std.Thread.spawn(.{}, ProbeResponder.serve, .{&r2});

    var up1_buf: [32]u8 = undefined;
    var up2_buf: [32]u8 = undefined;
    var fb_buf: [64]u8 = undefined;
    const up1 = try std.fmt.bufPrint(&up1_buf, "127.0.0.1:{d}", .{s1.port});
    const up2 = try std.fmt.bufPrint(&up2_buf, "127.0.0.1:{d}", .{s2.port});
    const fb = try std.fmt.bufPrint(&fb_buf, "{s},{s}", .{ up1, up2 });

    const args = [_][]const u8{
        "-c",
        up1,
        "-t",
        up1,
        "--fallback-dns",
        fb,
        "--rtt-probe-timeout-ms",
        "500",
    };
    var options = try opt.Opt.parseArgs(allocator, &args);
    defer options.deinit();

    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    var key_buf: [64]u8 = undefined;
    const u2_key = try app.upstream_pool.?.fallback_upstreams.items[1].format(&key_buf);
    try app.upstream_pool.?.rtt_tracker.recordFailure(u2_key);
    try std.testing.expect(app.upstream_pool.?.rtt_tracker.getRtt(u2_key) >= 1000);

    try std.testing.expect(app.hasMultipleUpstreams());
    app.probeUpstreamHealth();

    t1.join();
    t2.join();

    const id1 = r1.txid.load(.acquire);
    const id2 = r2.txid.load(.acquire);
    try std.testing.expect(id1 != std.math.maxInt(u32));
    try std.testing.expect(id2 != std.math.maxInt(u32));
    try std.testing.expect(id1 != id2);
    try std.testing.expect(app.upstream_pool.?.rtt_tracker.getRtt(u2_key) < 1000);
}

test "PolarApp: triggerBackgroundPrefetch uses lazy TaskWorkerPool and drains cleanly on deinit" {
    const allocator = std.testing.allocator;
    const posix = os_compat.posix;
    const linux = os_compat.linux;

    const sock_rc = linux.socket(posix.AF.INET, posix.SOCK.DGRAM | posix.SOCK.CLOEXEC, 0);
    const sock_signed: isize = @bitCast(sock_rc);
    try std.testing.expect(sock_signed >= 0);
    const fd: posix.fd_t = @intCast(sock_signed);
    defer _ = linux.close(fd);

    var bind_sa = posix.sockaddr.in{
        .family = posix.AF.INET,
        .port = 0,
        .addr = @bitCast([4]u8{ 127, 0, 0, 1 }),
    };
    try std.testing.expectEqual(@as(usize, 0), linux.bind(fd, @ptrCast(&bind_sa), @sizeOf(posix.sockaddr.in)));
    var sa_len: posix.socklen_t = @sizeOf(posix.sockaddr.in);
    try std.testing.expectEqual(@as(usize, 0), linux.getsockname(fd, @ptrCast(&bind_sa), &sa_len));
    const port = std.mem.bigToNative(u16, bind_sa.port);

    const ServerCtx = struct {
        fd: posix.fd_t,
        fn serve(ctx: *@This()) void {
            var pfd = [_]linux.pollfd{.{ .fd = ctx.fd, .events = linux.POLL.IN, .revents = 0 }};
            const prc = linux.poll(&pfd, 1, 2000);
            const psigned: isize = @bitCast(prc);
            if (psigned <= 0) return;

            var qbuf: [512]u8 = undefined;
            var client_sa: posix.sockaddr.in = undefined;
            var client_len: posix.socklen_t = @sizeOf(posix.sockaddr.in);
            const n = linux.recvfrom(ctx.fd, &qbuf, qbuf.len, 0, @ptrCast(&client_sa), &client_len);
            const s: isize = @bitCast(n);
            if (s >= 12) {
                const len: usize = @intCast(s);
                var rbuf: [512]u8 = undefined;
                const ips = [_]dns.parser.IpAddr{.{ .v4 = [4]u8{ 203, 0, 113, 10 } }};
                if (dns.builder.buildHostsReply(qbuf[0..len], &ips, 120, &rbuf)) |ok| {
                    _ = linux.sendto(ctx.fd, ok.ptr, ok.len, 0, @ptrCast(&client_sa), client_len);
                }
            }
        }
    };

    var srv_ctx = ServerCtx{ .fd = fd };
    const srv_thread = try std.Thread.spawn(.{}, ServerCtx.serve, .{&srv_ctx});
    defer srv_thread.join();

    var upstream_arg_buf: [64]u8 = undefined;
    const upstream_arg = try std.fmt.bufPrint(&upstream_arg_buf, "udp://127.0.0.1:{d}", .{port});
    const args = [_][]const u8{
        "-c",
        upstream_arg,
        "--cache",
        "100",
        "--max-background-refreshes",
        "2",
    };
    var options = try opt.Opt.parseArgs(allocator, &args);
    defer options.deinit();

    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    try std.testing.expect(app.prefetch_pool == null);

    var q_buf: [64]u8 = undefined;
    const q = dns.builder.buildQuery("prefetch.test", dns.TYPE_A, 0x2244, &q_buf).?;
    app.triggerBackgroundPrefetch(q, "prefetch.test", dns.TYPE_A, Tag.Direct, RequestId.new());

    try std.testing.expect(app.prefetch_pool != null);

    var tries: usize = 0;
    while (app.active_refreshes.load(.acquire) > 0 and tries < 200) : (tries += 1) {
        event_loop.sleepMs(10);
    }
    try std.testing.expectEqual(@as(usize, 0), app.active_refreshes.load(.acquire));

    var probe_buf: [4096]u8 = undefined;
    try std.testing.expect(app.dns_cache.?.getCopy("prefetch.test:1", &probe_buf) != null);
}

test "PolarApp: SOA TTL=0 negative caching updates wire TTL, and hot-reload invalidates cache" {
    const allocator = std.testing.allocator;
    const posix = os_compat.posix;
    const linux = os_compat.linux;

    const sock_rc = linux.socket(posix.AF.INET, posix.SOCK.DGRAM | posix.SOCK.CLOEXEC, 0);
    const sock_signed: isize = @bitCast(sock_rc);
    try std.testing.expect(sock_signed >= 0);
    const fd: posix.fd_t = @intCast(sock_signed);
    defer _ = linux.close(fd);

    var bind_sa = posix.sockaddr.in{
        .family = posix.AF.INET,
        .port = 0,
        .addr = @bitCast([4]u8{ 127, 0, 0, 1 }),
    };
    try std.testing.expectEqual(@as(usize, 0), linux.bind(fd, @ptrCast(&bind_sa), @sizeOf(posix.sockaddr.in)));
    var sa_len: posix.socklen_t = @sizeOf(posix.sockaddr.in);
    try std.testing.expectEqual(@as(usize, 0), linux.getsockname(fd, @ptrCast(&bind_sa), &sa_len));
    const port = std.mem.bigToNative(u16, bind_sa.port);

    const ServerCtx = struct {
        fd: posix.fd_t,
        fn serve(ctx: *@This()) void {
            var qbuf: [512]u8 = undefined;
            var client_sa: posix.sockaddr.in = undefined;
            var client_len: posix.socklen_t = @sizeOf(posix.sockaddr.in);

            const n1 = linux.recvfrom(ctx.fd, &qbuf, qbuf.len, 0, @ptrCast(&client_sa), &client_len);
            const s1: isize = @bitCast(n1);
            if (s1 >= 12) {
                const len1: usize = @intCast(s1);
                var resp: [256]u8 = undefined;
                @memcpy(resp[0..len1], qbuf[0..len1]);
                resp[2] |= 0x80;
                resp[3] = (resp[3] & 0x50) | 0x83; // NXDOMAIN
                std.mem.writeInt(u16, resp[6..8], 0, .big); // ANCOUNT=0
                std.mem.writeInt(u16, resp[8..10], 1, .big); // NSCOUNT=1
                std.mem.writeInt(u16, resp[10..12], 0, .big);
                // Minimal SOA RR with header TTL=0 and RDATA MINIMUM=60
                var pos = len1;
                resp[pos] = 0; // root owner
                pos += 1;
                std.mem.writeInt(u16, resp[pos..][0..2], dns.TYPE_SOA, .big);
                std.mem.writeInt(u16, resp[pos + 2 ..][0..2], dns.CLASS_IN, .big);
                std.mem.writeInt(u32, resp[pos + 4 ..][0..4], 0, .big); // SOA RR TTL=0
                std.mem.writeInt(u16, resp[pos + 8 ..][0..2], 22, .big); // RDLEN=22 (1+1+20)
                pos += 10;
                resp[pos] = 0; // MNAME = .
                resp[pos + 1] = 0; // RNAME = .
                @memset(resp[pos + 2 .. pos + 18], 0); // serial/refresh/retry/expire
                std.mem.writeInt(u32, resp[pos + 18 ..][0..4], 60, .big); // SOA MINIMUM=60
                pos += 22;
                _ = linux.sendto(ctx.fd, resp[0..pos].ptr, pos, 0, @ptrCast(&client_sa), client_len);
            }
        }
    };

    var srv_ctx = ServerCtx{ .fd = fd };
    const srv_thread = try std.Thread.spawn(.{}, ServerCtx.serve, .{&srv_ctx});
    defer srv_thread.join();

    var upstream_arg_buf: [64]u8 = undefined;
    const upstream_arg = try std.fmt.bufPrint(&upstream_arg_buf, "udp://127.0.0.1:{d}", .{port});
    const args = [_][]const u8{
        "-c",
        upstream_arg,
        "--cache",
        "100",
        "--cache-nodata-ttl",
        "45",
    };
    var options = try opt.Opt.parseArgs(allocator, &args);
    defer options.deinit();

    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    var q_buf: [64]u8 = undefined;
    const q = dns.builder.buildQuery("soa0.example", dns.TYPE_A, 0x4411, &q_buf).?;
    var reply: [512]u8 = undefined;
    const rlen = app.processQuery(q, true, &reply);
    try std.testing.expect(rlen != null);
    // Wire SOA RR header TTL and effective min TTL must be normalized to nodata_ttl=45 (not left at 0)
    try std.testing.expectEqual(@as(u32, 45), std.mem.readInt(u32, reply[q.len + 5 ..][0..4], .big));
    try std.testing.expectEqual(@as(u32, 45), dns.parser.getMinTtl(reply[0..rlen.?]));

    var probe_buf: [512]u8 = undefined;
    try std.testing.expect(app.dns_cache.?.getCopy("soa0.example:1", &probe_buf) != null);
    // Simulate hot reload callback -> cache cleared
    PolarApp.onRulesHotReload(@ptrCast(app), false, true);
    try std.testing.expect(app.dns_cache.?.getCopy("soa0.example:1", &probe_buf) == null);
}

test "PolarApp: cache key formatting includes :ad1 only when query AD=1" {
    var q_buf: [64]u8 = undefined;
    const q_no_ad = dns.builder.buildQuery("adtest.example", dns.TYPE_A, 0x1122, &q_buf).?;
    var k1_buf: [512]u8 = undefined;
    const k1 = PolarApp.formatCacheKey(q_no_ad, "adtest.example", dns.TYPE_A, &k1_buf).?;
    try std.testing.expectEqualStrings("adtest.example:1", k1);
    try std.testing.expect(std.mem.indexOf(u8, k1, ":ad1") == null);

    // Set AD bit (byte 3, bit 0x20)
    var q_ad_buf: [64]u8 = undefined;
    @memcpy(q_ad_buf[0..q_no_ad.len], q_no_ad);
    q_ad_buf[3] |= 0x20;
    const q_ad = q_ad_buf[0..q_no_ad.len];

    var k2_buf: [512]u8 = undefined;
    const k2 = PolarApp.formatCacheKey(q_ad, "adtest.example", dns.TYPE_A, &k2_buf).?;
    try std.testing.expectEqualStrings("adtest.example:1:ad1", k2);
    try std.testing.expect(std.mem.endsWith(u8, k2, ":ad1"));

    // Also with tag
    var k3_buf: [512]u8 = undefined;
    const k3 = PolarApp.formatCacheKeyWithTag(q_ad, "adtest.example", dns.TYPE_A, Tag.Proxy, &k3_buf).?;
    try std.testing.expectEqualStrings("adtest.example:1:ad1:t1", k3);
}

test "PolarApp: fresh upstream response restores 0x20 question case and sanitizes AD bit" {
    const allocator = std.testing.allocator;
    const posix = os_compat.posix;
    const linux = os_compat.linux;

    const sock_rc = linux.socket(posix.AF.INET, posix.SOCK.DGRAM | posix.SOCK.CLOEXEC, 0);
    const sock_signed: isize = @bitCast(sock_rc);
    try std.testing.expect(sock_signed >= 0);
    const fd: posix.fd_t = @intCast(sock_signed);
    defer _ = linux.close(fd);

    var bind_sa = posix.sockaddr.in{
        .family = posix.AF.INET,
        .port = 0,
        .addr = @bitCast([4]u8{ 127, 0, 0, 1 }),
    };
    try std.testing.expectEqual(@as(usize, 0), linux.bind(fd, @ptrCast(&bind_sa), @sizeOf(posix.sockaddr.in)));
    var sa_len: posix.socklen_t = @sizeOf(posix.sockaddr.in);
    try std.testing.expectEqual(@as(usize, 0), linux.getsockname(fd, @ptrCast(&bind_sa), &sa_len));
    const port = std.mem.bigToNative(u16, bind_sa.port);

    const ServerCtx = struct {
        fd: posix.fd_t,
        fn serve(ctx: *@This()) void {
            var qbuf: [512]u8 = undefined;
            var client_sa: posix.sockaddr.in = undefined;
            var client_len: posix.socklen_t = @sizeOf(posix.sockaddr.in);

            for (0..2) |_| {
                client_len = @sizeOf(posix.sockaddr.in);
                const n = linux.recvfrom(ctx.fd, &qbuf, qbuf.len, 0, @ptrCast(&client_sa), &client_len);
                const s: isize = @bitCast(n);
                if (s >= 12) {
                    const len: usize = @intCast(s);
                    var rbuf: [512]u8 = undefined;
                    const ips = [_]dns.parser.IpAddr{.{ .v4 = [4]u8{ 10, 0, 0, 1 } }};
                    if (dns.builder.buildHostsReply(qbuf[0..len], &ips, 60, &rbuf)) |ok| {
                        const ok_len = ok.len;
                        // Forcibly lower the question name in upstream response
                        if (dns.parser.skipName(rbuf[0..ok_len], 12)) |qname_end| {
                            for (rbuf[12..qname_end]) |*b| {
                                b.* = std.ascii.toLower(b.*);
                            }
                        }
                        // Set AD bit in upstream response header (byte 3 bit 0x20)
                        rbuf[3] |= 0x20;
                        _ = linux.sendto(ctx.fd, rbuf[0..ok_len].ptr, ok_len, 0, @ptrCast(&client_sa), client_len);
                    }
                }
            }
        }
    };

    var srv_ctx = ServerCtx{ .fd = fd };
    const srv_thread = try std.Thread.spawn(.{}, ServerCtx.serve, .{&srv_ctx});
    defer srv_thread.join();

    var upstream_arg_buf: [64]u8 = undefined;
    const upstream_arg = try std.fmt.bufPrint(&upstream_arg_buf, "udp://127.0.0.1:{d}", .{port});
    const args = [_][]const u8{
        "-c",
        upstream_arg,
    };
    var options = try opt.Opt.parseArgs(allocator, &args);
    defer options.deinit();

    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    // Query 1: Mixed-case, AD=0, DO=0 -> 0x20 restored, AD bit sanitized (cleared)
    var q1_buf: [64]u8 = undefined;
    const q1 = dns.builder.buildQuery("FreshCase1.Example", dns.TYPE_A, 0x5501, &q1_buf).?;
    var r1: [512]u8 = undefined;
    const l1 = app.processQuery(q1, true, &r1);
    try std.testing.expect(l1 != null);
    var q1_out: [256]u8 = undefined;
    const q1_parsed = dns.parser.parseQuestion(r1[0..l1.?], &q1_out).?;
    try std.testing.expectEqualStrings("FreshCase1.Example", q1_parsed.qname);
    try std.testing.expect((r1[3] & 0x20) == 0); // AD bit cleared

    // Query 2: Mixed-case, AD=1 -> 0x20 restored, AD bit preserved
    var q2_buf: [64]u8 = undefined;
    const q2 = dns.builder.buildQuery("FreshCase2.Example", dns.TYPE_A, 0x5502, &q2_buf).?;
    q2_buf[3] |= 0x20; // set client AD=1
    var r2: [512]u8 = undefined;
    const l2 = app.processQuery(q2, true, &r2);
    try std.testing.expect(l2 != null);
    var q2_out: [256]u8 = undefined;
    const q2_parsed = dns.parser.parseQuestion(r2[0..l2.?], &q2_out).?;
    try std.testing.expectEqualStrings("FreshCase2.Example", q2_parsed.qname);
    try std.testing.expect((r2[3] & 0x20) != 0); // AD bit preserved
}

test "PolarApp: negative TTL=0 with cache_nodata_ttl=0 is not cached" {
    const allocator = std.testing.allocator;
    const posix = os_compat.posix;
    const linux = os_compat.linux;

    const sock_rc = linux.socket(posix.AF.INET, posix.SOCK.DGRAM | posix.SOCK.CLOEXEC, 0);
    const sock_signed: isize = @bitCast(sock_rc);
    try std.testing.expect(sock_signed >= 0);
    const fd: posix.fd_t = @intCast(sock_signed);
    defer _ = linux.close(fd);

    var bind_sa = posix.sockaddr.in{
        .family = posix.AF.INET,
        .port = 0,
        .addr = @bitCast([4]u8{ 127, 0, 0, 1 }),
    };
    try std.testing.expectEqual(@as(usize, 0), linux.bind(fd, @ptrCast(&bind_sa), @sizeOf(posix.sockaddr.in)));
    var sa_len: posix.socklen_t = @sizeOf(posix.sockaddr.in);
    try std.testing.expectEqual(@as(usize, 0), linux.getsockname(fd, @ptrCast(&bind_sa), &sa_len));
    const port = std.mem.bigToNative(u16, bind_sa.port);

    const ServerCtx = struct {
        fd: posix.fd_t,
        fn serve(ctx: *@This()) void {
            var qbuf: [512]u8 = undefined;
            var client_sa: posix.sockaddr.in = undefined;
            var client_len: posix.socklen_t = @sizeOf(posix.sockaddr.in);

            const n = linux.recvfrom(ctx.fd, &qbuf, qbuf.len, 0, @ptrCast(&client_sa), &client_len);
            const s: isize = @bitCast(n);
            if (s >= 12) {
                const len: usize = @intCast(s);
                var rbuf: [512]u8 = undefined;
                if (dns.builder.buildEmptyReply(qbuf[0..len], &rbuf)) |empty| {
                    _ = linux.sendto(ctx.fd, empty.ptr, empty.len, 0, @ptrCast(&client_sa), client_len);
                }
            }
        }
    };

    var srv_ctx = ServerCtx{ .fd = fd };
    const srv_thread = try std.Thread.spawn(.{}, ServerCtx.serve, .{&srv_ctx});
    defer srv_thread.join();

    var upstream_arg_buf: [64]u8 = undefined;
    const upstream_arg = try std.fmt.bufPrint(&upstream_arg_buf, "udp://127.0.0.1:{d}", .{port});
    const args = [_][]const u8{
        "-c",
        upstream_arg,
        "--cache",
        "100",
        "--cache-nodata-ttl",
        "0",
        "--cache-min-ttl",
        "10",
    };
    var options = try opt.Opt.parseArgs(allocator, &args);
    defer options.deinit();

    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    var q_buf: [64]u8 = undefined;
    const q = dns.builder.buildQuery("negzero.example", dns.TYPE_A, 0x6601, &q_buf).?;
    var reply: [512]u8 = undefined;
    const rlen = app.processQuery(q, true, &reply);
    try std.testing.expect(rlen != null);

    var probe_buf: [512]u8 = undefined;
    // With cache_nodata_ttl=0, negative answer with raw_ttl=0 must NOT be cached despite cache-min-ttl=10
    try std.testing.expect(app.dns_cache.?.getCopy("negzero.example:1", &probe_buf) == null);
}

test "PolarApp: checkLogRotation integrates match_logger and rotateFilesAtPath bounds max_files" {
    const allocator = std.testing.allocator;
    const args = [_][]const u8{
        "-c",
        "127.0.0.1:5353",
        "--log-max-files",
        "1",
    };
    var options = try opt.Opt.parseArgs(allocator, &args);
    defer options.deinit();

    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    // 1. max_files <= 1 returns immediately and never modifies or unlinks files
    app.rotateFilesAtPath("/tmp/polardns_nonexistent_test.log");

    // 2. checkLogRotation executes cleanly with match_logger integration
    app.checkLogRotation();
}

test "PolarApp: explicit interface expands listeners to matching interface IPs" {
    const allocator = std.testing.allocator;
    const args = [_][]const u8{
        "-c",
        "127.0.0.1:5353",
        "-i",
        "lo",
        "-p",
        "5354",
    };
    var options = try opt.Opt.parseArgs(allocator, &args);
    defer options.deinit();

    var app = try PolarApp.init(allocator, options);
    defer app.deinit();

    try std.testing.expect(app.listener_mgr != null);
    try std.testing.expect(app.listener_mgr.?.targets.items.len > 0);
}
