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
pub const tls_server = @import("listener/tls_server.zig");
pub const quic_server = @import("listener/quic_server.zig");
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
    var ts: std.posix.timespec = undefined;
    _ = std.posix.system.clock_gettime(.REALTIME, &ts);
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
    if (file_spec.len > 0 and file_spec[0] == '/') {
        return allocator.dupe(u8, file_spec);
    }
    const base_dir = workspace orelse fallback_dir;
    if (base_dir.len == 0 or std.mem.eql(u8, base_dir, ".")) {
        return allocator.dupe(u8, file_spec);
    }
    const trimmed_base = std.mem.trimEnd(u8, base_dir, "/");
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ trimmed_base, file_spec });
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

    const res = std.os.linux.open(path_z.ptr, .{ .ACCMODE = .RDONLY }, 0);
    const signed_res: isize = @bitCast(res);
    if (signed_res < 0) return error.FileNotFound;
    const fd: i32 = @intCast(signed_res);
    defer _ = std.os.linux.close(fd);

    var content = std.ArrayListUnmanaged(u8).empty;
    errdefer content.deinit(allocator);

    var chunk: [4096]u8 = undefined;
    while (true) {
        const rc = std.os.linux.read(fd, &chunk, chunk.len);
        const n_signed: isize = @bitCast(rc);
        if (n_signed < 0) {
            if (std.os.linux.errno(rc) == .INTR) continue;
            return error.ReadFailed;
        }
        if (n_signed == 0) break;
        const n: usize = @intCast(n_signed);
        try content.appendSlice(allocator, chunk[0..n]);
    }

    return try content.toOwnedSlice(allocator);
}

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
        var has_lo = false;
        for (ifaces) |dev| {
            try result.append(allocator, dev);
            if (std.mem.eql(u8, dev, "lo")) has_lo = true;
        }
        if (!has_lo and !isIfaceExcluded("lo", except_ifaces)) {
            try result.append(allocator, "lo");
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
    cache_ignore: [][]const u8 = &.{},
    workers: ?*event_loop.WorkerPool = null,
    maintenance_timer_ids: [4]timer.TimerId = @splat(0),
    maintenance_timer_count: usize = 0,
    default_tag: Tag = Tag.Direct,
    hot_reload_watcher: ?*dnl.hot_reload.HotReloadWatcher = null,
    active_queries: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    active_refreshes: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    refresh_inflight_lock: timer.SpinLock = .{},
    refresh_inflight: std.StringHashMapUnmanaged(void) = .empty,
    saved_stderr_fd: ?std.posix.system.fd_t = null,
    result_log_fd: ?std.posix.system.fd_t = null,
    last_log_rotate_bucket: u64 = 0,

    fn shouldLog(self: *const PolarApp, level: LogLevel) bool {
        return @intFromEnum(self.log_level) >= @intFromEnum(level);
    }

    fn effectiveThreadStackSize(self: *const PolarApp) usize {
        return if (self.options.thread_stack_size > 0) self.options.thread_stack_size else 512 * 1024;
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
                std.debug.print("Error: DoT upstream (tls://) is configured, but TLS support is disabled in this build (rebuild with -Denable-tls=true).\n", .{});
                return error.TlsSupportDisabled;
            },
            .doh => |h| if (std.mem.startsWith(u8, h.url, "https://") and !build_info.enable_tls) {
                std.debug.print("Error: HTTPS DoH upstream ({s}) is configured, but TLS support is disabled in this build (rebuild with -Denable-tls=true).\n", .{h.url});
                return error.TlsSupportDisabled;
            },
            .doq, .doh_h3 => if (!build_info.enable_quic) {
                std.debug.print("Error: QUIC/DoH3/DoQ upstream is configured, but QUIC support is disabled in this build (rebuild with -Denable-quic=true).\n", .{});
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
        if ((options.enable_dot or options.enable_doh) and !build_info.enable_tls) {
            std.debug.print("Error: DoT/DoH listeners are configured, but TLS support is disabled in this build (rebuild with -Denable-tls=true).\n", .{});
            return error.TlsSupportDisabled;
        }
        if ((options.enable_doh3 or options.enable_doq) and !build_info.enable_quic) {
            std.debug.print("Error: DoH3/DoQ listeners are configured, but QUIC support is disabled in this build (rebuild with -Denable-quic=true).\n", .{});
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
        self.* = .{
            .allocator = allocator,
            .options = options,
            .log_level = parseLogLevel(options.log_level, options.verbose),
            .last_log_rotate_bucket = getLogRotationBucket(options.log_rotation_period, nowUtcSecs()) orelse 0,
        };
        errdefer self.deinit();

        // Handle logging.log_file or logging.log_dir: Redirect STDERR_FILENO (gated by enable_file_log)
        if (options.log_file != null or options.log_dir != null) {
            if (build_info.enable_file_log) {
                if (options.log_file) |log_path| {
                    self.active_log_file_path = allocator.dupe(u8, log_path) catch null;
                } else if (options.log_dir) |log_dir| {
                    const trimmed_dir = std.mem.trimEnd(u8, log_dir, "/");
                    if (trimmed_dir.len > 0) {
                        self.active_log_file_path = std.fmt.allocPrint(allocator, "{s}/polardns.log", .{trimmed_dir}) catch null;
                    }
                }
                if (self.active_log_file_path) |log_path| {
                    cache.cache.makePath(log_path) catch {};
                    if (allocator.dupeSentinel(u8, log_path, 0)) |path_z| {
                        defer allocator.free(path_z);
                        const flags: std.posix.O = .{
                            .ACCMODE = .WRONLY,
                            .CREAT = true,
                            .APPEND = true,
                        };
                        if (std.posix.openat(std.posix.AT.FDCWD, path_z, flags, 0o644)) |fd| {
                            defer _ = std.posix.system.close(fd);
                            const orig_stderr = std.posix.system.dup(std.posix.STDERR_FILENO);
                            if (std.posix.errno(orig_stderr) == .SUCCESS) {
                                self.saved_stderr_fd = @intCast(orig_stderr);
                            }
                            const rc = std.posix.system.dup2(fd, std.posix.STDERR_FILENO);
                            if (std.posix.errno(rc) != .SUCCESS and self.shouldLog(.warn)) {
                                std.debug.print("Warning: Failed to redirect stderr to '{s}'\n", .{log_path});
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
                    cache.cache.makePath(res_path) catch {};
                    if (allocator.dupeSentinel(u8, res_path, 0)) |path_z| {
                        defer allocator.free(path_z);
                        const flags: std.posix.O = .{
                            .ACCMODE = .WRONLY,
                            .CREAT = true,
                            .APPEND = true,
                        };
                        if (std.posix.openat(std.posix.AT.FDCWD, path_z, flags, 0o644)) |fd| {
                            self.result_log_fd = fd;
                        } else |err| {
                            if (self.shouldLog(.warn)) {
                                std.debug.print("Warning: Failed to open result log file '{s}': {}\n", .{ res_path, err });
                            }
                        }
                    } else |_| {}
                } else if (self.shouldLog(.warn)) {
                    std.debug.print("Warning: File logging is disabled at compile time. Ignoring log_dns_result path '{s}'.\n", .{res_path});
                }
            }
        }

        // Warn only if TLS/QUIC listeners are enabled without compile-time support (run/main fail fast)
        if ((options.enable_dot or options.enable_doh) and !build_info.enable_tls and self.shouldLog(.warn)) {
            std.debug.print("Warning: DoT/DoH listeners are configured, but TLS support is disabled in this build (rebuild with -Denable-tls=true).\n", .{});
        }
        if ((options.enable_doh3 or options.enable_doq) and !build_info.enable_quic and self.shouldLog(.warn)) {
            std.debug.print("Warning: DoH3/DoQ listeners are configured, but QUIC support is disabled in this build (rebuild with -Denable-quic=true).\n", .{});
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
            if (std.ascii.eqlIgnoreCase(no_ip6, "all") or std.ascii.eqlIgnoreCase(no_ip6, "true") or std.ascii.eqlIgnoreCase(no_ip6, "yes")) {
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
        errdefer if (self.rule_engine == null) re.deinit();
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
        var ordered_watch = std.ArrayListUnmanaged(OrderedWatchItem).empty;
        defer ordered_watch.deinit(allocator);
        var seen_adblock = std.ArrayListUnmanaged([]const u8).empty;
        defer seen_adblock.deinit(allocator);
        var has_watch_files = false;
        var manifest_owned_paths = std.ArrayListUnmanaged([]u8).empty;
        defer {
            for (manifest_owned_paths.items) |p| allocator.free(p);
            manifest_owned_paths.deinit(allocator);
        }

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

        const isWebRulePath = struct {
            fn check(cfg_opt: ?config.ConfigFile, path: []const u8) bool {
                const cfg = cfg_opt orelse return false;
                for (cfg.web_rules) |w| {
                    if (std.mem.eql(u8, w.path, path)) return true;
                }
                return false;
            }
        }.check;

        // Load adblock lists (skip entries already covered by cfg.web_rules to avoid double-loading)
        for (options.adblock_file) |entry| {
            var it = std.mem.splitScalar(u8, entry, ',');
            while (it.next()) |raw_f| {
                const f = std.mem.trim(u8, raw_f, " \t");
                if (f.len == 0) continue;
                if (isWebRulePath(options.parsed_config, f)) continue;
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
                    if (parseRuleLine(rule_entry)) |r| break :blk .{ .file = r.file, .tag = r.tag };
                    if (!std.mem.startsWith(u8, rule_entry, "inline:")) {
                        if (splitTagEntry(rule_entry)) |kv| {
                            const f = std.mem.trim(u8, kv.val, " \t\r\n");
                            const t = std.mem.trim(u8, kv.tag, " \t\r\n");
                            if (f.len > 0 and t.len > 0) break :blk .{ .file = f, .tag = t };
                        }
                    }
                    break :blk null;
                };

                if (parsed_direct) |direct_rule| {
                    var f_it = std.mem.splitScalar(u8, direct_rule.file, ',');
                    while (f_it.next()) |raw_f| {
                        const f = std.mem.trim(u8, raw_f, " \t\r\n");
                        if (f.len == 0) continue;

                        const resolved_spec = try resolveRulePath(allocator, f, options.workspace, ".");
                        try manifest_owned_paths.append(allocator, resolved_spec);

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
                            try ordered_watch.append(allocator, .{ .routing_file = .{ .path = resolved_spec, .tag = rule_tag } });
                            has_watch_files = true;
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
                        try manifest_owned_paths.append(allocator, resolved_spec);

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
                            try ordered_watch.append(allocator, .{ .routing_file = .{ .path = resolved_spec, .tag = rule_tag } });
                            has_watch_files = true;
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
                            try ordered_watch.append(allocator, .{ .routing_file = .{ .path = f, .tag = group_tag } });
                            has_watch_files = true;
                        }
                    }
                }
            }

            const loadChnFn = struct {
                fn load(
                    app: *PolarApp,
                    alloc: std.mem.Allocator,
                    engine: *dnl.RuleEngine,
                    ordered: *std.ArrayListUnmanaged(OrderedWatchItem),
                    has_files: *bool,
                    files: []const []const u8,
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
                            try ordered.append(alloc, .{ .routing_file = .{ .path = f, .tag = Tag.Direct } });
                            has_files.* = true;
                        }
                    }
                }
            }.load;

            const loadGfwFn = struct {
                fn load(
                    app: *PolarApp,
                    alloc: std.mem.Allocator,
                    engine: *dnl.RuleEngine,
                    ordered: *std.ArrayListUnmanaged(OrderedWatchItem),
                    has_files: *bool,
                    files: []const []const u8,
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
                            try ordered.append(alloc, .{ .routing_file = .{ .path = f, .tag = Tag.Proxy } });
                            has_files.* = true;
                        }
                    }
                }
            }.load;

            if (options.chnlist_first) {
                try loadChnFn(self, allocator, &re, &ordered_watch, &has_watch_files, options.chnlist_file);
                try loadGfwFn(self, allocator, &re, &ordered_watch, &has_watch_files, options.gfwlist_file);
            } else {
                try loadGfwFn(self, allocator, &re, &ordered_watch, &has_watch_files, options.gfwlist_file);
                try loadChnFn(self, allocator, &re, &ordered_watch, &has_watch_files, options.chnlist_file);
            }
        }

        // Load rules from structured config if present
        if (options.parsed_config) |cfg| {
            for (cfg.rules) |r| {
                _ = tag.Tag.register(r.tag) catch {};
                const rule_t = tag.Tag.fromName(r.tag) orelse Tag.Direct;
                const is_adblock = rule_t.eql(Tag.Adblock);
                const target_matcher = if (is_adblock) &re.adblock else &re.routing;
                if (r.path) |p| {
                    if (r.url == null) {
                        if (is_adblock) {
                            re.loadAdblockFile(p) catch {};
                            try recordAdblockFile(allocator, &seen_adblock, &ordered_watch, &has_watch_files, p);
                        } else {
                            re.loadRoutingFile(p, rule_t) catch {};
                            try ordered_watch.append(allocator, .{ .routing_file = .{ .path = p, .tag = rule_t } });
                            has_watch_files = true;
                        }
                    }
                }
                if (r.domains.len > 0) {
                    if (is_adblock) {
                        try ordered_watch.append(allocator, .{ .adblock_domains = r.domains });
                    } else {
                        try ordered_watch.append(allocator, .{ .routing_inline = .{ .domains = r.domains, .tag = rule_t } });
                    }
                    for (r.domains) |d| {
                        re.parseContent(target_matcher, d, rule_t, false, is_adblock) catch {};
                    }
                }
            }
            if (cfg.adblock_domains.len > 0) {
                try ordered_watch.append(allocator, .{ .adblock_domains = cfg.adblock_domains });
                for (cfg.adblock_domains) |d| {
                    re.parseContent(&re.adblock, d, Tag.Adblock, false, true) catch {};
                }
            }
            for (cfg.web_rules) |w| {
                _ = tag.Tag.register(w.tag) catch {};
                const rule_t = tag.Tag.fromName(w.tag) orelse Tag.Direct;
                const is_adblock = rule_t.eql(Tag.Adblock);
                const target_matcher = if (is_adblock) &re.adblock else &re.routing;
                if (w.path.len > 0) {
                    if (is_adblock) {
                        re.loadAdblockFile(w.path) catch {};
                        try recordAdblockFile(allocator, &seen_adblock, &ordered_watch, &has_watch_files, w.path);
                    } else {
                        re.loadRoutingFile(w.path, rule_t) catch {};
                        try ordered_watch.append(allocator, .{ .routing_file = .{ .path = w.path, .tag = rule_t } });
                        has_watch_files = true;
                    }
                }
                if (w.domains.len > 0) {
                    if (is_adblock) {
                        try ordered_watch.append(allocator, .{ .adblock_domains = w.domains });
                    } else {
                        try ordered_watch.append(allocator, .{ .routing_inline = .{ .domains = w.domains, .tag = rule_t } });
                    }
                    for (w.domains) |d| {
                        re.parseContent(target_matcher, d, rule_t, false, is_adblock) catch {};
                    }
                }
            }
        }
        self.rule_engine = re;

        if (build_info.enable_hot_reload and has_watch_files) {
            if (dnl.hot_reload.HotReloadWatcher.initEmpty(allocator, &self.rule_engine.?)) |hr| {
                self.hot_reload_watcher = hr;
                for (ordered_watch.items) |item| {
                    switch (item) {
                        .adblock_file => |p| hr.addAdblockFile(p) catch {},
                        .adblock_domains => |ds| hr.addInlineAdblockDomains(ds) catch {},
                        .routing_file => |rf| hr.addRoutingFile(rf.path, rf.tag) catch {},
                        .routing_inline => |ir| hr.addInlineRoutingRule(ir) catch {},
                    }
                }
                hr.start() catch |err| {
                    if (self.shouldLog(.warn)) {
                        std.debug.print("Warning: Failed to start hot reload watcher thread: {}\n", .{err});
                    }
                };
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

        // 5. IPSet / NFTables initialization
        if (build_info.enable_ipset) {
            if (@hasDecl(ipset, "initWorker")) {
                ipset.initWorker() catch |err| {
                    if (self.shouldLog(.warn)) {
                        std.debug.print("Warning: Failed to init ipset worker: {}\n", .{err});
                    }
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
                    var it = std.mem.splitScalar(u8, kv.val, ',');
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

        const need_initial_addrs = options.bind_interfaces or options.bind_dynamic or
            (any_tls_enabled and (tls_bind_ifaces or tls_bind_dyn));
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
        if (!dyn_allow_v4 and !dyn_allow_v6) {
            dyn_allow_v4 = true;
            dyn_allow_v6 = true;
        }
        try lm.setDynamicConfig(.{
            .bind_dynamic = options.bind_dynamic,
            .tls_bind_dynamic = any_tls_enabled and tls_bind_dyn,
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

        // 9. Iface Watcher initialization (if bind_dynamic or tls_bind_dynamic)
        if (options.bind_dynamic or (any_tls_enabled and tls_bind_dyn)) {
            var watch_ifaces = std.ArrayListUnmanaged([]const u8).empty;
            defer watch_ifaces.deinit(allocator);
            var watch_except = std.ArrayListUnmanaged([]const u8).empty;
            defer watch_except.deinit(allocator);

            const plain_watches_all = options.bind_dynamic and effective_ifaces.items.len == 0;
            const tls_watches_all = any_tls_enabled and tls_bind_dyn and effective_tls_ifaces.items.len == 0;
            if (!plain_watches_all and !tls_watches_all) {
                if (options.bind_dynamic) {
                    for (effective_ifaces.items) |dev| try watch_ifaces.append(allocator, dev);
                }
                if (any_tls_enabled and tls_bind_dyn) {
                    for (effective_tls_ifaces.items) |dev| try watch_ifaces.append(allocator, dev);
                }
            }
            if (options.bind_dynamic) {
                for (options.except_interface) |pat| try appendStrUnique(allocator, &watch_except, pat);
            }
            if (any_tls_enabled and tls_bind_dyn) {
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

    pub fn deinit(self: *PolarApp) void {
        if (self.shutdown_state.cmpxchgStrong(.running, .stopping, .seq_cst, .seq_cst) != null) {
            return;
        }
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

        // Stop worker pool (cancel maintenance timers first)
        self.stopMaintenanceTimers();
        if (self.workers) |w| {
            w.deinit();
            self.workers = null;
        }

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

    fn queryHandlerCallback(ctx: *anyopaque, query_bytes: []const u8, client_addr: SocketAddr, is_udp: bool, reply_buf: []u8) ?usize {
        _ = client_addr;
        const self: *PolarApp = @ptrCast(@alignCast(ctx));
        return self.processQuery(query_bytes, is_udp, reply_buf);
    }

    fn reopenLogFile(self: *PolarApp, log_path: []const u8) void {
        const path_z = self.allocator.dupeSentinel(u8, log_path, 0) catch return;
        defer self.allocator.free(path_z);
        const flags: std.posix.O = .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .APPEND = true,
        };
        if (std.posix.openat(std.posix.AT.FDCWD, path_z, flags, 0o644)) |fd| {
            defer _ = std.posix.system.close(fd);
            _ = std.posix.system.dup2(fd, std.posix.STDERR_FILENO);
        } else |_| {}
    }

    fn checkLogRotation(self: *PolarApp) void {
        if (!build_info.enable_file_log) return;
        const log_path = self.active_log_file_path orelse return;
        const max_size = self.options.log_rotation_size;

        var size_due = false;
        if (max_size > 0) {
            const pos_rc = std.os.linux.lseek(std.posix.STDERR_FILENO, 0, 2); // SEEK_END
            const pos_signed: isize = @bitCast(pos_rc);
            if (pos_signed >= 0 and @as(u64, @intCast(pos_signed)) >= max_size) {
                size_due = true;
            }
        }

        var period_due = false;
        if (getLogRotationBucket(self.options.log_rotation_period, nowUtcSecs())) |bucket| {
            if (bucket != self.last_log_rotate_bucket) {
                self.last_log_rotate_bucket = bucket;
                period_due = true;
            }
        }

        if (!size_due and !period_due) return;

        const max_files = self.options.log_max_files;
        if (max_files > 1) {
            var idx: usize = max_files - 1;
            while (idx >= 1) : (idx -= 1) {
                const src_z = (if (idx == 1)
                    std.fmt.allocPrintSentinel(self.allocator, "{s}", .{log_path}, 0)
                else
                    std.fmt.allocPrintSentinel(self.allocator, "{s}.{d}", .{ log_path, idx - 1 }, 0)) catch continue;
                defer self.allocator.free(src_z);

                const dst_z = std.fmt.allocPrintSentinel(self.allocator, "{s}.{d}", .{ log_path, idx }, 0) catch continue;
                defer self.allocator.free(dst_z);

                _ = std.os.linux.rename(src_z.ptr, dst_z.ptr);
                if (idx == 1) break;
            }
        }
        self.reopenLogFile(log_path);
    }

    fn reopenResultLogFile(self: *PolarApp) void {
        if (!build_info.enable_file_log) return;
        if (self.options.log_dns_result) |res_path| {
            if (isBoolLiteral(res_path)) return;
            const path_z = self.allocator.dupeSentinel(u8, res_path, 0) catch return;
            defer self.allocator.free(path_z);
            const flags: std.posix.O = .{
                .ACCMODE = .WRONLY,
                .CREAT = true,
                .APPEND = true,
            };
            if (std.posix.openat(std.posix.AT.FDCWD, path_z, flags, 0o644)) |new_fd| {
                if (self.result_log_fd) |old_fd| {
                    _ = std.posix.system.close(old_fd);
                }
                self.result_log_fd = new_fd;
            } else |_| {}
        }
    }

    fn logDnsResult(self: *PolarApp, domain: []const u8, qtype: u16, size: usize, latency_ms: i64) void {
        if (self.options.log_dns_result) |val| {
            if (isFalseLiteral(val)) {
                return;
            }
            var buf: [384]u8 = undefined;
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

    fn populateIpsetForReply(self: *PolarApp, reply_bytes: []const u8, target_tag: Tag, req_id: RequestId) void {
        if (!build_info.enable_ipset) return;
        const target_sets = switch (target_tag) {
            .direct => self.direct_sets,
            .proxy => self.proxy_sets,
            .custom => |v| self.custom_group_sets[v],
            else => &.{},
        };
        if (target_sets.len == 0) return;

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
            _ = dns.parser.forEachIp(reply_bytes, &add_ctx, ip_adder.cb);
            add_ctx.flush();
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

    fn triggerBackgroundPrefetch(
        self: *PolarApp,
        query_bytes: []const u8,
        qname: []const u8,
        qtype: u16,
        target_tag: Tag,
        req_id: RequestId,
    ) void {
        if (self.options.max_background_refreshes == 0) return;

        var key_buf: [260]u8 = undefined;
        const key_slice = std.fmt.bufPrint(&key_buf, "{s}:{d}", .{ qname, qtype }) catch return;

        var inflight_key: []u8 = undefined;
        {
            self.refresh_inflight_lock.lock();
            defer self.refresh_inflight_lock.unlock();
            if (self.refresh_inflight.contains(key_slice)) return;
            inflight_key = self.allocator.dupe(u8, key_slice) catch return;
            self.refresh_inflight.put(self.allocator, inflight_key, {}) catch {
                self.allocator.free(inflight_key);
                return;
            };
        }

        const releaseInflight = struct {
            fn remove(app: *PolarApp, k: []u8) void {
                app.refresh_inflight_lock.lock();
                if (app.refresh_inflight.fetchRemove(k)) |kv| {
                    app.allocator.free(kv.key);
                } else {
                    app.allocator.free(k);
                }
                app.refresh_inflight_lock.unlock();
            }
        }.remove;

        while (true) {
            const cur = self.active_refreshes.load(.monotonic);
            if (cur >= self.options.max_background_refreshes) {
                releaseInflight(self, inflight_key);
                return;
            }
            if (self.active_refreshes.cmpxchgWeak(cur, cur + 1, .acquire, .monotonic) == null) {
                break;
            }
        }

        const q_dupe = self.allocator.dupe(u8, query_bytes) catch {
            releaseInflight(self, inflight_key);
            _ = self.active_refreshes.fetchSub(1, .release);
            return;
        };

        const Worker = struct {
            fn run(app: *PolarApp, query: []u8, key_owned: []u8, tag_res: Tag, rid: RequestId) void {
                defer {
                    app.refresh_inflight_lock.lock();
                    if (app.refresh_inflight.fetchRemove(key_owned)) |kv| {
                        app.allocator.free(kv.key);
                    } else {
                        app.allocator.free(key_owned);
                    }
                    app.refresh_inflight_lock.unlock();

                    app.allocator.free(query);
                    _ = app.active_refreshes.fetchSub(1, .release);
                }
                var name_buf: [256]u8 = undefined;
                const view = dns.DnsView.parse(query) orelse return;
                const q = dns.parser.parseQuestion(query, &name_buf) orelse return;
                const skip = isCacheIgnored(q.qname, app.cache_ignore);

                const buf = app.allocator.alloc(u8, 65535) catch return;
                defer app.allocator.free(buf);
                _ = app.resolveQueryUpstream(query, q.qname, q.qtype, view.getId(), tag_res, true, skip, rid, buf);
            }
        };

        const stack_sz = self.effectiveThreadStackSize();
        const thread = std.Thread.spawn(.{ .stack_size = stack_sz }, Worker.run, .{ self, q_dupe, inflight_key, target_tag, req_id }) catch {
            self.allocator.free(q_dupe);
            releaseInflight(self, inflight_key);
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
        target_tag: Tag,
        is_udp: bool,
        skip_cache: bool,
        req_id: RequestId,
        reply_buf: []u8,
    ) ?usize {
        if (target_tag.eql(Tag.Adblock)) {
            if (dns.builder.buildNxdomain(query_bytes, reply_buf)) |nx| {
                return truncateIfNeeded(query_bytes, reply_buf, nx.len, is_udp);
            }
            return null;
        }

        // Upstream Resolution
        if (self.upstream_pool) |ups| {
            if (ups.resolve(query_bytes, target_tag, is_udp) catch null) |upstream_resp| {
                defer self.allocator.free(upstream_resp);

                dns.builder.setIdInPlace(upstream_resp, qid);

                const resp_view = dns.DnsView.parse(upstream_resp) orelse return null;
                const is_cacheable = resp_view.isCacheable();

                if (self.shouldLog(.debug)) {
                    std.debug.print("[REQ #{s}] Resolved {s} (ID: {d}, RCODE: {d}, cacheable: {})\n", .{
                        req_id.asSlice(),
                        qname,
                        qid,
                        resp_view.getRcode(),
                        is_cacheable,
                    });
                }

                if (is_cacheable) {
                    var ttl = dns.parser.getMinTtl(upstream_resp);
                    // Apply cache_nodata_ttl before min_ttl/max_ttl clamping
                    if (ttl == 0) {
                        ttl = self.options.cache_nodata_ttl;
                    }
                    if (self.options.cache_min_ttl) |min_t| {
                        if (ttl < min_t) ttl = min_t;
                    }
                    if (self.options.cache_max_ttl) |max_t| {
                        if (ttl > max_t) ttl = max_t;
                    }

                    const min_ttl_override = self.options.cache_min_ttl orelse 0;
                    const max_ttl_override = self.options.cache_max_ttl orelse std.math.maxInt(u32);
                    dns.builder.normalizeTtlInPlace(upstream_resp, min_ttl_override, max_ttl_override);

                    // Insert full response into cache before any UDP TC=1 truncation
                    if (!skip_cache and self.dns_cache != null) {
                        const c = self.dns_cache.?;
                        var key_buf: [260]u8 = undefined;
                        const key = std.fmt.bufPrint(&key_buf, "{s}:{d}", .{ qname, qtype }) catch qname;
                        c.insert(key, upstream_resp, ttl) catch {};
                    }

                    // Populate IPSet / NFTSet synchronously only on fresh, cacheable, good responses
                    if (resp_view.isGood()) {
                        self.populateIpsetForReply(upstream_resp, target_tag, req_id);
                    }
                }

                if (upstream_resp.len <= reply_buf.len) {
                    @memcpy(reply_buf[0..upstream_resp.len], upstream_resp);
                    return truncateIfNeeded(query_bytes, reply_buf, upstream_resp.len, is_udp);
                }

                // Caller's reply_buf is smaller than upstream_resp: synthesize TC=1 response rather than silent truncation
                if (dns.builder.buildTc(query_bytes, reply_buf)) |tc| {
                    return tc.len;
                }
                const out_len = reply_buf.len;
                if (out_len >= 12) {
                    @memcpy(reply_buf[0..out_len], upstream_resp[0..out_len]);
                    reply_buf[2] |= 0x02;
                    return out_len;
                }
                return null;
            }
        }

        return null;
    }

    pub fn processQuery(self: *PolarApp, query_bytes: []const u8, is_udp: bool, reply_buf: []u8) ?usize {
        if (query_bytes.len < 12) return null;

        const start_time = timer.nowMs();

        // Enforce max_concurrent_queries with queue_timeout_ms wait loop
        if (self.options.max_concurrent_queries > 0) {
            const deadline_ms = start_time + @as(i64, @intCast(self.options.queue_timeout_ms));
            while (true) {
                const cur = self.active_queries.load(.monotonic);
                if (cur < self.options.max_concurrent_queries) {
                    if (self.active_queries.cmpxchgWeak(cur, cur + 1, .acquire, .monotonic) == null) {
                        break;
                    }
                    continue;
                }
                if (self.shutdown_state.load(.acquire) != .running or timer.nowMs() >= deadline_ms) {
                    if (self.shouldLog(.warn)) {
                        std.debug.print("Warning: max_concurrent_queries ({d}) exceeded after queue timeout, dropping query\n", .{self.options.max_concurrent_queries});
                    }
                    return null;
                }
                event_loop.sleepMs(1);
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
        const req_id = RequestId.new();

        if (self.shouldLog(.debug)) {
            std.debug.print("[REQ #{s}] Query {s} (type {d}, ID {d}, udp={})\n", .{
                req_id.asSlice(),
                qname,
                qtype,
                qid,
                is_udp,
            });
        }

        // 1. Global query type filtering
        for (self.options.filter_qtype) |qt| {
            if (qt == qtype) {
                if (self.shouldLog(.debug)) {
                    std.debug.print("[REQ #{s}] Filtered global qtype {d} for {s}\n", .{ req_id.asSlice(), qtype, qname });
                }
                if (dns.builder.buildEmptyReply(query_bytes, reply_buf)) |empty| {
                    const out_len = truncateIfNeeded(query_bytes, reply_buf, empty.len, is_udp);
                    self.logDnsResult(qname, qtype, out_len, timer.nowMs() - start_time);
                    return out_len;
                }
                return null;
            }
        }

        // 2. Hosts resolution (precedes per-tag no_ipv6 filtering)
        if (self.hosts_inst) |*h| {
            if (h.buildResponse(query_bytes, qname, qtype, self.allocator) catch null) |ans| {
                defer self.allocator.free(ans);
                if (self.shouldLog(.debug)) {
                    std.debug.print("[REQ #{s}] Hosts match for {s}\n", .{ req_id.asSlice(), qname });
                }
                if (ans.len <= reply_buf.len) {
                    @memcpy(reply_buf[0..ans.len], ans);
                    dns.builder.setIdInPlace(reply_buf[0..ans.len], qid);
                    const out_len = truncateIfNeeded(query_bytes, reply_buf, ans.len, is_udp);
                    self.logDnsResult(qname, qtype, out_len, timer.nowMs() - start_time);
                    return out_len;
                }
                if (dns.builder.buildTc(query_bytes, reply_buf)) |tc| {
                    self.logDnsResult(qname, qtype, tc.len, timer.nowMs() - start_time);
                    return tc.len;
                }
                return null;
            }
        }

        // 3. Adblock & DNL routing tag evaluation BEFORE cache lookup
        var target_tag = self.default_tag;
        if (self.rule_engine) |*re| {
            if (re.checkAdblock(qname)) |_| {
                if (self.shouldLog(.debug)) {
                    std.debug.print("[REQ #{s}] Tag for {s}: adblock\n", .{ req_id.asSlice(), qname });
                }
                if (dns.builder.buildNxdomain(query_bytes, reply_buf)) |nx| {
                    const out_len = truncateIfNeeded(query_bytes, reply_buf, nx.len, is_udp);
                    self.logDnsResult(qname, qtype, out_len, timer.nowMs() - start_time);
                    return out_len;
                }
                return null;
            }
            target_tag = re.getTag(qname, self.default_tag);
        }

        if (self.shouldLog(.debug)) {
            std.debug.print("[REQ #{s}] Tag for {s}: {s}\n", .{ req_id.asSlice(), qname, target_tag.name() });
        }

        // 4. Tag.Adblock from [[rules]] or --default-tag short-circuits to NXDOMAIN
        if (target_tag.eql(Tag.Adblock)) {
            if (dns.builder.buildNxdomain(query_bytes, reply_buf)) |nx| {
                const out_len = truncateIfNeeded(query_bytes, reply_buf, nx.len, is_udp);
                self.logDnsResult(qname, qtype, out_len, timer.nowMs() - start_time);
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
                self.logDnsResult(qname, qtype, out_len, timer.nowMs() - start_time);
                return out_len;
            }
            return null;
        }

        // 6. Cache lookup (only reached for non-blocked, non-filtered queries)
        const skip_cache = isCacheIgnored(qname, self.cache_ignore);
        if (!skip_cache and self.dns_cache != null) {
            const c = self.dns_cache.?;
            var key_buf: [260]u8 = undefined;
            const key = std.fmt.bufPrint(&key_buf, "{s}:{d}", .{ qname, qtype }) catch qname;
            if (c.getCopy(key, reply_buf)) |cache_res| {
                switch (cache_res) {
                    .hit => |hit| {
                        dns.builder.setIdInPlace(reply_buf[0..hit.len], qid);
                        if (hit.elapsed > 0) {
                            dns.builder.decrementTtlInPlace(reply_buf[0..hit.len], hit.elapsed);
                        }
                        if (self.shouldLog(.debug)) {
                            std.debug.print("[REQ #{s}] Cache hit: {s} (TTL: {d})\n", .{
                                req_id.asSlice(),
                                qname,
                                dns.parser.getMinTtl(reply_buf[0..hit.len]),
                            });
                        }
                        const out_len = truncateIfNeeded(query_bytes, reply_buf, hit.len, is_udp);
                        self.logDnsResult(qname, qtype, out_len, timer.nowMs() - start_time);
                        return out_len;
                    },
                    .refresh => |ref| {
                        dns.builder.setIdInPlace(reply_buf[0..ref.len], qid);
                        if (ref.elapsed > 0) {
                            dns.builder.decrementTtlInPlace(reply_buf[0..ref.len], ref.elapsed);
                        }
                        if (self.shouldLog(.debug)) {
                            std.debug.print("[REQ #{s}] Cache hit (refreshing): {s}\n", .{ req_id.asSlice(), qname });
                        }
                        self.triggerBackgroundPrefetch(query_bytes, qname, qtype, target_tag, req_id);
                        const out_len = truncateIfNeeded(query_bytes, reply_buf, ref.len, is_udp);
                        self.logDnsResult(qname, qtype, out_len, timer.nowMs() - start_time);
                        return out_len;
                    },
                    .stale => |stale| {
                        dns.builder.setIdInPlace(reply_buf[0..stale.len], qid);
                        dns.builder.setTtlToOne(reply_buf[0..stale.len]);
                        if (self.shouldLog(.debug)) {
                            std.debug.print("[REQ #{s}] Cache hit (stale): {s}\n", .{ req_id.asSlice(), qname });
                        }
                        self.triggerBackgroundPrefetch(query_bytes, qname, qtype, target_tag, req_id);
                        const out_len = truncateIfNeeded(query_bytes, reply_buf, stale.len, is_udp);
                        self.logDnsResult(qname, qtype, out_len, timer.nowMs() - start_time);
                        return out_len;
                    },
                }
            }
        }

        // 7. Upstream Resolution
        if (self.resolveQueryUpstream(query_bytes, qname, qtype, qid, target_tag, is_udp, skip_cache, req_id, reply_buf)) |n| {
            self.logDnsResult(qname, qtype, n, timer.nowMs() - start_time);
            return n;
        }

        if (self.shouldLog(.debug)) {
            std.debug.print("[REQ #{s}] Resolution failed for {s}. Returning SERVFAIL.\n", .{ req_id.asSlice(), qname });
        }

        // Fallback: build SERVFAIL on resolution failure
        if (dns.builder.buildServfail(query_bytes, reply_buf)) |sf| {
            const out_len = truncateIfNeeded(query_bytes, reply_buf, sf.len, is_udp);
            self.logDnsResult(qname, qtype, out_len, timer.nowMs() - start_time);
            return out_len;
        }
        return null;
    }

    /// Active upstream health probing using concurrent `. NS IN` probes checking `isGoodResponse`.
    pub fn probeUpstreamHealth(self: *PolarApp) void {
        const pool = self.upstream_pool orelse return;

        // Gather all upstreams safely under pool.lock
        pool.lock.lock();
        var targets = std.ArrayListUnmanaged(upstream.UpstreamProtocol).empty;
        defer targets.deinit(self.allocator);

        for (pool.direct_group.upstreams.items) |u| targets.append(self.allocator, u) catch {};
        for (pool.proxy_group.upstreams.items) |u| targets.append(self.allocator, u) catch {};
        for (pool.fallback_upstreams.items) |u| targets.append(self.allocator, u) catch {};
        var git = pool.custom_groups.valueIterator();
        while (git.next()) |cg| {
            for (cg.upstreams.items) |u| targets.append(self.allocator, u) catch {};
        }
        pool.lock.unlock();

        if (targets.items.len == 0) return;

        // Deduplicate upstream targets by formatted endpoint key
        var unique_ups = std.ArrayListUnmanaged(upstream.UpstreamProtocol).empty;
        defer unique_ups.deinit(self.allocator);
        var keys = std.ArrayListUnmanaged([]const u8).empty;
        defer {
            for (keys.items) |k| self.allocator.free(k);
            keys.deinit(self.allocator);
        }

        for (targets.items) |u| {
            var buf: [512]u8 = undefined;
            const formatted = u.format(&buf) catch continue;
            var exists = false;
            for (keys.items) |k| {
                if (std.mem.eql(u8, k, formatted)) {
                    exists = true;
                    break;
                }
            }
            if (!exists) {
                const duped = self.allocator.dupe(u8, formatted) catch continue;
                keys.append(self.allocator, duped) catch {
                    self.allocator.free(duped);
                    continue;
                };
                unique_ups.append(self.allocator, u) catch {
                    _ = keys.pop();
                    self.allocator.free(duped);
                    continue;
                };
            }
        }

        if (unique_ups.items.len == 0) return;

        var query_buf: [64]u8 = undefined;
        const probe_q = dns.builder.buildProbeQuery(0x5432, &query_buf) orelse return;

        const ProbeSlot = struct {
            pool: *upstream.UpstreamPoolManager,
            up: upstream.UpstreamProtocol,
            key: []const u8,
            query: []const u8,
            timeout_ms: u64,
            latency_ms: ?u32 = null,

            fn run(slot: *@This()) void {
                const start = timer.nowMs();
                const res = slot.pool.resolveSingleUpstream(slot.query, slot.up, true, slot.timeout_ms) catch null;
                if (res) |resp| {
                    defer slot.pool.allocator.free(resp);
                    if (upstream.UpstreamProtocol.isGoodResponse(resp)) {
                        const elapsed = timer.nowMs() - start;
                        slot.latency_ms = @as(u32, @intCast(@max(1, elapsed)));
                    }
                }
            }
        };

        const slots = self.allocator.alloc(ProbeSlot, unique_ups.items.len) catch return;
        defer self.allocator.free(slots);
        const threads = self.allocator.alloc(?std.Thread, unique_ups.items.len) catch return;
        defer self.allocator.free(threads);

        const stack_sz = self.effectiveThreadStackSize();
        for (unique_ups.items, 0..) |up, idx| {
            slots[idx] = .{
                .pool = pool,
                .up = up,
                .key = keys.items[idx],
                .query = probe_q,
                .timeout_ms = self.options.rtt_probe_timeout_ms,
            };
            threads[idx] = std.Thread.spawn(.{ .stack_size = stack_sz }, ProbeSlot.run, .{&slots[idx]}) catch null;
            if (threads[idx] == null) {
                ProbeSlot.run(&slots[idx]);
            }
        }

        for (threads, 0..) |t_opt, idx| {
            if (t_opt) |t| t.join();
            if (slots[idx].latency_ms) |lat| {
                pool.rtt_tracker.recordSuccess(slots[idx].key, lat) catch {};
            } else {
                pool.rtt_tracker.recordFailure(slots[idx].key) catch {};
            }
        }
    }

    fn recordMaintenanceTimer(self: *PolarApp, id: timer.TimerId) void {
        if (self.maintenance_timer_count < self.maintenance_timer_ids.len) {
            self.maintenance_timer_ids[self.maintenance_timer_count] = id;
            self.maintenance_timer_count += 1;
        }
    }

    fn timerCheckLogRotation(ctx: ?*anyopaque) void {
        const self: *PolarApp = @ptrCast(@alignCast(ctx orelse return));
        if (self.shutdown_state.load(.acquire) != .running) return;
        self.checkLogRotation();
    }

    fn timerCacheCleanup(ctx: ?*anyopaque) void {
        const self: *PolarApp = @ptrCast(@alignCast(ctx orelse return));
        if (self.shutdown_state.load(.acquire) != .running) return;
        if (self.dns_cache) |dc| {
            _ = dc.cleanup();
            if (self.options.cache_db) |db_path| {
                dc.saveToDb(db_path) catch {};
            }
        }
    }

    fn timerPruneUpstreams(ctx: ?*anyopaque) void {
        const self: *PolarApp = @ptrCast(@alignCast(ctx orelse return));
        if (self.shutdown_state.load(.acquire) != .running) return;
        if (self.upstream_pool) |up| {
            _ = up.pruneIdle();
        }
    }

    fn timerProbeHealth(ctx: ?*anyopaque) void {
        const self: *PolarApp = @ptrCast(@alignCast(ctx orelse return));
        if (self.shutdown_state.load(.acquire) != .running) return;
        self.probeUpstreamHealth();
    }

    /// Register periodic background maintenance timers on WorkerPool.loop when --worker-threads > 0.
    pub fn startMaintenanceTimers(self: *PolarApp) void {
        const w = self.workers orelse return;
        if (self.maintenance_timer_count > 0) return;

        if (self.active_log_file_path != null) {
            if (w.loop.addPeriodic(1000, timerCheckLogRotation, self)) |id| {
                self.recordMaintenanceTimer(id);
            } else |_| {}
        }

        const cleanup_interval_ms: u64 = @as(u64, self.options.cleanup_interval) * 1000;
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
            if (w.loop.addPeriodic(probe_interval_secs * 1000, timerProbeHealth, self)) |id| {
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

        const cleanup_interval_ms: i64 = @as(i64, @intCast(self.options.cleanup_interval)) * 1000;
        var last_cleanup_ms: i64 = timer.nowMs();
        var last_tcp_prune_ms: i64 = timer.nowMs();
        const tcp_prune_interval_ms: i64 = 2000;

        const probe_interval_secs = self.options.rtt_probe_interval;
        const probe_interval_ms: i64 = if (probe_interval_secs > 0)
            @as(i64, @intCast(probe_interval_secs)) * 1000
        else
            0;
        var last_probe_ms: i64 = timer.nowMs();
        var last_log_check_ms: i64 = timer.nowMs();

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
                if (self.active_log_file_path != null and now_ms >= last_log_check_ms + 1000) {
                    last_log_check_ms = now_ms;
                    self.checkLogRotation();
                }

                // Periodic cache cleanup + DB persistence
                if (cleanup_interval_ms > 0 and self.dns_cache != null) {
                    if (now_ms >= last_cleanup_ms + cleanup_interval_ms) {
                        last_cleanup_ms = now_ms;
                        _ = self.dns_cache.?.cleanup();
                        if (self.options.cache_db) |db_path| {
                            self.dns_cache.?.saveToDb(db_path) catch {};
                        }
                    }
                }

                // Periodically prune idle TCP/TLS/QUIC connections in upstream pool
                if (self.upstream_pool) |up| {
                    if (now_ms >= last_tcp_prune_ms + tcp_prune_interval_ms) {
                        last_tcp_prune_ms = now_ms;
                        _ = up.pruneIdle();
                    }
                }

                // Periodic active upstream health probing (only when any group has > 1 upstreams)
                if (probe_interval_ms > 0 and self.hasMultipleUpstreams()) {
                    if (now_ms >= last_probe_ms + probe_interval_ms) {
                        last_probe_ms = now_ms;
                        self.probeUpstreamHealth();
                    }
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

    // Fail fast BEFORE PolarApp.init so disabled TLS/QUIC features exit cleanly with zero leaks
    PolarApp.validateCompileTimeOptions(options) catch {
        options.deinit();
        std.process.exit(1);
    };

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

    if (!build_info.enable_tls) {
        app.options.enable_dot = true;
        try std.testing.expectError(error.TlsSupportDisabled, app.validateCompileTimeFeatures());
        app.options.enable_dot = false;
    }
    if (!build_info.enable_quic) {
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

    if (!build_info.enable_quic) {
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
    const posix = std.posix;
    const linux = std.os.linux;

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
    const upstream_arg = try std.fmt.bufPrint(&upstream_arg_buf, "127.0.0.1:{d}", .{port});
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
