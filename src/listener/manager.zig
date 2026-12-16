//! Multi-Protocol Listener Manager for PolarDNS.
//!
//! Provides:
//! - Multi-protocol support (UDP, TCP, DoT, DoH, DoH3, DoQ, Unix stream & datagram)
//! - 200ms interface churn debouncing + 1s GracefulDrain state transitions
//! - Loopback exemption from churn debouncing
//! - Exponential backoff retries on EADDRINUSE / EADDRNOTAVAIL (100ms..3200ms, max 10 retries)
//! - Dynamic interface binding with scope_id/scope_name, family/interface/link-local filtering & wildcard dedup

const std = @import("std");
pub const DEFAULT_QUIC_IDLE_TIMEOUT_MS: u32 = 30_000;
const os_compat = @import("../os_compat.zig");
const config = @import("../config.zig");
const build_options = @import("build_options");
const enable_server_dot: bool = if (@hasDecl(build_options, "enable_server_dot")) build_options.enable_server_dot else build_options.enable_tls;
const enable_server_doh: bool = if (@hasDecl(build_options, "enable_server_doh")) build_options.enable_server_doh else build_options.enable_tls;
const enable_server_h3: bool = if (@hasDecl(build_options, "enable_server_h3")) build_options.enable_server_h3 else build_options.enable_quic;
const iface_watcher = @import("../iface_watcher.zig");
const IpAddr = iface_watcher.IpAddr;
const SocketAddr = iface_watcher.SocketAddr;
const IfaceEvent = iface_watcher.IfaceEvent;
const EventQueue = iface_watcher.EventQueue;
const IFNAMSIZ = iface_watcher.IFNAMSIZ;
const utils = @import("../utils.zig");
const event_loop = @import("../event_loop.zig");

const udp = @import("udp.zig");
const tcp = @import("tcp.zig");
const unix = @import("unix.zig");
const tls_server = @import("tls_server.zig");
const quic_server = @import("quic_server.zig");

pub const IFACE_DEBOUNCE_DURATION_MS: u64 = 200;
pub const GRACEFUL_DRAIN_DURATION_MS: u64 = 1000;
pub const INITIAL_PORT_BACKOFF_MS: u64 = 100;
pub const MAX_PORT_BACKOFF_MS: u64 = 3200;
pub const MAX_PORT_BACKOFF_RETRIES: u32 = 10;

pub const ProtocolKind = enum {
    PlainUdp,
    PlainTcp,
    DoT,
    DoH,
    DoH3,
    DoQ,
    UnixStream,
    UnixDatagram,

    pub fn isTls(self: ProtocolKind) bool {
        return switch (self) {
            .DoT, .DoH, .DoH3, .DoQ => true,
            else => false,
        };
    }
};

pub const SocketKey = struct {
    addr: SocketAddr,
    protocol: ProtocolKind,
    iface: ?[IFNAMSIZ]u8 = null,
    iface_len: u8 = 0,
    scope_id: ?u32 = null,
    scope_name: ?[IFNAMSIZ]u8 = null,
    scope_name_len: u8 = 0,
    uds_path: ?[108]u8 = null,
    uds_path_len: u8 = 0,

    pub fn initIp(addr: SocketAddr, protocol: ProtocolKind, iface_opt: ?[]const u8) SocketKey {
        return initIpWithScope(addr, protocol, iface_opt, iface_opt);
    }

    pub fn initIpWithScope(
        addr: SocketAddr,
        protocol: ProtocolKind,
        iface_opt: ?[]const u8,
        scope_name_opt: ?[]const u8,
    ) SocketKey {
        var k = SocketKey{
            .addr = addr,
            .protocol = protocol,
            .scope_id = addr.scope_id,
        };
        if (iface_opt) |dev| {
            var buf: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
            const len = @min(dev.len, IFNAMSIZ - 1);
            @memcpy(buf[0..len], dev[0..len]);
            k.iface = buf;
            k.iface_len = @intCast(len);
        }
        if (scope_name_opt) |sn| {
            if (addr.ip.isIpv6LinkLocal() or addr.scope_id != null) {
                var sbuf: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
                const len = @min(sn.len, IFNAMSIZ - 1);
                @memcpy(sbuf[0..len], sn[0..len]);
                k.scope_name = sbuf;
                k.scope_name_len = @intCast(len);
            }
        }
        return k;
    }

    pub fn initUnix(path: []const u8, is_stream: bool) SocketKey {
        var k = SocketKey{
            .addr = .{ .ip = .{ .v4 = .{ 0, 0, 0, 0 } }, .port = 0 },
            .protocol = if (is_stream) .UnixStream else .UnixDatagram,
        };
        var buf: [108]u8 = std.mem.zeroes([108]u8);
        const len = @min(path.len, 107);
        @memcpy(buf[0..len], path[0..len]);
        k.uds_path = buf;
        k.uds_path_len = @intCast(len);
        return k;
    }

    pub fn getIface(self: *const SocketKey) ?[]const u8 {
        if (self.iface) |*i| return i[0..self.iface_len];
        return null;
    }

    pub fn getScopeName(self: *const SocketKey) ?[]const u8 {
        if (self.scope_name) |*s| return s[0..self.scope_name_len];
        return null;
    }

    pub fn getPath(self: *const SocketKey) ?[]const u8 {
        if (self.uds_path) |*p| return p[0..self.uds_path_len];
        return null;
    }

    pub fn eql(self: SocketKey, other: SocketKey) bool {
        if (self.protocol != other.protocol) return false;
        if (self.protocol == .UnixStream or self.protocol == .UnixDatagram) {
            const p1 = self.getPath() orelse "";
            const p2 = other.getPath() orelse "";
            return std.mem.eql(u8, p1, p2);
        }
        if (!self.addr.eql(other.addr)) return false;
        if (self.scope_id != other.scope_id) return false;
        const if1 = self.getIface() orelse "";
        const if2 = other.getIface() orelse "";
        return std.mem.eql(u8, if1, if2);
    }
};

pub const DynamicConfig = struct {
    bind_dynamic: bool = false,
    tls_bind_dynamic: bool = false,
    bind_interfaces: bool = false,
    tls_bind_interfaces: bool = false,
    interfaces: []const []const u8 = &.{},
    except_interfaces: []const []const u8 = &.{},
    tls_interfaces: []const []const u8 = &.{},
    tls_except_interfaces: []const []const u8 = &.{},
    no_ipv6_link_local: bool = false,
    no_tls_ipv6_link_local: bool = false,
    allow_ipv4: bool = true,
    allow_ipv6: bool = true,
};

pub const ListenerState = union(enum) {
    Unbound,
    Active: struct { generation_id: u64 },
    Pending,
    Retrying: struct { attempt: u32, next_retry_ms: u64 },
    Debouncing: struct { generation_id: u64, deadline_ms: u64 },
    GracefulDrain: struct { generation_id: u64 },
};

pub const ServerHandle = union(enum) {
    Udp: *udp.UdpServer,
    Tcp: *tcp.TcpServer,
    Dot: *tls_server.DotServer,
    Doh: *tls_server.DohServer,
    Quic: *quic_server.QuicServer,
    UnixStream: *unix.UnixStreamServer,
    UnixDatagram: *unix.UnixDatagramServer,

    pub fn deinit(self: ServerHandle) void {
        switch (self) {
            .Udp => |s| s.deinit(),
            .Tcp => |s| s.deinit(),
            .Dot => |s| s.deinit(),
            .Doh => |s| s.deinit(),
            .Quic => |s| s.deinit(),
            .UnixStream => |s| s.deinit(),
            .UnixDatagram => |s| s.deinit(),
        }
    }
};

pub const TargetEntry = struct {
    key: SocketKey,
    state: ListenerState,
    handle: ?ServerHandle = null,
    drain_deadline_ms: u64 = 0,
    is_dynamic: bool = false,
    remove_on_drain: bool = false,
};

pub const QueryHandlerFn = *const fn (
    ctx: *anyopaque,
    query: []const u8,
    client_addr: SocketAddr,
    is_udp: bool,
    reply_buf: []u8,
) ?usize;

fn dupeStringSlice(allocator: std.mem.Allocator, src: []const []const u8) ![][]const u8 {
    if (src.len == 0) return &.{};
    const out = try allocator.alloc([]const u8, src.len);
    errdefer allocator.free(out);
    var i: usize = 0;
    errdefer for (out[0..i]) |s| allocator.free(s);
    for (src) |s| {
        out[i] = try allocator.dupe(u8, s);
        i += 1;
    }
    return out;
}

fn freeStringSlice(allocator: std.mem.Allocator, src: [][]const u8) void {
    if (src.len == 0) return;
    for (src) |s| allocator.free(s);
    allocator.free(src);
}

pub const ProtoPortTemplate = struct {
    proto: ProtocolKind,
    port: u16,
};

pub const ListenerManager = struct {
    generation_counter: u64 = 1,
    targets: std.ArrayListUnmanaged(TargetEntry),
    configured_proto_ports: std.ArrayListUnmanaged(ProtoPortTemplate) = .empty,
    queue: *EventQueue,
    handler: QueryHandlerFn,
    handler_ctx: *anyopaque,
    reuse_port: bool,
    buffer_size: usize,
    idle_timeout_ms: u32,
    max_client_connections: usize = 1024,
    global_conn_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    tls_config: tls_server.TlsServerConfig = .{},
    tls_config_owned: bool = false,
    quic_idle_timeout_ms: u32 = DEFAULT_QUIC_IDLE_TIMEOUT_MS,
    dynamic_config_set: bool = false,
    dyn_bind_dynamic: bool = false,
    dyn_tls_bind_dynamic: bool = false,
    dyn_bind_interfaces: bool = false,
    dyn_tls_bind_interfaces: bool = false,
    dyn_interfaces: [][]const u8 = &.{},
    dyn_except_interfaces: [][]const u8 = &.{},
    dyn_tls_interfaces: [][]const u8 = &.{},
    dyn_tls_except_interfaces: [][]const u8 = &.{},
    dyn_no_ipv6_link_local: bool = false,
    dyn_no_tls_ipv6_link_local: bool = false,
    dyn_allow_ipv4: bool = true,
    dyn_allow_ipv6: bool = true,
    shared_worker_pool: ?*event_loop.TaskWorkerPool = null,
    shared_resp_pool: udp.RespBufPool = .{},
    allocator: std.mem.Allocator,

    pub fn init(
        allocator: std.mem.Allocator,
        configured_targets: []const SocketKey,
        queue: *EventQueue,
        reuse_port: bool,
        buffer_size: usize,
        idle_timeout_ms: u32,
        max_client_connections: usize,
        handler: QueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*ListenerManager {
        const self = try allocator.create(ListenerManager);
        errdefer allocator.destroy(self);
        var targets = std.ArrayListUnmanaged(TargetEntry).empty;
        errdefer targets.deinit(allocator);
        var configured_proto_ports = std.ArrayListUnmanaged(ProtoPortTemplate).empty;
        errdefer configured_proto_ports.deinit(allocator);
        for (configured_targets) |key| {
            var fixed_key = key;
            if (fixed_key.scope_id == null and fixed_key.addr.scope_id != null) {
                fixed_key.scope_id = fixed_key.addr.scope_id;
            }
            try targets.append(allocator, .{
                .key = fixed_key,
                .state = .Unbound,
                .handle = null,
            });
            switch (fixed_key.protocol) {
                .PlainUdp, .PlainTcp, .DoT, .DoH, .DoH3, .DoQ => {
                    var found = false;
                    for (configured_proto_ports.items) |item| {
                        if (item.proto == fixed_key.protocol and item.port == fixed_key.addr.port) {
                            found = true;
                            break;
                        }
                    }
                    if (!found) {
                        try configured_proto_ports.append(allocator, .{
                            .proto = fixed_key.protocol,
                            .port = fixed_key.addr.port,
                        });
                    }
                },
                else => {},
            }
        }

        self.* = .{
            .generation_counter = 1,
            .targets = targets,
            .configured_proto_ports = configured_proto_ports,
            .queue = queue,
            .handler = handler,
            .handler_ctx = handler_ctx,
            .reuse_port = reuse_port,
            .buffer_size = buffer_size,
            .idle_timeout_ms = idle_timeout_ms,
            .max_client_connections = if (max_client_connections > 0) max_client_connections else 1024,
            .tls_config = .{},
            .quic_idle_timeout_ms = DEFAULT_QUIC_IDLE_TIMEOUT_MS,
            .allocator = allocator,
        };

        return self;
    }

    fn dupeTlsConfig(allocator: std.mem.Allocator, cfg: tls_server.TlsServerConfig) !tls_server.TlsServerConfig {
        var out = cfg;
        out.cert_file = if (cfg.cert_file) |cf| try allocator.dupe(u8, cf) else null;
        errdefer if (out.cert_file) |cf| allocator.free(cf);
        out.key_file = if (cfg.key_file) |kf| try allocator.dupe(u8, kf) else null;
        errdefer if (out.key_file) |kf| allocator.free(kf);
        out.doh_path = try allocator.dupe(u8, cfg.doh_path);
        errdefer allocator.free(out.doh_path);
        out.h3_profile = if (cfg.h3_profile) |hp| try allocator.dupe(u8, hp) else null;
        errdefer if (out.h3_profile) |hp| allocator.free(hp);

        if (cfg.cert_pairs.len > 0) {
            const pairs = try allocator.alloc(config.CertPair, cfg.cert_pairs.len);
            errdefer allocator.free(pairs);
            var n: usize = 0;
            errdefer for (pairs[0..n]) |p| {
                allocator.free(p.cert);
                if (p.key) |k| allocator.free(k);
            };
            for (cfg.cert_pairs) |cp| {
                const cert_dup = try allocator.dupe(u8, cp.cert);
                errdefer allocator.free(cert_dup);
                const key_dup: ?[]const u8 = if (cp.key) |k| try allocator.dupe(u8, k) else null;
                pairs[n] = .{ .cert = cert_dup, .key = key_dup };
                n += 1;
            }
            out.cert_pairs = pairs;
        } else {
            out.cert_pairs = &.{};
        }
        return out;
    }

    fn freeTlsConfig(allocator: std.mem.Allocator, cfg: *tls_server.TlsServerConfig, owned: bool) void {
        if (!owned) return;
        if (cfg.cert_file) |cf| allocator.free(cf);
        if (cfg.key_file) |kf| allocator.free(kf);
        allocator.free(cfg.doh_path);
        if (cfg.h3_profile) |hp| allocator.free(hp);
        if (cfg.cert_pairs.len > 0) {
            for (cfg.cert_pairs) |cp| {
                allocator.free(cp.cert);
                if (cp.key) |k| allocator.free(k);
            }
            allocator.free(cfg.cert_pairs);
        }
        cfg.* = .{};
    }

    pub fn setTlsConfig(self: *ListenerManager, cfg: tls_server.TlsServerConfig, quic_idle_timeout_ms: u32) void {
        if (dupeTlsConfig(self.allocator, cfg)) |copied| {
            freeTlsConfig(self.allocator, &self.tls_config, self.tls_config_owned);
            self.tls_config = copied;
            self.tls_config_owned = true;
        } else |_| {}
        self.quic_idle_timeout_ms = if (quic_idle_timeout_ms > 0) quic_idle_timeout_ms else DEFAULT_QUIC_IDLE_TIMEOUT_MS;
    }

    /// Configure dynamic interface/address filtering, link-local exclusions, and -L wildcard SO_BINDTODEVICE expansion.
    pub fn setDynamicConfig(self: *ListenerManager, cfg: DynamicConfig) !void {
        var committed = false;
        const ifaces = try dupeStringSlice(self.allocator, cfg.interfaces);
        errdefer if (!committed) freeStringSlice(self.allocator, ifaces);
        const excepts = try dupeStringSlice(self.allocator, cfg.except_interfaces);
        errdefer if (!committed) freeStringSlice(self.allocator, excepts);
        const tls_ifaces = try dupeStringSlice(self.allocator, cfg.tls_interfaces);
        errdefer if (!committed) freeStringSlice(self.allocator, tls_ifaces);
        const tls_excepts = try dupeStringSlice(self.allocator, cfg.tls_except_interfaces);
        errdefer if (!committed) freeStringSlice(self.allocator, tls_excepts);

        freeStringSlice(self.allocator, self.dyn_interfaces);
        freeStringSlice(self.allocator, self.dyn_except_interfaces);
        freeStringSlice(self.allocator, self.dyn_tls_interfaces);
        freeStringSlice(self.allocator, self.dyn_tls_except_interfaces);

        self.dynamic_config_set = true;
        self.dyn_bind_dynamic = cfg.bind_dynamic;
        self.dyn_tls_bind_dynamic = cfg.tls_bind_dynamic;
        self.dyn_bind_interfaces = cfg.bind_interfaces;
        self.dyn_tls_bind_interfaces = cfg.tls_bind_interfaces;
        self.dyn_interfaces = ifaces;
        self.dyn_except_interfaces = excepts;
        self.dyn_tls_interfaces = tls_ifaces;
        self.dyn_tls_except_interfaces = tls_excepts;
        committed = true;
        self.dyn_no_ipv6_link_local = cfg.no_ipv6_link_local;
        self.dyn_no_tls_ipv6_link_local = cfg.no_tls_ipv6_link_local;
        self.dyn_allow_ipv4 = cfg.allow_ipv4;
        self.dyn_allow_ipv6 = cfg.allow_ipv6;

        // Expand any wildcard -L targets when bind_interfaces + explicit interfaces are configured
        if (cfg.bind_interfaces and ifaces.len > 0) {
            try self.expandWildcardTargetsWithInterfaces(ifaces, excepts, false);
        }
        if (cfg.tls_bind_interfaces and tls_ifaces.len > 0) {
            try self.expandWildcardTargetsWithInterfaces(tls_ifaces, tls_excepts, true);
        }
    }

    fn expandWildcardTargetsWithInterfaces(
        self: *ListenerManager,
        ifaces: []const []const u8,
        excepts: []const []const u8,
        tls_only: bool,
    ) !void {
        var has_glob = false;
        for (ifaces) |dev| {
            if (std.mem.indexOfScalar(u8, dev, '*') != null) {
                has_glob = true;
                break;
            }
        }
        const live_ifaces: ?[]utils.InterfaceEntry = if (has_glob)
            utils.getAllInterfaces(self.allocator) catch null
        else
            null;
        defer if (live_ifaces) |entries| {
            for (entries) |e| self.allocator.free(e.name);
            self.allocator.free(entries);
        };

        var i: usize = 0;
        while (i < self.targets.items.len) {
            const t = self.targets.items[i];
            if (t.key.protocol.isTls() == tls_only and
                t.key.protocol != .UnixStream and t.key.protocol != .UnixDatagram and
                t.key.addr.isUnspecified() and t.key.getIface() == null and t.handle == null)
            {
                const base_sa = t.key.addr;
                const proto = t.key.protocol;
                var replaced = false;
                for (ifaces) |dev| {
                    if (utils.isInterfaceExcluded(dev, excepts)) continue;
                    // Skip glob patterns like "eth*" since SO_BINDTODEVICE requires a concrete device name
                    if (std.mem.indexOfScalar(u8, dev, '*') != null) continue;
                    const new_key = SocketKey.initIp(base_sa, proto, dev);
                    if (self.hasTarget(new_key)) continue;
                    if (!replaced) {
                        self.targets.items[i].key = new_key;
                        replaced = true;
                    } else {
                        try self.targets.append(self.allocator, .{
                            .key = new_key,
                            .state = .Unbound,
                            .handle = null,
                        });
                    }
                }
                if (live_ifaces) |entries| {
                    for (entries) |entry| {
                        if (utils.isInterfaceExcluded(entry.name, excepts)) continue;
                        if (!utils.isInterfaceAllowed(entry.name, ifaces)) continue;
                        const new_key = SocketKey.initIp(base_sa, proto, entry.name);
                        if (self.hasTarget(new_key)) continue;
                        if (!replaced) {
                            self.targets.items[i].key = new_key;
                            replaced = true;
                        } else {
                            try self.targets.append(self.allocator, .{
                                .key = new_key,
                                .state = .Unbound,
                                .handle = null,
                            });
                        }
                    }
                }
                // Never leave an unbound wildcard 0.0.0.0/:: target active on all interfaces
                // when bind_interfaces=true and no concrete allowed interface matched.
                if (!replaced) {
                    _ = self.targets.orderedRemove(i);
                    continue;
                }
            }
            i += 1;
        }
    }

    pub fn deinit(self: *ListenerManager) void {
        for (self.targets.items) |*t| {
            if (t.handle) |h| {
                h.deinit();
            }
        }
        self.targets.deinit(self.allocator);
        if (self.shared_worker_pool) |wp| {
            wp.deinit();
            self.shared_worker_pool = null;
        }
        self.shared_resp_pool.deinit(self.allocator);
        self.configured_proto_ports.deinit(self.allocator);
        freeStringSlice(self.allocator, self.dyn_interfaces);
        freeStringSlice(self.allocator, self.dyn_except_interfaces);
        freeStringSlice(self.allocator, self.dyn_tls_interfaces);
        freeStringSlice(self.allocator, self.dyn_tls_except_interfaces);
        freeTlsConfig(self.allocator, &self.tls_config, self.tls_config_owned);
        self.tls_config_owned = false;
        self.allocator.destroy(self);
    }

    pub fn getNowMs() u64 {
        var ts: os_compat.posix.timespec = undefined;
        _ = os_compat.posix.system.clock_gettime(.MONOTONIC, &ts);
        if (ts.sec < 0 or ts.nsec < 0) return 0;
        return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(@divTrunc(ts.nsec, 1_000_000)));
    }

    fn getOrCreateSharedPools(self: *ListenerManager) !udp.SharedPools {
        const wp = if (self.shared_worker_pool) |pool| pool else blk: {
            const pool = try event_loop.TaskWorkerPool.init(self.allocator, 0);
            self.shared_worker_pool = pool;
            break :blk pool;
        };
        return udp.SharedPools{
            .worker_pool = wp,
            .resp_pool = &self.shared_resp_pool,
            .global_conn_count = &self.global_conn_count,
        };
    }

    pub fn isLoopbackTarget(key: SocketKey) bool {
        if (key.protocol == .UnixStream or key.protocol == .UnixDatagram) return true;
        if (key.addr.isLoopback()) return true;
        if (key.getIface()) |dev| {
            if (std.mem.eql(u8, dev, "lo") or std.mem.eql(u8, dev, "lo0")) return true;
        }
        return false;
    }

    /// Evaluates and attempts binding for all configured targets.
    pub fn evaluateAllTargets(self: *ListenerManager) void {
        for (self.targets.items) |*t| {
            if (t.state == .Unbound or t.state == .Pending) {
                self.attemptBind(t);
            }
        }
    }

    /// Attempt to bind a target entry. Handles backoff retries on error.
    pub fn attemptBind(self: *ListenerManager, target: *TargetEntry) void {
        if (target.handle != null) return;

        const res = self.spawnServer(&target.key);
        if (res) |handle| {
            self.generation_counter += 1;
            target.state = .{ .Active = .{ .generation_id = self.generation_counter } };
            target.handle = handle;
            target.drain_deadline_ms = 0;
            target.remove_on_drain = false;
        } else |err| {
            if (err == error.AddressInUse or err == error.AddressNotAvailable) {
                var attempt: u32 = 0;
                if (target.state == .Retrying) {
                    attempt = target.state.Retrying.attempt;
                }
                if (attempt < MAX_PORT_BACKOFF_RETRIES) {
                    const shift = @min(attempt, 5);
                    const backoff = @min(INITIAL_PORT_BACKOFF_MS * (@as(u64, 1) << @intCast(shift)), MAX_PORT_BACKOFF_MS);
                    target.state = .{ .Retrying = .{
                        .attempt = attempt + 1,
                        .next_retry_ms = getNowMs() + backoff,
                    } };
                } else {
                    target.state = .Pending;
                }
            } else {
                target.state = .Pending;
            }
        }
    }

    fn spawnServer(self: *ListenerManager, key: *const SocketKey) !ServerHandle {
        switch (key.protocol) {
            .PlainUdp => {
                const pools = try self.getOrCreateSharedPools();
                const s = try udp.UdpServer.initWithPools(
                    self.allocator,
                    key.addr,
                    key.getIface(),
                    self.reuse_port,
                    self.buffer_size,
                    pools,
                    @ptrCast(self.handler),
                    self.handler_ctx,
                );
                return ServerHandle{ .Udp = s };
            },
            .PlainTcp => {
                const pools = try self.getOrCreateSharedPools();
                const s = try tcp.TcpServer.initWithPools(
                    self.allocator,
                    key.addr,
                    key.getIface(),
                    self.reuse_port,
                    self.idle_timeout_ms,
                    self.max_client_connections,
                    pools,
                    @ptrCast(self.handler),
                    self.handler_ctx,
                );
                return ServerHandle{ .Tcp = s };
            },
            .DoT => {
                if (!enable_server_dot) return error.TlsSupportDisabled;
                const pools = try self.getOrCreateSharedPools();
                const s = try tls_server.DotServer.initWithPools(
                    self.allocator,
                    key.addr,
                    key.getIface(),
                    self.reuse_port,
                    self.idle_timeout_ms,
                    self.max_client_connections,
                    self.tls_config,
                    pools,
                    @ptrCast(self.handler),
                    self.handler_ctx,
                );
                return ServerHandle{ .Dot = s };
            },
            .DoH => {
                if (!enable_server_doh) return error.TlsSupportDisabled;
                const pools = try self.getOrCreateSharedPools();
                const s = try tls_server.DohServer.initWithPools(
                    self.allocator,
                    key.addr,
                    key.getIface(),
                    self.reuse_port,
                    self.idle_timeout_ms,
                    self.max_client_connections,
                    self.tls_config,
                    pools,
                    @ptrCast(self.handler),
                    self.handler_ctx,
                );
                return ServerHandle{ .Doh = s };
            },
            .DoH3 => {
                if (!enable_server_h3) return error.QuicSupportDisabled;
                const pools = try self.getOrCreateSharedPools();
                const s = try quic_server.QuicServer.initWithPools(
                    self.allocator,
                    key.addr,
                    key.getIface(),
                    self.reuse_port,
                    self.buffer_size,
                    self.quic_idle_timeout_ms,
                    self.max_client_connections,
                    self.tls_config,
                    .DoH3,
                    pools,
                    @ptrCast(self.handler),
                    self.handler_ctx,
                );
                return ServerHandle{ .Quic = s };
            },
            .DoQ => {
                if (!enable_server_h3) return error.QuicSupportDisabled;
                const pools = try self.getOrCreateSharedPools();
                const s = try quic_server.QuicServer.initWithPools(
                    self.allocator,
                    key.addr,
                    key.getIface(),
                    self.reuse_port,
                    self.buffer_size,
                    self.quic_idle_timeout_ms,
                    self.max_client_connections,
                    self.tls_config,
                    .DoQ,
                    pools,
                    @ptrCast(self.handler),
                    self.handler_ctx,
                );
                return ServerHandle{ .Quic = s };
            },
            .UnixStream => {
                const path = key.getPath() orelse return error.InvalidPath;
                const pools = try self.getOrCreateSharedPools();
                const s = try unix.UnixStreamServer.initWithPools(
                    self.allocator,
                    path,
                    self.idle_timeout_ms,
                    self.max_client_connections,
                    pools,
                    @ptrCast(self.handler),
                    self.handler_ctx,
                );
                return ServerHandle{ .UnixStream = s };
            },
            .UnixDatagram => {
                const path = key.getPath() orelse return error.InvalidPath;
                const s = try unix.UnixDatagramServer.init(
                    self.allocator,
                    path,
                    @ptrCast(self.handler),
                    self.handler_ctx,
                );
                return ServerHandle{ .UnixDatagram = s };
            },
        }
    }

    fn targetMatchesAddrEvent(key: SocketKey, ip: IpAddr, ifname: []const u8, ifindex: u32) bool {
        if (!key.addr.ip.eql(ip)) return false;
        if (key.getIface()) |dev| {
            if (!std.mem.eql(u8, dev, ifname)) return false;
        }
        if (key.getScopeName()) |sn| {
            if (!std.mem.eql(u8, sn, ifname)) return false;
        }
        if (key.addr.ip.isIpv6LinkLocal()) {
            if (key.scope_id orelse key.addr.scope_id) |sid| {
                if (ifindex != 0 and sid != ifindex and key.getScopeName() == null) {
                    return false;
                }
            }
        }
        return true;
    }

    /// Process network interface events from IfaceWatcher.
    pub fn dispatchEvent(self: *ListenerManager, event: IfaceEvent) void {
        const now = getNowMs();

        switch (event) {
            .AddressAdded => |add| {
                const ifname = add.getIface();
                for (self.targets.items) |*t| {
                    const matches_iface_wildcard = !add.is_deprecated and
                        t.key.addr.isUnspecified() and
                        t.key.addr.ip.isIpv4() == add.addr.isIpv4() and
                        std.mem.eql(u8, t.key.getIface() orelse "", ifname);
                    if (targetMatchesAddrEvent(t.key, add.addr, ifname, add.ifindex) or matches_iface_wildcard) {
                        switch (t.state) {
                            .Debouncing => |deb| {
                                if (!add.is_deprecated) {
                                    t.remove_on_drain = false;
                                    if (t.key.addr.ip.isIpv6LinkLocal() and add.ifindex != 0 and t.key.addr.scope_id != add.ifindex) {
                                        t.key.addr.scope_id = add.ifindex;
                                        t.key.scope_id = add.ifindex;
                                        if (t.handle) |h| {
                                            h.deinit();
                                            t.handle = null;
                                        }
                                        self.attemptBind(t);
                                    } else if (t.handle != null) {
                                        t.state = .{ .Active = .{ .generation_id = deb.generation_id } };
                                    } else {
                                        self.attemptBind(t);
                                    }
                                }
                            },
                            .GracefulDrain => {
                                if (t.key.addr.ip.isIpv6LinkLocal() and add.ifindex != 0) {
                                    t.key.addr.scope_id = add.ifindex;
                                    t.key.scope_id = add.ifindex;
                                }
                                if (!add.is_deprecated) {
                                    t.drain_deadline_ms = 0;
                                    t.remove_on_drain = false;
                                    self.attemptBind(t);
                                }
                            },
                            .Unbound, .Pending, .Retrying => {
                                if (!add.is_deprecated) {
                                    if (t.key.addr.ip.isIpv6LinkLocal() and add.ifindex != 0 and (t.key.addr.scope_id == null or t.key.getScopeName() != null)) {
                                        t.key.addr.scope_id = add.ifindex;
                                        t.key.scope_id = add.ifindex;
                                    }
                                    t.remove_on_drain = false;
                                    self.attemptBind(t);
                                }
                            },
                            .Active => {},
                        }
                    }
                }

                if (!add.is_deprecated) {
                    self.ensureDynamicTargetsForAddr(add.addr, ifname, add.ifindex);
                }
            },
            .AddressRemoved => |rem| {
                const ifname = rem.getIface();
                // Address removed: begin 200ms debouncing window (loopback exempt)
                var i: usize = 0;
                while (i < self.targets.items.len) {
                    const t = &self.targets.items[i];
                    if (isLoopbackTarget(t.key)) {
                        i += 1;
                        continue;
                    }
                    if (targetMatchesAddrEvent(t.key, rem.addr, ifname, rem.ifindex)) {
                        if (t.state == .Active) {
                            self.generation_counter += 1;
                            t.state = .{ .Debouncing = .{
                                .generation_id = self.generation_counter,
                                .deadline_ms = now + IFACE_DEBOUNCE_DURATION_MS,
                            } };
                            t.remove_on_drain = true;
                        } else if (t.state == .Debouncing) {
                            t.remove_on_drain = true;
                        } else if (t.is_dynamic and t.handle == null) {
                            _ = self.targets.swapRemove(i);
                            continue;
                        }
                    }
                    i += 1;
                }
            },
            .InterfaceStateChanged => |chg| {
                const ifname = chg.getIface();
                if (chg.is_up) {
                    for (self.targets.items) |*t| {
                        const matches_iface = if (t.key.getIface()) |dev| std.mem.eql(u8, dev, ifname) else false;
                        const matches_scope = if (t.key.getScopeName()) |sn| std.mem.eql(u8, sn, ifname) else false;
                        if (matches_iface or matches_scope) {
                            if (t.remove_on_drain) continue;
                            if (t.state == .Debouncing) {
                                const gen = t.state.Debouncing.generation_id;
                                if (t.handle != null) {
                                    t.state = .{ .Active = .{ .generation_id = gen } };
                                    t.remove_on_drain = false;
                                } else {
                                    self.attemptBind(t);
                                }
                            } else if (t.state != .Active) {
                                self.attemptBind(t);
                            }
                        }
                    }
                } else {
                    for (self.targets.items) |*t| {
                        if (isLoopbackTarget(t.key)) continue;
                        const matches_iface = if (t.key.getIface()) |dev| std.mem.eql(u8, dev, ifname) else false;
                        const matches_scope = if (t.key.getScopeName()) |sn| std.mem.eql(u8, sn, ifname) else false;
                        if ((matches_iface or matches_scope) and t.state == .Active) {
                            self.generation_counter += 1;
                            t.state = .{ .Debouncing = .{
                                .generation_id = self.generation_counter,
                                .deadline_ms = now + IFACE_DEBOUNCE_DURATION_MS,
                            } };
                        }
                    }
                }
            },
            .InterfaceIndexChanged => |chg| {
                const ifname = chg.iface[0..chg.iface_len];
                for (self.targets.items) |*t| {
                    const matches_iface = if (t.key.getIface()) |dev| std.mem.eql(u8, dev, ifname) else false;
                    const matches_scope = if (t.key.getScopeName()) |sn| std.mem.eql(u8, sn, ifname) else false;
                    const matches_old_idx = t.key.addr.ip.isIpv6LinkLocal() and chg.old_ifindex != 0 and (t.key.scope_id orelse t.key.addr.scope_id) == chg.old_ifindex;
                    if (matches_iface or matches_scope or matches_old_idx) {
                        if (t.key.addr.ip.isIpv6LinkLocal()) {
                            t.key.addr.scope_id = chg.new_ifindex;
                            t.key.scope_id = chg.new_ifindex;
                        }
                        if (t.handle) |h| {
                            h.deinit();
                            t.handle = null;
                        }
                        t.state = .Unbound;
                        t.remove_on_drain = false;
                        self.attemptBind(t);
                    }
                }
            },
            .ResyncRequired => {
                if (iface_watcher.queryInitialAddresses(self.allocator)) |live_events| {
                    defer self.allocator.free(live_events);
                    if (live_events.len > 0) {
                        for (live_events) |lev| {
                            switch (lev) {
                                .AddressAdded => |add| {
                                    if (!add.is_deprecated) {
                                        self.ensureDynamicTargetsForAddr(add.addr, add.getIface(), add.ifindex);
                                    }
                                },
                                else => {},
                            }
                        }
                        var ti: usize = 0;
                        while (ti < self.targets.items.len) {
                            const t = &self.targets.items[ti];
                            if (t.is_dynamic and !isLoopbackTarget(t.key)) {
                                var still_live = false;
                                for (live_events) |lev| {
                                    switch (lev) {
                                        .AddressAdded => |add| {
                                            if (!add.is_deprecated and targetMatchesAddrEvent(t.key, add.addr, add.getIface(), add.ifindex)) {
                                                still_live = true;
                                                break;
                                            }
                                        },
                                        else => {},
                                    }
                                }
                                if (!still_live) {
                                    if (t.state == .Active) {
                                        self.generation_counter += 1;
                                        t.state = .{ .Debouncing = .{
                                            .generation_id = self.generation_counter,
                                            .deadline_ms = now + IFACE_DEBOUNCE_DURATION_MS,
                                        } };
                                        t.remove_on_drain = true;
                                    } else if (t.state == .Debouncing) {
                                        t.remove_on_drain = true;
                                    } else if (t.handle == null) {
                                        _ = self.targets.swapRemove(ti);
                                        continue;
                                    }
                                }
                            }
                            ti += 1;
                        }
                    }
                } else |_| {}
                self.evaluateAllTargets();
            },
            else => {},
        }
    }

    /// Periodic tick to handle incoming iface events, expired debounces, graceful drains, and retries.
    pub fn tick(self: *ListenerManager) void {
        while (self.queue.pop()) |evt| {
            self.dispatchEvent(evt);
        }

        const now = getNowMs();

        var i: usize = 0;
        while (i < self.targets.items.len) {
            const t = &self.targets.items[i];
            switch (t.state) {
                .Debouncing => |deb| {
                    if (now >= deb.deadline_ms) {
                        if (t.handle) |h| {
                            h.deinit();
                            t.handle = null;
                        }
                        t.state = .{ .GracefulDrain = .{ .generation_id = deb.generation_id } };
                        t.drain_deadline_ms = now + GRACEFUL_DRAIN_DURATION_MS;
                    }
                },
                .GracefulDrain => {
                    if (now >= t.drain_deadline_ms) {
                        if (t.is_dynamic and t.remove_on_drain) {
                            if (t.handle) |h| {
                                h.deinit();
                                t.handle = null;
                            }
                            _ = self.targets.swapRemove(i);
                            continue;
                        }
                        t.state = .Pending;
                        t.drain_deadline_ms = 0;
                        t.remove_on_drain = false;
                    }
                },
                .Retrying => |ret| {
                    if (now >= ret.next_retry_ms) {
                        self.attemptBind(t);
                    }
                },
                else => {},
            }
            i += 1;
        }
    }

    fn hasWildcardTarget(self: *const ListenerManager, proto: ProtocolKind, port: u16, is_v4: bool, ifname: []const u8) bool {
        for (self.targets.items) |t| {
            const iface_matches = if (t.key.getIface()) |dev| std.mem.eql(u8, dev, ifname) else true;
            if (t.key.protocol == proto and t.key.addr.port == port and
                t.key.addr.isUnspecified() and iface_matches and
                t.key.addr.ip.isIpv4() == is_v4)
            {
                return true;
            }
        }
        return false;
    }

    fn isDynamicProtoAllowed(self: *const ListenerManager, proto: ProtocolKind, addr: IpAddr, ifname: []const u8) bool {
        const is_v4 = addr.isIpv4();
        const is_ll6 = addr.isIpv6LinkLocal();

        if (self.dynamic_config_set) {
            if (is_v4 and !self.dyn_allow_ipv4) return false;
            if (!is_v4 and !self.dyn_allow_ipv6) return false;

            if (proto.isTls()) {
                if (!self.dyn_tls_bind_dynamic) return false;
                if ((self.dyn_no_tls_ipv6_link_local or self.dyn_no_ipv6_link_local) and is_ll6) return false;
                if (utils.isInterfaceExcluded(ifname, self.dyn_tls_except_interfaces)) return false;
                if (!utils.isInterfaceAllowed(ifname, self.dyn_tls_interfaces)) return false;
                return true;
            } else {
                if (!self.dyn_bind_dynamic) return false;
                if (self.dyn_no_ipv6_link_local and is_ll6) return false;
                if (utils.isInterfaceExcluded(ifname, self.dyn_except_interfaces)) return false;
                if (!utils.isInterfaceAllowed(ifname, self.dyn_interfaces)) return false;
                return true;
            }
        }

        // Legacy fallback when DynamicConfig hasn't been configured explicitly:
        // preserve existing same-family non-wildcard dynamic targets only if configured targets exist
        return false;
    }

    fn ensureDynamicTargetsForAddr(self: *ListenerManager, addr: IpAddr, ifname: []const u8, ifindex: u32) void {
        var pp_buf: [32]ProtoPortTemplate = undefined;
        var pp_count: usize = 0;

        for (self.configured_proto_ports.items) |item| {
            if (pp_count < pp_buf.len) {
                pp_buf[pp_count] = item;
                pp_count += 1;
            }
        }
        for (self.targets.items) |t| {
            switch (t.key.protocol) {
                .PlainUdp, .PlainTcp, .DoT, .DoH, .DoH3, .DoQ => {
                    var found = false;
                    for (pp_buf[0..pp_count]) |item| {
                        if (item.proto == t.key.protocol and item.port == t.key.addr.port) {
                            found = true;
                            break;
                        }
                    }
                    if (!found and pp_count < pp_buf.len) {
                        pp_buf[pp_count] = .{ .proto = t.key.protocol, .port = t.key.addr.port };
                        pp_count += 1;
                    }
                },
                else => {},
            }
        }

        const is_v4 = addr.isIpv4();
        const is_ll6 = addr.isIpv6LinkLocal();

        for (pp_buf[0..pp_count]) |item| {
            if (!self.isDynamicProtoAllowed(item.proto, addr, ifname)) continue;
            // Wildcard deduplication: skip dynamic target if wildcard 0.0.0.0 / :: already covers this (proto, port, family, iface)
            if (self.hasWildcardTarget(item.proto, item.port, is_v4, ifname)) continue;

            const sa = SocketAddr{
                .ip = addr,
                .port = item.port,
                .scope_id = if (is_ll6 and ifindex > 0) ifindex else null,
            };
            const use_bind_dev = if (item.proto.isTls()) self.dyn_tls_bind_interfaces else self.dyn_bind_interfaces;
            const iface_arg: ?[]const u8 = if (use_bind_dev) ifname else null;
            const k = SocketKey.initIpWithScope(sa, item.proto, iface_arg, ifname);

            if (!self.hasTarget(k) and !self.hasCoveringTarget(item.proto, item.port, addr, ifname, ifindex)) {
                self.targets.append(self.allocator, .{
                    .key = k,
                    .state = .Unbound,
                    .handle = null,
                    .is_dynamic = true,
                }) catch return;
                self.attemptBind(&self.targets.items[self.targets.items.len - 1]);
            }
        }
    }

    fn hasCoveringTarget(self: *const ListenerManager, proto: ProtocolKind, port: u16, addr: IpAddr, ifname: []const u8, ifindex: u32) bool {
        for (self.targets.items) |t| {
            if (t.key.protocol != proto or t.key.addr.port != port) continue;
            if (targetMatchesAddrEvent(t.key, addr, ifname, ifindex)) return true;
        }
        return false;
    }

    fn hasTarget(self: *ListenerManager, key: SocketKey) bool {
        for (self.targets.items) |t| {
            if (t.key.eql(key)) return true;
        }
        return false;
    }
};

// --------------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------------

fn mockManagerHandler(
    _: *anyopaque,
    query_data: []const u8,
    _: SocketAddr,
    _: bool,
    resp_buf: []u8,
) ?usize {
    if (query_data.len < 12) return null;
    @memcpy(resp_buf[0..query_data.len], query_data);
    resp_buf[2] |= 0x80;
    return query_data.len;
}

test "ListenerManager bootstrap, debounce, GracefulDrain, and loopback exemption" {
    const allocator = std.testing.allocator;
    var q: EventQueue = .{};

    // 1. Loopback target must be exempt from debouncing on AddressRemoved
    const lo_sa = SocketAddr.parse("127.0.0.1:0", 0).?;
    const lo_key = SocketKey.initIp(lo_sa, .PlainUdp, "lo");
    // 2. Non-loopback IPv4 target (using loopback IP without "lo" or synthetic check via key without lo: use 127.0.0.2? No, 127.x is loopback! Use 0.0.0.0:0 with iface "eth9" or synthetic state test)
    const wild_sa = SocketAddr.parse("0.0.0.0:0", 0).?;
    const nonlo_key = SocketKey.initIp(wild_sa, .PlainUdp, null);

    var dummy: u8 = 0;
    const mgr = try ListenerManager.init(
        allocator,
        &.{ lo_key, nonlo_key },
        &q,
        false,
        65536,
        5000,
        1024,
        mockManagerHandler,
        &dummy,
    );
    defer mgr.deinit();

    try std.testing.expectEqual(ListenerState.Unbound, mgr.targets.items[0].state);
    mgr.evaluateAllTargets();
    try std.testing.expect(mgr.targets.items[0].state == .Active);
    try std.testing.expect(mgr.targets.items[1].state == .Active);

    // AddressRemoved on loopback is ignored (remains Active)
    var lo_name: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
    @memcpy(lo_name[0..2], "lo");
    mgr.dispatchEvent(.{ .AddressRemoved = .{
        .iface = lo_name,
        .iface_len = 2,
        .iface_label = null,
        .iface_label_len = 0,
        .ifindex = 1,
        .addr = lo_sa.ip,
    } });
    try std.testing.expect(mgr.targets.items[0].state == .Active);

    // AddressRemoved on non-loopback transitions Active -> Debouncing -> GracefulDrain -> Pending
    var eth_name: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
    @memcpy(eth_name[0..4], "eth0");
    mgr.dispatchEvent(.{ .AddressRemoved = .{
        .iface = eth_name,
        .iface_len = 4,
        .iface_label = null,
        .iface_label_len = 0,
        .ifindex = 2,
        .addr = wild_sa.ip,
    } });
    try std.testing.expect(mgr.targets.items[1].state == .Debouncing);
    try std.testing.expect(mgr.targets.items[1].handle != null);

    // Force debounce deadline expiry -> tick transitions Debouncing -> GracefulDrain
    mgr.targets.items[1].state = .{ .Debouncing = .{ .generation_id = 99, .deadline_ms = 0 } };
    mgr.tick();
    try std.testing.expect(mgr.targets.items[1].state == .GracefulDrain);
    try std.testing.expect(mgr.targets.items[1].handle == null);

    // Force drain deadline expiry -> tick transitions GracefulDrain -> Pending
    mgr.targets.items[1].drain_deadline_ms = 0;
    mgr.tick();
    try std.testing.expectEqual(ListenerState.Pending, mgr.targets.items[1].state);
}

test "ListenerManager DynamicConfig filtering, link-local, scope_id, and wildcard dedup" {
    const allocator = std.testing.allocator;
    var q: EventQueue = .{};
    const sa_udp = SocketAddr.parse("127.0.0.1:0", 0).?;
    const sa_dot = SocketAddr.parse("127.0.0.1:8853", 0).?;
    const key_udp = SocketKey.initIp(sa_udp, .PlainUdp, "lo");
    const key_dot = SocketKey.initIp(sa_dot, .DoT, "lo");

    var dummy: u8 = 0;
    const mgr = try ListenerManager.init(
        allocator,
        &.{ key_udp, key_dot },
        &q,
        false,
        65536,
        5000,
        1024,
        mockManagerHandler,
        &dummy,
    );
    defer mgr.deinit();

    // Configure dynamic binding ONLY for Plain (not TLS), excluding docker0, forbidding v6 link-local
    try mgr.setDynamicConfig(.{
        .bind_dynamic = true,
        .tls_bind_dynamic = false,
        .bind_interfaces = false,
        .interfaces = &.{"eth*"},
        .except_interfaces = &.{"docker*"},
        .no_ipv6_link_local = true,
    });

    // 1. docker0 must be excluded
    var docker_name: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
    @memcpy(docker_name[0..7], "docker0");
    mgr.dispatchEvent(.{ .AddressAdded = .{
        .iface = docker_name,
        .iface_len = 7,
        .iface_label = null,
        .iface_label_len = 0,
        .ifindex = 5,
        .addr = IpAddr.parse("172.17.0.1").?,
        .is_deprecated = false,
    } });
    try std.testing.expectEqual(@as(usize, 2), mgr.targets.items.len);

    // 2. wlan0 not matching "eth*" must be skipped
    var wlan_name: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
    @memcpy(wlan_name[0..5], "wlan0");
    mgr.dispatchEvent(.{ .AddressAdded = .{
        .iface = wlan_name,
        .iface_len = 5,
        .iface_label = null,
        .iface_label_len = 0,
        .ifindex = 6,
        .addr = IpAddr.parse("192.168.1.10").?,
        .is_deprecated = false,
    } });
    try std.testing.expectEqual(@as(usize, 2), mgr.targets.items.len);

    // 3. IPv6 link-local on eth0 must be skipped when no_ipv6_link_local = true
    var eth_name: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
    @memcpy(eth_name[0..4], "eth0");
    mgr.dispatchEvent(.{ .AddressAdded = .{
        .iface = eth_name,
        .iface_len = 4,
        .iface_label = null,
        .iface_label_len = 0,
        .ifindex = 2,
        .addr = IpAddr.parse("fe80::1").?,
        .is_deprecated = false,
    } });
    try std.testing.expectEqual(@as(usize, 2), mgr.targets.items.len);

    // 4. Matching eth0 IPv4 adds ONLY PlainUdp (not DoT since tls_bind_dynamic = false)
    mgr.dispatchEvent(.{ .AddressAdded = .{
        .iface = eth_name,
        .iface_len = 4,
        .iface_label = null,
        .iface_label_len = 0,
        .ifindex = 2,
        .addr = IpAddr.parse("127.0.0.2").?,
        .is_deprecated = false,
    } });
    try std.testing.expectEqual(@as(usize, 3), mgr.targets.items.len);
    try std.testing.expectEqual(ProtocolKind.PlainUdp, mgr.targets.items[2].key.protocol);
}

test "ListenerManager setTlsConfig and wildcard SO_BINDTODEVICE expansion" {
    const allocator = std.testing.allocator;
    var q: EventQueue = .{};
    const wild = SocketAddr.parse("0.0.0.0:0", 0).?;
    const key = SocketKey.initIp(wild, .PlainUdp, null);

    var dummy: u8 = 0;
    const mgr = try ListenerManager.init(
        allocator,
        &.{key},
        &q,
        false,
        65536,
        5000,
        1024,
        mockManagerHandler,
        &dummy,
    );
    defer mgr.deinit();

    try mgr.setDynamicConfig(.{
        .bind_interfaces = true,
        .interfaces = &.{"lo"},
    });
    try std.testing.expectEqualStrings("lo", mgr.targets.items[0].key.getIface().?);

    mgr.setTlsConfig(.{
        .cert_file = "test.crt",
        .key_file = "test.key",
        .h3_profile = "low",
    }, 45000);
    try std.testing.expectEqual(@as(u32, 45000), mgr.quic_idle_timeout_ms);
    try std.testing.expectEqualStrings("test.crt", mgr.tls_config.cert_file.?);
    try std.testing.expectEqualStrings("low", mgr.tls_config.h3_profile.?);
}

test "ListenerManager wildcard deduplication and InterfaceIndexChanged scope update" {
    const allocator = std.testing.allocator;
    var q: EventQueue = .{};

    const wild4 = SocketAddr.parse("0.0.0.0:0", 0).?;
    const wild_key = SocketKey.initIp(wild4, .PlainUdp, null);
    const ll6 = SocketAddr.parse("[fe80::1%2]:0", 0).?;
    const ll6_key = SocketKey.initIpWithScope(ll6, .PlainUdp, "ppp0", "ppp0");

    var dummy: u8 = 0;
    const mgr = try ListenerManager.init(
        allocator,
        &.{ wild_key, ll6_key },
        &q,
        false,
        65536,
        5000,
        1024,
        mockManagerHandler,
        &dummy,
    );
    defer mgr.deinit();

    try mgr.setDynamicConfig(.{
        .bind_dynamic = true,
        .interfaces = &.{"eth0"},
    });

    // 1. Adding an IPv4 address on eth0 must NOT add duplicate PlainUdp target because 0.0.0.0 already covers IPv4 PlainUdp:0
    var eth_name: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
    @memcpy(eth_name[0..4], "eth0");
    mgr.dispatchEvent(.{ .AddressAdded = .{
        .iface = eth_name,
        .iface_len = 4,
        .iface_label = null,
        .iface_label_len = 0,
        .ifindex = 3,
        .addr = IpAddr.parse("127.0.0.3").?,
        .is_deprecated = false,
    } });
    try std.testing.expectEqual(@as(usize, 2), mgr.targets.items.len);

    // 2. InterfaceIndexChanged on ppp0 updates IPv6 link-local scope_id from 2 to 9
    var ppp_name: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
    @memcpy(ppp_name[0..4], "ppp0");
    mgr.dispatchEvent(.{ .InterfaceIndexChanged = .{
        .iface = ppp_name,
        .iface_len = 4,
        .old_ifindex = 2,
        .new_ifindex = 9,
    } });
    try std.testing.expectEqual(@as(?u32, 9), mgr.targets.items[1].key.addr.scope_id);
    try std.testing.expectEqual(@as(?u32, 9), mgr.targets.items[1].key.scope_id);
}

test "ListenerManager bind_interfaces removes wildcard when only unmatched globs or excluded names remain" {
    const allocator = std.testing.allocator;
    var q: EventQueue = .{};
    const wild4 = SocketAddr.parse("0.0.0.0:0", 0).?;
    const wild6 = SocketAddr.parse("[::]:0", 0).?;
    const k4 = SocketKey.initIp(wild4, .PlainUdp, null);
    const k6 = SocketKey.initIp(wild6, .PlainTcp, null);

    var dummy: u8 = 0;
    const mgr = try ListenerManager.init(
        allocator,
        &.{ k4, k6 },
        &q,
        false,
        65536,
        5000,
        1024,
        mockManagerHandler,
        &dummy,
    );
    defer mgr.deinit();

    try mgr.setDynamicConfig(.{
        .bind_interfaces = true,
        .interfaces = &.{ "nonexistent_glob*", "eth0" },
        .except_interfaces = &.{"eth0"},
    });
    try std.testing.expectEqual(@as(usize, 0), mgr.targets.items.len);
}
