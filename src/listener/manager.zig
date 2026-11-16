//! Multi-Protocol Listener Manager for PolarDNS.
//!
//! Provides:
//! - Multi-protocol support (UDP, TCP, Unix stream & datagram)
//! - 200ms interface churn debouncing (zero-downtime PPPoE/DHCP reconnects)
//! - Exponential backoff retries on EADDRINUSE / EADDRNOTAVAIL (100ms..3200ms, max 10 retries)
//! - Dynamic interface binding based on Netlink events from IfaceWatcher

const std = @import("std");
const iface_watcher = @import("../iface_watcher.zig");
const IpAddr = iface_watcher.IpAddr;
const SocketAddr = iface_watcher.SocketAddr;
const IfaceEvent = iface_watcher.IfaceEvent;
const EventQueue = iface_watcher.EventQueue;
const IFNAMSIZ = iface_watcher.IFNAMSIZ;

const udp = @import("udp.zig");
const tcp = @import("tcp.zig");
const unix = @import("unix.zig");

pub const IFACE_DEBOUNCE_DURATION_MS: u64 = 200;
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
};

pub const SocketKey = struct {
    addr: SocketAddr,
    protocol: ProtocolKind,
    iface: ?[IFNAMSIZ]u8 = null,
    iface_len: u8 = 0,
    uds_path: ?[108]u8 = null,
    uds_path_len: u8 = 0,

    pub fn initIp(addr: SocketAddr, protocol: ProtocolKind, iface_opt: ?[]const u8) SocketKey {
        var k = SocketKey{
            .addr = addr,
            .protocol = protocol,
        };
        if (iface_opt) |dev| {
            var buf: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
            const len = @min(dev.len, IFNAMSIZ - 1);
            @memcpy(buf[0..len], dev[0..len]);
            k.iface = buf;
            k.iface_len = @intCast(len);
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
        const if1 = self.getIface() orelse "";
        const if2 = other.getIface() orelse "";
        return std.mem.eql(u8, if1, if2);
    }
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
    UnixStream: *unix.UnixStreamServer,
    UnixDatagram: *unix.UnixDatagramServer,

    pub fn deinit(self: ServerHandle) void {
        switch (self) {
            .Udp => |s| s.deinit(),
            .Tcp => |s| s.deinit(),
            .UnixStream => |s| s.deinit(),
            .UnixDatagram => |s| s.deinit(),
        }
    }
};

pub const TargetEntry = struct {
    key: SocketKey,
    state: ListenerState,
    handle: ?ServerHandle = null,
};

pub const ListenerManager = struct {
    generation_counter: u64 = 1,
    targets: std.ArrayListUnmanaged(TargetEntry),
    queue: *EventQueue,
    handler: udp.QueryHandlerFn,
    handler_ctx: *anyopaque,
    reuse_port: bool,
    buffer_size: usize,
    idle_timeout_ms: u32,
    allocator: std.mem.Allocator,

    pub fn init(
        allocator: std.mem.Allocator,
        configured_targets: []const SocketKey,
        queue: *EventQueue,
        reuse_port: bool,
        buffer_size: usize,
        idle_timeout_ms: u32,
        handler: udp.QueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*ListenerManager {
        const self = try allocator.create(ListenerManager);
        var targets = std.ArrayListUnmanaged(TargetEntry).empty;
        for (configured_targets) |key| {
            try targets.append(allocator, .{
                .key = key,
                .state = .Unbound,
                .handle = null,
            });
        }

        self.* = .{
            .generation_counter = 1,
            .targets = targets,
            .queue = queue,
            .handler = handler,
            .handler_ctx = handler_ctx,
            .reuse_port = reuse_port,
            .buffer_size = buffer_size,
            .idle_timeout_ms = idle_timeout_ms,
            .allocator = allocator,
        };

        return self;
    }

    pub fn deinit(self: *ListenerManager) void {
        for (self.targets.items) |*t| {
            if (t.handle) |h| {
                h.deinit();
            }
        }
        self.targets.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    pub fn getNowMs() u64 {
        var ts: std.posix.timespec = undefined;
        _ = std.posix.system.clock_gettime(.MONOTONIC, &ts);
        if (ts.sec < 0) return 0;
        return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(@divTrunc(ts.nsec, 1_000_000)));
    }

    /// Evaluates and attempts binding for all configured targets.
    pub fn evaluateAllTargets(self: *ListenerManager) void {
        for (self.targets.items, 0..) |*t, i| {
            _ = i;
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
                const s = try udp.UdpServer.init(
                    self.allocator,
                    key.addr,
                    key.getIface(),
                    self.reuse_port,
                    self.buffer_size,
                    self.handler,
                    self.handler_ctx,
                );
                return ServerHandle{ .Udp = s };
            },
            .PlainTcp => {
                const s = try tcp.TcpServer.init(
                    self.allocator,
                    key.addr,
                    key.getIface(),
                    self.reuse_port,
                    self.idle_timeout_ms,
                    @ptrCast(self.handler),
                    self.handler_ctx,
                );
                return ServerHandle{ .Tcp = s };
            },
            .UnixStream => {
                const path = key.getPath() orelse return error.InvalidPath;
                const s = try unix.UnixStreamServer.init(
                    self.allocator,
                    path,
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
            else => return error.ProtocolUnsupported,
        }
    }

    /// Process network interface events from IfaceWatcher.
    pub fn dispatchEvent(self: *ListenerManager, event: IfaceEvent) void {
        const now = getNowMs();

        switch (event) {
            .AddressAdded => |add| {
                const ifname = add.getIface();
                // Check if any debouncing target matches this address and restore it!
                for (self.targets.items) |*t| {
                    if (t.state == .Debouncing) {
                        if (t.key.addr.ip.eql(add.addr)) {
                            const gen_id = t.state.Debouncing.generation_id;
                            t.state = .{ .Active = .{ .generation_id = gen_id } };
                        }
                    } else if (t.state == .Unbound or t.state == .Pending or t.state == .Retrying) {
                        if (t.key.addr.ip.eql(add.addr)) {
                            self.attemptBind(t);
                        }
                    }
                }

                // If this is a dynamic interface, add targets if not already present
                self.ensureDynamicTargetsForAddr(add.addr, ifname);
            },
            .AddressRemoved => |rem| {
                // Address removed: begin 200ms debouncing window
                for (self.targets.items) |*t| {
                    if (t.state == .Active and t.key.addr.ip.eql(rem.addr)) {
                        self.generation_counter += 1;
                        t.state = .{ .Debouncing = .{
                            .generation_id = self.generation_counter,
                            .deadline_ms = now + IFACE_DEBOUNCE_DURATION_MS,
                        } };
                    }
                }
            },
            .InterfaceStateChanged => |chg| {
                const ifname = chg.getIface();
                if (chg.is_up) {
                    for (self.targets.items) |*t| {
                        if (t.key.getIface()) |dev| {
                            if (std.mem.eql(u8, dev, ifname)) {
                                if (t.state == .Debouncing) {
                                    const gen = t.state.Debouncing.generation_id;
                                    t.state = .{ .Active = .{ .generation_id = gen } };
                                } else if (t.state != .Active) {
                                    self.attemptBind(t);
                                }
                            }
                        }
                    }
                } else {
                    for (self.targets.items) |*t| {
                        if (t.key.getIface()) |dev| {
                            if (std.mem.eql(u8, dev, ifname) and t.state == .Active) {
                                self.generation_counter += 1;
                                t.state = .{ .Debouncing = .{
                                    .generation_id = self.generation_counter,
                                    .deadline_ms = now + IFACE_DEBOUNCE_DURATION_MS,
                                } };
                            }
                        }
                    }
                }
            },
            .ResyncRequired => {
                self.evaluateAllTargets();
            },
            else => {},
        }
    }

    /// Periodic tick to handle incoming iface events, expired debounces and retries.
    pub fn tick(self: *ListenerManager) void {
        while (self.queue.pop()) |evt| {
            self.dispatchEvent(evt);
        }

        const now = getNowMs();

        for (self.targets.items) |*t| {
            switch (t.state) {
                .Debouncing => |deb| {
                    if (now >= deb.deadline_ms) {
                        // Debounce expired: cleanly stop server
                        if (t.handle) |h| {
                            h.deinit();
                            t.handle = null;
                        }
                        t.state = .Unbound;
                    }
                },
                .Retrying => |ret| {
                    if (now >= ret.next_retry_ms) {
                        self.attemptBind(t);
                    }
                },
                else => {},
            }
        }
    }

    fn ensureDynamicTargetsForAddr(self: *ListenerManager, addr: IpAddr, ifname: []const u8) void {
        // Collect existing ports configured for plain UDP/TCP
        var ports_buf: [16]u16 = undefined;
        var ports_count: usize = 0;

        for (self.targets.items) |t| {
            if (t.key.protocol == .PlainUdp) {
                var found = false;
                for (ports_buf[0..ports_count]) |p| {
                    if (p == t.key.addr.port) {
                        found = true;
                        break;
                    }
                }
                if (!found and ports_count < ports_buf.len) {
                    ports_buf[ports_count] = t.key.addr.port;
                    ports_count += 1;
                }
            }
        }

        var has_tcp = false;
        for (self.targets.items) |t| {
            if (t.key.protocol == .PlainTcp) {
                has_tcp = true;
                break;
            }
        }

        for (ports_buf[0..ports_count]) |port| {
            const sa = SocketAddr{ .ip = addr, .port = port };
            const k_udp = SocketKey.initIp(sa, .PlainUdp, ifname);
            const k_tcp = SocketKey.initIp(sa, .PlainTcp, ifname);

            if (!self.hasTarget(k_udp)) {
                self.targets.append(self.allocator, .{
                    .key = k_udp,
                    .state = .Unbound,
                    .handle = null,
                }) catch return;
                self.attemptBind(&self.targets.items[self.targets.items.len - 1]);
            }
            if (has_tcp and !self.hasTarget(k_tcp)) {
                self.targets.append(self.allocator, .{
                    .key = k_tcp,
                    .state = .Unbound,
                    .handle = null,
                }) catch return;
                self.attemptBind(&self.targets.items[self.targets.items.len - 1]);
            }
        }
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
    resp_buf: []u8,
) ?usize {
    if (query_data.len < 12) return null;
    @memcpy(resp_buf[0..query_data.len], query_data);
    resp_buf[2] |= 0x80;
    return query_data.len;
}

test "ListenerManager bootstrap, debounce, and retry" {
    const allocator = std.testing.allocator;
    var q: EventQueue = .{};

    const sa = SocketAddr.parse("127.0.0.1:0", 0).?;
    const key = SocketKey.initIp(sa, .PlainUdp, "lo");

    var dummy: u8 = 0;
    const mgr = try ListenerManager.init(
        allocator,
        &.{key},
        &q,
        false,
        65536,
        5000,
        mockManagerHandler,
        &dummy,
    );
    defer mgr.deinit();

    // Initial state unbound
    try std.testing.expectEqual(ListenerState.Unbound, mgr.targets.items[0].state);

    // Bootstrap binding
    mgr.evaluateAllTargets();
    try std.testing.expect(mgr.targets.items[0].state == .Active);
    try std.testing.expect(mgr.targets.items[0].handle != null);

    // Simulate address removed event -> triggers 200ms debouncing window
    var rem_name: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
    @memcpy(rem_name[0..2], "lo");
    mgr.dispatchEvent(.{ .AddressRemoved = .{
        .iface = rem_name,
        .iface_len = 2,
        .iface_label = null,
        .iface_label_len = 0,
        .ifindex = 1,
        .addr = sa.ip,
    } });

    try std.testing.expect(mgr.targets.items[0].state == .Debouncing);
    // Socket is preserved during grace period!
    try std.testing.expect(mgr.targets.items[0].handle != null);

    // Simulate address re-added during grace period (e.g. PPPoE reconnect)
    mgr.dispatchEvent(.{ .AddressAdded = .{
        .iface = rem_name,
        .iface_len = 2,
        .iface_label = null,
        .iface_label_len = 0,
        .ifindex = 1,
        .addr = sa.ip,
        .is_deprecated = false,
    } });

    // Restored to Active without downtime!
    try std.testing.expect(mgr.targets.items[0].state == .Active);
}
