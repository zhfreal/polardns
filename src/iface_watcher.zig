//! Network Interface Watcher for PolarDNS.
//!
//! Monitors network interface state changes and address assignments dynamically:
//! - Linux Netlink route socket (NETLINK_ROUTE, RTM_NEWADDR, RTM_DELADDR, RTM_NEWLINK, RTM_NEWROUTE)
//! - Automatic fallback to getifaddrs periodic polling on EACCES / unprivileged environments
//! - APIPA (169.254.0.0/16) and link-local filtering
//! - Tentative IPv6 (DAD) detection and deprecated SLAAC address tracking

const std = @import("std");
const os_compat = @import("os_compat.zig");
const builtin = @import("builtin");
const linux = os_compat.linux;

pub const IFNAMSIZ: usize = 16;

/// IP Address representation
pub const IpAddr = union(enum) {
    v4: [4]u8,
    v6: [16]u8,

    pub fn isLoopback(self: IpAddr) bool {
        return switch (self) {
            .v4 => |v4| v4[0] == 127,
            .v6 => |v6| std.mem.eql(u8, &v6, &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }),
        };
    }

    pub fn isApipa(self: IpAddr) bool {
        return switch (self) {
            .v4 => |v4| v4[0] == 169 and v4[1] == 254,
            .v6 => false,
        };
    }

    pub fn isUnspecified(self: IpAddr) bool {
        return switch (self) {
            .v4 => |v4| v4[0] == 0 and v4[1] == 0 and v4[2] == 0 and v4[3] == 0,
            .v6 => |v6| std.mem.allEqual(u8, &v6, 0),
        };
    }

    pub fn isLinkLocal(self: IpAddr) bool {
        return switch (self) {
            .v4 => |v4| v4[0] == 169 and v4[1] == 254,
            .v6 => |v6| v6[0] == 0xfe and (v6[1] & 0xc0) == 0x80,
        };
    }

    pub fn isIpv6LinkLocal(self: IpAddr) bool {
        return switch (self) {
            .v6 => |b| b[0] == 0xfe and (b[1] & 0xc0) == 0x80,
            .v4 => false,
        };
    }

    pub fn isUniqueLocal(self: IpAddr) bool {
        return switch (self) {
            .v4 => false,
            .v6 => |v6| (v6[0] & 0xfe) == 0xfc,
        };
    }

    pub fn isMulticast(self: IpAddr) bool {
        return switch (self) {
            .v4 => |v4| v4[0] >= 224 and v4[0] <= 239,
            .v6 => |v6| v6[0] == 0xff,
        };
    }

    pub fn isPrivate(self: IpAddr) bool {
        return switch (self) {
            .v4 => |v4| (v4[0] == 10) or
                (v4[0] == 172 and v4[1] >= 16 and v4[1] <= 31) or
                (v4[0] == 192 and v4[1] == 168),
            .v6 => false,
        };
    }

    pub fn isBroadcast(self: IpAddr) bool {
        return switch (self) {
            .v4 => |v4| v4[0] == 255 and v4[1] == 255 and v4[2] == 255 and v4[3] == 255,
            .v6 => false,
        };
    }

    pub fn isIpv4(self: IpAddr) bool {
        return self == .v4;
    }

    pub fn isIpv6(self: IpAddr) bool {
        return self == .v6;
    }

    pub fn eql(self: IpAddr, other: IpAddr) bool {
        return switch (self) {
            .v4 => |a| switch (other) {
                .v4 => |b| std.mem.eql(u8, &a, &b),
                .v6 => false,
            },
            .v6 => |a| switch (other) {
                .v4 => false,
                .v6 => |b| std.mem.eql(u8, &a, &b),
            },
        };
    }

    pub fn format(self: IpAddr, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self) {
            .v4 => |v4| try writer.print("{d}.{d}.{d}.{d}", .{ v4[0], v4[1], v4[2], v4[3] }),
            .v6 => |v6| {
                var i: usize = 0;
                while (i < 16) : (i += 2) {
                    if (i > 0) try writer.writeByte(':');
                    const part = (@as(u16, v6[i]) << 8) | @as(u16, v6[i + 1]);
                    try writer.print("{x}", .{part});
                }
            },
        }
    }

    pub fn parse(text: []const u8) ?IpAddr {
        if (std.mem.findScalar(u8, text, ':')) |_| {
            // IPv6 parsing
            if (text.len < 2) return null;
            var parts: [8]u16 = @splat(0);

            if (std.mem.indexOf(u8, text, "::")) |dc_pos| {
                // Reject multiple "::" or ":::"
                if (std.mem.indexOf(u8, text[dc_pos + 2 ..], "::") != null) return null;
                const head = text[0..dc_pos];
                const tail = text[dc_pos + 2 ..];
                if (head.len > 0 and head[head.len - 1] == ':') return null;
                if (tail.len > 0 and tail[0] == ':') return null;

                var head_count: usize = 0;
                if (head.len > 0) {
                    var hit = std.mem.splitScalar(u8, head, ':');
                    while (hit.next()) |part| {
                        if (part.len == 0 or part.len > 4) return null;
                        if (head_count >= 8) return null;
                        parts[head_count] = std.fmt.parseInt(u16, part, 16) catch return null;
                        head_count += 1;
                    }
                }

                var tail_count: usize = 0;
                if (tail.len > 0) {
                    var tit = std.mem.splitScalar(u8, tail, ':');
                    while (tit.next()) |part| {
                        if (part.len == 0 or part.len > 4) return null;
                        if (head_count + tail_count >= 8) return null;
                        parts[head_count + tail_count] = std.fmt.parseInt(u16, part, 16) catch return null;
                        tail_count += 1;
                    }
                }

                // "::" must compress at least one 16-bit zero group
                const total_groups = head_count + tail_count;
                if (total_groups >= 8) return null;
                const fill_count = 8 - total_groups;

                var res: [16]u8 = undefined;
                var out_idx: usize = 0;
                var p: usize = 0;
                while (p < head_count) : (p += 1) {
                    res[out_idx] = @intCast(parts[p] >> 8);
                    res[out_idx + 1] = @intCast(parts[p] & 0xFF);
                    out_idx += 2;
                }
                var z: usize = 0;
                while (z < fill_count) : (z += 1) {
                    res[out_idx] = 0;
                    res[out_idx + 1] = 0;
                    out_idx += 2;
                }
                p = head_count;
                while (p < head_count + tail_count) : (p += 1) {
                    res[out_idx] = @intCast(parts[p] >> 8);
                    res[out_idx + 1] = @intCast(parts[p] & 0xFF);
                    out_idx += 2;
                }
                return IpAddr{ .v6 = res };
            } else {
                var parts_count: usize = 0;
                var it = std.mem.splitScalar(u8, text, ':');
                while (it.next()) |part| {
                    if (part.len == 0 or part.len > 4) return null;
                    if (parts_count >= 8) return null;
                    parts[parts_count] = std.fmt.parseInt(u16, part, 16) catch return null;
                    parts_count += 1;
                }
                if (parts_count != 8) return null;
                var res: [16]u8 = undefined;
                for (0..8) |p| {
                    res[p * 2] = @intCast(parts[p] >> 8);
                    res[p * 2 + 1] = @intCast(parts[p] & 0xFF);
                }
                return IpAddr{ .v6 = res };
            }
        } else {
            // IPv4 parsing
            var octets: [4]u8 = undefined;
            var it = std.mem.splitScalar(u8, text, '.');
            var count: usize = 0;
            while (it.next()) |part| {
                if (count >= 4) return null;
                const val = std.fmt.parseInt(u8, part, 10) catch return null;
                octets[count] = val;
                count += 1;
            }
            if (count != 4) return null;
            return IpAddr{ .v4 = octets };
        }
    }
};

/// Socket address with port and optional scope ID
pub const SocketAddr = struct {
    ip: IpAddr,
    port: u16,
    scope_id: ?u32 = null,

    pub fn isLoopback(self: SocketAddr) bool {
        return self.ip.isLoopback();
    }

    pub fn isUnspecified(self: SocketAddr) bool {
        return self.ip.isUnspecified();
    }

    pub fn eql(self: SocketAddr, other: SocketAddr) bool {
        return self.port == other.port and self.ip.eql(other.ip) and self.scope_id == other.scope_id;
    }

    pub fn format(self: SocketAddr, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self.ip) {
            .v4 => try writer.print("{f}:{d}", .{ self.ip, self.port }),
            .v6 => {
                if (self.scope_id) |sid| {
                    try writer.print("[{f}%{d}]:{d}", .{ self.ip, sid, self.port });
                } else {
                    try writer.print("[{f}]:{d}", .{ self.ip, self.port });
                }
            },
        }
    }

    fn resolveScopeToken(scope_str: []const u8) ?u32 {
        if (scope_str.len == 0) return null;
        if (std.fmt.parseInt(u32, scope_str, 10)) |sid| {
            return sid;
        } else |_| {}
        if (scope_str.len < IFNAMSIZ) {
            var name_z: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
            @memcpy(name_z[0..scope_str.len], scope_str);
            const idx = if_nametoindex(@ptrCast(&name_z));
            if (idx > 0) return idx;
        }
        return null;
    }

    pub fn parse(text: []const u8, default_port: u16) ?SocketAddr {
        var s = std.mem.trim(u8, text, " \t\r\n");
        var port = default_port;
        var scope_id: ?u32 = null;

        if (s.len > 0 and s[0] == '[') {
            const close_idx = std.mem.indexOfScalar(u8, s, ']') orelse return null;
            var ip_part = s[1..close_idx];
            if (std.mem.indexOfScalar(u8, ip_part, '%')) |pct| {
                const scope_str = ip_part[pct + 1 ..];
                scope_id = resolveScopeToken(scope_str);
                ip_part = ip_part[0..pct];
            }
            if (close_idx + 1 < s.len) {
                if (s[close_idx + 1] == ':') {
                    port = std.fmt.parseInt(u16, s[close_idx + 2 ..], 10) catch return null;
                } else {
                    return null;
                }
            }
            const ip = IpAddr.parse(ip_part) orelse return null;
            return SocketAddr{ .ip = ip, .port = port, .scope_id = scope_id };
        }

        // Check for IPv4:port
        if (std.mem.count(u8, s, ":") == 1) {
            var it = std.mem.splitScalar(u8, s, ':');
            const ip_part = it.next().?;
            const port_part = it.next().?;
            port = std.fmt.parseInt(u16, port_part, 10) catch return null;
            s = ip_part;
        } else if (std.mem.indexOfScalar(u8, s, '%')) |pct| {
            // Unbracketed IPv6%scope (without port)
            scope_id = resolveScopeToken(s[pct + 1 ..]);
            s = s[0..pct];
        }

        const ip = IpAddr.parse(s) orelse return null;
        return SocketAddr{ .ip = ip, .port = port, .scope_id = scope_id };
    }
};

/// Normalized network interface events
pub const IfaceEvent = union(enum) {
    AddressAdded: struct {
        iface: [IFNAMSIZ]u8,
        iface_len: u8,
        iface_label: ?[IFNAMSIZ]u8,
        iface_label_len: u8,
        ifindex: u32,
        addr: IpAddr,
        is_deprecated: bool,

        pub fn getIface(self: *const @This()) []const u8 {
            return self.iface[0..self.iface_len];
        }

        pub fn getLabel(self: *const @This()) ?[]const u8 {
            if (self.iface_label) |*lbl| {
                return lbl[0..self.iface_label_len];
            }
            return null;
        }
    },
    AddressRemoved: struct {
        iface: [IFNAMSIZ]u8,
        iface_len: u8,
        iface_label: ?[IFNAMSIZ]u8,
        iface_label_len: u8,
        ifindex: u32,
        addr: IpAddr,

        pub fn getIface(self: *const @This()) []const u8 {
            return self.iface[0..self.iface_len];
        }

        pub fn getLabel(self: *const @This()) ?[]const u8 {
            if (self.iface_label) |*lbl| {
                return lbl[0..self.iface_label_len];
            }
            return null;
        }
    },
    InterfaceStateChanged: struct {
        iface: [IFNAMSIZ]u8,
        iface_len: u8,
        ifindex: u32,
        is_up: bool,

        pub fn getIface(self: *const @This()) []const u8 {
            return self.iface[0..self.iface_len];
        }
    },
    InterfaceIndexChanged: struct {
        iface: [IFNAMSIZ]u8,
        iface_len: u8,
        old_ifindex: u32,
        new_ifindex: u32,
    },
    InterfaceRenamed: struct {
        ifindex: u32,
        old_name: [IFNAMSIZ]u8,
        old_name_len: u8,
        new_name: [IFNAMSIZ]u8,
        new_name_len: u8,

        pub fn getOldName(self: *const @This()) []const u8 {
            return self.old_name[0..self.old_name_len];
        }

        pub fn getNewName(self: *const @This()) []const u8 {
            return self.new_name[0..self.new_name_len];
        }
    },
    DefaultRouteChanged: struct {
        ifindex: u32,
        preferred_src: ?IpAddr,
    },
    ResyncRequired,
    RetryTimeout: struct {
        key_index: usize,
        attempt: u32,
    },
    DebounceTimeout: struct {
        key_index: usize,
        generation_id: u64,
    },
};

pub const NetEvent = IfaceEvent;

pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;

pub const RTNLGRP_LINK: u32 = 1;
pub const RTNLGRP_IPV4_IFADDR: u32 = 5;
pub const RTNLGRP_IPV6_IFADDR: u32 = 9;
pub const RTNLGRP_IPV4_ROUTE: u32 = 11;
pub const RTNLGRP_IPV6_ROUTE: u32 = 13;

pub const IFA_F_DEPRECATED: u32 = 0x20;
pub const IFA_F_TENTATIVE: u32 = 0x40;

pub const IFF_UP: u32 = 0x1;

pub const ifaddrmsg = extern struct {
    ifa_family: u8,
    ifa_prefixlen: u8,
    ifa_flags: u8,
    ifa_scope: u8,
    ifa_index: u32,
};

pub const rtmsg = extern struct {
    rtm_family: u8,
    rtm_dst_len: u8,
    rtm_src_len: u8,
    rtm_tos: u8,
    rtm_table: u8,
    rtm_protocol: u8,
    rtm_scope: u8,
    rtm_type: u8,
    rtm_flags: u32,
};

pub const SpinLock = struct {
    state: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

    pub fn lock(self: *SpinLock) void {
        var spin: usize = 0;
        while (self.state.swap(1, .acquire) == 1) {
            spin +%= 1;
            if (spin < 64) {
                std.atomic.spinLoopHint();
            } else {
                std.Thread.yield() catch {};
                spin = 0;
            }
        }
    }

    pub fn unlock(self: *SpinLock) void {
        self.state.store(0, .release);
    }
};

fn readUnaligned(comptime T: type, bytes: []const u8) T {
    var val: T = undefined;
    @memcpy(std.mem.asBytes(&val), bytes[0..@sizeOf(T)]);
    return val;
}

/// Circular ring buffer queue for IfaceEvent
pub const EventQueue = struct {
    const CAPACITY = 256;
    buffer: [CAPACITY]IfaceEvent = undefined,
    head: usize = 0,
    tail: usize = 0,
    count: usize = 0,
    lock_state: SpinLock = .{},

    pub fn push(self: *EventQueue, event: IfaceEvent) void {
        self.lock_state.lock();
        defer self.lock_state.unlock();

        if (self.count < CAPACITY) {
            self.buffer[self.tail] = event;
            self.tail = (self.tail + 1) % CAPACITY;
            self.count += 1;
        } else {
            const last_idx = (self.tail + CAPACITY - 1) % CAPACITY;
            self.buffer[last_idx] = .ResyncRequired;
        }
    }

    pub fn pop(self: *EventQueue) ?IfaceEvent {
        self.lock_state.lock();
        defer self.lock_state.unlock();

        if (self.count == 0) return null;
        const evt = self.buffer[self.head];
        self.head = (self.head + 1) % CAPACITY;
        self.count -= 1;
        return evt;
    }
};

pub const CachedIface = struct {
    ifindex: u32 = 0,
    name: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8),
    len: u8 = 0,
};

/// Watcher instance running in a background thread
pub const IfaceWatcher = struct {
    running: std.atomic.Value(bool),
    thread: ?std.Thread = null,
    queue: *EventQueue,
    filters: [][]const u8,
    except_filters: [][]const u8 = &.{},
    allocator: std.mem.Allocator,
    cancel_fd: i32 = -1,
    ifindex_cache: [128]CachedIface = @splat(.{}),
    ifindex_cache_len: usize = 0,

    pub fn cacheIfIndex(self: *IfaceWatcher, ifindex: u32, name: []const u8) void {
        if (ifindex == 0 or name.len == 0) return;
        const copy_len = @min(name.len, IFNAMSIZ - 1);
        const target_name = name[0..copy_len];

        var write_idx: usize = 0;
        var updated = false;
        for (0..self.ifindex_cache_len) |i| {
            const entry = self.ifindex_cache[i];
            const matches_idx = (entry.ifindex == ifindex);
            const matches_name = std.mem.eql(u8, entry.name[0..entry.len], target_name);
            if (matches_idx or matches_name) {
                if (!updated) {
                    var new_entry = CachedIface{ .ifindex = ifindex, .len = @intCast(copy_len) };
                    @memcpy(new_entry.name[0..copy_len], target_name);
                    self.ifindex_cache[write_idx] = new_entry;
                    write_idx += 1;
                    updated = true;
                }
            } else {
                if (write_idx != i) {
                    self.ifindex_cache[write_idx] = entry;
                }
                write_idx += 1;
            }
        }
        self.ifindex_cache_len = write_idx;
        if (updated) return;

        var entry = CachedIface{ .ifindex = ifindex, .len = @intCast(copy_len) };
        @memcpy(entry.name[0..copy_len], target_name);
        if (self.ifindex_cache_len < self.ifindex_cache.len) {
            self.ifindex_cache[self.ifindex_cache_len] = entry;
            self.ifindex_cache_len += 1;
        } else {
            std.mem.copyForwards(CachedIface, self.ifindex_cache[0 .. self.ifindex_cache.len - 1], self.ifindex_cache[1..self.ifindex_cache.len]);
            self.ifindex_cache[self.ifindex_cache.len - 1] = entry;
        }
    }

    pub fn lookupCachedIfName(self: *const IfaceWatcher, ifindex: u32) ?CachedIface {
        for (self.ifindex_cache[0..self.ifindex_cache_len]) |entry| {
            if (entry.ifindex == ifindex and entry.len > 0) return entry;
        }
        return null;
    }

    pub fn findIfIndexByName(self: *const IfaceWatcher, name: []const u8) ?u32 {
        for (self.ifindex_cache[0..self.ifindex_cache_len]) |entry| {
            if (entry.len > 0 and std.mem.eql(u8, entry.name[0..entry.len], name)) {
                return entry.ifindex;
            }
        }
        return null;
    }

    pub fn init(allocator: std.mem.Allocator, queue: *EventQueue, filters: []const []const u8, except_filters: []const []const u8) !*IfaceWatcher {
        const self = try allocator.create(IfaceWatcher);
        errdefer allocator.destroy(self);

        const filter_copies = try allocator.alloc([]const u8, filters.len);
        var filter_init_count: usize = 0;
        errdefer {
            for (filter_copies[0..filter_init_count]) |f| allocator.free(f);
            allocator.free(filter_copies);
        }
        for (filters, 0..) |f, i| {
            filter_copies[i] = try allocator.dupe(u8, f);
            filter_init_count += 1;
        }

        const except_copies = try allocator.alloc([]const u8, except_filters.len);
        var except_init_count: usize = 0;
        errdefer {
            for (except_copies[0..except_init_count]) |ef| allocator.free(ef);
            allocator.free(except_copies);
        }
        for (except_filters, 0..) |ef, i| {
            except_copies[i] = try allocator.dupe(u8, ef);
            except_init_count += 1;
        }

        const c_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        const signed_c: isize = @bitCast(c_rc);
        if (signed_c < 0) return error.EventFdCreateFailed;
        const cancel_fd: i32 = @intCast(signed_c);
        errdefer _ = linux.close(cancel_fd);

        self.* = .{
            .running = std.atomic.Value(bool).init(true),
            .thread = null,
            .queue = queue,
            .filters = filter_copies,
            .except_filters = except_copies,
            .allocator = allocator,
            .cancel_fd = cancel_fd,
        };

        self.thread = try std.Thread.spawn(.{ .stack_size = 512 * 1024 }, runThread, .{self});
        return self;
    }

    pub fn deinit(self: *IfaceWatcher) void {
        self.running.store(false, .release);
        if (self.cancel_fd >= 0) {
            const val: u64 = 1;
            _ = os_compat.posix.system.write(self.cancel_fd, std.mem.asBytes(&val).ptr, 8);
        }
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        if (self.cancel_fd >= 0) {
            _ = linux.close(self.cancel_fd);
            self.cancel_fd = -1;
        }
        for (self.filters) |f| {
            self.allocator.free(f);
        }
        self.allocator.free(self.filters);
        for (self.except_filters) |ef| {
            self.allocator.free(ef);
        }
        self.allocator.free(self.except_filters);
        self.allocator.destroy(self);
    }

    fn matchesPattern(pat: []const u8, ifname: []const u8) bool {
        if (std.mem.eql(u8, pat, "*") or std.mem.eql(u8, pat, ifname)) return true;
        if (std.mem.endsWith(u8, pat, "*")) {
            const prefix = pat[0 .. pat.len - 1];
            if (std.mem.startsWith(u8, ifname, prefix)) return true;
        }
        return false;
    }

    fn isWatched(self: *IfaceWatcher, ifname: []const u8) bool {
        // Excluded interfaces check
        for (self.except_filters) |pat| {
            if (matchesPattern(pat, ifname)) return false;
        }

        if (self.filters.len == 0) return true;
        for (self.filters) |pat| {
            if (matchesPattern(pat, ifname)) return true;
        }
        return false;
    }

    fn runThread(self: *IfaceWatcher) void {
        const netlink_res = openNetlinkSocket();
        if (netlink_res) |fd| {
            self.runNetlinkLoop(fd);
        } else |_| {
            // Fallback to getifaddrs polling
            self.runFallbackLoop();
        }
    }

    fn openNetlinkSocket() !i32 {
        const fd_raw = linux.socket(
            linux.AF.NETLINK,
            linux.SOCK.RAW | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK,
            linux.NETLINK.ROUTE,
        );
        if (linux.errno(fd_raw) != .SUCCESS) {
            return error.SocketFailed;
        }
        const fd: i32 = @intCast(fd_raw);

        var nl_addr: linux.sockaddr.nl = undefined;
        nl_addr.family = linux.AF.NETLINK;
        nl_addr.__pad1 = 0;
        nl_addr.pid = 0;
        nl_addr.groups = (1 << (RTNLGRP_LINK - 1)) |
            (1 << (RTNLGRP_IPV4_IFADDR - 1)) |
            (1 << (RTNLGRP_IPV6_IFADDR - 1)) |
            (1 << (RTNLGRP_IPV4_ROUTE - 1)) |
            (1 << (RTNLGRP_IPV6_ROUTE - 1));

        const bind_rc = linux.bind(fd, @ptrCast(&nl_addr), @sizeOf(linux.sockaddr.nl));
        if (linux.errno(bind_rc) != .SUCCESS) {
            _ = linux.close(fd);
            return error.BindFailed;
        }

        // Set 256KB receive buffer to avoid ENOBUFS without excessive kernel memory reservation
        const buf_size: c_int = 256 * 1024;
        const bs_slice = std.mem.asBytes(&buf_size);
        _ = linux.setsockopt(
            fd,
            linux.SOL.SOCKET,
            linux.SO.RCVBUF,
            bs_slice.ptr,
            @intCast(bs_slice.len),
        );

        return fd;
    }

    fn runNetlinkLoop(self: *IfaceWatcher, initial_fd: i32) void {
        var fd = initial_fd;
        defer if (fd >= 0) {
            _ = linux.close(fd);
        };
        var buf: [32768]u8 align(4) = undefined;
        var resync_queued = false;

        while (self.running.load(.acquire)) {
            if (fd < 0) {
                sleepMs(200);
                if (!self.running.load(.acquire)) break;
                if (openNetlinkSocket()) |new_fd| {
                    fd = new_fd;
                    self.queue.push(.ResyncRequired);
                    resync_queued = false;
                } else |_| {
                    continue;
                }
            }

            var pfds = [2]linux.pollfd{
                .{
                    .fd = fd,
                    .events = linux.POLL.IN,
                    .revents = 0,
                },
                .{
                    .fd = self.cancel_fd,
                    .events = linux.POLL.IN,
                    .revents = 0,
                },
            };
            const poll_count: linux.nfds_t = if (self.cancel_fd >= 0) 2 else 1;
            const poll_timeout: i32 = if (self.cancel_fd >= 0) -1 else 1000;
            const poll_rc = linux.poll(&pfds, poll_count, poll_timeout);
            const poll_err = linux.errno(poll_rc);
            if (poll_err == .INTR or poll_rc == 0) continue;
            if (poll_err != .SUCCESS) {
                _ = linux.close(fd);
                fd = -1;
                continue;
            }

            if (self.cancel_fd >= 0 and (pfds[1].revents & (linux.POLL.IN | linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL) != 0)) {
                break;
            }

            if (pfds[0].revents & (linux.POLL.NVAL | linux.POLL.HUP) != 0) {
                _ = linux.close(fd);
                fd = -1;
                continue;
            }

            var fatal_err = false;
            if (pfds[0].revents & (linux.POLL.IN | linux.POLL.ERR) != 0) {
                while (self.running.load(.acquire)) {
                    var from_nl: linux.sockaddr.nl = std.mem.zeroes(linux.sockaddr.nl);
                    var from_len: linux.socklen_t = @sizeOf(linux.sockaddr.nl);
                    const n = linux.recvfrom(fd, &buf, buf.len, 0x20, @ptrCast(&from_nl), &from_len); // MSG_TRUNC = 0x20
                    const err = linux.errno(n);
                    if (err == .AGAIN) break;
                    if (err == .INTR) continue;
                    if (err == .NOBUFS) {
                        if (!resync_queued) {
                            self.queue.push(.ResyncRequired);
                            resync_queued = true;
                        }
                        continue;
                    }
                    if (err != .SUCCESS) {
                        fatal_err = true;
                        break;
                    }
                    if (from_nl.pid != 0) continue;
                    const signed_n: isize = @bitCast(n);
                    if (signed_n <= 0) break;
                    if (@as(usize, @intCast(signed_n)) > buf.len) {
                        if (!resync_queued) {
                            self.queue.push(.ResyncRequired);
                            resync_queued = true;
                        }
                        continue;
                    }

                    resync_queued = false;
                    parseNetlinkBuffer(buf[0..@intCast(signed_n)], self);
                }
            }

            if (fatal_err or (pfds[0].revents & linux.POLL.ERR != 0)) {
                _ = linux.close(fd);
                fd = -1;
            }
        }
    }

    const FallbackEntry = struct {
        iface: [IFNAMSIZ]u8,
        iface_len: u8,
        ifindex: u32,
        addr: IpAddr,
        is_up: bool,

        fn getIface(self: *const FallbackEntry) []const u8 {
            return self.iface[0..self.iface_len];
        }

        fn sameAddr(self: *const FallbackEntry, other: *const FallbackEntry) bool {
            return std.mem.eql(u8, self.getIface(), other.getIface()) and self.addr.eql(other.addr);
        }
    };

    fn collectFallbackSnapshot(allocator: std.mem.Allocator) ![]FallbackEntry {
        var list: std.ArrayList(FallbackEntry) = .empty;
        errdefer list.deinit(allocator);

        if (os_compat.is_windows) {
            var win_adapters: std.ArrayListUnmanaged(os_compat.WinAdapterEntry) = .empty;
            defer win_adapters.deinit(allocator);
            os_compat.winEnumerateAdapters(allocator, &win_adapters) catch return list.toOwnedSlice(allocator);
            for (win_adapters.items) |wa| {
                const ifname_slice = wa.name();
                if (ifname_slice.len == 0 or ifname_slice.len >= IFNAMSIZ) continue;
                var ifname: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
                @memcpy(ifname[0..ifname_slice.len], ifname_slice);
                var ip_opt: ?IpAddr = null;
                if (wa.family == os_compat.posix.AF.INET) {
                    var ip4: [4]u8 = undefined;
                    @memcpy(&ip4, wa.addr_bytes[0..4]);
                    ip_opt = IpAddr{ .v4 = ip4 };
                } else if (wa.family == os_compat.posix.AF.INET6) {
                    var ip6: [16]u8 = undefined;
                    @memcpy(&ip6, wa.addr_bytes[0..16]);
                    ip_opt = IpAddr{ .v6 = ip6 };
                }
                const parsed_ip = ip_opt orelse IpAddr{ .v4 = .{ 0, 0, 0, 0 } };
                if (ip_opt != null and parsed_ip.isApipa()) continue;
                try list.append(allocator, .{
                    .iface = ifname,
                    .iface_len = @intCast(ifname_slice.len),
                    .ifindex = wa.ifindex,
                    .addr = parsed_ip,
                    .is_up = wa.is_up,
                });
            }
            return list.toOwnedSlice(allocator);
        }

        var ifap: ?*ifaddrs_t = null;
        if (getifaddrs(&ifap) != 0) return list.toOwnedSlice(allocator);
        defer freeifaddrs(ifap);

        var cur = ifap;
        while (cur) |ifa| : (cur = ifa.ifa_next) {
            if (ifa.ifa_name == null or ifa.ifa_addr == null) continue;
            const sa = ifa.ifa_addr.?;
            const raw_name = std.mem.span(ifa.ifa_name.?);
            if (raw_name.len == 0 or raw_name.len >= IFNAMSIZ) continue;

            const sa_family: u16 = if (os_compat.is_macos)
                @as([*]const u8, @ptrCast(sa))[1]
            else
                sa.family;
            var parsed_ip: ?IpAddr = null;
            if (sa_family == os_compat.posix.AF.INET) {
                const in: *const os_compat.posix.sockaddr.in = @ptrCast(@alignCast(sa));
                const bytes: [4]u8 = @as([4]u8, @bitCast(in.addr));
                parsed_ip = IpAddr{ .v4 = bytes };
            } else if (sa_family == os_compat.posix.AF.INET6) {
                const in6: *const os_compat.posix.sockaddr.in6 = @ptrCast(@alignCast(sa));
                var addr6 = in6.addr;
                if (comptime os_compat.is_macos) {
                    if ((addr6[0] == 0xfe and (addr6[1] & 0xc0) == 0x80) or
                        (addr6[0] == 0xff and addr6[1] == 0x02))
                    {
                        addr6[2] = 0;
                        addr6[3] = 0;
                    }
                }
                parsed_ip = IpAddr{ .v6 = addr6 };
            }

            if (parsed_ip) |ip| {
                if (ip.isApipa()) continue;
                var ifname: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
                @memcpy(ifname[0..raw_name.len], raw_name);
                const ifindex = if_nametoindex(ifa.ifa_name.?);
                const is_up = (ifa.ifa_flags & IFF_UP) != 0;

                try list.append(allocator, .{
                    .iface = ifname,
                    .iface_len = @intCast(raw_name.len),
                    .ifindex = ifindex,
                    .addr = ip,
                    .is_up = is_up,
                });
            }
        }
        return list.toOwnedSlice(allocator);
    }

    fn runFallbackLoop(self: *IfaceWatcher) void {
        var prev_entries: []FallbackEntry = collectFallbackSnapshot(self.allocator) catch &.{};
        defer self.allocator.free(prev_entries);

        for (prev_entries) |e| {
            self.cacheIfIndex(e.ifindex, e.getIface());
        }

        while (self.running.load(.acquire)) {
            if (self.cancel_fd >= 0) {
                var pfd = [1]linux.pollfd{.{
                    .fd = self.cancel_fd,
                    .events = linux.POLL.IN,
                    .revents = 0,
                }};
                const poll_rc = linux.poll(&pfd, 1, 2000);
                if (!self.running.load(.acquire)) break;
                const poll_err = linux.errno(poll_rc);
                if (poll_err == .INTR) continue;
                if (poll_err != .SUCCESS) break;
                if (poll_rc > 0 and (pfd[0].revents & (linux.POLL.IN | linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL) != 0)) break;
            } else {
                sleepMs(2000);
                if (!self.running.load(.acquire)) break;
            }

            const curr_entries = collectFallbackSnapshot(self.allocator) catch {
                self.queue.push(.ResyncRequired);
                continue;
            };

            // Detect added addresses and emit at most one InterfaceStateChanged per interface per snapshot
            for (curr_entries, 0..) |curr, curr_idx| {
                self.cacheIfIndex(curr.ifindex, curr.getIface());
                const ifname = curr.getIface();
                if (!self.isWatched(ifname)) continue;

                var state_checked = false;
                for (curr_entries[0..curr_idx]) |earlier| {
                    if (std.mem.eql(u8, earlier.getIface(), ifname)) {
                        state_checked = true;
                        break;
                    }
                }

                var existed = false;
                var prev_up = curr.is_up;
                for (prev_entries) |prev| {
                    if (!state_checked and std.mem.eql(u8, prev.getIface(), ifname)) {
                        prev_up = prev.is_up;
                    }
                    if (curr.sameAddr(&prev)) {
                        existed = true;
                        break;
                    }
                }
                if (!state_checked and prev_up != curr.is_up) {
                    self.queue.push(.{ .InterfaceStateChanged = .{
                        .iface = curr.iface,
                        .iface_len = curr.iface_len,
                        .ifindex = curr.ifindex,
                        .is_up = curr.is_up,
                    } });
                }
                if (!existed) {
                    self.queue.push(.{ .AddressAdded = .{
                        .iface = curr.iface,
                        .iface_len = curr.iface_len,
                        .iface_label = curr.iface,
                        .iface_label_len = curr.iface_len,
                        .ifindex = curr.ifindex,
                        .addr = curr.addr,
                        .is_deprecated = false,
                    } });
                }
            }

            // Detect removed addresses and interfaces that completely disappeared
            for (prev_entries, 0..) |prev, prev_idx| {
                const ifname = prev.getIface();
                if (!self.isWatched(ifname)) continue;

                var still_present = false;
                var iface_still_present = false;
                for (curr_entries) |curr| {
                    if (std.mem.eql(u8, curr.getIface(), ifname)) {
                        iface_still_present = true;
                    }
                    if (prev.sameAddr(&curr)) {
                        still_present = true;
                        break;
                    }
                }

                var checked_earlier = false;
                for (prev_entries[0..prev_idx]) |earlier| {
                    if (std.mem.eql(u8, earlier.getIface(), ifname)) {
                        checked_earlier = true;
                        break;
                    }
                }
                if (!checked_earlier and !iface_still_present and prev.is_up) {
                    self.queue.push(.{ .InterfaceStateChanged = .{
                        .iface = prev.iface,
                        .iface_len = prev.iface_len,
                        .ifindex = prev.ifindex,
                        .is_up = false,
                    } });
                }

                if (!still_present) {
                    self.queue.push(.{ .AddressRemoved = .{
                        .iface = prev.iface,
                        .iface_len = prev.iface_len,
                        .iface_label = prev.iface,
                        .iface_label_len = prev.iface_len,
                        .ifindex = prev.ifindex,
                        .addr = prev.addr,
                    } });
                }
            }

            self.allocator.free(prev_entries);
            prev_entries = curr_entries;
        }
    }
};

fn sleepMs(ms: u64) void {
    var req = os_compat.posix.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    var rem: os_compat.posix.timespec = undefined;
    _ = os_compat.posix.system.nanosleep(&req, &rem);
}

pub fn parseIfAddrMsg(
    buffer: []const u8,
    offset: usize,
    msg_len: usize,
    msg_type: u16,
    watcher: *IfaceWatcher,
) void {
    const ifa_offset = offset + @sizeOf(linux.nlmsghdr);
    if (ifa_offset + @sizeOf(ifaddrmsg) > offset + msg_len) return;

    const ifa = readUnaligned(ifaddrmsg, buffer[ifa_offset .. ifa_offset + @sizeOf(ifaddrmsg)]);
    const attr_start = ifa_offset + @sizeOf(ifaddrmsg);
    const attr_len = msg_len - (@sizeOf(linux.nlmsghdr) + @sizeOf(ifaddrmsg));

    var ifa_address: ?IpAddr = null;
    var ifa_local: ?IpAddr = null;
    var parsed_label: ?[IFNAMSIZ]u8 = null;
    var parsed_label_len: u8 = 0;
    var ext_flags: u32 = 0;

    var a_off: usize = 0;
    const rta_slice = buffer[attr_start .. attr_start + attr_len];
    while (a_off + @sizeOf(linux.rtattr) <= rta_slice.len) {
        const rta = readUnaligned(linux.rtattr, rta_slice[a_off .. a_off + @sizeOf(linux.rtattr)]);
        const rta_len: usize = rta.len;
        if (rta_len < @sizeOf(linux.rtattr) or a_off + rta_len > rta_slice.len) break;

        const payload = rta_slice[a_off + @sizeOf(linux.rtattr) .. a_off + rta_len];
        const rta_type = @backingInt(rta.type.addr) & 0x3FFF;

        // IFA_ADDRESS = 1, IFA_LOCAL = 2, IFA_LABEL = 3, IFA_FLAGS = 8
        if (rta_type == 1 or rta_type == 2) {
            var addr_opt: ?IpAddr = null;
            if (ifa.ifa_family == linux.AF.INET and payload.len >= 4) {
                var ip_bytes: [4]u8 = undefined;
                @memcpy(&ip_bytes, payload[0..4]);
                addr_opt = IpAddr{ .v4 = ip_bytes };
            } else if (ifa.ifa_family == linux.AF.INET6 and payload.len >= 16) {
                var ip_bytes: [16]u8 = undefined;
                @memcpy(&ip_bytes, payload[0..16]);
                addr_opt = IpAddr{ .v6 = ip_bytes };
            }
            if (addr_opt) |a| {
                if (rta_type == 2) {
                    ifa_local = a;
                } else {
                    ifa_address = a;
                }
            }
        } else if (rta_type == 3 and payload.len > 0) {
            var lbl: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
            const c_len = @min(payload.len, IFNAMSIZ - 1);
            @memcpy(lbl[0..c_len], payload[0..c_len]);
            parsed_label = lbl;
            parsed_label_len = @intCast(std.mem.sliceTo(&lbl, 0).len);
        } else if (rta_type == 8 and payload.len >= 4) {
            ext_flags = std.mem.readInt(u32, payload[0..4], builtin.cpu.arch.endian());
        }

        a_off += (rta_len + 3) & ~@as(usize, 3);
    }

    const parsed_ip = ifa_local orelse ifa_address;
    if (parsed_ip) |ip| {
        if (!ip.isApipa()) {
            const combined_flags = @as(u32, ifa.ifa_flags) | ext_flags;
            const is_tentative = (combined_flags & IFA_F_TENTATIVE) != 0;
            const is_deprecated = (combined_flags & IFA_F_DEPRECATED) != 0;

            if (!(is_tentative and msg_type == RTM_NEWADDR)) {
                var ifname: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
                var ifname_len: u8 = 0;

                // Resolve ifindex to name (prioritize label -> if_indextoname -> cached -> fallback)
                if (parsed_label) |lbl| {
                    ifname = lbl;
                    ifname_len = parsed_label_len;
                    watcher.cacheIfIndex(ifa.ifa_index, ifname[0..ifname_len]);
                } else {
                    var resolved = false;
                    if (if_indextoname(ifa.ifa_index, &ifname)) |_| {
                        ifname[IFNAMSIZ - 1] = 0;
                        const n_len = std.mem.sliceTo(&ifname, 0).len;
                        if (n_len > 0 and n_len < IFNAMSIZ) {
                            ifname_len = @intCast(n_len);
                            resolved = true;
                            watcher.cacheIfIndex(ifa.ifa_index, ifname[0..ifname_len]);
                        }
                    }
                    if (!resolved) {
                        if (watcher.lookupCachedIfName(ifa.ifa_index)) |cached| {
                            ifname = cached.name;
                            ifname_len = cached.len;
                            resolved = true;
                        }
                    }
                    if (!resolved) {
                        const ifn_slice = std.fmt.bufPrint(&ifname, "ifindex_{d}", .{ifa.ifa_index}) catch blk: {
                            @memcpy(ifname[0..7], "unknown");
                            break :blk ifname[0..7];
                        };
                        ifname_len = @intCast(ifn_slice.len);
                    }
                }

                if (watcher.isWatched(ifname[0..ifname_len])) {
                    if (msg_type == RTM_NEWADDR) {
                        watcher.queue.push(.{ .AddressAdded = .{
                            .iface = ifname,
                            .iface_len = ifname_len,
                            .iface_label = parsed_label,
                            .iface_label_len = parsed_label_len,
                            .ifindex = ifa.ifa_index,
                            .addr = ip,
                            .is_deprecated = is_deprecated,
                        } });
                    } else {
                        watcher.queue.push(.{ .AddressRemoved = .{
                            .iface = ifname,
                            .iface_len = ifname_len,
                            .iface_label = parsed_label,
                            .iface_label_len = parsed_label_len,
                            .ifindex = ifa.ifa_index,
                            .addr = ip,
                        } });
                    }
                }
            }
        }
    }
}

/// Parses a raw Netlink packet buffer and pushes events into watcher queue
pub fn parseNetlinkBuffer(buffer: []const u8, watcher: *IfaceWatcher) void {
    var offset: usize = 0;
    while (offset + @sizeOf(linux.nlmsghdr) <= buffer.len) {
        const nlh = readUnaligned(linux.nlmsghdr, buffer[offset .. offset + @sizeOf(linux.nlmsghdr)]);
        const msg_len: usize = nlh.len;
        if (msg_len < @sizeOf(linux.nlmsghdr) or msg_len > buffer.len - offset) break;

        const msg_type: u16 = @backingInt(nlh.type);

        if (msg_type == RTM_NEWADDR or msg_type == RTM_DELADDR) {
            parseIfAddrMsg(buffer, offset, msg_len, msg_type, watcher);
        } else if (msg_type == RTM_NEWLINK or msg_type == RTM_DELLINK) {
            const ifi_offset = offset + @sizeOf(linux.nlmsghdr);
            if (ifi_offset + @sizeOf(linux.ifinfomsg) <= offset + msg_len) {
                const ifi = readUnaligned(linux.ifinfomsg, buffer[ifi_offset .. ifi_offset + @sizeOf(linux.ifinfomsg)]);
                const is_up = if (msg_type == RTM_DELLINK) false else (ifi.flags & IFF_UP) != 0;

                const attr_start = ifi_offset + @sizeOf(linux.ifinfomsg);
                const attr_len = msg_len - (@sizeOf(linux.nlmsghdr) + @sizeOf(linux.ifinfomsg));

                var parsed_ifname: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
                var parsed_ifname_len: u8 = 0;

                var a_off: usize = 0;
                const rta_slice = buffer[attr_start .. attr_start + attr_len];
                while (a_off + @sizeOf(linux.rtattr) <= rta_slice.len) {
                    const rta = readUnaligned(linux.rtattr, rta_slice[a_off .. a_off + @sizeOf(linux.rtattr)]);
                    const rta_len: usize = rta.len;
                    if (rta_len < @sizeOf(linux.rtattr) or a_off + rta_len > rta_slice.len) break;

                    const payload = rta_slice[a_off + @sizeOf(linux.rtattr) .. a_off + rta_len];
                    const rta_type = @backingInt(rta.type.link) & 0x3FFF;

                    // IFLA_IFNAME = 3
                    if (rta_type == 3 and payload.len > 0) {
                        const c_len = @min(payload.len, IFNAMSIZ - 1);
                        @memcpy(parsed_ifname[0..c_len], payload[0..c_len]);
                        parsed_ifname_len = @intCast(std.mem.sliceTo(&parsed_ifname, 0).len);
                    }
                    a_off += (rta_len + 3) & ~@as(usize, 3);
                }

                if (ifi.index > 0) {
                    const ifi_index: u32 = @intCast(ifi.index);
                    if (parsed_ifname_len == 0) {
                        if (watcher.lookupCachedIfName(ifi_index)) |cached| {
                            parsed_ifname = cached.name;
                            parsed_ifname_len = cached.len;
                        } else {
                            const ifn_slice = std.fmt.bufPrint(&parsed_ifname, "ifindex_{d}", .{ifi.index}) catch blk: {
                                @memcpy(parsed_ifname[0..7], "unknown");
                                break :blk parsed_ifname[0..7];
                            };
                            parsed_ifname_len = @intCast(ifn_slice.len);
                        }
                    } else {
                        const name_slice = parsed_ifname[0..parsed_ifname_len];
                        if (msg_type == RTM_NEWLINK) {
                            if (watcher.lookupCachedIfName(ifi_index)) |cached| {
                                const old_s = cached.name[0..cached.len];
                                if (!std.mem.eql(u8, old_s, name_slice) and (watcher.isWatched(old_s) or watcher.isWatched(name_slice))) {
                                    watcher.queue.push(.{ .InterfaceRenamed = .{
                                        .ifindex = ifi_index,
                                        .old_name = cached.name,
                                        .old_name_len = cached.len,
                                        .new_name = parsed_ifname,
                                        .new_name_len = parsed_ifname_len,
                                    } });
                                }
                            }
                            if (watcher.findIfIndexByName(name_slice)) |old_idx| {
                                if (old_idx != ifi_index and watcher.isWatched(name_slice)) {
                                    watcher.queue.push(.{ .InterfaceIndexChanged = .{
                                        .iface = parsed_ifname,
                                        .iface_len = parsed_ifname_len,
                                        .old_ifindex = old_idx,
                                        .new_ifindex = ifi_index,
                                    } });
                                }
                            }
                        }
                        watcher.cacheIfIndex(ifi_index, name_slice);
                    }

                    if (watcher.isWatched(parsed_ifname[0..parsed_ifname_len])) {
                        watcher.queue.push(.{ .InterfaceStateChanged = .{
                            .iface = parsed_ifname,
                            .iface_len = parsed_ifname_len,
                            .ifindex = ifi_index,
                            .is_up = is_up,
                        } });
                    }
                }
            }
        } else if (msg_type == RTM_NEWROUTE or msg_type == RTM_DELROUTE) {
            const rtm_offset = offset + @sizeOf(linux.nlmsghdr);
            if (rtm_offset + @sizeOf(rtmsg) <= offset + msg_len) {
                const rtm = readUnaligned(rtmsg, buffer[rtm_offset .. rtm_offset + @sizeOf(rtmsg)]);
                if (rtm.rtm_dst_len == 0 and (rtm.rtm_table == 254 or rtm.rtm_table == 0)) {
                    const attr_start = rtm_offset + @sizeOf(rtmsg);
                    const attr_len = msg_len - (@sizeOf(linux.nlmsghdr) + @sizeOf(rtmsg));

                    var oif: u32 = 0;
                    var pref_src: ?IpAddr = null;

                    var a_off: usize = 0;
                    const rta_slice = buffer[attr_start .. attr_start + attr_len];
                    while (a_off + @sizeOf(linux.rtattr) <= rta_slice.len) {
                        const rta = readUnaligned(linux.rtattr, rta_slice[a_off .. a_off + @sizeOf(linux.rtattr)]);
                        const rta_len: usize = rta.len;
                        if (rta_len < @sizeOf(linux.rtattr) or a_off + rta_len > rta_slice.len) break;

                        const payload = rta_slice[a_off + @sizeOf(linux.rtattr) .. a_off + rta_len];
                        const rta_type: u16 = @backingInt(rta.type.link) & 0x3FFF;

                        // RTA_OIF = 4, RTA_PREFSRC = 7
                        if (rta_type == 4 and payload.len >= 4) {
                            oif = std.mem.readInt(u32, payload[0..4], builtin.cpu.arch.endian());
                        } else if (rta_type == 7) {
                            if (payload.len == 4) {
                                var ip_bytes: [4]u8 = undefined;
                                @memcpy(&ip_bytes, payload[0..4]);
                                pref_src = IpAddr{ .v4 = ip_bytes };
                            } else if (payload.len == 16) {
                                var ip_bytes: [16]u8 = undefined;
                                @memcpy(&ip_bytes, payload[0..16]);
                                pref_src = IpAddr{ .v6 = ip_bytes };
                            }
                        }
                        a_off += (rta_len + 3) & ~@as(usize, 3);
                    }

                    if (oif > 0) {
                        watcher.queue.push(.{ .DefaultRouteChanged = .{
                            .ifindex = oif,
                            .preferred_src = pref_src,
                        } });
                    }
                }
            }
        }

        offset += (msg_len + 3) & ~@as(usize, 3);
    }
}

const ifaddrs_t = extern struct {
    ifa_next: ?*ifaddrs_t,
    ifa_name: ?[*:0]const u8,
    ifa_flags: c_uint,
    ifa_addr: ?*os_compat.posix.sockaddr,
    ifa_netmask: ?*os_compat.posix.sockaddr,
    ifa_ifu: extern union {
        ifu_broadaddr: ?*os_compat.posix.sockaddr,
        ifu_dstaddr: ?*os_compat.posix.sockaddr,
    },
    ifa_data: ?*anyopaque,
};

const PosixNetIf = struct {
    extern "c" fn getifaddrs(ifap: *?*ifaddrs_t) c_int;
    extern "c" fn freeifaddrs(ifa: ?*ifaddrs_t) void;
    extern "c" fn if_nametoindex(ifname: [*:0]const u8) c_uint;
    extern "c" fn if_indextoname(ifindex: c_uint, ifname: [*]u8) ?[*]u8;
};

fn getifaddrs(ifap: *?*ifaddrs_t) c_int {
    if (os_compat.is_windows) {
        ifap.* = null;
        return -1;
    }
    return PosixNetIf.getifaddrs(ifap);
}

fn freeifaddrs(ifa: ?*ifaddrs_t) void {
    if (os_compat.is_windows) return;
    PosixNetIf.freeifaddrs(ifa);
}

pub fn if_nametoindex(ifname: [*:0]const u8) c_uint {
    if (comptime os_compat.is_windows) {
        const span = std.mem.span(ifname);
        const idx = os_compat.winIfNameToIndex(span);
        if (idx != 0) return idx;
        if (std.mem.eql(u8, span, "lo")) return 1;
        return 0;
    }
    return PosixNetIf.if_nametoindex(ifname);
}

pub fn if_indextoname(ifindex: c_uint, ifname: [*]u8) ?[*]u8 {
    if (comptime os_compat.is_windows) {
        if (os_compat.winIfIndexToName(@intCast(ifindex), ifname[0..IFNAMSIZ])) |name| {
            if (name.len < IFNAMSIZ) {
                ifname[name.len] = 0;
            }
            return ifname;
        }
        if (ifindex == 1) {
            ifname[0] = 'l';
            ifname[1] = 'o';
            ifname[2] = 0;
            return ifname;
        }
        return null;
    }
    return PosixNetIf.if_indextoname(ifindex, ifname);
}

/// Enumerate existing non-APIPA IPv4/IPv6 addresses with interface names and deprecated flags at startup.
pub fn queryInitialAddresses(allocator: std.mem.Allocator) ![]NetEvent {
    if (builtin.os.tag == .linux) {
        if (queryInitialAddressesNetlink(allocator)) |events| {
            if (events.len > 0) return events;
            allocator.free(events);
        } else |_| {}
    }
    return queryInitialAddressesFallback(allocator);
}

fn queryInitialAddressesNetlink(allocator: std.mem.Allocator) ![]NetEvent {
    const fd_raw = linux.socket(
        linux.AF.NETLINK,
        linux.SOCK.RAW | linux.SOCK.CLOEXEC,
        linux.NETLINK.ROUTE,
    );
    if (linux.errno(fd_raw) != .SUCCESS) {
        return error.SocketFailed;
    }
    const fd: i32 = @intCast(fd_raw);
    defer _ = linux.close(fd);

    var tv = os_compat.posix.timeval{ .sec = 1, .usec = 0 };
    _ = os_compat.posix.setsockopt(fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};

    const DumpRequest = extern struct {
        hdr: linux.nlmsghdr,
        ifa: ifaddrmsg,
    };
    const NLM_F_REQUEST_VAL: u16 = 1;
    const NLM_F_DUMP_VAL: u16 = 0x300;
    const RTM_GETADDR_VAL: u16 = 22;
    const NLMSG_DONE_VAL: u16 = 3;
    const NLMSG_ERROR_VAL: u16 = 2;

    var req = DumpRequest{
        .hdr = .{
            .len = @sizeOf(DumpRequest),
            .type = @fromBackingInt(RTM_GETADDR_VAL),
            .flags = NLM_F_REQUEST_VAL | NLM_F_DUMP_VAL,
            .seq = 1,
            .pid = 0,
        },
        .ifa = .{
            .ifa_family = linux.AF.UNSPEC,
            .ifa_prefixlen = 0,
            .ifa_flags = 0,
            .ifa_scope = 0,
            .ifa_index = 0,
        },
    };

    const send_rc = linux.sendto(fd, @ptrCast(&req), @sizeOf(DumpRequest), 0, null, 0);
    if (linux.errno(send_rc) != .SUCCESS) {
        return error.SendFailed;
    }

    var events: std.ArrayList(NetEvent) = .empty;
    errdefer events.deinit(allocator);

    var buf: [32768]u8 align(4) = undefined;
    var done = false;
    while (!done) {
        var from_nl: linux.sockaddr.nl = std.mem.zeroes(linux.sockaddr.nl);
        var from_len: linux.socklen_t = @sizeOf(linux.sockaddr.nl);
        const recv_rc = linux.recvfrom(fd, &buf, buf.len, 0x20, @ptrCast(&from_nl), &from_len); // MSG_TRUNC = 0x20
        const recv_err = linux.errno(recv_rc);
        if (recv_err == .INTR) continue;
        if (recv_err != .SUCCESS) break;
        if (from_nl.pid != 0) continue;
        const n: usize = @intCast(recv_rc);
        if (n == 0) break;
        if (n > buf.len) continue;

        var offset: usize = 0;
        while (offset + @sizeOf(linux.nlmsghdr) <= n) {
            const nlh = readUnaligned(linux.nlmsghdr, buf[offset .. offset + @sizeOf(linux.nlmsghdr)]);
            const msg_len: usize = nlh.len;
            if (msg_len < @sizeOf(linux.nlmsghdr) or msg_len > n - offset) break;
            if (nlh.seq != 1) {
                offset += (msg_len + 3) & ~@as(usize, 3);
                continue;
            }

            const msg_type: u16 = @backingInt(nlh.type);
            if (msg_type == NLMSG_DONE_VAL or msg_type == NLMSG_ERROR_VAL) {
                done = true;
                break;
            }

            if (msg_type == RTM_NEWADDR) {
                const ifa_offset = offset + @sizeOf(linux.nlmsghdr);
                if (ifa_offset + @sizeOf(ifaddrmsg) <= offset + msg_len) {
                    const ifa = readUnaligned(ifaddrmsg, buf[ifa_offset .. ifa_offset + @sizeOf(ifaddrmsg)]);
                    const attr_start = ifa_offset + @sizeOf(ifaddrmsg);
                    const attr_len = msg_len - (@sizeOf(linux.nlmsghdr) + @sizeOf(ifaddrmsg));

                    var ifa_address: ?IpAddr = null;
                    var ifa_local: ?IpAddr = null;
                    var parsed_label: ?[IFNAMSIZ]u8 = null;
                    var parsed_label_len: u8 = 0;
                    var ext_flags: u32 = 0;

                    var a_off: usize = 0;
                    const rta_slice = buf[attr_start .. attr_start + attr_len];
                    while (a_off + @sizeOf(linux.rtattr) <= rta_slice.len) {
                        const rta = readUnaligned(linux.rtattr, rta_slice[a_off .. a_off + @sizeOf(linux.rtattr)]);
                        const rta_len: usize = rta.len;
                        if (rta_len < @sizeOf(linux.rtattr) or a_off + rta_len > rta_slice.len) break;

                        const payload = rta_slice[a_off + @sizeOf(linux.rtattr) .. a_off + rta_len];
                        const rta_type = @backingInt(rta.type.addr) & 0x3FFF;

                        if (rta_type == 1 or rta_type == 2) {
                            var addr_opt: ?IpAddr = null;
                            if (ifa.ifa_family == linux.AF.INET and payload.len >= 4) {
                                var ip_bytes: [4]u8 = undefined;
                                @memcpy(&ip_bytes, payload[0..4]);
                                addr_opt = IpAddr{ .v4 = ip_bytes };
                            } else if (ifa.ifa_family == linux.AF.INET6 and payload.len >= 16) {
                                var ip_bytes: [16]u8 = undefined;
                                @memcpy(&ip_bytes, payload[0..16]);
                                addr_opt = IpAddr{ .v6 = ip_bytes };
                            }
                            if (addr_opt) |a| {
                                if (rta_type == 2) {
                                    ifa_local = a;
                                } else {
                                    ifa_address = a;
                                }
                            }
                        } else if (rta_type == 3 and payload.len > 0) {
                            var lbl: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
                            const c_len = @min(payload.len, IFNAMSIZ - 1);
                            @memcpy(lbl[0..c_len], payload[0..c_len]);
                            parsed_label = lbl;
                            parsed_label_len = @intCast(std.mem.sliceTo(&lbl, 0).len);
                        } else if (rta_type == 8 and payload.len >= 4) {
                            ext_flags = std.mem.readInt(u32, payload[0..4], builtin.cpu.arch.endian());
                        }

                        a_off += (rta_len + 3) & ~@as(usize, 3);
                    }

                    const parsed_ip = ifa_local orelse ifa_address;
                    if (parsed_ip) |ip| {
                        if (!ip.isApipa()) {
                            const combined_flags = @as(u32, ifa.ifa_flags) | ext_flags;
                            const is_tentative = (combined_flags & IFA_F_TENTATIVE) != 0;
                            const is_deprecated = (combined_flags & IFA_F_DEPRECATED) != 0;

                            if (!is_tentative) {
                                var ifname: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
                                var ifname_len: u8 = 0;

                                if (parsed_label) |lbl| {
                                    ifname = lbl;
                                    ifname_len = parsed_label_len;
                                } else {
                                    var resolved = false;
                                    if (if_indextoname(ifa.ifa_index, &ifname)) |_| {
                                        ifname[IFNAMSIZ - 1] = 0;
                                        const n_len = std.mem.sliceTo(&ifname, 0).len;
                                        if (n_len > 0 and n_len < IFNAMSIZ) {
                                            ifname_len = @intCast(n_len);
                                            resolved = true;
                                        }
                                    }
                                    if (!resolved) {
                                        const ifn_slice = std.fmt.bufPrint(&ifname, "ifindex_{d}", .{ifa.ifa_index}) catch blk: {
                                            @memcpy(ifname[0..7], "unknown");
                                            break :blk ifname[0..7];
                                        };
                                        ifname_len = @intCast(ifn_slice.len);
                                    }
                                }

                                try events.append(allocator, .{ .AddressAdded = .{
                                    .iface = ifname,
                                    .iface_len = ifname_len,
                                    .iface_label = parsed_label,
                                    .iface_label_len = parsed_label_len,
                                    .ifindex = ifa.ifa_index,
                                    .addr = ip,
                                    .is_deprecated = is_deprecated,
                                } });
                            }
                        }
                    }
                }
            }
            offset += (msg_len + 3) & ~@as(usize, 3);
        }
    }

    return events.toOwnedSlice(allocator);
}

fn queryInitialAddressesFallback(allocator: std.mem.Allocator) ![]NetEvent {
    var events: std.ArrayList(NetEvent) = .empty;
    errdefer events.deinit(allocator);

    if (comptime os_compat.is_windows) {
        var win_adapters: std.ArrayListUnmanaged(os_compat.WinAdapterEntry) = .empty;
        defer win_adapters.deinit(allocator);
        os_compat.winEnumerateAdapters(allocator, &win_adapters) catch return events.toOwnedSlice(allocator);
        for (win_adapters.items) |wa| {
            if (!wa.is_up) continue;
            const raw_name = wa.name();
            if (raw_name.len == 0 or raw_name.len >= IFNAMSIZ) continue;

            var ip_opt: ?IpAddr = null;
            if (wa.family == os_compat.posix.AF.INET) {
                var ip4: [4]u8 = undefined;
                @memcpy(&ip4, wa.addr_bytes[0..4]);
                ip_opt = IpAddr{ .v4 = ip4 };
            } else if (wa.family == os_compat.posix.AF.INET6) {
                var ip6: [16]u8 = undefined;
                @memcpy(&ip6, wa.addr_bytes[0..16]);
                ip_opt = IpAddr{ .v6 = ip6 };
            }

            if (ip_opt) |ip| {
                if (!ip.isApipa()) {
                    var ifname: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
                    @memcpy(ifname[0..raw_name.len], raw_name);
                    try events.append(allocator, .{ .AddressAdded = .{
                        .iface = ifname,
                        .iface_len = @intCast(raw_name.len),
                        .iface_label = ifname,
                        .iface_label_len = @intCast(raw_name.len),
                        .ifindex = wa.ifindex,
                        .addr = ip,
                        .is_deprecated = false,
                    } });
                }
            }
        }
        return events.toOwnedSlice(allocator);
    }

    var ifap: ?*ifaddrs_t = null;
    if (getifaddrs(&ifap) != 0) return events.toOwnedSlice(allocator);
    defer freeifaddrs(ifap);

    var cur = ifap;
    while (cur) |ifa| : (cur = ifa.ifa_next) {
        if (ifa.ifa_name == null or ifa.ifa_addr == null) continue;
        const sa = ifa.ifa_addr.?;
        const raw_name = std.mem.span(ifa.ifa_name.?);
        if (raw_name.len == 0 or raw_name.len >= IFNAMSIZ) continue;

        const sa_family: u16 = if (os_compat.is_macos)
            @as([*]const u8, @ptrCast(sa))[1]
        else
            sa.family;
        var parsed_ip: ?IpAddr = null;
        if (sa_family == os_compat.posix.AF.INET) {
            const in: *const os_compat.posix.sockaddr.in = @ptrCast(@alignCast(sa));
            const bytes: [4]u8 = @as([4]u8, @bitCast(in.addr));
            parsed_ip = IpAddr{ .v4 = bytes };
        } else if (sa_family == os_compat.posix.AF.INET6) {
            const in6: *const os_compat.posix.sockaddr.in6 = @ptrCast(@alignCast(sa));
            var addr6 = in6.addr;
            if (comptime os_compat.is_macos) {
                if ((addr6[0] == 0xfe and (addr6[1] & 0xc0) == 0x80) or
                    (addr6[0] == 0xff and addr6[1] == 0x02))
                {
                    addr6[2] = 0;
                    addr6[3] = 0;
                }
            }
            parsed_ip = IpAddr{ .v6 = addr6 };
        }

        if (parsed_ip) |ip| {
            if (!ip.isApipa()) {
                var ifname: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
                @memcpy(ifname[0..raw_name.len], raw_name);
                const ifindex = if_nametoindex(ifa.ifa_name.?);

                try events.append(allocator, .{ .AddressAdded = .{
                    .iface = ifname,
                    .iface_len = @intCast(raw_name.len),
                    .iface_label = ifname,
                    .iface_label_len = @intCast(raw_name.len),
                    .ifindex = ifindex,
                    .addr = ip,
                    .is_deprecated = false,
                } });
            }
        }
    }
    return events.toOwnedSlice(allocator);
}

// --------------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------------

test "IpAddr and SocketAddr basics" {
    const v4 = IpAddr.parse("127.0.0.1").?;
    try std.testing.expect(v4.isLoopback());
    try std.testing.expect(!v4.isApipa());
    try std.testing.expect(!v4.isLinkLocal());

    const apipa = IpAddr.parse("169.254.10.20").?;
    try std.testing.expect(apipa.isApipa());
    try std.testing.expect(apipa.isLinkLocal());

    const priv = IpAddr.parse("192.168.1.1").?;
    try std.testing.expect(priv.isPrivate());

    const v6 = IpAddr.parse("::1").?;
    try std.testing.expect(v6.isLoopback());

    const v6_ll = IpAddr.parse("fe80::1").?;
    try std.testing.expect(v6_ll.isLinkLocal());

    const sa4 = SocketAddr.parse("127.0.0.1:1053", 53).?;
    try std.testing.expectEqual(@as(u16, 1053), sa4.port);
    try std.testing.expect(sa4.isLoopback());

    const sa6 = SocketAddr.parse("[fe80::1%3]:8530", 53).?;
    try std.testing.expectEqual(@as(u16, 8530), sa6.port);
    try std.testing.expectEqual(@as(?u32, 3), sa6.scope_id);

    // Reject invalid IPv6 "::" variants
    try std.testing.expect(IpAddr.parse("1::2::3") == null);
    try std.testing.expect(IpAddr.parse("1:2:3:4::5:6:7:8") == null);
    try std.testing.expect(IpAddr.parse(":::1") == null);
    try std.testing.expect(IpAddr.parse(":1:2:3:4:5:6:7") == null);
    try std.testing.expect(IpAddr.parse("1:2:3:4:5:6:7:") == null);
    try std.testing.expect(IpAddr.parse("::") != null);
    try std.testing.expect(IpAddr.parse("2001:db8:0:0:0:0:2:1") != null);
}

test "EventQueue push and pop" {
    var q: EventQueue = .{};
    try std.testing.expect(q.pop() == null);

    q.push(.ResyncRequired);
    const evt = q.pop();
    try std.testing.expect(evt != null);
    try std.testing.expect(evt.? == .ResyncRequired);
    try std.testing.expect(q.pop() == null);
}

test "Netlink buffer parsing for AddressAdded" {
    var q: EventQueue = .{};
    var watcher: IfaceWatcher = .{
        .running = std.atomic.Value(bool).init(false),
        .thread = null,
        .queue = &q,
        .filters = &.{},
        .allocator = std.testing.allocator,
    };

    // Construct a synthetic RTM_NEWADDR message for 192.168.10.5 on eth0
    var buf: [128]u8 align(4) = std.mem.zeroes([128]u8);
    const nlh: *linux.nlmsghdr = @ptrCast(@alignCast(&buf[0]));
    nlh.len = @sizeOf(linux.nlmsghdr) + @sizeOf(ifaddrmsg) + 8 + 8; // nlmsghdr + ifaddrmsg + rta(addr) + rta(ifname)
    nlh.type = @fromBackingInt(@intCast(RTM_NEWADDR));
    nlh.flags = 0;
    nlh.seq = 1;
    nlh.pid = 0;

    const ifa: *ifaddrmsg = @ptrCast(@alignCast(&buf[@sizeOf(linux.nlmsghdr)]));
    ifa.ifa_family = linux.AF.INET;
    ifa.ifa_prefixlen = 24;
    ifa.ifa_flags = 0;
    ifa.ifa_scope = 0;
    ifa.ifa_index = 2;

    var off: usize = @sizeOf(linux.nlmsghdr) + @sizeOf(ifaddrmsg);
    // rta IFA_LOCAL (2)
    const rta_addr: *linux.rtattr = @ptrCast(@alignCast(&buf[off]));
    rta_addr.len = 4 + 4; // rtattr header (4 bytes) + 4 bytes IPv4
    rta_addr.type = .{ .addr = @fromBackingInt(@intCast(2)) }; // IFA_LOCAL
    buf[off + 4] = 192;
    buf[off + 5] = 168;
    buf[off + 6] = 10;
    buf[off + 7] = 5;
    off += 8;

    // rta IFA_LABEL (3)
    const rta_label: *linux.rtattr = @ptrCast(@alignCast(&buf[off]));
    rta_label.len = 4 + 4; // rtattr header (4 bytes) + "eth0"
    rta_label.type = .{ .addr = @fromBackingInt(@intCast(3)) }; // IFA_LABEL
    @memcpy(buf[off + 4 .. off + 8], "eth0");

    parseNetlinkBuffer(buf[0..nlh.len], &watcher);

    const evt = q.pop();
    try std.testing.expect(evt != null);
    switch (evt.?) {
        .AddressAdded => |add| {
            try std.testing.expectEqualStrings("eth0", add.getIface());
            try std.testing.expect(add.addr.eql(IpAddr{ .v4 = .{ 192, 168, 10, 5 } }));
            try std.testing.expectEqual(@as(u32, 2), add.ifindex);
            try std.testing.expect(!add.is_deprecated);
        },
        else => try std.testing.expect(false),
    }
}

test "APIPA address is ignored by parser" {
    var q: EventQueue = .{};
    var watcher: IfaceWatcher = .{
        .running = std.atomic.Value(bool).init(false),
        .thread = null,
        .queue = &q,
        .filters = &.{},
        .allocator = std.testing.allocator,
    };

    var buf: [128]u8 align(4) = std.mem.zeroes([128]u8);
    const nlh: *linux.nlmsghdr = @ptrCast(@alignCast(&buf[0]));
    nlh.len = @sizeOf(linux.nlmsghdr) + @sizeOf(ifaddrmsg) + 8;
    nlh.type = @fromBackingInt(@intCast(RTM_NEWADDR));

    const ifa: *ifaddrmsg = @ptrCast(@alignCast(&buf[@sizeOf(linux.nlmsghdr)]));
    ifa.ifa_family = linux.AF.INET;
    ifa.ifa_index = 3;

    const off = @sizeOf(linux.nlmsghdr) + @sizeOf(ifaddrmsg);
    const rta_addr: *linux.rtattr = @ptrCast(@alignCast(&buf[off]));
    rta_addr.len = 8;
    rta_addr.type = .{ .addr = @fromBackingInt(@intCast(1)) }; // IFA_ADDRESS
    buf[off + 4] = 169;
    buf[off + 5] = 254;
    buf[off + 6] = 1;
    buf[off + 7] = 1;

    parseNetlinkBuffer(buf[0..nlh.len], &watcher);
    try std.testing.expect(q.pop() == null);
}

test "IfaceWatcher init and clean deinit" {
    const allocator = std.testing.allocator;
    var q: EventQueue = .{};
    const watcher = try IfaceWatcher.init(allocator, &q, &.{}, &.{});
    watcher.deinit();
}

test "isIpv6LinkLocal" {
    const v6_ll = IpAddr.parse("fe80::1").?;
    try std.testing.expect(v6_ll.isIpv6LinkLocal());
    try std.testing.expect(v6_ll.isLinkLocal());

    const v6_ll_max = IpAddr.parse("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff").?;
    try std.testing.expect(v6_ll_max.isIpv6LinkLocal());

    const v6_global = IpAddr.parse("2001:db8::1").?;
    try std.testing.expect(!v6_global.isIpv6LinkLocal());

    const v6_lo = IpAddr.parse("::1").?;
    try std.testing.expect(!v6_lo.isIpv6LinkLocal());

    const v4_apipa = IpAddr.parse("169.254.1.1").?;
    try std.testing.expect(!v4_apipa.isIpv6LinkLocal());
    try std.testing.expect(v4_apipa.isLinkLocal());
}

test "IPv6 parseIfAddrMsg interface name resolution via if_indextoname" {
    var q: EventQueue = .{};
    var watcher: IfaceWatcher = .{
        .running = std.atomic.Value(bool).init(false),
        .thread = null,
        .queue = &q,
        .filters = &.{},
        .allocator = std.testing.allocator,
    };

    // Construct a synthetic RTM_NEWADDR message for IPv6 2001:db8::1 without IFA_LABEL on ifindex 1 (lo)
    var buf: [128]u8 align(4) = std.mem.zeroes([128]u8);
    const nlh: *linux.nlmsghdr = @ptrCast(@alignCast(&buf[0]));
    nlh.len = @sizeOf(linux.nlmsghdr) + @sizeOf(ifaddrmsg) + 20; // nlmsghdr + ifaddrmsg + rta(v6 addr: 4 header + 16 ip)
    nlh.type = @fromBackingInt(@intCast(RTM_NEWADDR));
    nlh.flags = 0;
    nlh.seq = 1;
    nlh.pid = 0;

    const ifa: *ifaddrmsg = @ptrCast(@alignCast(&buf[@sizeOf(linux.nlmsghdr)]));
    ifa.ifa_family = linux.AF.INET6;
    ifa.ifa_prefixlen = 64;
    ifa.ifa_flags = 0;
    ifa.ifa_scope = 0;
    ifa.ifa_index = 1; // ifindex 1 is loopback interface 'lo' on Linux

    const off = @sizeOf(linux.nlmsghdr) + @sizeOf(ifaddrmsg);
    const rta_addr: *linux.rtattr = @ptrCast(@alignCast(&buf[off]));
    rta_addr.len = 4 + 16;
    rta_addr.type = .{ .addr = @fromBackingInt(@intCast(1)) }; // IFA_ADDRESS
    // 2001:db8::1
    buf[off + 4] = 0x20;
    buf[off + 5] = 0x01;
    buf[off + 6] = 0x0d;
    buf[off + 7] = 0xb8;
    buf[off + 19] = 0x01;

    parseNetlinkBuffer(buf[0..nlh.len], &watcher);

    const lo_name: [:0]const u8 = if (os_compat.is_macos) "lo0" else "lo";
    const evt = q.pop();
    try std.testing.expect(evt != null);
    switch (evt.?) {
        .AddressAdded => |add| {
            // Should resolve ifindex 1 to "lo" (or "lo0" on macOS) via if_indextoname
            try std.testing.expectEqualStrings(lo_name, add.getIface());
            try std.testing.expectEqual(@as(u32, 1), add.ifindex);
            try std.testing.expect(add.addr.isIpv6());
            try std.testing.expect(!add.is_deprecated);
        },
        else => try std.testing.expect(false),
    }
}

test "SocketAddr.parse supports named scope IDs (bracketed and unbracketed)" {
    const lo_name: [:0]const u8 = if (os_compat.is_macos) "lo0" else "lo";
    const lo_idx = if_nametoindex(lo_name.ptr);
    try std.testing.expect(lo_idx > 0);

    var bracket_buf: [64]u8 = undefined;
    const bracket_str = try std.fmt.bufPrint(&bracket_buf, "[fe80::1%{s}]:853", .{lo_name});
    const sa_bracket = SocketAddr.parse(bracket_str, 53).?;
    try std.testing.expectEqual(@as(u16, 853), sa_bracket.port);
    try std.testing.expectEqual(@as(?u32, lo_idx), sa_bracket.scope_id);
    try std.testing.expect(sa_bracket.ip.isIpv6LinkLocal());

    var bare_buf: [64]u8 = undefined;
    const bare_str = try std.fmt.bufPrint(&bare_buf, "fe80::2%{s}", .{lo_name});
    const sa_bare = SocketAddr.parse(bare_str, 5353).?;
    try std.testing.expectEqual(@as(u16, 5353), sa_bare.port);
    try std.testing.expectEqual(@as(?u32, lo_idx), sa_bare.scope_id);
}

test "IFA_LOCAL prioritizes over IFA_ADDRESS, ifindex_cache resolves deleted iface, and rtm_dst_len filters routes" {
    var q: EventQueue = .{};
    var watcher: IfaceWatcher = .{
        .running = std.atomic.Value(bool).init(false),
        .thread = null,
        .queue = &q,
        .filters = &.{},
        .allocator = std.testing.allocator,
    };

    // 1. PPPoE-style RTM_NEWADDR where IFA_LOCAL appears BEFORE IFA_ADDRESS
    var buf: [160]u8 align(4) = std.mem.zeroes([160]u8);
    const nlh: *linux.nlmsghdr = @ptrCast(@alignCast(&buf[0]));
    nlh.len = @sizeOf(linux.nlmsghdr) + @sizeOf(ifaddrmsg) + 8 + 8 + 8;
    nlh.type = @fromBackingInt(@intCast(RTM_NEWADDR));

    const ifa: *ifaddrmsg = @ptrCast(@alignCast(&buf[@sizeOf(linux.nlmsghdr)]));
    ifa.ifa_family = linux.AF.INET;
    ifa.ifa_index = 42;

    var off: usize = @sizeOf(linux.nlmsghdr) + @sizeOf(ifaddrmsg);
    const rta_local: *linux.rtattr = @ptrCast(@alignCast(&buf[off]));
    rta_local.len = 8;
    rta_local.type = .{ .addr = @fromBackingInt(@intCast(2)) }; // IFA_LOCAL = 10.0.0.2
    buf[off + 4] = 10;
    buf[off + 5] = 0;
    buf[off + 6] = 0;
    buf[off + 7] = 2;
    off += 8;

    const rta_peer: *linux.rtattr = @ptrCast(@alignCast(&buf[off]));
    rta_peer.len = 8;
    rta_peer.type = .{ .addr = @fromBackingInt(@intCast(1)) }; // IFA_ADDRESS = 10.0.0.1 (peer)
    buf[off + 4] = 10;
    buf[off + 5] = 0;
    buf[off + 6] = 0;
    buf[off + 7] = 1;
    off += 8;

    const rta_lbl: *linux.rtattr = @ptrCast(@alignCast(&buf[off]));
    rta_lbl.len = 8;
    rta_lbl.type = .{ .addr = @fromBackingInt(@intCast(3)) }; // IFA_LABEL = "ppp0"
    @memcpy(buf[off + 4 .. off + 8], "ppp0");

    parseNetlinkBuffer(buf[0..nlh.len], &watcher);
    const add_evt = q.pop().?;
    try std.testing.expectEqualStrings("ppp0", add_evt.AddressAdded.getIface());
    try std.testing.expect(add_evt.AddressAdded.addr.eql(IpAddr{ .v4 = .{ 10, 0, 0, 2 } }));

    // 2. Deleted link without IFLA_IFNAME falls back to ifindex_cache ("ppp0")
    var del_buf: [64]u8 align(4) = std.mem.zeroes([64]u8);
    const d_nlh: *linux.nlmsghdr = @ptrCast(@alignCast(&del_buf[0]));
    d_nlh.len = @sizeOf(linux.nlmsghdr) + @sizeOf(linux.ifinfomsg);
    d_nlh.type = @fromBackingInt(@intCast(RTM_DELLINK));
    const ifi: *linux.ifinfomsg = @ptrCast(@alignCast(&del_buf[@sizeOf(linux.nlmsghdr)]));
    ifi.index = 42;
    parseNetlinkBuffer(del_buf[0..d_nlh.len], &watcher);
    const del_evt = q.pop().?;
    try std.testing.expectEqualStrings("ppp0", del_evt.InterfaceStateChanged.getIface());
    try std.testing.expect(!del_evt.InterfaceStateChanged.is_up);

    // 3. Non-default route (rtm_dst_len = 24) must NOT emit DefaultRouteChanged
    var r_buf: [64]u8 align(4) = std.mem.zeroes([64]u8);
    const r_nlh: *linux.nlmsghdr = @ptrCast(@alignCast(&r_buf[0]));
    r_nlh.len = @sizeOf(linux.nlmsghdr) + @sizeOf(rtmsg) + 8;
    r_nlh.type = @fromBackingInt(@intCast(RTM_NEWROUTE));
    const rtm: *rtmsg = @ptrCast(@alignCast(&r_buf[@sizeOf(linux.nlmsghdr)]));
    rtm.rtm_dst_len = 24;
    const rta_oif: *linux.rtattr = @ptrCast(@alignCast(&r_buf[@sizeOf(linux.nlmsghdr) + @sizeOf(rtmsg)]));
    rta_oif.len = 8;
    rta_oif.type = .{ .link = @fromBackingInt(@intCast(4)) }; // RTA_OIF
    std.mem.writeInt(u32, r_buf[@sizeOf(linux.nlmsghdr) + @sizeOf(rtmsg) + 4 ..][0..4], 1, builtin.cpu.arch.endian());

    parseNetlinkBuffer(r_buf[0..r_nlh.len], &watcher);
    try std.testing.expect(q.pop() == null);

    // Default route (rtm_dst_len = 0) emits DefaultRouteChanged
    rtm.rtm_dst_len = 0;
    parseNetlinkBuffer(r_buf[0..r_nlh.len], &watcher);
    const route_evt = q.pop().?;
    try std.testing.expectEqual(@as(u32, 1), route_evt.DefaultRouteChanged.ifindex);
}

test "readUnaligned correctly reads multi-byte values at odd offsets" {
    const raw = [_]u8{ 0xAA, 0x12, 0x34, 0x56, 0x78, 0xBB };
    const val = readUnaligned(u32, raw[1..5]);
    const expected = std.mem.readInt(u32, raw[1..5], builtin.cpu.arch.endian());
    try std.testing.expectEqual(expected, val);
}

test "parseNetlinkBuffer emits InterfaceRenamed on link rename" {
    var q: EventQueue = .{};
    var watcher: IfaceWatcher = .{
        .running = std.atomic.Value(bool).init(false),
        .thread = null,
        .queue = &q,
        .filters = &.{},
        .allocator = std.testing.allocator,
    };

    // Pre-cache ifindex 10 as "eth0"
    watcher.cacheIfIndex(10, "eth0");

    // Receive RTM_NEWLINK with ifindex 10 and IFLA_IFNAME "wan0"
    var buf: [128]u8 align(4) = std.mem.zeroes([128]u8);
    const nlh = linux.nlmsghdr{
        .len = @sizeOf(linux.nlmsghdr) + @sizeOf(linux.ifinfomsg) + 12,
        .type = @fromBackingInt(@as(u16, @intCast(RTM_NEWLINK))),
        .flags = 0,
        .seq = 1,
        .pid = 0,
    };
    @memcpy(buf[0..@sizeOf(linux.nlmsghdr)], std.mem.asBytes(&nlh));

    const ifi = linux.ifinfomsg{
        .family = linux.AF.UNSPEC,
        .type = 0,
        .index = 10,
        .flags = IFF_UP,
        .change = 0,
    };
    @memcpy(buf[@sizeOf(linux.nlmsghdr) .. @sizeOf(linux.nlmsghdr) + @sizeOf(linux.ifinfomsg)], std.mem.asBytes(&ifi));

    const off = @sizeOf(linux.nlmsghdr) + @sizeOf(linux.ifinfomsg);
    const rta = linux.rtattr{
        .len = 12,
        .type = .{ .link = @fromBackingInt(@as(u16, @intCast(3))) }, // IFLA_IFNAME
    };
    @memcpy(buf[off .. off + @sizeOf(linux.rtattr)], std.mem.asBytes(&rta));
    @memcpy(buf[off + @sizeOf(linux.rtattr) .. off + @sizeOf(linux.rtattr) + 5], "wan0\x00");

    parseNetlinkBuffer(buf[0..nlh.len], &watcher);

    const rename_evt = q.pop().?;
    switch (rename_evt) {
        .InterfaceRenamed => |r| {
            try std.testing.expectEqual(@as(u32, 10), r.ifindex);
            try std.testing.expectEqualStrings("eth0", r.getOldName());
            try std.testing.expectEqualStrings("wan0", r.getNewName());
        },
        else => try std.testing.expect(false),
    }

    const state_evt = q.pop().?;
    switch (state_evt) {
        .InterfaceStateChanged => |s| {
            try std.testing.expectEqualStrings("wan0", s.getIface());
            try std.testing.expect(s.is_up);
        },
        else => try std.testing.expect(false),
    }
}
