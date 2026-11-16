//! Network Interface Watcher for PolarDNS.
//!
//! Monitors network interface state changes and address assignments dynamically:
//! - Linux Netlink route socket (NETLINK_ROUTE, RTM_NEWADDR, RTM_DELADDR, RTM_NEWLINK, RTM_NEWROUTE)
//! - Automatic fallback to getifaddrs periodic polling on EACCES / unprivileged environments
//! - APIPA (169.254.0.0/16) and link-local filtering
//! - Tentative IPv6 (DAD) detection and deprecated SLAAC address tracking

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;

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

    pub fn format(self: IpAddr, comptime _: []const u8, _: std.fmt.FormatOptions, writer: anytype) !void {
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
            var parts: [8]u16 = @splat(0);
            var parts_count: usize = 0;
            var double_colon_idx: ?usize = null;

            var it = std.mem.splitScalar(u8, text, ':');
            var idx: usize = 0;
            while (it.next()) |part| {
                if (part.len == 0) {
                    if (double_colon_idx == null) {
                        double_colon_idx = idx;
                    }
                } else {
                    const val = std.fmt.parseInt(u16, part, 16) catch return null;
                    if (idx >= 8) return null;
                    parts[idx] = val;
                    idx += 1;
                    parts_count += 1;
                }
            }

            if (double_colon_idx) |dc| {
                const tail_len = idx - dc;
                const fill_count = 8 - parts_count;
                var res: [16]u8 = undefined;
                var out_idx: usize = 0;
                var p: usize = 0;
                while (p < dc) : (p += 1) {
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
                p = dc;
                while (p < dc + tail_len) : (p += 1) {
                    res[out_idx] = @intCast(parts[p] >> 8);
                    res[out_idx + 1] = @intCast(parts[p] & 0xFF);
                    out_idx += 2;
                }
                return IpAddr{ .v6 = res };
            } else if (parts_count == 8) {
                var res: [16]u8 = undefined;
                for (0..8) |p| {
                    res[p * 2] = @intCast(parts[p] >> 8);
                    res[p * 2 + 1] = @intCast(parts[p] & 0xFF);
                }
                return IpAddr{ .v6 = res };
            }
            return null;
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

    pub fn format(self: SocketAddr, comptime _: []const u8, _: std.fmt.FormatOptions, writer: anytype) !void {
        switch (self.ip) {
            .v4 => try writer.print("{}:{d}", .{ self.ip, self.port }),
            .v6 => {
                if (self.scope_id) |sid| {
                    try writer.print("[{}%{d}]:{d}", .{ self.ip, sid, self.port });
                } else {
                    try writer.print("[{}]:{d}", .{ self.ip, self.port });
                }
            },
        }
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
                scope_id = std.fmt.parseInt(u32, scope_str, 10) catch null;
                ip_part = ip_part[0..pct];
            }
            if (close_idx + 1 < s.len) {
                if (s[close_idx + 1] == ':') {
                    port = std.fmt.parseInt(u16, s[close_idx + 2 ..], 10) catch return null;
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

        pub fn getIface(self: @This()) []const u8 {
            return self.iface[0..self.iface_len];
        }

        pub fn getLabel(self: @This()) ?[]const u8 {
            if (self.iface_label) |lbl| {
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

        pub fn getIface(self: @This()) []const u8 {
            return self.iface[0..self.iface_len];
        }

        pub fn getLabel(self: @This()) ?[]const u8 {
            if (self.iface_label) |lbl| {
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

        pub fn getIface(self: @This()) []const u8 {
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
        while (self.state.swap(1, .acquire) == 1) {
            std.atomic.spinLoopHint();
        }
    }

    pub fn unlock(self: *SpinLock) void {
        self.state.store(0, .release);
    }
};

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

/// Watcher instance running in a background thread
pub const IfaceWatcher = struct {
    running: std.atomic.Value(bool),
    thread: ?std.Thread = null,
    queue: *EventQueue,
    filters: [][]const u8,
    except_filters: [][]const u8 = &.{},
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator, queue: *EventQueue, filters: []const []const u8, except_filters: []const []const u8) !*IfaceWatcher {
        const self = try allocator.create(IfaceWatcher);
        errdefer allocator.destroy(self);

        const filter_copies = try allocator.alloc([]const u8, filters.len);
        errdefer allocator.free(filter_copies);
        for (filters, 0..) |f, i| {
            filter_copies[i] = try allocator.dupe(u8, f);
        }

        const except_copies = try allocator.alloc([]const u8, except_filters.len);
        errdefer {
            for (except_copies[0..except_filters.len]) |ef| allocator.free(ef);
            allocator.free(except_copies);
        }
        for (except_filters, 0..) |ef, i| {
            except_copies[i] = try allocator.dupe(u8, ef);
        }

        self.* = .{
            .running = std.atomic.Value(bool).init(true),
            .thread = null,
            .queue = queue,
            .filters = filter_copies,
            .except_filters = except_copies,
            .allocator = allocator,
        };

        self.thread = try std.Thread.spawn(.{}, runThread, .{self});
        return self;
    }

    pub fn deinit(self: *IfaceWatcher) void {
        self.running.store(false, .release);
        if (self.thread) |t| {
            t.detach();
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
            defer _ = linux.close(fd);
            self.runNetlinkLoop(fd);
        } else |_| {
            // Fallback to getifaddrs polling
            self.runFallbackLoop();
        }
    }

    fn openNetlinkSocket() !i32 {
        const fd_raw = linux.socket(
            linux.AF.NETLINK,
            linux.SOCK.RAW | linux.SOCK.CLOEXEC,
            linux.NETLINK.ROUTE,
        );
        if (std.posix.errno(fd_raw) != .SUCCESS) {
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
        if (std.posix.errno(bind_rc) != .SUCCESS) {
            _ = linux.close(fd);
            return error.BindFailed;
        }

        // Set 8MB receive buffer to avoid ENOBUFS
        const buf_size: c_int = 8 * 1024 * 1024;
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

    fn runNetlinkLoop(self: *IfaceWatcher, fd: i32) void {
        var buf: [8192]u8 align(4) = undefined;

        while (self.running.load(.acquire)) {
            var pfd = [1]linux.pollfd{.{
                .fd = fd,
                .events = linux.POLL.IN,
                .revents = 0,
            }};
            const poll_rc = linux.poll(&pfd, 1, 1000);
            if (poll_rc <= 0) continue;

            const n = linux.recvfrom(fd, &buf, buf.len, 0, null, null);
            if (std.posix.errno(n) != .SUCCESS or n <= 0) continue;

            parseNetlinkBuffer(buf[0..@intCast(n)], self);
        }
    }

    fn runFallbackLoop(self: *IfaceWatcher) void {
        var last_ips = std.AutoHashMap([16]u8, [4]u8).init(self.allocator);
        defer last_ips.deinit();

        while (self.running.load(.acquire)) {
            sleepMs(2000);
            // In fallback mode, resync is periodic
            self.queue.push(.ResyncRequired);
        }
    }
};

fn sleepMs(ms: u64) void {
    var req = std.posix.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    var rem: std.posix.timespec = undefined;
    _ = std.posix.system.nanosleep(&req, &rem);
}

/// Parses a raw Netlink packet buffer and pushes events into watcher queue
pub fn parseNetlinkBuffer(buffer: []const u8, watcher: *IfaceWatcher) void {
    var offset: usize = 0;
    while (offset + @sizeOf(linux.nlmsghdr) <= buffer.len) {
        const nlh: *const linux.nlmsghdr = @ptrCast(@alignCast(buffer[offset..].ptr));
        const msg_len = nlh.len;
        if (msg_len < @sizeOf(linux.nlmsghdr) or offset + msg_len > buffer.len) break;

        const msg_type: u16 = @backingInt(nlh.type);

        if (msg_type == RTM_NEWADDR or msg_type == RTM_DELADDR) {
            const ifa_offset = offset + @sizeOf(linux.nlmsghdr);
            if (ifa_offset + @sizeOf(ifaddrmsg) <= offset + msg_len) {
                const ifa: *const ifaddrmsg = @ptrCast(@alignCast(buffer[ifa_offset..].ptr));
                const attr_start = ifa_offset + @sizeOf(ifaddrmsg);
                const attr_len = msg_len - (@sizeOf(linux.nlmsghdr) + @sizeOf(ifaddrmsg));

                var parsed_ip: ?IpAddr = null;
                var parsed_label: ?[IFNAMSIZ]u8 = null;
                var parsed_label_len: u8 = 0;
                var ext_flags: u32 = 0;

                var a_off: usize = 0;
                const rta_slice = buffer[attr_start .. attr_start + attr_len];
                while (a_off + @sizeOf(linux.rtattr) <= rta_slice.len) {
                    const rta: *const linux.rtattr = @ptrCast(@alignCast(rta_slice[a_off..].ptr));
                    const rta_len = rta.len;
                    if (rta_len < @sizeOf(linux.rtattr) or a_off + rta_len > rta_slice.len) break;

                    const payload = rta_slice[a_off + @sizeOf(linux.rtattr) .. a_off + rta_len];
                    const rta_type = @backingInt(rta.type.addr);

                    // IFA_ADDRESS = 1, IFA_LOCAL = 2, IFA_LABEL = 3, IFA_FLAGS = 8
                    if (rta_type == 1 or rta_type == 2) {
                        if (ifa.ifa_family == linux.AF.INET and payload.len >= 4) {
                            var ip_bytes: [4]u8 = undefined;
                            @memcpy(&ip_bytes, payload[0..4]);
                            parsed_ip = IpAddr{ .v4 = ip_bytes };
                        } else if (ifa.ifa_family == linux.AF.INET6 and payload.len >= 16) {
                            var ip_bytes: [16]u8 = undefined;
                            @memcpy(&ip_bytes, payload[0..16]);
                            parsed_ip = IpAddr{ .v6 = ip_bytes };
                        }
                    } else if (rta_type == 3 and payload.len > 0) {
                        var lbl: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
                        const c_len = @min(payload.len, IFNAMSIZ - 1);
                        @memcpy(lbl[0..c_len], payload[0..c_len]);
                        parsed_label = lbl;
                        parsed_label_len = @intCast(std.mem.sliceTo(&lbl, 0).len);
                    } else if (rta_type == 8 and payload.len >= 4) {
                        ext_flags = std.mem.readInt(u32, payload[0..4], .little);
                    }

                    a_off += (rta_len + 3) & ~@as(usize, 3);
                }

                if (parsed_ip) |ip| {
                    if (!ip.isApipa()) {
                        const combined_flags = @as(u32, ifa.ifa_flags) | ext_flags;
                        const is_tentative = (combined_flags & IFA_F_TENTATIVE) != 0;
                        const is_deprecated = (combined_flags & IFA_F_DEPRECATED) != 0;

                        if (!(is_tentative and msg_type == RTM_NEWADDR)) {
                            var ifname: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
                            var ifname_len: u8 = 0;

                            // Resolve ifindex to name
                            if (parsed_label) |lbl| {
                                ifname = lbl;
                                ifname_len = parsed_label_len;
                            } else {
                                const ifn_slice = std.fmt.bufPrint(&ifname, "ifindex_{d}", .{ifa.ifa_index}) catch "unknown";
                                ifname_len = @intCast(ifn_slice.len);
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
        } else if (msg_type == RTM_NEWLINK or msg_type == RTM_DELLINK) {
            const ifi_offset = offset + @sizeOf(linux.nlmsghdr);
            if (ifi_offset + @sizeOf(linux.ifinfomsg) <= offset + msg_len) {
                const ifi: *const linux.ifinfomsg = @ptrCast(@alignCast(buffer[ifi_offset..].ptr));
                const is_up = if (msg_type == RTM_DELLINK) false else (ifi.flags & IFF_UP) != 0;

                const attr_start = ifi_offset + @sizeOf(linux.ifinfomsg);
                const attr_len = msg_len - (@sizeOf(linux.nlmsghdr) + @sizeOf(linux.ifinfomsg));

                var parsed_ifname: [IFNAMSIZ]u8 = std.mem.zeroes([IFNAMSIZ]u8);
                var parsed_ifname_len: u8 = 0;

                var a_off: usize = 0;
                const rta_slice = buffer[attr_start .. attr_start + attr_len];
                while (a_off + @sizeOf(linux.rtattr) <= rta_slice.len) {
                    const rta: *const linux.rtattr = @ptrCast(@alignCast(rta_slice[a_off..].ptr));
                    const rta_len = rta.len;
                    if (rta_len < @sizeOf(linux.rtattr) or a_off + rta_len > rta_slice.len) break;

                    const payload = rta_slice[a_off + @sizeOf(linux.rtattr) .. a_off + rta_len];
                    const rta_type = @backingInt(rta.type.link);

                    // IFLA_IFNAME = 3
                    if (rta_type == 3 and payload.len > 0) {
                        const c_len = @min(payload.len, IFNAMSIZ - 1);
                        @memcpy(parsed_ifname[0..c_len], payload[0..c_len]);
                        parsed_ifname_len = @intCast(std.mem.sliceTo(&parsed_ifname, 0).len);
                    }
                    a_off += (rta_len + 3) & ~@as(usize, 3);
                }

                if (parsed_ifname_len == 0) {
                    const ifn_slice = std.fmt.bufPrint(&parsed_ifname, "ifindex_{d}", .{ifi.index}) catch "unknown";
                    parsed_ifname_len = @intCast(ifn_slice.len);
                }

                if (watcher.isWatched(parsed_ifname[0..parsed_ifname_len])) {
                    watcher.queue.push(.{ .InterfaceStateChanged = .{
                        .iface = parsed_ifname,
                        .iface_len = parsed_ifname_len,
                        .ifindex = @intCast(ifi.index),
                        .is_up = is_up,
                    } });
                }
            }
        } else if (msg_type == RTM_NEWROUTE or msg_type == RTM_DELROUTE) {
            const rtm_offset = offset + @sizeOf(linux.nlmsghdr);
            if (rtm_offset + @sizeOf(rtmsg) <= offset + msg_len) {
                const attr_start = rtm_offset + @sizeOf(rtmsg);
                const attr_len = msg_len - (@sizeOf(linux.nlmsghdr) + @sizeOf(rtmsg));

                var oif: u32 = 0;
                var pref_src: ?IpAddr = null;

                var a_off: usize = 0;
                const rta_slice = buffer[attr_start .. attr_start + attr_len];
                while (a_off + @sizeOf(linux.rtattr) <= rta_slice.len) {
                    const rta: *const linux.rtattr = @ptrCast(@alignCast(rta_slice[a_off..].ptr));
                    const rta_len = rta.len;
                    if (rta_len < @sizeOf(linux.rtattr) or a_off + rta_len > rta_slice.len) break;

                    const payload = rta_slice[a_off + @sizeOf(linux.rtattr) .. a_off + rta_len];
                    const rta_type: u16 = @backingInt(rta.type.link);

                    // RTA_OIF = 4, RTA_PREFSRC = 7
                    if (rta_type == 4 and payload.len >= 4) {
                        oif = std.mem.readInt(u32, payload[0..4], .little);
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

        offset += (msg_len + 3) & ~@as(usize, 3);
    }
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
