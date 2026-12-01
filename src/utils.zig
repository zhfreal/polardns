//! General string, parsing, and socket configuration utilities for PolarDNS.

const std = @import("std");
const os_compat = @import("os_compat.zig");
const builtin = @import("builtin");
pub const net = std.Io.net;

/// Parse a string into a valid TCP/UDP port number (1..65535).
pub fn parsePort(s: []const u8) ?u16 {
    if (s.len == 0 or s.len > 5) return null;
    for (s) |c| {
        if (c < '0' or c > '9') return null;
    }
    const p = std.fmt.parseUnsigned(u16, s, 10) catch return null;
    if (p == 0) return null;
    return p;
}

pub const SockAddr = extern union {
    any: os_compat.posix.sockaddr,
    in: os_compat.posix.sockaddr.in,
    in6: os_compat.posix.sockaddr.in6,
    storage: os_compat.posix.sockaddr.storage,
};

/// Convert an IpAddress to a SockAddr union and its length.
pub fn toSockaddr(addr: net.IpAddress) struct { sa: SockAddr, len: os_compat.posix.socklen_t } {
    var res: SockAddr = std.mem.zeroes(SockAddr);
    switch (addr) {
        .ip4 => |ip4| {
            res.in = .{
                .family = os_compat.posix.AF.INET,
                .port = std.mem.nativeToBig(u16, ip4.port),
                .addr = @as(u32, @bitCast(ip4.bytes)),
            };
            return .{
                .sa = res,
                .len = @sizeOf(os_compat.posix.sockaddr.in),
            };
        },
        .ip6 => |ip6| {
            res.in6 = .{
                .family = os_compat.posix.AF.INET6,
                .port = std.mem.nativeToBig(u16, ip6.port),
                .flowinfo = ip6.flow,
                .addr = ip6.bytes,
                .scope_id = ip6.interface.index,
            };
            return .{
                .sa = res,
                .len = @sizeOf(os_compat.posix.sockaddr.in6),
            };
        },
    }
}

/// Convert a os_compat.posix.sockaddr to an IpAddress if family is AF_INET or AF_INET6.
pub fn fromSockaddr(sa: *const os_compat.posix.sockaddr) ?net.IpAddress {
    if (sa.family == os_compat.posix.AF.INET) {
        const in: *const os_compat.posix.sockaddr.in = @ptrCast(@alignCast(sa));
        return .{
            .ip4 = .{
                .bytes = @as([4]u8, @bitCast(in.addr)),
                .port = std.mem.bigToNative(u16, in.port),
            },
        };
    } else if (sa.family == os_compat.posix.AF.INET6) {
        const in6: *const os_compat.posix.sockaddr.in6 = @ptrCast(@alignCast(sa));
        return .{
            .ip6 = .{
                .bytes = in6.addr,
                .port = std.mem.bigToNative(u16, in6.port),
                .flow = in6.flowinfo,
                .interface = if (in6.scope_id > 0) .{ .index = in6.scope_id } else .none,
            },
        };
    }
    return null;
}

/// Check if a network address is loopback (127.0.0.0/8 or ::1).
pub fn isLoopback(addr: net.IpAddress) bool {
    switch (addr) {
        .ip4 => |ip4| return ip4.bytes[0] == 127,
        .ip6 => |ip6| {
            const loopback_v6 = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
            return std.mem.eql(u8, &ip6.bytes, &loopback_v6);
        },
    }
}

/// Check if an IPv4 address (4 bytes) is link-local (169.254.0.0/16).
pub fn isIpv4LinkLocal(bytes: [4]u8) bool {
    return bytes[0] == 169 and bytes[1] == 254;
}

/// Check if error is Address In Use (EADDRINUSE).
pub fn isAddrInUse(err: anyerror) bool {
    return err == error.AddressInUse;
}

/// Check if error is Address Not Available (EADDRNOTAVAIL).
pub fn isAddrNotAvailable(err: anyerror) bool {
    return err == error.AddressNotAvailable or err == error.AddressUnavailable;
}

/// Match interface name against pattern (supporting '*' wildcard and trailing '*' prefix matching).
pub fn matchInterface(pattern: []const u8, name: []const u8) bool {
    if (std.mem.eql(u8, pattern, "*")) {
        return true;
    }
    if (std.mem.endsWith(u8, pattern, "*")) {
        const prefix = pattern[0 .. pattern.len - 1];
        return std.mem.startsWith(u8, name, prefix);
    }
    return std.mem.eql(u8, pattern, name);
}

/// Check if interface name matches any pattern in allowed list. If list is empty, matches all.
pub fn isInterfaceAllowed(name: []const u8, allowed_list: []const []const u8) bool {
    if (allowed_list.len == 0) return true;
    for (allowed_list) |pat| {
        if (matchInterface(pat, name)) return true;
    }
    return false;
}

/// Check if interface name matches any pattern in excluded list.
pub fn isInterfaceExcluded(name: []const u8, except_list: []const []const u8) bool {
    for (except_list) |pat| {
        if (matchInterface(pat, name)) return true;
    }
    return false;
}

/// Resolve network interface name (e.g. "eth0") to its OS interface index (scope ID).
pub fn resolveScopeId(iface: []const u8) ?u32 {
    if (iface.len == 0 or iface.len >= 256) return null;
    if (!os_compat.is_linux) {
        if (os_compat.is_macos) {
            if (iface.len >= 16) return null;
            const DarwinIf = struct {
                extern "c" fn if_nametoindex(ifname: [*:0]const u8) c_uint;
            };
            var name_z: [16:0]u8 = @splat(0);
            @memcpy(name_z[0..iface.len], iface);
            const idx = DarwinIf.if_nametoindex(&name_z);
            return if (idx > 0) @intCast(idx) else null;
        } else if (os_compat.is_windows) {
            const idx = os_compat.winIfNameToIndex(iface);
            return if (idx > 0) idx else null;
        }
        return if (std.mem.eql(u8, iface, "lo")) 1 else null;
    }
    if (iface.len >= 16) return null;

    const rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.DGRAM | os_compat.posix.SOCK.CLOEXEC, 0);
    if (os_compat.posix.errno(rc) != .SUCCESS) return null;
    const fd: os_compat.posix.system.fd_t = @intCast(rc);
    defer _ = os_compat.posix.system.close(fd);

    var ifr: extern struct {
        name: [16]u8 = std.mem.zeroes([16]u8),
        ifindex: i32 = 0,
        padding: [20]u8 = std.mem.zeroes([20]u8),
    } = .{};
    @memcpy(ifr.name[0..iface.len], iface);
    ifr.name[iface.len] = 0;

    const SIOCGIFINDEX: u32 = 0x8933;
    const io_rc = os_compat.linux.ioctl(fd, SIOCGIFINDEX, @intFromPtr(&ifr));
    if (os_compat.linux.errno(io_rc) != .SUCCESS) return null;
    if (ifr.ifindex > 0) return @intCast(ifr.ifindex);
    return null;
}

/// Enable or disable SO_REUSEADDR.
pub fn setReuseAddr(fd: os_compat.posix.system.fd_t, enable: bool) !void {
    const val: c_int = if (enable) 1 else 0;
    try os_compat.posix.setsockopt(fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.REUSEADDR, std.mem.asBytes(&val));
}

/// Enable or disable SO_REUSEPORT.
pub fn setReusePort(fd: os_compat.posix.system.fd_t, enable: bool) !void {
    if (os_compat.is_windows) return;
    const val: c_int = if (enable) 1 else 0;
    try os_compat.posix.setsockopt(fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.REUSEPORT, std.mem.asBytes(&val));
}

/// Enable IPV6_V6ONLY to prevent hybrid IPv4-mapped IPv6 sockets.
pub fn setOnlyIpv6(fd: os_compat.posix.system.fd_t, enable: bool) !void {
    const val: c_int = if (enable) 1 else 0;
    try os_compat.posix.setsockopt(fd, os_compat.posix.IPPROTO.IPV6, os_compat.posix.IPV6.V6ONLY, std.mem.asBytes(&val));
}

/// Enable IP_FREEBIND or IPV6_FREEBIND (allows binding to non-local or unassigned IP).
pub fn setFreebind(fd: os_compat.posix.system.fd_t, is_ipv6: bool) !void {
    if (!os_compat.is_linux) return;
    const val: c_int = 1;
    if (!is_ipv6) {
        try os_compat.posix.setsockopt(fd, os_compat.posix.IPPROTO.IP, os_compat.posix.IP.FREEBIND, std.mem.asBytes(&val));
    } else {
        try os_compat.posix.setsockopt(fd, os_compat.posix.IPPROTO.IPV6, os_compat.posix.IPV6.FREEBIND, std.mem.asBytes(&val));
    }
}

/// Bind socket to a specific network interface via SO_BINDTODEVICE (Linux) or IP_BOUND_IF / IPV6_BOUND_IF (macOS).
pub fn setBindToDevice(fd: os_compat.posix.socket_t, iface: []const u8) !void {
    return setBindToDeviceFamily(fd, iface, false);
}

/// Bind socket to a specific network interface, selecting IPV6_BOUND_IF for IPv6 sockets on macOS.
pub fn setBindToDeviceFamily(fd: os_compat.posix.socket_t, iface: []const u8, is_ipv6: bool) !void {
    if (iface.len == 0) return;
    if (os_compat.is_linux) {
        var buf: [16]u8 = std.mem.zeroes([16]u8);
        const copy_len = @min(iface.len, 15);
        @memcpy(buf[0..copy_len], iface[0..copy_len]);
        buf[copy_len] = 0;
        try os_compat.posix.setsockopt(fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.BINDTODEVICE, buf[0 .. copy_len + 1]);
    } else if (os_compat.is_macos) {
        const idx = resolveScopeId(iface) orelse return error.InterfaceNotFound;
        const val: c_uint = idx;
        if (is_ipv6) {
            const IPV6_BOUND_IF: u32 = 125;
            try os_compat.posix.setsockopt(fd, os_compat.posix.IPPROTO.IPV6, IPV6_BOUND_IF, std.mem.asBytes(&val));
        } else {
            const IP_BOUND_IF: u32 = 25;
            try os_compat.posix.setsockopt(fd, os_compat.posix.IPPROTO.IP, IP_BOUND_IF, std.mem.asBytes(&val));
        }
    }
}

/// Set socket firewall mark via SO_MARK (Linux only).
pub fn setSocketMark(fd: os_compat.posix.system.fd_t, mark: u32) !void {
    if (!os_compat.is_linux) return;
    const val: c_uint = mark;
    try os_compat.posix.setsockopt(fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.MARK, std.mem.asBytes(&val));
}

/// Enable packet info receipt (IP_PKTINFO for IPv4, IPV6_RECVPKTINFO for IPv6).
pub fn setPktInfo(fd: os_compat.posix.system.fd_t, is_ipv6: bool) !void {
    const val: c_int = 1;
    if (!is_ipv6) {
        try os_compat.posix.setsockopt(fd, os_compat.posix.IPPROTO.IP, os_compat.posix.IP.PKTINFO, std.mem.asBytes(&val));
    } else {
        try os_compat.posix.setsockopt(fd, os_compat.posix.IPPROTO.IPV6, os_compat.posix.IPV6.RECVPKTINFO, std.mem.asBytes(&val));
    }
}

/// Set non-blocking mode on a file descriptor.
pub fn setNonBlocking(fd: os_compat.posix.system.fd_t, enable: bool) !void {
    const rc = os_compat.posix.system.fcntl(fd, os_compat.posix.F.GETFL, @as(usize, 0));
    if (os_compat.posix.errno(rc) != .SUCCESS) return error.FcntlFailed;
    var flags: u32 = @intCast(rc);
    const nonblock = @as(u32, @bitCast(os_compat.posix.O{ .NONBLOCK = true }));
    if (enable) {
        flags |= nonblock;
    } else {
        flags &= ~nonblock;
    }
    const set_rc = os_compat.posix.system.fcntl(fd, os_compat.posix.F.SETFL, flags);
    if (os_compat.posix.errno(set_rc) != .SUCCESS) return error.FcntlFailed;
}

/// Set socket send and receive buffer sizes.
pub fn setBufferSize(fd: os_compat.posix.system.fd_t, recv_size: usize, send_size: usize) !void {
    const max_buf: usize = @intCast(std.math.maxInt(c_int));
    if (recv_size > 0) {
        const val: c_int = @intCast(@min(recv_size, max_buf));
        _ = os_compat.posix.setsockopt(fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.RCVBUF, std.mem.asBytes(&val)) catch {};
    }
    if (send_size > 0) {
        const val: c_int = @intCast(@min(send_size, max_buf));
        _ = os_compat.posix.setsockopt(fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.SNDBUF, std.mem.asBytes(&val)) catch {};
    }
}

/// Configure listener socket with PolarDNS cross-platform options and interface constraints.
pub fn configureListenerSocket(
    fd: os_compat.posix.system.fd_t,
    addr: net.IpAddress,
    iface: ?[]const u8,
    is_udp: bool,
    bind_interfaces: bool,
) !void {
    // 1. Always set REUSEADDR
    try setReuseAddr(fd, true);

    // 2. Configure IPV6_V6ONLY for IPv6 sockets
    const is_v6 = (addr == .ip6);
    if (is_v6) {
        setOnlyIpv6(fd, true) catch {};
    }

    // 4. Linux IP_FREEBIND / IPV6_FREEBIND optimization
    setFreebind(fd, is_v6) catch {};

    // 5. Interface binding constraint
    if (bind_interfaces and iface != null and iface.?.len > 0) {
        setBindToDeviceFamily(fd, iface.?, is_v6) catch |err| {
            // EPERM / EACCES means process lacks CAP_NET_RAW; log and continue
            if (err != error.PermissionDenied and err != error.AccessDenied) {
                return err;
            }
        };
    }

    // 6. Packet info for wildcard UDP listeners
    if (is_udp) {
        const is_unspec = switch (addr) {
            .ip4 => |ip4| ip4.bytes[0] == 0 and ip4.bytes[1] == 0 and ip4.bytes[2] == 0 and ip4.bytes[3] == 0,
            .ip6 => |ip6| std.mem.allEqual(u8, &ip6.bytes, 0),
        };
        if (is_unspec) {
            setPktInfo(fd, is_v6) catch {};
        }
    }
}

/// Configure outbound socket (used for sending queries to upstreams).
pub fn configureOutboundSocket(
    fd: os_compat.posix.system.fd_t,
    is_ipv6: bool,
    mark: ?u32,
    iface: ?[]const u8,
) !void {
    if (is_ipv6) {
        setOnlyIpv6(fd, true) catch {};
    }
    if (mark) |m| {
        setSocketMark(fd, m) catch {};
    }
    if (iface) |dev| {
        if (dev.len > 0) {
            setBindToDeviceFamily(fd, dev, is_ipv6) catch |err| {
                if (err != error.PermissionDenied and err != error.AccessDenied) {
                    std.log.warn("SO_BINDTODEVICE('{s}') failed on outbound fd {d}: {}", .{ dev, fd, err });
                }
            };
        }
    }
    try setNonBlocking(fd, true);
}

/// Interface entry describing an active interface address.
pub const InterfaceEntry = struct {
    name: []const u8,
    addr: net.IpAddress,
    scope_id: ?u32,
};

pub const ifaddrs = extern struct {
    ifa_next: ?*ifaddrs,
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

const PosixIfaddrs = struct {
    extern "c" fn getifaddrs(ifap: *?*ifaddrs) c_int;
    extern "c" fn freeifaddrs(ifa: ?*ifaddrs) void;
};

/// Get all active network interfaces and their bound IP addresses.
/// Link-local IPv4 addresses (169.254.x.x) are filtered out.
pub fn getAllInterfaces(allocator: std.mem.Allocator) ![]InterfaceEntry {
    var list: std.ArrayList(InterfaceEntry) = .empty;
    errdefer {
        for (list.items) |item| {
            allocator.free(item.name);
        }
        list.deinit(allocator);
    }

    if (os_compat.is_windows) {
        var win_adapters: std.ArrayListUnmanaged(os_compat.WinAdapterEntry) = .empty;
        defer win_adapters.deinit(allocator);
        try os_compat.winEnumerateAdapters(allocator, &win_adapters);
        for (win_adapters.items) |wa| {
            if (wa.family == os_compat.posix.AF.INET) {
                var ip4_bytes: [4]u8 = undefined;
                @memcpy(&ip4_bytes, wa.addr_bytes[0..4]);
                if (isIpv4LinkLocal(ip4_bytes)) continue;
                const name_copy = try allocator.dupe(u8, wa.name());
                errdefer allocator.free(name_copy);
                try list.append(allocator, .{
                    .name = name_copy,
                    .addr = .{ .ip4 = .{ .bytes = ip4_bytes, .port = 0 } },
                    .scope_id = null,
                });
            } else if (wa.family == os_compat.posix.AF.INET6) {
                var ip6_bytes: [16]u8 = undefined;
                @memcpy(&ip6_bytes, wa.addr_bytes[0..16]);
                const name_copy = try allocator.dupe(u8, wa.name());
                errdefer allocator.free(name_copy);
                try list.append(allocator, .{
                    .name = name_copy,
                    .addr = .{
                        .ip6 = .{
                            .bytes = ip6_bytes,
                            .port = 0,
                            .flow = 0,
                            .interface = if (wa.ifindex > 0) .{ .index = wa.ifindex } else .none,
                        },
                    },
                    .scope_id = wa.ifindex,
                });
            }
        }
        return list.toOwnedSlice(allocator);
    }

    var ifap: ?*ifaddrs = null;
    if (PosixIfaddrs.getifaddrs(&ifap) != 0) return list.toOwnedSlice(allocator);
    defer PosixIfaddrs.freeifaddrs(ifap);

    const BsdSockAddr = extern struct {
        len: u8,
        family: u8,
        data: [14]u8,
    };
    const BsdSockAddrIn = extern struct {
        len: u8,
        family: u8,
        port: u16,
        addr: u32,
        zero: [8]u8,
    };
    const BsdSockAddrIn6 = extern struct {
        len: u8,
        family: u8,
        port: u16,
        flowinfo: u32,
        addr: [16]u8,
        scope_id: u32,
    };

    var last_scope_name: ?[]const u8 = null;
    var last_scope_id: ?u32 = null;

    var cur = ifap;
    while (cur) |ifa| : (cur = ifa.ifa_next) {
        if (ifa.ifa_name == null or ifa.ifa_addr == null) continue;
        const sa = ifa.ifa_addr.?;
        const raw_name = std.mem.span(ifa.ifa_name.?);
        const sa_family: u16 = if (os_compat.is_macos)
            @as(*const BsdSockAddr, @ptrCast(@alignCast(sa))).family
        else
            sa.family;

        if (sa_family == os_compat.posix.AF.INET) {
            var bytes: [4]u8 = undefined;
            var port_be: u16 = undefined;
            if (os_compat.is_macos) {
                const in = @as(*const BsdSockAddrIn, @ptrCast(@alignCast(sa)));
                bytes = @as([4]u8, @bitCast(in.addr));
                port_be = in.port;
            } else {
                const in = @as(*const os_compat.posix.sockaddr.in, @ptrCast(@alignCast(sa)));
                bytes = @as([4]u8, @bitCast(in.addr));
                port_be = in.port;
            }
            if (isIpv4LinkLocal(bytes)) continue;

            const name_copy = try allocator.dupe(u8, raw_name);
            errdefer allocator.free(name_copy);
            const net_addr = net.IpAddress{
                .ip4 = .{
                    .bytes = bytes,
                    .port = std.mem.bigToNative(u16, port_be),
                },
            };
            try list.append(allocator, .{
                .name = name_copy,
                .addr = net_addr,
                .scope_id = null,
            });
        } else if (sa_family == os_compat.posix.AF.INET6) {
            var v6_addr: [16]u8 = undefined;
            var port_be: u16 = undefined;
            var flowinfo: u32 = undefined;
            var raw_scope_id: u32 = undefined;
            if (os_compat.is_macos) {
                const in6 = @as(*const BsdSockAddrIn6, @ptrCast(@alignCast(sa)));
                v6_addr = in6.addr;
                port_be = in6.port;
                flowinfo = in6.flowinfo;
                raw_scope_id = in6.scope_id;
                // Strip KAME-embedded 16-bit scope ID in bytes 2..4 for fe80::/10 and ff02::/16
                if ((v6_addr[0] == 0xfe and (v6_addr[1] & 0xc0) == 0x80) or
                    (v6_addr[0] == 0xff and v6_addr[1] == 0x02))
                {
                    const embedded_scope: u32 = (@as(u32, v6_addr[2]) << 8) | @as(u32, v6_addr[3]);
                    if (raw_scope_id == 0 and embedded_scope != 0) {
                        raw_scope_id = embedded_scope;
                    }
                    v6_addr[2] = 0;
                    v6_addr[3] = 0;
                }
            } else {
                const in6 = @as(*const os_compat.posix.sockaddr.in6, @ptrCast(@alignCast(sa)));
                v6_addr = in6.addr;
                port_be = in6.port;
                flowinfo = in6.flowinfo;
                raw_scope_id = in6.scope_id;
            }
            const scope_id = if (raw_scope_id != 0)
                raw_scope_id
            else blk: {
                if (last_scope_name) |lsn| {
                    if (std.mem.eql(u8, lsn, raw_name)) break :blk last_scope_id;
                }
                const resolved = resolveScopeId(raw_name);
                last_scope_name = raw_name;
                last_scope_id = resolved;
                break :blk resolved;
            };

            const name_copy = try allocator.dupe(u8, raw_name);
            errdefer allocator.free(name_copy);
            const net_addr = net.IpAddress{
                .ip6 = .{
                    .bytes = v6_addr,
                    .port = std.mem.bigToNative(u16, port_be),
                    .flow = flowinfo,
                    .interface = if (scope_id != null and scope_id.? > 0) .{ .index = scope_id.? } else .none,
                },
            };
            try list.append(allocator, .{
                .name = name_copy,
                .addr = net_addr,
                .scope_id = scope_id,
            });
        }
    }

    return list.toOwnedSlice(allocator);
}

/// Get all IP addresses for a given interface name.
pub fn getInterfaceAddrs(allocator: std.mem.Allocator, iface: []const u8) ![]net.IpAddress {
    const all = try getAllInterfaces(allocator);
    defer {
        for (all) |entry| {
            allocator.free(entry.name);
        }
        allocator.free(all);
    }

    var result: std.ArrayList(net.IpAddress) = .empty;
    errdefer result.deinit(allocator);

    for (all) |entry| {
        if (std.mem.eql(u8, entry.name, iface)) {
            try result.append(allocator, entry.addr);
        }
    }
    return result.toOwnedSlice(allocator);
}

// --------------------------------------------------------------------------------
// Unit Tests
// --------------------------------------------------------------------------------

test "utils: parsePort" {
    try std.testing.expectEqual(@as(?u16, 53), parsePort("53"));
    try std.testing.expectEqual(@as(?u16, 853), parsePort("853"));
    try std.testing.expectEqual(@as(?u16, 65535), parsePort("65535"));
    try std.testing.expect(parsePort("65536") == null);
    try std.testing.expect(parsePort("invalid") == null);
    try std.testing.expect(parsePort("") == null);
}

test "utils: isLoopback" {
    const v4_lo = try net.IpAddress.parse("127.0.0.1", 53);
    const v4_other = try net.IpAddress.parse("192.168.1.1", 53);
    try std.testing.expect(isLoopback(v4_lo));
    try std.testing.expect(!isLoopback(v4_other));

    const v6_lo = try net.IpAddress.parse("::1", 53);
    const v6_other = try net.IpAddress.parse("2001:db8::1", 53);
    try std.testing.expect(isLoopback(v6_lo));
    try std.testing.expect(!isLoopback(v6_other));
}

test "utils: matchInterface" {
    try std.testing.expect(matchInterface("*", "eth0"));
    try std.testing.expect(matchInterface("*", "wlan0"));
    try std.testing.expect(matchInterface("eth*", "eth0"));
    try std.testing.expect(matchInterface("eth*", "eth1"));
    try std.testing.expect(!matchInterface("eth*", "wlan0"));
    try std.testing.expect(matchInterface("wlan0", "wlan0"));
    try std.testing.expect(!matchInterface("wlan0", "wlan1"));
}

test "utils: isInterfaceAllowed and isInterfaceExcluded" {
    const allowed = [_][]const u8{ "eth*", "lo" };
    try std.testing.expect(isInterfaceAllowed("eth0", &allowed));
    try std.testing.expect(isInterfaceAllowed("lo", &allowed));
    try std.testing.expect(!isInterfaceAllowed("wlan0", &allowed));
    try std.testing.expect(isInterfaceAllowed("anything", &[_][]const u8{})); // empty list allows all

    const excluded = [_][]const u8{ "docker*", "veth*" };
    try std.testing.expect(isInterfaceExcluded("docker0", &excluded));
    try std.testing.expect(isInterfaceExcluded("veth1234", &excluded));
    try std.testing.expect(!isInterfaceExcluded("eth0", &excluded));
}

test "utils: resolveScopeId" {
    const lo_name = if (os_compat.is_macos) "lo0" else "lo";
    const lo_id = resolveScopeId(lo_name);
    try std.testing.expect(lo_id != null);
    try std.testing.expect(lo_id.? > 0);
    try std.testing.expect(resolveScopeId("non_existent_99") == null);
}

test "utils: socket options" {
    const rc = os_compat.posix.system.socket(os_compat.posix.AF.INET, os_compat.posix.SOCK.DGRAM | os_compat.posix.SOCK.CLOEXEC, 0);
    try std.testing.expect(os_compat.posix.errno(rc) == .SUCCESS);
    const fd: os_compat.posix.system.fd_t = @intCast(rc);
    defer _ = os_compat.posix.system.close(fd);

    try setReuseAddr(fd, true);
    try setReusePort(fd, true);
    try setFreebind(fd, false);
    try setNonBlocking(fd, true);
    setBufferSize(fd, 65536, 65536) catch {};

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    try configureListenerSocket(fd, addr, null, true, false);
}

test "utils: getAllInterfaces and getInterfaceAddrs" {
    const gpa = std.testing.allocator;
    const ifaces = try getAllInterfaces(gpa);
    defer {
        for (ifaces) |item| {
            gpa.free(item.name);
        }
        gpa.free(ifaces);
    }
    const lo_name = if (os_compat.is_macos) "lo0" else "lo";
    var found_lo = false;
    for (ifaces) |item| {
        if (std.mem.eql(u8, item.name, lo_name)) {
            found_lo = true;
            break;
        }
    }
    try std.testing.expect(found_lo);

    const lo_addrs = try getInterfaceAddrs(gpa, lo_name);
    defer gpa.free(lo_addrs);
    try std.testing.expect(lo_addrs.len > 0);
}

test "utils: toSockaddr and fromSockaddr" {
    const ip4 = try net.IpAddress.parse("1.2.3.4", 8080);
    const sa_res4 = toSockaddr(ip4);
    try std.testing.expectEqual(@as(u32, @sizeOf(os_compat.posix.sockaddr.in)), sa_res4.len);
    const back4 = fromSockaddr(&sa_res4.sa.any).?;
    try std.testing.expectEqual(ip4.ip4.port, back4.ip4.port);
    try std.testing.expectEqualSlices(u8, &ip4.ip4.bytes, &back4.ip4.bytes);

    const ip6 = try net.IpAddress.parse("2001:db8::1", 9090);
    const sa_res6 = toSockaddr(ip6);
    try std.testing.expectEqual(@as(u32, @sizeOf(os_compat.posix.sockaddr.in6)), sa_res6.len);
    const back6 = fromSockaddr(&sa_res6.sa.any).?;
    try std.testing.expectEqual(ip6.ip6.port, back6.ip6.port);
    try std.testing.expectEqualSlices(u8, &ip6.ip6.bytes, &back6.ip6.bytes);
}
