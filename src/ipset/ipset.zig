//! Linux ipset and nftables (nft:<family>:<table>:<set>) integration for PolarDNS.
//!
//! Provides bogon/invalid IP blacklist filtering (loopback, RFC 1918, link-local, multicast)
//! with --no-ipset-blacklist override, and self-learning family failure detection.

const std = @import("std");
const build_info = @import("build_info");
const RequestId = @import("../request_id.zig").RequestId;
const iface_watcher = @import("../iface_watcher.zig");
const IpAddr = iface_watcher.IpAddr;

/// When true, the built-in IP blacklist is disabled (all IPs are allowed).
var blacklist_disabled: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);

/// Family state bitmask for self-learning
pub const FAMILY_FAIL_V4: u8 = 1 << 0;
pub const FAMILY_FAIL_V6: u8 = 1 << 1;

/// Disable the built-in IP blacklist for ipset add operations.
pub fn disableBlacklist() void {
    blacklist_disabled.store(true, .monotonic);
}

/// Reset the built-in IP blacklist state (for testing).
pub fn enableBlacklist() void {
    blacklist_disabled.store(false, .monotonic);
}

/// Check if an IP is a bogon/invalid address that should not be added to firewall sets.
pub fn isBlacklisted(ip: IpAddr) bool {
    if (blacklist_disabled.load(.monotonic)) {
        return false;
    }
    return switch (ip) {
        .v4 => |v4| blk: {
            // Loopback 127.0.0.0/8
            if (v4[0] == 127) break :blk true;
            // 0.0.0.0
            if (v4[0] == 0 and v4[1] == 0 and v4[2] == 0 and v4[3] == 0) break :blk true;
            // Broadcast 255.255.255.255
            if (v4[0] == 255 and v4[1] == 255 and v4[2] == 255 and v4[3] == 255) break :blk true;
            // Link-local 169.254.0.0/16
            if (v4[0] == 169 and v4[1] == 254) break :blk true;
            // RFC 1918 Private: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
            if (v4[0] == 10) break :blk true;
            if (v4[0] == 172 and (v4[1] >= 16 and v4[1] <= 31)) break :blk true;
            if (v4[0] == 192 and v4[1] == 168) break :blk true;
            // Multicast 224.0.0.0/4
            if (v4[0] >= 224 and v4[0] <= 239) break :blk true;
            break :blk false;
        },
        .v6 => |v6| blk: {
            // Loopback ::1
            const loopback_v6 = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
            if (std.mem.eql(u8, &v6, &loopback_v6)) break :blk true;
            // Unspecified ::
            if (std.mem.allEqual(u8, &v6, 0)) break :blk true;
            // Unique local fc00::/7
            if ((v6[0] & 0xfe) == 0xfc) break :blk true;
            // Unicast link-local fe80::/10
            if (v6[0] == 0xfe and (v6[1] & 0xc0) == 0x80) break :blk true;
            // Multicast ff00::/8
            if (v6[0] == 0xff) break :blk true;
            break :blk false;
        },
    };
}

/// IP Family for a set.
pub const IpFamily = enum {
    IPv4,
    IPv6,
    Both,
};

/// Type of firewall set.
pub const SetType = union(enum) {
    Ipset,
    Nftables: struct {
        family: [16]u8,
        family_len: u8,
        table: [32]u8,
        table_len: u8,

        pub fn getFamily(self: *const @This()) []const u8 {
            return self.family[0..self.family_len];
        }

        pub fn getTable(self: *const @This()) []const u8 {
            return self.table[0..self.table_len];
        }
    },
};

/// Target set definition for adding IP addresses.
pub const SetTarget = struct {
    name: [64]u8,
    name_len: u8,
    set_type: SetType,
    family: IpFamily,
    /// Runtime state to track protocol failures (self-learning)
    fail_state: *std.atomic.Value(u8),

    pub fn getName(self: *const SetTarget) []const u8 {
        return self.name[0..self.name_len];
    }

    /// Parse a set target string and detect its family and backend type.
    pub fn parse(allocator: std.mem.Allocator, s_raw: []const u8) ?SetTarget {
        if (!build_info.enable_ipset) return null;
        const s = std.mem.trim(u8, s_raw, " \t\r\n");
        if (s.len == 0 or s.len > 64) return null;

        const fail_state_ptr = allocator.create(std.atomic.Value(u8)) catch return null;
        fail_state_ptr.* = std.atomic.Value(u8).init(0);

        if (std.mem.startsWith(u8, s, "nft:")) {
            // Format: nft:<family>:<table>:<set>
            var it = std.mem.splitScalar(u8, s, ':');
            _ = it.next(); // skip "nft"
            const family_str = it.next() orelse return null;
            const table_str = it.next() orelse return null;
            const set_name = it.next() orelse return null;
            if (it.next() != null) return null;

            const family = if (std.mem.eql(u8, family_str, "ip"))
                IpFamily.IPv4
            else if (std.mem.eql(u8, family_str, "ip6"))
                IpFamily.IPv6
            else
                IpFamily.Both;

            var f_buf: [16]u8 = std.mem.zeroes([16]u8);
            const f_len = @min(family_str.len, 15);
            @memcpy(f_buf[0..f_len], family_str[0..f_len]);

            var t_buf: [32]u8 = std.mem.zeroes([32]u8);
            const t_len = @min(table_str.len, 31);
            @memcpy(t_buf[0..t_len], table_str[0..t_len]);

            var n_buf: [64]u8 = std.mem.zeroes([64]u8);
            const n_len = @min(set_name.len, 63);
            @memcpy(n_buf[0..n_len], set_name[0..n_len]);

            return SetTarget{
                .name = n_buf,
                .name_len = @intCast(n_len),
                .set_type = .{ .Nftables = .{
                    .family = f_buf,
                    .family_len = @intCast(f_len),
                    .table = t_buf,
                    .table_len = @intCast(t_len),
                } },
                .family = family,
                .fail_state = fail_state_ptr,
            };
        } else if (std.mem.startsWith(u8, s, "ipset:")) {
            // Format: ipset:<family>:<name>
            var it = std.mem.splitScalar(u8, s, ':');
            _ = it.next(); // skip "ipset"
            const fam_part = it.next() orelse return null;
            const name_part = it.next() orelse return null;
            if (it.next() != null) return null;

            const family = if (std.mem.eql(u8, fam_part, "ip") or std.mem.eql(u8, fam_part, "v4") or std.mem.eql(u8, fam_part, "4"))
                IpFamily.IPv4
            else if (std.mem.eql(u8, fam_part, "ip6") or std.mem.eql(u8, fam_part, "v6") or std.mem.eql(u8, fam_part, "6"))
                IpFamily.IPv6
            else
                IpFamily.Both;

            var n_buf: [64]u8 = std.mem.zeroes([64]u8);
            const n_len = @min(name_part.len, 63);
            @memcpy(n_buf[0..n_len], name_part[0..n_len]);

            return SetTarget{
                .name = n_buf,
                .name_len = @intCast(n_len),
                .set_type = .Ipset,
                .family = family,
                .fail_state = fail_state_ptr,
            };
        } else if (std.mem.indexOfScalar(u8, s, '@')) |_| {
            // Legacy NFT format: family@table@set
            var it = std.mem.splitScalar(u8, s, '@');
            const family_str = it.next() orelse return null;
            const table_str = it.next() orelse return null;
            const set_name = it.next() orelse return null;
            if (it.next() != null) return null;

            const family = if (std.mem.eql(u8, family_str, "ip"))
                IpFamily.IPv4
            else if (std.mem.eql(u8, family_str, "ip6"))
                IpFamily.IPv6
            else
                IpFamily.Both;

            var f_buf: [16]u8 = std.mem.zeroes([16]u8);
            const f_len = @min(family_str.len, 15);
            @memcpy(f_buf[0..f_len], family_str[0..f_len]);

            var t_buf: [32]u8 = std.mem.zeroes([32]u8);
            const t_len = @min(table_str.len, 31);
            @memcpy(t_buf[0..t_len], table_str[0..t_len]);

            var n_buf: [64]u8 = std.mem.zeroes([64]u8);
            const n_len = @min(set_name.len, 63);
            @memcpy(n_buf[0..n_len], set_name[0..n_len]);

            return SetTarget{
                .name = n_buf,
                .name_len = @intCast(n_len),
                .set_type = .{ .Nftables = .{
                    .family = f_buf,
                    .family_len = @intCast(f_len),
                    .table = t_buf,
                    .table_len = @intCast(t_len),
                } },
                .family = family,
                .fail_state = fail_state_ptr,
            };
        } else {
            // Default to ipset with name heuristic
            const family = detectIpsetFamily(s);
            var n_buf: [64]u8 = std.mem.zeroes([64]u8);
            const n_len = @min(s.len, 63);
            @memcpy(n_buf[0..n_len], s[0..n_len]);

            return SetTarget{
                .name = n_buf,
                .name_len = @intCast(n_len),
                .set_type = .Ipset,
                .family = family,
                .fail_state = fail_state_ptr,
            };
        }
    }
};

/// Detect the IP family of an ipset via name heuristic.
fn detectIpsetFamily(name: []const u8) IpFamily {
    var lower_buf: [64]u8 = undefined;
    const len = @min(name.len, 64);
    for (name[0..len], 0..) |c, i| {
        lower_buf[i] = std.ascii.toLower(c);
    }
    const lower = lower_buf[0..len];

    const has_v6 = (std.mem.indexOf(u8, lower, "v6") != null) or (std.mem.indexOf(u8, lower, "ip6") != null);
    const has_v4 = (std.mem.indexOf(u8, lower, "v4") != null) or (std.mem.indexOf(u8, lower, "ip4") != null);

    if (has_v6 and !has_v4) return .IPv6;
    if (has_v4 and !has_v6) return .IPv4;
    return .Both;
}

/// Check if an error message string signifies an Address Family Not Supported or Type Mismatch error
pub fn isAfnosupportErr(msg: []const u8) bool {
    const patterns = [_][]const u8{
        "4097",
        "Address family not supported",
        "EAFNOSUPPORT",
        "os error 97",
        "errno 97",
        "error 97",
        "Invalid argument",
        "EINVAL",
        "os error 22",
        "errno 22",
        "error 22",
    };

    for (patterns) |pat| {
        if (std.mem.indexOf(u8, msg, pat) != null) {
            return true;
        }
    }
    return false;
}

/// Context for adding IPs to OS ipsets/nftsets
pub const IpsetAddCtx = struct {
    targets: []const SetTarget,
    ips: [16]IpAddr = undefined,
    ips_count: usize = 0,
    req_id: RequestId,

    pub fn init(targets: []const SetTarget, req_id: RequestId) ?IpsetAddCtx {
        if (!build_info.enable_ipset) return null;
        if (targets.len == 0) return null;
        return IpsetAddCtx{
            .targets = targets,
            .ips_count = 0,
            .req_id = req_id,
        };
    }

    pub fn add(self: *IpsetAddCtx, ip: IpAddr) void {
        if (!isBlacklisted(ip)) {
            // Deduplicate
            for (self.ips[0..self.ips_count]) |existing| {
                if (existing.eql(ip)) return;
            }
            if (self.ips_count < self.ips.len) {
                self.ips[self.ips_count] = ip;
                self.ips_count += 1;
            }
        }
    }

    pub fn flush(self: *IpsetAddCtx) void {
        if (self.ips_count == 0) return;

        for (self.targets) |target| {
            const fail_state = target.fail_state.load(.monotonic);

            for (self.ips[0..self.ips_count]) |ip| {
                const matches = switch (target.family) {
                    .IPv4 => ip.isIpv4() and (fail_state & FAMILY_FAIL_V4) == 0,
                    .IPv6 => ip.isIpv6() and (fail_state & FAMILY_FAIL_V6) == 0,
                    .Both => if (ip.isIpv4())
                        (fail_state & FAMILY_FAIL_V4) == 0
                    else
                        (fail_state & FAMILY_FAIL_V6) == 0,
                };

                if (matches) {
                    self.executeAdd(&target, ip);
                }
            }
        }
        self.ips_count = 0;
    }

    fn executeAdd(self: *IpsetAddCtx, target: *const SetTarget, ip: IpAddr) void {
        _ = self;
        var ip_buf: [64]u8 = undefined;
        const ip_str = std.fmt.bufPrint(&ip_buf, "{}", .{ip}) catch return;

        switch (target.set_type) {
            .Ipset => {
                var cmd_buf: [256:0]u8 = undefined;
                const s = std.fmt.bufPrint(cmd_buf[0 .. cmd_buf.len - 1], "/usr/sbin/ipset add {s} {s} -exist 2>&1", .{ target.getName(), ip_str }) catch return;
                cmd_buf[s.len] = 0;
                if (popen(&cmd_buf, "r")) |pipe| {
                    defer _ = pclose(pipe);
                    var stderr_buf: [256]u8 = undefined;
                    if (fgets(&stderr_buf, stderr_buf.len, pipe)) |out| {
                        const err_slice = std.mem.span(out);
                        if (isAfnosupportErr(err_slice)) {
                            const bit: u8 = if (ip.isIpv4()) FAMILY_FAIL_V4 else FAMILY_FAIL_V6;
                            _ = target.fail_state.fetchOr(bit, .monotonic);
                        }
                    }
                }
            },
            .Nftables => |nft| {
                var cmd_buf: [256:0]u8 = undefined;
                const s = std.fmt.bufPrint(cmd_buf[0 .. cmd_buf.len - 1], "/usr/sbin/nft add element {s} {s} {s} '{{ {s} }}' 2>&1", .{
                    nft.getFamily(),
                    nft.getTable(),
                    target.getName(),
                    ip_str,
                }) catch return;
                cmd_buf[s.len] = 0;
                if (popen(&cmd_buf, "r")) |pipe| {
                    defer _ = pclose(pipe);
                    var stderr_buf: [256]u8 = undefined;
                    if (fgets(&stderr_buf, stderr_buf.len, pipe)) |out| {
                        const err_slice = std.mem.span(out);
                        if (isAfnosupportErr(err_slice)) {
                            const bit: u8 = if (ip.isIpv4()) FAMILY_FAIL_V4 else FAMILY_FAIL_V6;
                            _ = target.fail_state.fetchOr(bit, .monotonic);
                        }
                    }
                }
            },
        }
    }
};

extern "c" fn popen(command: [*:0]const u8, modes: [*:0]const u8) ?*anyopaque;
extern "c" fn pclose(stream: *anyopaque) c_int;
extern "c" fn fgets(s: [*]u8, n: c_int, stream: *anyopaque) ?[*:0]u8;

// --------------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------------

test "ipset: SetTarget parse" {
    if (!build_info.enable_ipset) return;
    const allocator = std.testing.allocator;

    // Legacy ipset
    const t1 = SetTarget.parse(allocator, "tap11").?;
    defer allocator.destroy(t1.fail_state);
    try std.testing.expectEqualStrings("tap11", t1.getName());
    try std.testing.expectEqual(IpFamily.Both, t1.family);

    const t2 = SetTarget.parse(allocator, "tap11v6").?;
    defer allocator.destroy(t2.fail_state);
    try std.testing.expectEqualStrings("tap11v6", t2.getName());
    try std.testing.expectEqual(IpFamily.IPv6, t2.family);

    const t3 = SetTarget.parse(allocator, "chnroute_v4").?;
    defer allocator.destroy(t3.fail_state);
    try std.testing.expectEqualStrings("chnroute_v4", t3.getName());
    try std.testing.expectEqual(IpFamily.IPv4, t3.family);

    // Explicit ipset
    const t4 = SetTarget.parse(allocator, "ipset:v4:my-set").?;
    defer allocator.destroy(t4.fail_state);
    try std.testing.expectEqualStrings("my-set", t4.getName());
    try std.testing.expectEqual(IpFamily.IPv4, t4.family);

    const t5 = SetTarget.parse(allocator, "ipset:v6:my-v6-set").?;
    defer allocator.destroy(t5.fail_state);
    try std.testing.expectEqualStrings("my-v6-set", t5.getName());
    try std.testing.expectEqual(IpFamily.IPv6, t5.family);

    // Nft format
    const t6 = SetTarget.parse(allocator, "nft:ip:filter:chnroute").?;
    defer allocator.destroy(t6.fail_state);
    try std.testing.expectEqualStrings("chnroute", t6.getName());
    try std.testing.expectEqual(IpFamily.IPv4, t6.family);
    switch (t6.set_type) {
        .Nftables => |nft| {
            try std.testing.expectEqualStrings("ip", nft.getFamily());
            try std.testing.expectEqualStrings("filter", nft.getTable());
        },
        else => try std.testing.expect(false),
    }

    const t7 = SetTarget.parse(allocator, "ip6@filter@chnroute6").?;
    defer allocator.destroy(t7.fail_state);
    try std.testing.expectEqualStrings("chnroute6", t7.getName());
    try std.testing.expectEqual(IpFamily.IPv6, t7.family);
}

test "ipset: isAfnosupportErr" {
    try std.testing.expect(isAfnosupportErr("ipset error 4097: element mismatch"));
    try std.testing.expect(isAfnosupportErr("Address family not supported by protocol"));
    try std.testing.expect(isAfnosupportErr("error: EAFNOSUPPORT"));
    try std.testing.expect(isAfnosupportErr("failed with os error 97"));
    try std.testing.expect(isAfnosupportErr("Invalid argument"));
    try std.testing.expect(isAfnosupportErr("EINVAL: invalid set element"));
    try std.testing.expect(!isAfnosupportErr("Permission denied (os error 13)"));
    try std.testing.expect(!isAfnosupportErr("connection failed on port 22"));
    try std.testing.expect(!isAfnosupportErr("failed to add 192.168.1.97: set full"));
}

test "ipset: isBlacklisted and override" {
    enableBlacklist();
    // Loopback
    try std.testing.expect(isBlacklisted(IpAddr.parse("127.0.0.1").?));
    try std.testing.expect(isBlacklisted(IpAddr.parse("::1").?));
    // Link local
    try std.testing.expect(isBlacklisted(IpAddr.parse("169.254.1.1").?));
    try std.testing.expect(isBlacklisted(IpAddr.parse("fe80::1").?));
    // Multicast
    try std.testing.expect(isBlacklisted(IpAddr.parse("224.0.0.1").?));
    try std.testing.expect(isBlacklisted(IpAddr.parse("ff02::1").?));
    // Private
    try std.testing.expect(isBlacklisted(IpAddr.parse("192.168.1.1").?));
    try std.testing.expect(isBlacklisted(IpAddr.parse("10.0.0.1").?));
    try std.testing.expect(isBlacklisted(IpAddr.parse("fd00::1").?));

    // Public IPs should not be blacklisted
    try std.testing.expect(!isBlacklisted(IpAddr.parse("1.1.1.1").?));
    try std.testing.expect(!isBlacklisted(IpAddr.parse("2606:4700:4700::1111").?));

    // Disable blacklist override
    disableBlacklist();
    try std.testing.expect(!isBlacklisted(IpAddr.parse("127.0.0.1").?));
    try std.testing.expect(!isBlacklisted(IpAddr.parse("192.168.1.1").?));
    enableBlacklist();
}
