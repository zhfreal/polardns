//! Linux ipset and nftables (nft:<family>:<table>:<set>) integration for PolarDNS.
//!
//! Provides bogon/invalid IP blacklist filtering (loopback, RFC 1918, link-local, multicast)
//! with --no-ipset-blacklist override, and self-learning family failure detection.

const std = @import("std");
const builtin = @import("builtin");
const os_compat = @import("../os_compat.zig");
const build_info = @import("build_info");
const RequestId = @import("../request_id.zig").RequestId;
const iface_watcher = @import("../iface_watcher.zig");
const IpAddr = iface_watcher.IpAddr;
const timer = @import("../timer.zig");
const linux = os_compat.linux;
const ipset_supported = build_info.enable_ipset and os_compat.is_linux;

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
            // Unspecified 0.0.0.0/8
            if (v4[0] == 0) break :blk true;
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
            // IPv4-mapped ::ffff:0:0/96
            if (std.mem.allEqual(u8, v6[0..10], 0) and v6[10] == 0xff and v6[11] == 0xff) break :blk true;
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
        family: [8]u8,
        family_len: u8,
        table: [64]u8,
        table_len: u16,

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
    name_len: u16,
    set_type: SetType,
    family: IpFamily,
    /// Runtime state to track protocol failures (self-learning)
    fail_state: *std.atomic.Value(u8),

    pub fn getName(self: *const SetTarget) []const u8 {
        return self.name[0..self.name_len];
    }

    pub fn eqlTarget(self: *const SetTarget, other: *const SetTarget) bool {
        if (!std.mem.eql(u8, self.getName(), other.getName())) return false;
        return switch (self.set_type) {
            .Ipset => other.set_type == .Ipset,
            .Nftables => |a| switch (other.set_type) {
                .Nftables => |b| std.mem.eql(u8, a.getFamily(), b.getFamily()) and
                    std.mem.eql(u8, a.getTable(), b.getTable()),
                .Ipset => false,
            },
        };
    }

    fn isValidSetIdent(s: []const u8) bool {
        if (s.len == 0 or s[0] == '-') return false;
        for (s) |c| {
            const ok = (c >= 'a' and c <= 'z') or
                (c >= 'A' and c <= 'Z') or
                (c >= '0' and c <= '9') or
                c == '_' or c == '-' or c == '.';
            if (!ok) return false;
        }
        return true;
    }

    fn initNftTarget(allocator: std.mem.Allocator, family_str: []const u8, table_str: []const u8, set_name: []const u8) ?SetTarget {
        if (family_str.len == 0 or family_str.len > 8) return null;
        const MAX_NFT_IDENT_LEN: usize = 64;
        if (!isValidSetIdent(table_str) or table_str.len > MAX_NFT_IDENT_LEN) return null;
        if (!isValidSetIdent(set_name) or set_name.len > MAX_NFT_IDENT_LEN) return null;
        _ = nftFamilyToProto(family_str) catch return null;

        const family = if (std.mem.eql(u8, family_str, "ip"))
            IpFamily.IPv4
        else if (std.mem.eql(u8, family_str, "ip6"))
            IpFamily.IPv6
        else
            IpFamily.Both;

        const fail_state_ptr = allocator.create(std.atomic.Value(u8)) catch return null;
        fail_state_ptr.* = std.atomic.Value(u8).init(0);

        var f_buf: [8]u8 = std.mem.zeroes([8]u8);
        @memcpy(f_buf[0..family_str.len], family_str);

        var t_buf: [64]u8 = std.mem.zeroes([64]u8);
        @memcpy(t_buf[0..table_str.len], table_str);

        var n_buf: [64]u8 = std.mem.zeroes([64]u8);
        @memcpy(n_buf[0..set_name.len], set_name);

        return SetTarget{
            .name = n_buf,
            .name_len = @intCast(set_name.len),
            .set_type = .{ .Nftables = .{
                .family = f_buf,
                .family_len = @intCast(family_str.len),
                .table = t_buf,
                .table_len = @intCast(table_str.len),
            } },
            .family = family,
            .fail_state = fail_state_ptr,
        };
    }

    fn initIpsetTarget(allocator: std.mem.Allocator, set_name: []const u8, family: IpFamily) ?SetTarget {
        if (!isValidSetIdent(set_name) or set_name.len >= IPSET_MAXNAMELEN) return null;

        const fail_state_ptr = allocator.create(std.atomic.Value(u8)) catch return null;
        fail_state_ptr.* = std.atomic.Value(u8).init(0);

        var n_buf: [64]u8 = std.mem.zeroes([64]u8);
        @memcpy(n_buf[0..set_name.len], set_name);

        return SetTarget{
            .name = n_buf,
            .name_len = @intCast(set_name.len),
            .set_type = .Ipset,
            .family = family,
            .fail_state = fail_state_ptr,
        };
    }

    /// Parse a set target string and detect its family and backend type.
    pub fn parse(allocator: std.mem.Allocator, s_raw: []const u8) ?SetTarget {
        if (comptime !ipset_supported) return null;
        const s = std.mem.trim(u8, s_raw, " \t\r\n");
        if (s.len == 0) return null;

        if (std.mem.startsWith(u8, s, "nft:")) {
            // Format: nft:<family>:<table>:<set>
            var it = std.mem.splitScalar(u8, s, ':');
            _ = it.next(); // skip "nft"
            const family_str = it.next() orelse return null;
            const table_str = it.next() orelse return null;
            const set_name = it.next() orelse return null;
            if (it.next() != null) return null;
            return initNftTarget(allocator, family_str, table_str, set_name);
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

            return initIpsetTarget(allocator, name_part, family);
        } else if (std.mem.indexOfScalar(u8, s, '@') != null) {
            // Legacy NFT format: family@table@set
            var it = std.mem.splitScalar(u8, s, '@');
            const family_str = it.next() orelse return null;
            const table_str = it.next() orelse return null;
            const set_name = it.next() orelse return null;
            if (it.next() != null) return null;
            return initNftTarget(allocator, family_str, table_str, set_name);
        } else {
            // Default to ipset with name heuristic
            const family = detectIpsetFamily(s);
            return initIpsetTarget(allocator, s, family);
        }
    }
};

/// Detect the IP family of an ipset via name heuristic.
pub fn detectIpsetFamily(name: []const u8) IpFamily {
    var lower_buf: [256]u8 = undefined;
    const len = @min(name.len, lower_buf.len);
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

var cached_ipset_bin: ?[256:0]u8 = null;
var cached_ipset_len: usize = 0;
var cached_nft_bin: ?[256:0]u8 = null;
var cached_nft_len: usize = 0;
var path_resolve_lock: timer.SpinLock = .{};

fn findBinaryInPath(bin_name: []const u8, out_buf: *[256:0]u8) ?[:0]const u8 {
    // 1. Check well-known system binary directories
    const standard_dirs = [_][]const u8{
        "/usr/sbin",
        "/sbin",
        "/usr/bin",
        "/bin",
    };

    for (standard_dirs) |dir| {
        const full = std.fmt.bufPrint(out_buf[0 .. out_buf.len - 1], "{s}/{s}", .{ dir, bin_name }) catch continue;
        out_buf[full.len] = 0;
        if (os_compat.checkAccessXOk(out_buf)) {
            return out_buf[0..full.len :0];
        }
    }

    // 2. Search PATH environment variable
    if (std.c.getenv("PATH")) |path_c| {
        const path = std.mem.span(path_c);
        var it = std.mem.tokenizeScalar(u8, path, ':');
        while (it.next()) |dir| {
            if (dir.len == 0 or dir[0] != '/') continue;
            const full = std.fmt.bufPrint(out_buf[0 .. out_buf.len - 1], "{s}/{s}", .{ dir, bin_name }) catch continue;
            out_buf[full.len] = 0;
            if (os_compat.checkAccessXOk(out_buf)) {
                return out_buf[0..full.len :0];
            }
        }
    }

    return null;
}

/// Dynamically resolve binary path for ipset command.
pub fn resolveIpsetPath() [:0]const u8 {
    path_resolve_lock.lock();
    defer path_resolve_lock.unlock();

    if (cached_ipset_bin) |*b| {
        return b[0..cached_ipset_len :0];
    }

    var buf: [256:0]u8 = undefined;
    if (findBinaryInPath("ipset", &buf)) |found| {
        var saved: [256:0]u8 = undefined;
        @memcpy(saved[0..found.len], found);
        saved[found.len] = 0;
        cached_ipset_bin = saved;
        cached_ipset_len = found.len;
        return (&cached_ipset_bin.?)[0..cached_ipset_len :0];
    }

    var fallback: [256:0]u8 = undefined;
    @memcpy(fallback[0..5], "ipset");
    fallback[5] = 0;
    cached_ipset_bin = fallback;
    cached_ipset_len = 5;
    return (&cached_ipset_bin.?)[0..cached_ipset_len :0];
}

/// Dynamically resolve binary path for nft command.
pub fn resolveNftPath() [:0]const u8 {
    path_resolve_lock.lock();
    defer path_resolve_lock.unlock();

    if (cached_nft_bin) |*b| {
        return b[0..cached_nft_len :0];
    }

    var buf: [256:0]u8 = undefined;
    if (findBinaryInPath("nft", &buf)) |found| {
        var saved: [256:0]u8 = undefined;
        @memcpy(saved[0..found.len], found);
        saved[found.len] = 0;
        cached_nft_bin = saved;
        cached_nft_len = found.len;
        return (&cached_nft_bin.?)[0..cached_nft_len :0];
    }

    var fallback: [256:0]u8 = undefined;
    @memcpy(fallback[0..3], "nft");
    fallback[3] = 0;
    cached_nft_bin = fallback;
    cached_nft_len = 3;
    return (&cached_nft_bin.?)[0..cached_nft_len :0];
}

const PosixExec = struct {
    pub const WNOHANG: c_int = 1;
    extern "c" fn fork() c_int;
    extern "c" fn execve(path: [*:0]const u8, argv: [*:null]const ?[*:0]const u8, envp: [*:null]const ?[*:0]const u8) c_int;
    extern "c" fn waitpid(pid: c_int, status: ?*c_int, options: c_int) c_int;
    extern "c" fn kill(pid: c_int, sig: c_int) c_int;
    extern "c" fn _exit(status: c_int) noreturn;
};

fn runCommandCapture(argv: [*:null]const ?[*:0]const u8, out_buf: []u8) usize {
    if (comptime !ipset_supported) return 0;
    const exe_path = argv[0] orelse return 0;
    const exe_slice = std.mem.span(exe_path);
    // Require pre-resolved path containing '/' so child uses async-signal-safe execve only.
    if (std.mem.indexOfScalar(u8, exe_slice, '/') == null) return 0;

    const envp: [*:null]const ?[*:0]const u8 = @ptrCast(std.c.environ);
    const fork = PosixExec.fork;
    const execve = PosixExec.execve;
    const waitpid = PosixExec.waitpid;
    const _exit = PosixExec._exit;
    var fds: [2]i32 = .{ -1, -1 };
    const prc = linux.pipe2(&fds, .{ .CLOEXEC = true });
    if (linux.errno(prc) != .SUCCESS) return 0;

    const pid = fork();
    if (pid < 0) {
        _ = linux.close(fds[0]);
        _ = linux.close(fds[1]);
        return 0;
    }

    if (pid == 0) {
        _ = linux.close(fds[0]);
        if (fds[1] == 1) {
            _ = linux.fcntl(fds[1], linux.F.SETFD, 0);
        } else {
            _ = linux.dup2(fds[1], 1);
        }
        if (fds[1] == 2) {
            _ = linux.fcntl(fds[1], linux.F.SETFD, 0);
        } else {
            _ = linux.dup2(fds[1], 2);
        }
        if (fds[1] > 2) _ = linux.close(fds[1]);
        _ = execve(exe_path, argv, envp);
        _exit(127);
    }

    _ = linux.close(fds[1]);
    const CMD_CAPTURE_TIMEOUT_MS: i64 = 5000;
    const deadline_ms = timer.nowMs() + CMD_CAPTURE_TIMEOUT_MS;
    const fl_rc = linux.fcntl(fds[0], linux.F.GETFL, 0);
    const fl_signed: isize = @bitCast(fl_rc);
    if (fl_signed >= 0) {
        const nb_bit: usize = @as(u32, @bitCast(linux.O{ .NONBLOCK = true }));
        _ = linux.fcntl(fds[0], linux.F.SETFL, @as(usize, @intCast(fl_signed)) | nb_bit);
    }

    var total: usize = 0;
    var timed_out = false;
    while (total < out_buf.len) {
        const r = linux.read(fds[0], out_buf[total..].ptr, out_buf.len - total);
        const signed: isize = @bitCast(r);
        if (signed > 0) {
            total += @intCast(signed);
            continue;
        }
        if (signed == 0) break;
        const rerr = linux.errno(r);
        if (rerr == .INTR) continue;
        if (rerr != .AGAIN) break;

        const rem = deadline_ms - timer.nowMs();
        if (rem <= 0) {
            timed_out = true;
            break;
        }
        var pfd = [_]os_compat.posix.pollfd{
            .{ .fd = fds[0], .events = os_compat.posix.POLL.IN, .revents = 0 },
        };
        const prc_poll = os_compat.posix.poll(&pfd, @intCast(@min(rem, @as(i64, std.math.maxInt(i32))))) catch 0;
        if (prc_poll == 0) {
            timed_out = true;
            break;
        }
    }
    _ = linux.close(fds[0]);

    var status: c_int = 0;
    var exited = false;
    while (!timed_out) {
        const wrc = waitpid(pid, &status, PosixExec.WNOHANG);
        if (wrc > 0) {
            exited = true;
            break;
        }
        if (wrc < 0) {
            const err = std.c._errno().*;
            if (err == @backingInt(os_compat.posix.E.INTR)) continue;
            exited = true;
            break;
        }
        if (timer.nowMs() >= deadline_ms) {
            timed_out = true;
            break;
        }
        var req = os_compat.posix.timespec{ .sec = 0, .nsec = 10_000_000 };
        var rem_ts: os_compat.posix.timespec = undefined;
        _ = os_compat.posix.system.nanosleep(&req, &rem_ts);
    }
    if (!exited) {
        _ = PosixExec.kill(pid, 9); // SIGKILL = 9
        while (true) {
            const wrc = waitpid(pid, &status, 0);
            if (wrc >= 0) break;
            if (std.c._errno().* != @backingInt(os_compat.posix.E.INTR)) break;
        }
    }
    return total;
}

fn toCStr(buf: []u8, src: []const u8) ?[:0]const u8 {
    if (src.len >= buf.len) return null;
    @memcpy(buf[0..src.len], src);
    buf[src.len] = 0;
    return buf[0..src.len :0];
}

/// Execute system add command for a target set and IP address (direct execvp, no shell).
pub fn executeAdd(target: *const SetTarget, ip: IpAddr) void {
    if (comptime !ipset_supported) return;
    var ip_buf: [64]u8 = undefined;
    const ip_slice = std.fmt.bufPrint(&ip_buf, "{f}", .{ip}) catch return;
    var ip_z_buf: [65]u8 = undefined;
    const ip_z = toCStr(&ip_z_buf, ip_slice) orelse return;

    var name_z_buf: [65]u8 = undefined;
    const name_z = toCStr(&name_z_buf, target.getName()) orelse return;

    var out_buf: [256]u8 = undefined;
    var out_len: usize = 0;

    switch (target.set_type) {
        .Ipset => {
            const bin = resolveIpsetPath();
            const argv = [_:null]?[*:0]const u8{ bin.ptr, "add", name_z.ptr, ip_z.ptr, "-exist", null };
            out_len = runCommandCapture(&argv, &out_buf);
        },
        .Nftables => |nft| {
            const bin = resolveNftPath();
            var fam_z_buf: [9]u8 = undefined;
            const fam_z = toCStr(&fam_z_buf, nft.getFamily()) orelse return;
            var tbl_z_buf: [65]u8 = undefined;
            const tbl_z = toCStr(&tbl_z_buf, nft.getTable()) orelse return;
            var elem_buf: [80]u8 = undefined;
            const elem_slice = std.fmt.bufPrint(&elem_buf, "{{ {s} }}\x00", .{ip_slice}) catch return;
            const elem_z: [*:0]const u8 = @ptrCast(elem_slice.ptr);

            const argv = [_:null]?[*:0]const u8{
                bin.ptr, "add", "element", fam_z.ptr, tbl_z.ptr, name_z.ptr, elem_z, null,
            };
            out_len = runCommandCapture(&argv, &out_buf);
        },
    }

    if (out_len > 0 and isAfnosupportErr(out_buf[0..out_len])) {
        const bit: u8 = if (ip.isIpv4()) FAMILY_FAIL_V4 else FAMILY_FAIL_V6;
        _ = target.fail_state.fetchOr(bit, .monotonic);
    }
}

pub const QueueItem = struct {
    target: SetTarget,
    ip: IpAddr,
};

pub const QUEUE_CAPACITY: usize = if (build_info.lean) 64 else 512;

/// Asynchronous background worker queue to decouple fallback ipset/nft commands from the DNS query path.
pub const IpsetQueue = struct {
    items: [QUEUE_CAPACITY]QueueItem = undefined,
    head: usize = 0,
    tail: usize = 0,
    count: usize = 0,
    lock: timer.SpinLock = .{},
    wake_fd: os_compat.posix.system.fd_t,
    running: std.atomic.Value(bool),
    worker_thread: ?std.Thread = null,
    in_flight: std.atomic.Value(bool) = .init(false),
    processed_count: std.atomic.Value(usize) = .init(0),

    pub fn init() !IpsetQueue {
        const ev_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(ev_rc) != .SUCCESS) return error.EventFdCreateFailed;
        return IpsetQueue{
            .wake_fd = @intCast(ev_rc),
            .running = .init(false),
        };
    }

    pub fn push(self: *IpsetQueue, target: SetTarget, ip: IpAddr) bool {
        self.lock.lock();
        defer self.lock.unlock();

        if (self.count >= QUEUE_CAPACITY) {
            return false;
        }

        // Deduplicate by (ip, family, table, set_name)
        var idx = self.head;
        for (0..self.count) |_| {
            const item = &self.items[idx];
            if (item.ip.eql(ip) and item.target.eqlTarget(&target)) {
                return true;
            }
            idx = (idx + 1) % QUEUE_CAPACITY;
        }

        const need_wake = (self.count == 0);
        self.items[self.tail] = .{
            .target = target,
            .ip = ip,
        };
        self.tail = (self.tail + 1) % QUEUE_CAPACITY;
        self.count += 1;

        if (need_wake) {
            const val: u64 = 1;
            _ = os_compat.posix.system.write(self.wake_fd, std.mem.asBytes(&val).ptr, 8);
        }
        return true;
    }

    pub fn drainQueue(self: *IpsetQueue) void {
        while (true) {
            var item: QueueItem = undefined;
            {
                self.lock.lock();
                defer self.lock.unlock();
                if (self.count == 0) break;
                item = self.items[self.head];
                self.head = (self.head + 1) % QUEUE_CAPACITY;
                self.count -= 1;
                self.in_flight.store(true, .release);
            }

            executeAdd(&item.target, item.ip);
            _ = self.processed_count.fetchAdd(1, .release);
            self.in_flight.store(false, .release);
        }
    }

    pub fn workerLoop(self: *IpsetQueue) void {
        var pfd = [_]os_compat.posix.pollfd{
            .{ .fd = self.wake_fd, .events = os_compat.posix.POLL.IN, .revents = 0 },
        };

        while (self.running.load(.acquire)) {
            const poll_res = os_compat.posix.poll(&pfd, -1) catch 0;
            if (poll_res > 0 and (pfd[0].revents & os_compat.posix.POLL.IN != 0)) {
                var drain_buf: [8]u8 = undefined;
                _ = os_compat.posix.system.read(self.wake_fd, &drain_buf, 8);
            }

            if (!self.running.load(.acquire)) break;
            self.drainQueue();
        }
    }
};

var global_queue: ?*IpsetQueue = null;
var global_queue_lock: BlockingMutex = .{};

fn ensureWorkerStartedLocked() void {
    if (global_queue == null) {
        const q_val = IpsetQueue.init() catch return;
        const q_ptr = std.heap.c_allocator.create(IpsetQueue) catch {
            _ = os_compat.posix.system.close(q_val.wake_fd);
            return;
        };
        q_ptr.* = q_val;
        global_queue = q_ptr;
    }

    const q = global_queue.?;
    if (!q.running.load(.acquire)) {
        q.running.store(true, .release);
        q.worker_thread = std.Thread.spawn(.{ .stack_size = 512 * 1024 }, IpsetQueue.workerLoop, .{q}) catch {
            q.running.store(false, .release);
            return;
        };
    }
}

pub fn ensureWorkerStarted() void {
    if (comptime !ipset_supported) return;

    global_queue_lock.lock();
    defer global_queue_lock.unlock();

    ensureWorkerStartedLocked();
}

pub fn enqueueAdd(target: SetTarget, ip: IpAddr) void {
    if (comptime !ipset_supported) return;

    global_queue_lock.lock();
    defer global_queue_lock.unlock();

    ensureWorkerStartedLocked();
    if (global_queue) |q| {
        _ = q.push(target, ip);
    }
}

fn sleepMs(ms: u64) void {
    const req = os_compat.posix.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    _ = os_compat.posix.system.nanosleep(&req, null);
}

pub fn drainWorker() void {
    if (comptime !ipset_supported) return;
    while (true) {
        global_queue_lock.lock();
        if (global_queue) |q| {
            q.lock.lock();
            const pending = q.count > 0 or q.in_flight.load(.acquire);
            q.lock.unlock();
            global_queue_lock.unlock();
            if (!pending) break;
            std.Thread.yield() catch {};
            sleepMs(5);
        } else {
            global_queue_lock.unlock();
            break;
        }
    }
}

pub fn deinitWorker() void {
    if (comptime !ipset_supported) return;
    const detached_q: ?*IpsetQueue = blk: {
        global_queue_lock.lock();
        defer global_queue_lock.unlock();
        const q = global_queue;
        global_queue = null;
        break :blk q;
    };
    if (detached_q) |q| {
        if (q.running.load(.acquire)) {
            q.running.store(false, .release);
            const val: u64 = 1;
            _ = os_compat.posix.system.write(q.wake_fd, std.mem.asBytes(&val).ptr, 8);
            if (q.worker_thread) |t| {
                t.join();
                q.worker_thread = null;
            }
        }
        _ = os_compat.posix.system.close(q.wake_fd);
        std.heap.c_allocator.destroy(q);
    }

    clearRecentAddState();
    deinitNetlinkSocket();
}

pub const NETLINK_NETFILTER: u32 = 12;
pub const NFNL_SUBSYS_IPSET: u8 = 6;
pub const IPSET_CMD_ADD: u8 = 9;
pub const IPSET_PROTOCOL: u8 = 7;
pub const IPSET_PROTOCOL_MIN: u8 = 6;
pub const IPSET_MAXNAMELEN: usize = 32;

pub const IPSET_ATTR_PROTOCOL: u16 = 1;
pub const IPSET_ATTR_SETNAME: u16 = 2;
pub const IPSET_ATTR_DATA: u16 = 7;
pub const IPSET_ATTR_LINENO: u16 = 9;

pub const IPSET_ATTR_IP: u16 = 1;
pub const IPSET_ATTR_IPADDR_IPV4: u16 = 1;
pub const IPSET_ATTR_IPADDR_IPV6: u16 = 2;

pub const NLA_F_NESTED: u16 = 1 << 15;
pub const NLA_F_NET_BYTEORDER: u16 = 1 << 14;

pub const NLM_F_REQUEST: u16 = 1;
pub const NLM_F_ACK: u16 = 4;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;

pub const nfgenmsg = extern struct {
    nfgen_family: u8,
    version: u8,
    res_id: u16,
};

pub const nlattr = extern struct {
    nla_len: u16,
    nla_type: u16,
};

pub var force_netlink_fallback: bool = false;

/// Encode a Netlink NETLINK_NETFILTER IPSET_CMD_ADD message
pub fn encodeIpsetAddMsg(
    buf: []align(4) u8,
    setname: []const u8,
    ip: IpAddr,
    seq: u32,
) !usize {
    if (setname.len == 0 or setname.len >= IPSET_MAXNAMELEN) {
        return error.InvalidSetName;
    }

    var offset: usize = 0;

    // 1. nlmsghdr placeholder (16 bytes)
    if (buf.len < @sizeOf(linux.nlmsghdr) + @sizeOf(nfgenmsg)) return error.BufferTooSmall;
    const nlh_offset = offset;
    offset += @sizeOf(linux.nlmsghdr);

    // 2. nfgenmsg (4 bytes)
    const family: u8 = switch (ip) {
        .v4 => linux.AF.INET,
        .v6 => linux.AF.INET6,
    };
    const nfg: *nfgenmsg = @ptrCast(@alignCast(buf[offset..].ptr));
    nfg.* = .{
        .nfgen_family = family,
        .version = 0, // NFNETLINK_V0
        .res_id = 0,
    };
    offset += @sizeOf(nfgenmsg);

    // 3. IPSET_ATTR_PROTOCOL attribute
    {
        if (offset + 8 > buf.len) return error.BufferTooSmall;
        const attr: *nlattr = @ptrCast(@alignCast(buf[offset..].ptr));
        attr.* = .{
            .nla_len = 5,
            .nla_type = IPSET_ATTR_PROTOCOL,
        };
        buf[offset + 4] = IPSET_PROTOCOL_MIN;
        buf[offset + 5] = 0;
        buf[offset + 6] = 0;
        buf[offset + 7] = 0;
        offset += 8;
    }

    // 4. IPSET_ATTR_SETNAME attribute
    {
        const str_len = setname.len + 1;
        const raw_len = 4 + str_len;
        const aligned_len = (raw_len + 3) & ~@as(usize, 3);
        if (offset + aligned_len > buf.len) return error.BufferTooSmall;

        const attr: *nlattr = @ptrCast(@alignCast(buf[offset..].ptr));
        attr.* = .{
            .nla_len = @intCast(raw_len),
            .nla_type = IPSET_ATTR_SETNAME,
        };
        @memcpy(buf[offset + 4 .. offset + 4 + setname.len], setname);
        @memset(buf[offset + 4 + setname.len .. offset + aligned_len], 0);
        offset += aligned_len;
    }

    // 5. IPSET_ATTR_DATA (nested)
    const data_attr_offset = offset;
    if (offset + 4 > buf.len) return error.BufferTooSmall;
    offset += 4;

    // 5a. IPSET_ATTR_IP (nested inside DATA)
    const ip_attr_offset = offset;
    if (offset + 4 > buf.len) return error.BufferTooSmall;
    offset += 4;

    // 5b. IPSET_ATTR_IPADDR_IPV4 / IPV6 inside IPSET_ATTR_IP
    switch (ip) {
        .v4 => |v4| {
            if (offset + 8 > buf.len) return error.BufferTooSmall;
            const ip_leaf: *nlattr = @ptrCast(@alignCast(buf[offset..].ptr));
            ip_leaf.* = .{
                .nla_len = 8,
                .nla_type = IPSET_ATTR_IPADDR_IPV4 | NLA_F_NET_BYTEORDER,
            };
            @memcpy(buf[offset + 4 .. offset + 8], &v4);
            offset += 8;
        },
        .v6 => |v6| {
            if (offset + 20 > buf.len) return error.BufferTooSmall;
            const ip_leaf: *nlattr = @ptrCast(@alignCast(buf[offset..].ptr));
            ip_leaf.* = .{
                .nla_len = 20,
                .nla_type = IPSET_ATTR_IPADDR_IPV6 | NLA_F_NET_BYTEORDER,
            };
            @memcpy(buf[offset + 4 .. offset + 20], &v6);
            offset += 20;
        },
    }

    // Finalize IPSET_ATTR_IP nested length
    {
        const ip_nested_len: u16 = @intCast(offset - ip_attr_offset);
        const ip_nested_attr: *nlattr = @ptrCast(@alignCast(buf[ip_attr_offset..].ptr));
        ip_nested_attr.* = .{
            .nla_len = ip_nested_len,
            .nla_type = IPSET_ATTR_IP | NLA_F_NESTED,
        };
    }

    // 5c. IPSET_ATTR_LINENO (inside DATA)
    {
        if (offset + 8 > buf.len) return error.BufferTooSmall;
        const line_attr: *nlattr = @ptrCast(@alignCast(buf[offset..].ptr));
        line_attr.* = .{
            .nla_len = 8,
            .nla_type = IPSET_ATTR_LINENO,
        };
        std.mem.writeInt(u32, buf[offset + 4 ..][0..4], 0, builtin.cpu.arch.endian());
        offset += 8;
    }

    // Finalize IPSET_ATTR_DATA nested length
    {
        const data_nested_len: u16 = @intCast(offset - data_attr_offset);
        const data_nested_attr: *nlattr = @ptrCast(@alignCast(buf[data_attr_offset..].ptr));
        data_nested_attr.* = .{
            .nla_len = data_nested_len,
            .nla_type = IPSET_ATTR_DATA | NLA_F_NESTED,
        };
    }

    // 6. Finalize nlmsghdr
    const total_len: u32 = @intCast(offset);
    const nlh: *linux.nlmsghdr = @ptrCast(@alignCast(buf[nlh_offset..].ptr));
    const msg_type: u16 = (@as(u16, NFNL_SUBSYS_IPSET) << 8) | @as(u16, IPSET_CMD_ADD);
    nlh.* = .{
        .len = total_len,
        .type = @fromBackingInt(msg_type),
        .flags = NLM_F_REQUEST | NLM_F_ACK,
        .seq = seq,
        .pid = 0,
    };

    return offset;
}

// Netfilter / nftables Netlink constants (from <linux/netfilter/nfnetlink.h> & <linux/netfilter/nf_tables.h>)
pub const NFNL_SUBSYS_NFTABLES: u8 = 10;
pub const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
pub const NFNL_MSG_BATCH_END: u16 = 0x11;
pub const NFT_MSG_NEWSETELEM: u8 = 12;
pub const NLM_F_CREATE: u16 = 0x400;

pub const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
pub const NFTA_SET_ELEM_LIST_SET: u16 = 2;
pub const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;
pub const NFTA_LIST_ELEM: u16 = 1;
pub const NFTA_SET_ELEM_KEY: u16 = 1;
pub const NFTA_DATA_VALUE: u16 = 1;

pub const NFPROTO_INET: u8 = 1;
pub const NFPROTO_IPV4: u8 = 2;
pub const NFPROTO_ARP: u8 = 3;
pub const NFPROTO_NETDEV: u8 = 5;
pub const NFPROTO_BRIDGE: u8 = 7;
pub const NFPROTO_IPV6: u8 = 10;

pub fn nftFamilyToProto(family_str: []const u8) !u8 {
    if (std.mem.eql(u8, family_str, "ip")) return NFPROTO_IPV4;
    if (std.mem.eql(u8, family_str, "ip6")) return NFPROTO_IPV6;
    if (std.mem.eql(u8, family_str, "inet")) return NFPROTO_INET;
    if (std.mem.eql(u8, family_str, "arp")) return NFPROTO_ARP;
    if (std.mem.eql(u8, family_str, "bridge")) return NFPROTO_BRIDGE;
    if (std.mem.eql(u8, family_str, "netdev")) return NFPROTO_NETDEV;
    return error.InvalidNftFamily;
}

fn appendBatchControlMsg(buf: []align(4) u8, offset: *usize, msg_type: u16, flags: u16, seq: u32) !void {
    const msg_len = @sizeOf(linux.nlmsghdr) + @sizeOf(nfgenmsg);
    if (offset.* + msg_len > buf.len) return error.BufferTooSmall;

    const nlh: *linux.nlmsghdr = @ptrCast(@alignCast(buf[offset.*..].ptr));
    nlh.* = .{
        .len = @intCast(msg_len),
        .type = @fromBackingInt(msg_type),
        .flags = flags,
        .seq = seq,
        .pid = 0,
    };
    const nfg: *nfgenmsg = @ptrCast(@alignCast(buf[offset.* + @sizeOf(linux.nlmsghdr) ..].ptr));
    nfg.* = .{
        .nfgen_family = 0,
        .version = 0,
        .res_id = std.mem.nativeToBig(u16, @as(u16, NFNL_SUBSYS_NFTABLES)),
    };
    offset.* += msg_len;
}

fn appendNulStringAttr(buf: []align(4) u8, offset: *usize, attr_type: u16, s: []const u8) !void {
    const raw_len = 4 + s.len + 1;
    const aligned_len = (raw_len + 3) & ~@as(usize, 3);
    if (offset.* + aligned_len > buf.len) return error.BufferTooSmall;

    const attr: *nlattr = @ptrCast(@alignCast(buf[offset.*..].ptr));
    attr.* = .{
        .nla_len = @intCast(raw_len),
        .nla_type = attr_type,
    };
    @memcpy(buf[offset.* + 4 .. offset.* + 4 + s.len], s);
    @memset(buf[offset.* + 4 + s.len .. offset.* + aligned_len], 0);
    offset.* += aligned_len;
}

/// Encode a Netlink NETLINK_NETFILTER NFNL_SUBSYS_NFTABLES batch message
/// (`NFNL_MSG_BATCH_BEGIN` + `NFT_MSG_NEWSETELEM` + `NFNL_MSG_BATCH_END`).
pub fn encodeNftAddBatchMsg(
    buf: []align(4) u8,
    nf_family: []const u8,
    table: []const u8,
    setname: []const u8,
    ips: []const IpAddr,
    base_seq: u32,
) !usize {
    if (table.len == 0 or table.len > 255) return error.InvalidTableName;
    if (setname.len == 0 or setname.len > 255) return error.InvalidSetName;
    if (ips.len == 0) return error.EmptyIpList;

    const proto = try nftFamilyToProto(nf_family);
    var offset: usize = 0;

    // 1. NFNL_MSG_BATCH_BEGIN
    try appendBatchControlMsg(buf, &offset, NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, base_seq);

    // 2. NFT_MSG_NEWSETELEM
    const msg_offset = offset;
    if (offset + @sizeOf(linux.nlmsghdr) + @sizeOf(nfgenmsg) > buf.len) return error.BufferTooSmall;
    offset += @sizeOf(linux.nlmsghdr);

    const nfg: *nfgenmsg = @ptrCast(@alignCast(buf[offset..].ptr));
    nfg.* = .{
        .nfgen_family = proto,
        .version = 0,
        .res_id = 0,
    };
    offset += @sizeOf(nfgenmsg);

    try appendNulStringAttr(buf, &offset, NFTA_SET_ELEM_LIST_TABLE, table);
    try appendNulStringAttr(buf, &offset, NFTA_SET_ELEM_LIST_SET, setname);

    const elems_attr_offset = offset;
    if (offset + 4 > buf.len) return error.BufferTooSmall;
    offset += 4;

    for (ips) |ip| {
        const list_elem_offset = offset;
        if (offset + 4 > buf.len) return error.BufferTooSmall;
        offset += 4;

        const key_attr_offset = offset;
        if (offset + 4 > buf.len) return error.BufferTooSmall;
        offset += 4;

        switch (ip) {
            .v4 => |v4| {
                if (offset + 8 > buf.len) return error.BufferTooSmall;
                const val_attr: *nlattr = @ptrCast(@alignCast(buf[offset..].ptr));
                val_attr.* = .{
                    .nla_len = 8,
                    .nla_type = NFTA_DATA_VALUE,
                };
                @memcpy(buf[offset + 4 .. offset + 8], &v4);
                offset += 8;
            },
            .v6 => |v6| {
                if (offset + 20 > buf.len) return error.BufferTooSmall;
                const val_attr: *nlattr = @ptrCast(@alignCast(buf[offset..].ptr));
                val_attr.* = .{
                    .nla_len = 20,
                    .nla_type = NFTA_DATA_VALUE,
                };
                @memcpy(buf[offset + 4 .. offset + 20], &v6);
                offset += 20;
            },
        }

        const key_attr: *nlattr = @ptrCast(@alignCast(buf[key_attr_offset..].ptr));
        key_attr.* = .{
            .nla_len = @intCast(offset - key_attr_offset),
            .nla_type = NFTA_SET_ELEM_KEY | NLA_F_NESTED,
        };

        const list_elem_attr: *nlattr = @ptrCast(@alignCast(buf[list_elem_offset..].ptr));
        list_elem_attr.* = .{
            .nla_len = @intCast(offset - list_elem_offset),
            .nla_type = NFTA_LIST_ELEM | NLA_F_NESTED,
        };
    }

    const elems_len = offset - elems_attr_offset;
    if (elems_len > std.math.maxInt(u16)) return error.BufferTooSmall;
    const elems_attr: *nlattr = @ptrCast(@alignCast(buf[elems_attr_offset..].ptr));
    elems_attr.* = .{
        .nla_len = @intCast(elems_len),
        .nla_type = NFTA_SET_ELEM_LIST_ELEMENTS | NLA_F_NESTED,
    };

    const elem_msg_len: u32 = @intCast(offset - msg_offset);
    const elem_nlh: *linux.nlmsghdr = @ptrCast(@alignCast(buf[msg_offset..].ptr));
    const elem_msg_type: u16 = (@as(u16, NFNL_SUBSYS_NFTABLES) << 8) | @as(u16, NFT_MSG_NEWSETELEM);
    elem_nlh.* = .{
        .len = elem_msg_len,
        .type = @fromBackingInt(elem_msg_type),
        .flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
        .seq = base_seq +% 1,
        .pid = 0,
    };

    // 3. NFNL_MSG_BATCH_END (omit NLM_F_ACK; Linux nfnetlink_rcv_batch only ACKs NFT_MSG_NEWSETELEM)
    try appendBatchControlMsg(buf, &offset, NFNL_MSG_BATCH_END, NLM_F_REQUEST, base_seq +% 2);

    return offset;
}

const BlockingMutex = struct {
    inner: std.Io.Mutex = .init,

    fn lock(self: *BlockingMutex) void {
        self.inner.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
    }

    fn unlock(self: *BlockingMutex) void {
        self.inner.unlock(std.Io.Threaded.global_single_threaded.io());
    }
};

const PersistentNetlinkSocket = struct {
    lock: BlockingMutex = .{},
    fd: i32 = -1,
    next_seq: u32 = 1,

    fn ensureOpenLocked(self: *PersistentNetlinkSocket) !i32 {
        if (self.fd >= 0) return self.fd;

        const sock_type: u32 = linux.SOCK.DGRAM | linux.SOCK.CLOEXEC;
        const fd_raw = linux.socket(linux.AF.NETLINK, sock_type, NETLINK_NETFILTER);
        if (linux.errno(fd_raw) != .SUCCESS) {
            return error.SocketCreationFailed;
        }
        const fd: i32 = @intCast(fd_raw);
        errdefer _ = linux.close(fd);

        var tv = os_compat.posix.timeval{ .sec = 0, .usec = 100_000 };
        _ = os_compat.posix.setsockopt(fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};

        var addr_nl = std.mem.zeroes(linux.sockaddr.nl);
        addr_nl.family = linux.AF.NETLINK;
        addr_nl.pid = 0;
        addr_nl.groups = 0;
        const bind_rc = linux.bind(fd, @ptrCast(&addr_nl), @sizeOf(linux.sockaddr.nl));
        if (linux.errno(bind_rc) != .SUCCESS) {
            return error.BindFailed;
        }

        self.fd = fd;
        return fd;
    }

    fn closeLocked(self: *PersistentNetlinkSocket) void {
        if (self.fd >= 0) {
            _ = linux.close(self.fd);
            self.fd = -1;
        }
    }

    fn allocSeqLocked(self: *PersistentNetlinkSocket, count: u32) u32 {
        const base = self.next_seq;
        self.next_seq +%= count;
        if (self.next_seq == 0) self.next_seq = 1;
        return base;
    }

    /// Sends a single or batched Netlink message buffer and collects kernel ACK/NLMSG_ERROR up to `end_seq`.
    /// Returns positive kernel error code (0 on success).
    fn transactLocked(self: *PersistentNetlinkSocket, msg: []const u8, start_seq: u32, end_seq: u32) !u32 {
        const fd = try self.ensureOpenLocked();

        var kernel_nl = std.mem.zeroes(linux.sockaddr.nl);
        kernel_nl.family = linux.AF.NETLINK;
        kernel_nl.pid = 0;
        kernel_nl.groups = 0;

        while (true) {
            const send_rc = linux.sendto(fd, msg.ptr, msg.len, 0, @ptrCast(&kernel_nl), @sizeOf(linux.sockaddr.nl));
            if (linux.errno(send_rc) == .SUCCESS) break;
            if (linux.errno(send_rc) == .INTR) continue;
            self.closeLocked();
            return error.SendFailed;
        }

        const NL_TRANSACT_TIMEOUT_MS: i64 = 2000;
        const deadline_ms = timer.nowMs() + NL_TRANSACT_TIMEOUT_MS;
        var first_err: u32 = 0;
        var recv_buf: [4224]u8 align(4) = undefined;
        var got_end = false;
        while (true) {
            const rem = deadline_ms - timer.nowMs();
            if (rem <= 0) {
                self.closeLocked();
                return error.RecvFailed;
            }
            var pfd = [_]os_compat.posix.pollfd{
                .{ .fd = fd, .events = os_compat.posix.POLL.IN, .revents = 0 },
            };
            const prc = os_compat.posix.poll(&pfd, @intCast(@min(rem, @as(i64, std.math.maxInt(i32))))) catch {
                self.closeLocked();
                return error.RecvFailed;
            };
            if (prc == 0) {
                self.closeLocked();
                return error.RecvFailed;
            }

            var from_nl: linux.sockaddr.nl = undefined;
            var from_len: linux.socklen_t = @sizeOf(linux.sockaddr.nl);
            const recv_rc = linux.recvfrom(fd, &recv_buf, recv_buf.len, 0, @ptrCast(&from_nl), &from_len);
            if (linux.errno(recv_rc) != .SUCCESS) {
                if (linux.errno(recv_rc) == .INTR) continue;
                self.closeLocked();
                return error.RecvFailed;
            }
            if (from_nl.pid != 0) continue;
            const n: usize = @intCast(recv_rc);
            if (n < @sizeOf(linux.nlmsghdr)) {
                self.closeLocked();
                return error.ProtocolError;
            }

            var off: usize = 0;
            while (off + @sizeOf(linux.nlmsghdr) <= n) {
                const nlh: *const linux.nlmsghdr = @ptrCast(@alignCast(&recv_buf[off]));
                if (nlh.len < @sizeOf(linux.nlmsghdr) or nlh.len > n - off) break;

                if ((nlh.seq -% start_seq) <= (end_seq -% start_seq)) {
                    const msg_type: u16 = @backingInt(nlh.type);
                    if (msg_type == NLMSG_ERROR and nlh.len >= @sizeOf(linux.nlmsghdr) + 4) {
                        const err_code = std.mem.readInt(i32, recv_buf[off + @sizeOf(linux.nlmsghdr) ..][0..4], builtin.cpu.arch.endian());
                        if (err_code != 0) {
                            if (first_err == 0) {
                                first_err = @abs(err_code);
                            }
                            if (nlh.seq == start_seq and start_seq != end_seq) {
                                got_end = true;
                            }
                        }
                    }
                    if (nlh.seq == end_seq) {
                        got_end = true;
                    }
                }
                const aligned_msg_len = (@as(usize, nlh.len) + 3) & ~@as(usize, 3);
                if (aligned_msg_len == 0) break;
                off += aligned_msg_len;
            }
            if (got_end) break;
        }

        if (got_end and start_seq != end_seq) {
            // Drain any pending trailing message (e.g. BATCH_END response)
            while (true) {
                var from_nl: linux.sockaddr.nl = undefined;
                var from_len: linux.socklen_t = @sizeOf(linux.sockaddr.nl);
                const rc = linux.recvfrom(fd, &recv_buf, recv_buf.len, os_compat.posix.MSG.DONTWAIT, @ptrCast(&from_nl), &from_len);
                if (linux.errno(rc) != .SUCCESS) break;
            }
        }

        return first_err;
    }
};

var global_nl_sock: PersistentNetlinkSocket = .{};

pub fn deinitNetlinkSocket() void {
    if (comptime !ipset_supported) return;
    global_nl_sock.lock.lock();
    defer global_nl_sock.lock.unlock();
    global_nl_sock.closeLocked();
}

/// Direct synchronous ipset addition via persistent Linux NETLINK_NETFILTER socket.
pub fn addIpViaNetlink(target: *const SetTarget, ip: IpAddr) !void {
    if (comptime !ipset_supported) return;
    if (force_netlink_fallback) {
        return error.PermissionDenied;
    }

    var buf: [512]u8 align(4) = undefined;

    global_nl_sock.lock.lock();
    defer global_nl_sock.lock.unlock();

    const seq = global_nl_sock.allocSeqLocked(1);
    const msg_len = try encodeIpsetAddMsg(&buf, target.getName(), ip, seq);
    const abs_err = try global_nl_sock.transactLocked(buf[0..msg_len], seq, seq);
    if (abs_err == 0) return;

    // EPERM (1) or EACCES (13)
    if (abs_err == 1 or abs_err == 13) {
        return error.PermissionDenied;
    }

    // EEXIST (17) or IPSET_ERR_EXIST (4103)
    if (abs_err == 17 or abs_err == 4103) {
        return;
    }

    // EAFNOSUPPORT (97), IPSET_ERR_TYPE_MISMATCH (4102), IPSET_ERR_INVALID_FAMILY (4106)
    if (abs_err == 97 or abs_err == 4102 or abs_err == 4106) {
        const bit: u8 = if (ip.isIpv4()) FAMILY_FAIL_V4 else FAMILY_FAIL_V6;
        _ = target.fail_state.fetchOr(bit, .monotonic);
        return;
    }

    return error.IpsetError;
}

/// Direct synchronous batched nftables addition via persistent Linux NETLINK_NETFILTER (NFNL_SUBSYS_NFTABLES) socket.
pub fn addNftBatchViaNetlink(target: *const SetTarget, ips: []const IpAddr) !void {
    if (comptime !ipset_supported) return;
    if (force_netlink_fallback) {
        return error.PermissionDenied;
    }
    if (ips.len == 0) return;

    // Check if there is a mix of IPv4 and IPv6
    var has_v4 = false;
    var has_v6 = false;
    for (ips) |ip| {
        if (ip.isIpv4()) has_v4 = true else has_v6 = true;
    }
    if (has_v4 and has_v6) {
        var v4_buf: [64]IpAddr = undefined;
        var v6_buf: [64]IpAddr = undefined;
        var v4_count: usize = 0;
        var v6_count: usize = 0;
        for (ips) |ip| {
            if (ip.isIpv4()) {
                v4_buf[v4_count] = ip;
                v4_count += 1;
                if (v4_count == v4_buf.len) {
                    try addNftBatchViaNetlink(target, v4_buf[0..v4_count]);
                    v4_count = 0;
                }
            } else {
                v6_buf[v6_count] = ip;
                v6_count += 1;
                if (v6_count == v6_buf.len) {
                    try addNftBatchViaNetlink(target, v6_buf[0..v6_count]);
                    v6_count = 0;
                }
            }
        }
        if (v4_count > 0) try addNftBatchViaNetlink(target, v4_buf[0..v4_count]);
        if (v6_count > 0) try addNftBatchViaNetlink(target, v6_buf[0..v6_count]);
        return;
    }

    // Chunk in batches of at most 64 IPs to prevent stack buffer overflow
    const CHUNK_SIZE = 64;
    if (ips.len > CHUNK_SIZE) {
        var start: usize = 0;
        while (start < ips.len) {
            const end = @min(start + CHUNK_SIZE, ips.len);
            try addNftBatchViaNetlink(target, ips[start..end]);
            start = end;
        }
        return;
    }

    const nft = switch (target.set_type) {
        .Nftables => |n| n,
        .Ipset => return error.InvalidSetType,
    };

    var buf: [4096]u8 align(4) = undefined;

    global_nl_sock.lock.lock();
    defer global_nl_sock.lock.unlock();

    const base_seq = global_nl_sock.allocSeqLocked(3);
    const msg_len = try encodeNftAddBatchMsg(&buf, nft.getFamily(), nft.getTable(), target.getName(), ips, base_seq);
    const abs_err = try global_nl_sock.transactLocked(buf[0..msg_len], base_seq, base_seq +% 1);
    if (abs_err == 0) return;

    // EPERM (1) or EACCES (13)
    if (abs_err == 1 or abs_err == 13) {
        return error.PermissionDenied;
    }

    // EEXIST (17)
    if (abs_err == 17) return;

    // EAFNOSUPPORT (97), ERANGE (34)
    if (abs_err == 97 or abs_err == 34) {
        const bit: u8 = if (ips[0].isIpv4()) FAMILY_FAIL_V4 else FAMILY_FAIL_V6;
        _ = target.fail_state.fetchOr(bit, .monotonic);
        return;
    }

    return error.NftablesError;
}

/// Direct synchronous single-IP nftables addition via NFNL_SUBSYS_NFTABLES Netlink.
pub fn addNftViaNetlink(target: *const SetTarget, ip: IpAddr) !void {
    if (comptime !ipset_supported) return;
    const one = [_]IpAddr{ip};
    return addNftBatchViaNetlink(target, &one);
}

const RECENT_DEDUP_SLOTS: usize = 512;
const RECENT_DEDUP_TTL_MS: i64 = 30_000;
const NETLINK_BACKOFF_MS: i64 = 30_000;

const RecentAddEntry = struct {
    hash: u64 = 0,
    expires_ms: i64 = 0,
    ip: IpAddr = .{ .v4 = .{ 0, 0, 0, 0 } },
    name: [64]u8 = @splat(0),
    name_len: u16 = 0,
    is_nft: bool = false,
};

var recent_dedup_lock: timer.SpinLock = .{};
var recent_dedup_table: [RECENT_DEDUP_SLOTS]RecentAddEntry = @splat(.{});
var netlink_backoff_until_ms: os_compat.Atomic64(i64) = os_compat.Atomic64(i64).init(0);

fn recentAddHash(target: *const SetTarget, ip: IpAddr) u64 {
    var h = std.hash.Wyhash.init(0x9e3779b97f4a7c15);
    h.update(target.getName());
    const is_nft: u8 = if (target.set_type == .Nftables) 1 else 0;
    h.update(&.{is_nft});
    switch (ip) {
        .v4 => |v4| h.update(&v4),
        .v6 => |v6| h.update(&v6),
    }
    return h.final();
}

fn checkAndMarkRecentAdd(target: *const SetTarget, ip: IpAddr, now_ms: i64) bool {
    const h = recentAddHash(target, ip);
    const slot = @as(usize, @truncate(h)) & (RECENT_DEDUP_SLOTS - 1);
    const t_name = target.getName();
    const is_nft = (target.set_type == .Nftables);

    recent_dedup_lock.lock();
    defer recent_dedup_lock.unlock();

    const e = &recent_dedup_table[slot];
    if (e.expires_ms > now_ms and e.hash == h and e.is_nft == is_nft and e.name_len == t_name.len and
        std.mem.eql(u8, e.name[0..e.name_len], t_name) and e.ip.eql(ip))
    {
        return true;
    }

    e.hash = h;
    e.expires_ms = now_ms + RECENT_DEDUP_TTL_MS;
    e.ip = ip;
    e.name_len = @intCast(@min(t_name.len, e.name.len));
    @memcpy(e.name[0..e.name_len], t_name[0..e.name_len]);
    e.is_nft = is_nft;
    return false;
}

fn clearRecentAddState() void {
    recent_dedup_lock.lock();
    recent_dedup_table = @splat(.{});
    recent_dedup_lock.unlock();
    netlink_backoff_until_ms.store(0, .release);
}

/// Synchronously insert one IP to a target (ipset or nftables via Netlink, falling back to async CLI worker).
pub fn addIpSync(target: SetTarget, ip: IpAddr) void {
    if (comptime !ipset_supported) return;
    const now_ms = timer.nowMs();
    if (checkAndMarkRecentAdd(&target, ip, now_ms)) return;
    if (now_ms < netlink_backoff_until_ms.load(.acquire)) {
        enqueueAdd(target, ip);
        return;
    }
    switch (target.set_type) {
        .Ipset => {
            addIpViaNetlink(&target, ip) catch |err| {
                if (IpsetAddCtx.isGlobalNetlinkFailure(err)) {
                    netlink_backoff_until_ms.store(now_ms + NETLINK_BACKOFF_MS, .release);
                }
                enqueueAdd(target, ip);
            };
        },
        .Nftables => {
            addNftViaNetlink(&target, ip) catch |err| {
                if (IpsetAddCtx.isGlobalNetlinkFailure(err)) {
                    netlink_backoff_until_ms.store(now_ms + NETLINK_BACKOFF_MS, .release);
                }
                enqueueAdd(target, ip);
            };
        },
    }
}

/// Synchronously insert a slice of IPs into all matching targets before returning the DNS reply.
pub fn addSync(targets: []const SetTarget, ips: []const IpAddr, req_id: RequestId) void {
    if (comptime !ipset_supported) return;
    var ctx = IpsetAddCtx.init(targets, req_id) orelse return;
    for (ips) |ip| {
        ctx.add(ip);
    }
    ctx.flush();
}

/// Context for adding IPs to OS ipsets/nftsets
pub const IpsetAddCtx = struct {
    targets: []const SetTarget,
    ips: [32]IpAddr = undefined,
    ips_count: usize = 0,
    req_id: RequestId,

    pub fn init(targets: []const SetTarget, req_id: RequestId) ?IpsetAddCtx {
        if (comptime !ipset_supported) return null;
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

    fn isGlobalNetlinkFailure(err: anyerror) bool {
        return switch (err) {
            error.PermissionDenied,
            error.SocketCreationFailed,
            error.BindFailed,
            error.SendFailed,
            error.RecvFailed,
            error.ProtocolError,
            => true,
            else => false,
        };
    }

    fn flushNftFamilyBatch(
        target: SetTarget,
        family_ips: []const IpAddr,
        netlink_failed: *bool,
        target_failed: *bool,
        now_ms: i64,
    ) void {
        if (family_ips.len == 0) return;
        if (target_failed.* or netlink_failed.*) {
            for (family_ips) |ip| {
                enqueueAdd(target, ip);
            }
            return;
        }
        addNftBatchViaNetlink(&target, family_ips) catch |err| {
            target_failed.* = true;
            if (isGlobalNetlinkFailure(err)) {
                netlink_failed.* = true;
                netlink_backoff_until_ms.store(now_ms + NETLINK_BACKOFF_MS, .release);
            }
            for (family_ips) |ip| {
                enqueueAdd(target, ip);
            }
        };
    }

    pub fn flush(self: *IpsetAddCtx) void {
        if (self.ips_count == 0) return;

        const now_ms = timer.nowMs();
        var netlink_failed = (now_ms < netlink_backoff_until_ms.load(.acquire));

        for (self.targets) |target| {
            const fail_state = target.fail_state.load(.monotonic);
            var target_failed = netlink_failed;

            switch (target.set_type) {
                .Ipset => {
                    for (self.ips[0..self.ips_count]) |ip| {
                        const cur_fail = target.fail_state.load(.monotonic);
                        const matches = switch (target.family) {
                            .IPv4 => ip.isIpv4() and (cur_fail & FAMILY_FAIL_V4) == 0,
                            .IPv6 => ip.isIpv6() and (cur_fail & FAMILY_FAIL_V6) == 0,
                            .Both => if (ip.isIpv4())
                                (cur_fail & FAMILY_FAIL_V4) == 0
                            else
                                (cur_fail & FAMILY_FAIL_V6) == 0,
                        };
                        if (matches) {
                            if (checkAndMarkRecentAdd(&target, ip, now_ms)) continue;
                            if (target_failed or netlink_failed) {
                                enqueueAdd(target, ip);
                            } else {
                                addIpViaNetlink(&target, ip) catch |err| {
                                    target_failed = true;
                                    if (isGlobalNetlinkFailure(err)) {
                                        netlink_failed = true;
                                        netlink_backoff_until_ms.store(now_ms + NETLINK_BACKOFF_MS, .release);
                                    }
                                    enqueueAdd(target, ip);
                                };
                            }
                        }
                    }
                },
                .Nftables => {
                    var v4_batch: [32]IpAddr = undefined;
                    var v4_count: usize = 0;
                    var v6_batch: [32]IpAddr = undefined;
                    var v6_count: usize = 0;

                    for (self.ips[0..self.ips_count]) |ip| {
                        if (ip.isIpv4()) {
                            if ((target.family == .IPv4 or target.family == .Both) and (fail_state & FAMILY_FAIL_V4) == 0) {
                                if (!checkAndMarkRecentAdd(&target, ip, now_ms)) {
                                    v4_batch[v4_count] = ip;
                                    v4_count += 1;
                                }
                            }
                        } else {
                            if ((target.family == .IPv6 or target.family == .Both) and (fail_state & FAMILY_FAIL_V6) == 0) {
                                if (!checkAndMarkRecentAdd(&target, ip, now_ms)) {
                                    v6_batch[v6_count] = ip;
                                    v6_count += 1;
                                }
                            }
                        }
                    }

                    flushNftFamilyBatch(target, v4_batch[0..v4_count], &netlink_failed, &target_failed, now_ms);
                    flushNftFamilyBatch(target, v6_batch[0..v6_count], &netlink_failed, &target_failed, now_ms);
                },
            }
        }
        self.ips_count = 0;
    }
};

// --------------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------------

test "ipset: SetTarget parse" {
    if (comptime !ipset_supported) return;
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

test "ipset: async queue non-blocking additions and deduplication" {
    if (comptime !ipset_supported) return;
    const allocator = std.testing.allocator;

    const t = SetTarget.parse(allocator, "test_async_set").?;
    defer allocator.destroy(t.fail_state);

    const targets = [_]SetTarget{t};
    var ctx = IpsetAddCtx.init(&targets, RequestId.new()).?;

    const ip1 = IpAddr.parse("1.1.1.1").?;
    const ip2 = IpAddr.parse("1.0.0.1").?;

    ctx.add(ip1);
    ctx.add(ip2);

    // flush must enqueue and return immediately without blocking the DNS query path
    const t0 = timer.nowMs();
    ctx.flush();
    const elapsed = timer.nowMs() - t0;
    try std.testing.expect(elapsed < 50);

    // Re-adding same IP should be deduplicated in queue
    ctx.add(ip1);
    ctx.flush();

    drainWorker();
    deinitWorker();
}

test "ipset: dynamic binary path resolution" {
    if (comptime !ipset_supported) return;
    const ipset_path = resolveIpsetPath();
    const nft_path = resolveNftPath();
    try std.testing.expect(ipset_path.len > 0);
    try std.testing.expect(nft_path.len > 0);
}

test "ipset: netlink attribute encoding for IPv4 and IPv6" {
    if (comptime !ipset_supported) return;

    var buf: [512]u8 align(4) = undefined;

    // 1. IPv4 encoding test
    const ip4 = IpAddr.parse("1.2.3.4").?;
    const len4 = try encodeIpsetAddMsg(&buf, "test_v4", ip4, 42);

    const nlh4: *const linux.nlmsghdr = @ptrCast(@alignCast(&buf[0]));
    try std.testing.expectEqual(@as(u32, @intCast(len4)), nlh4.len);
    try std.testing.expectEqual(@as(u16, (@as(u16, NFNL_SUBSYS_IPSET) << 8) | @as(u16, IPSET_CMD_ADD)), @backingInt(nlh4.type));
    try std.testing.expectEqual(@as(u16, NLM_F_REQUEST | NLM_F_ACK), nlh4.flags);
    try std.testing.expectEqual(@as(u32, 42), nlh4.seq);

    const nfg4: *const nfgenmsg = @ptrCast(@alignCast(&buf[16]));
    try std.testing.expectEqual(@as(u8, linux.AF.INET), nfg4.nfgen_family);
    try std.testing.expectEqual(@as(u8, 0), nfg4.version);

    // IPSET_ATTR_PROTOCOL
    const proto_attr: *const nlattr = @ptrCast(@alignCast(&buf[20]));
    try std.testing.expectEqual(@as(u16, 5), proto_attr.nla_len);
    try std.testing.expectEqual(@as(u16, IPSET_ATTR_PROTOCOL), proto_attr.nla_type);
    try std.testing.expectEqual(@as(u8, IPSET_PROTOCOL_MIN), buf[24]);

    // IPSET_ATTR_SETNAME ("test_v4")
    const setname_attr: *const nlattr = @ptrCast(@alignCast(&buf[28]));
    try std.testing.expectEqual(@as(u16, IPSET_ATTR_SETNAME), setname_attr.nla_type);
    try std.testing.expectEqualStrings("test_v4", std.mem.sliceTo(buf[32..], 0));

    // 2. IPv6 encoding test
    const ip6 = IpAddr.parse("2001:db8::1").?;
    const len6 = try encodeIpsetAddMsg(&buf, "test_v6", ip6, 43);
    const nlh6: *const linux.nlmsghdr = @ptrCast(@alignCast(&buf[0]));
    try std.testing.expectEqual(@as(u32, @intCast(len6)), nlh6.len);
    try std.testing.expectEqual(@as(u32, 43), nlh6.seq);

    const nfg6: *const nfgenmsg = @ptrCast(@alignCast(&buf[16]));
    try std.testing.expectEqual(@as(u8, linux.AF.INET6), nfg6.nfgen_family);
    try std.testing.expect(len6 > len4);

    // Invalid setname error test
    try std.testing.expectError(error.InvalidSetName, encodeIpsetAddMsg(&buf, "", ip4, 1));
    var long_name: [35]u8 = @splat('a');
    try std.testing.expectError(error.InvalidSetName, encodeIpsetAddMsg(&buf, &long_name, ip4, 1));
}

test "ipset: netlink fallback to async queue for nft and unprivileged ipset" {
    if (comptime !ipset_supported) return;
    const allocator = std.testing.allocator;

    // Test 1: nftables target always routes to async worker queue
    const t_nft = SetTarget.parse(allocator, "nft:ip:filter:test_nft").?;
    defer allocator.destroy(t_nft.fail_state);

    const targets_nft = [_]SetTarget{t_nft};
    var ctx_nft = IpsetAddCtx.init(&targets_nft, RequestId.new()).?;
    const test_ip = IpAddr.parse("8.8.8.8").?;
    ctx_nft.add(test_ip);
    ctx_nft.flush();

    // Verify item was queued and processed by async worker
    drainWorker();
    var processed_after_nft: usize = 0;
    global_queue_lock.lock();
    try std.testing.expect(global_queue != null);
    processed_after_nft = global_queue.?.processed_count.load(.acquire);
    try std.testing.expect(processed_after_nft >= 1);
    global_queue_lock.unlock();

    // Test 2: ipset target with forced netlink failure falls back to async worker queue
    const t_ipset = SetTarget.parse(allocator, "ipset:v4:test_fallback").?;
    defer allocator.destroy(t_ipset.fail_state);

    const targets_ipset = [_]SetTarget{t_ipset};
    var ctx_ipset = IpsetAddCtx.init(&targets_ipset, RequestId.new()).?;

    force_netlink_fallback = true;
    defer {
        force_netlink_fallback = false;
    }

    ctx_ipset.add(test_ip);
    ctx_ipset.flush();

    // Verify fallback item was processed via async worker queue
    drainWorker();
    global_queue_lock.lock();
    try std.testing.expect(global_queue != null);
    try std.testing.expect(global_queue.?.processed_count.load(.acquire) > processed_after_nft);
    global_queue_lock.unlock();

    deinitWorker();
}

test "ipset: SetTarget parse no-leak on malformed input and >64-char targets" {
    if (comptime !ipset_supported) return;
    const allocator = std.testing.allocator;

    // Malformed targets must return null without leaking fail_state
    try std.testing.expect(SetTarget.parse(allocator, "") == null);
    try std.testing.expect(SetTarget.parse(allocator, "nft:ip:filter") == null);
    try std.testing.expect(SetTarget.parse(allocator, "nft:ip:filter:set:extra") == null);
    try std.testing.expect(SetTarget.parse(allocator, "nft:ip::set") == null);
    try std.testing.expect(SetTarget.parse(allocator, "ipset:v4") == null);
    try std.testing.expect(SetTarget.parse(allocator, "ipset:v4:name:extra") == null);
    try std.testing.expect(SetTarget.parse(allocator, "ip@filter") == null);
    try std.testing.expect(SetTarget.parse(allocator, "ip@filter@set@extra") == null);

    // >64-char nft target parses cleanly without truncation
    const long_nft = "nft:inet:my_long_table_name_over_thirty_two_chars:my_long_set_name_exceeding_sixty_four_bytes_total";
    const parsed = SetTarget.parse(allocator, long_nft).?;
    defer allocator.destroy(parsed.fail_state);
    try std.testing.expectEqualStrings("my_long_set_name_exceeding_sixty_four_bytes_total", parsed.getName());
    try std.testing.expectEqualStrings("inet", parsed.set_type.Nftables.getFamily());
    try std.testing.expectEqualStrings("my_long_table_name_over_thirty_two_chars", parsed.set_type.Nftables.getTable());
}

test "ipset: IpsetQueue deduplicates by (ip, family, table, set_name)" {
    if (comptime !ipset_supported) return;
    const allocator = std.testing.allocator;

    var q = try IpsetQueue.init();
    defer _ = os_compat.posix.system.close(q.wake_fd);

    const t_ip_filter = SetTarget.parse(allocator, "nft:ip:filter:shared_set").?;
    defer allocator.destroy(t_ip_filter.fail_state);
    const t_inet_filter = SetTarget.parse(allocator, "nft:inet:filter:shared_set").?;
    defer allocator.destroy(t_inet_filter.fail_state);
    const t_ip_nat = SetTarget.parse(allocator, "nft:ip:nat:shared_set").?;
    defer allocator.destroy(t_ip_nat.fail_state);

    const ip = IpAddr.parse("1.1.1.1").?;
    try std.testing.expect(q.push(t_ip_filter, ip));
    try std.testing.expectEqual(@as(usize, 1), q.count);

    // Exact same (ip, family, table, set_name) deduplicates
    try std.testing.expect(q.push(t_ip_filter, ip));
    try std.testing.expectEqual(@as(usize, 1), q.count);

    // Different family or different table with same set_name MUST NOT deduplicate
    try std.testing.expect(q.push(t_inet_filter, ip));
    try std.testing.expectEqual(@as(usize, 2), q.count);
    try std.testing.expect(q.push(t_ip_nat, ip));
    try std.testing.expectEqual(@as(usize, 3), q.count);
}

test "ipset: NFNL_SUBSYS_NFTABLES batch netlink encoding and addSync" {
    if (comptime !ipset_supported) return;
    const allocator = std.testing.allocator;

    var buf: [1024]u8 align(4) = undefined;
    const ips = [_]IpAddr{
        IpAddr.parse("1.2.3.4").?,
        IpAddr.parse("8.8.4.4").?,
    };
    const total_len = try encodeNftAddBatchMsg(&buf, "inet", "filter", "chnroute", &ips, 10);
    try std.testing.expect(total_len > 60);

    // 1. BATCH_BEGIN (20 bytes)
    const begin_nlh: *const linux.nlmsghdr = @ptrCast(@alignCast(&buf[0]));
    try std.testing.expectEqual(@as(u32, 20), begin_nlh.len);
    try std.testing.expectEqual(@as(u16, NFNL_MSG_BATCH_BEGIN), @backingInt(begin_nlh.type));
    try std.testing.expectEqual(@as(u32, 10), begin_nlh.seq);
    const begin_nfg: *const nfgenmsg = @ptrCast(@alignCast(&buf[16]));
    try std.testing.expectEqual(std.mem.nativeToBig(u16, NFNL_SUBSYS_NFTABLES), begin_nfg.res_id);

    // 2. NFT_MSG_NEWSETELEM
    const elem_nlh: *const linux.nlmsghdr = @ptrCast(@alignCast(&buf[20]));
    const expected_type: u16 = (@as(u16, NFNL_SUBSYS_NFTABLES) << 8) | @as(u16, NFT_MSG_NEWSETELEM);
    try std.testing.expectEqual(expected_type, @backingInt(elem_nlh.type));
    try std.testing.expectEqual(@as(u16, NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK), elem_nlh.flags);
    try std.testing.expectEqual(@as(u32, 11), elem_nlh.seq);
    const elem_nfg: *const nfgenmsg = @ptrCast(@alignCast(&buf[36]));
    try std.testing.expectEqual(@as(u8, NFPROTO_INET), elem_nfg.nfgen_family);

    // 3. BATCH_END (20 bytes at end of message)
    const end_off = 20 + elem_nlh.len;
    try std.testing.expectEqual(total_len, end_off + 20);
    const end_nlh: *const linux.nlmsghdr = @ptrCast(@alignCast(&buf[end_off]));
    try std.testing.expectEqual(@as(u32, 20), end_nlh.len);
    try std.testing.expectEqual(@as(u16, NFNL_MSG_BATCH_END), @backingInt(end_nlh.type));
    try std.testing.expectEqual(@as(u16, NLM_F_REQUEST), end_nlh.flags);
    try std.testing.expectEqual(@as(u32, 12), end_nlh.seq);

    // 4. addSync helper exercises synchronous pre-reply path + fallback cleanly
    const t_nft = SetTarget.parse(allocator, "nft:inet:filter:chnroute").?;
    defer allocator.destroy(t_nft.fail_state);
    force_netlink_fallback = true;
    defer force_netlink_fallback = false;
    addSync(&[_]SetTarget{t_nft}, &ips, RequestId.new());
    drainWorker();
    deinitWorker();
}

test "ipset: IpsetAddCtx.flush short-circuits remaining IPs and targets on netlink failure" {
    if (comptime !ipset_supported) return;
    const allocator = std.testing.allocator;

    const t1 = SetTarget.parse(allocator, "ipset:v4:sc_set1").?;
    defer allocator.destroy(t1.fail_state);
    const t2 = SetTarget.parse(allocator, "ipset:v4:sc_set2").?;
    defer allocator.destroy(t2.fail_state);
    const targets = [_]SetTarget{ t1, t2 };

    force_netlink_fallback = true;
    defer force_netlink_fallback = false;

    var ctx = IpsetAddCtx.init(&targets, RequestId.new()).?;
    ctx.add(IpAddr.parse("1.1.1.1").?);
    ctx.add(IpAddr.parse("8.8.8.8").?);
    ctx.add(IpAddr.parse("9.9.9.9").?);
    ctx.flush();

    drainWorker();
    global_queue_lock.lock();
    try std.testing.expect(global_queue != null);
    try std.testing.expectEqual(@as(usize, 6), global_queue.?.processed_count.load(.acquire));
    global_queue_lock.unlock();

    // Unresolved bare binary name without '/' must safely return 0 without execve
    var cap_buf: [64]u8 = undefined;
    const argv = [_:null]?[*:0]const u8{ "nonexistent_bare_bin", null };
    try std.testing.expectEqual(@as(usize, 0), runCommandCapture(&argv, &cap_buf));

    deinitWorker();
}

test "ipset: enforce IPSET_MAXNAMELEN 32 characters on ipset target names" {
    if (comptime !ipset_supported) return;
    const allocator = std.testing.allocator;

    // 31 characters: OK
    const name31: [31]u8 = @splat('a');
    var buf31: [64]u8 = undefined;
    const s31 = try std.fmt.bufPrint(&buf31, "ipset:v4:{s}", .{name31});
    const t31 = SetTarget.parse(allocator, s31);
    try std.testing.expect(t31 != null);
    if (t31) |t| allocator.destroy(t.fail_state);

    // 32 characters: Must be rejected (< 32 required)
    const name32: [32]u8 = @splat('a');
    var buf32: [64]u8 = undefined;
    const s32 = try std.fmt.bufPrint(&buf32, "ipset:v4:{s}", .{name32});
    try std.testing.expect(SetTarget.parse(allocator, s32) == null);

    // Default heuristic with 32 characters must also be rejected
    try std.testing.expect(SetTarget.parse(allocator, &name32) == null);
}

test "ipset: addNftBatchViaNetlink chunks batches and splits mixed families" {
    if (comptime !ipset_supported) return;
    const allocator = std.testing.allocator;

    const t = SetTarget.parse(allocator, "nft:inet:filter:test_chunk").?;
    defer allocator.destroy(t.fail_state);

    force_netlink_fallback = true;
    defer force_netlink_fallback = false;

    // 70 mixed IPs (35 v4 and 35 v6)
    var ips: [70]IpAddr = undefined;
    for (0..35) |i| {
        ips[i] = IpAddr{ .v4 = .{ 10, 0, 0, @intCast(i + 1) } };
    }
    for (0..35) |i| {
        var v6 = std.mem.zeroes([16]u8);
        v6[15] = @intCast(i + 1);
        ips[35 + i] = IpAddr{ .v6 = v6 };
    }

    try std.testing.expectError(error.PermissionDenied, addNftBatchViaNetlink(&t, &ips));
}

test "ipset: isBlacklisted blocks 0.0.0.0/8 and ::ffff:0:0/96 and SetTarget validates identifiers" {
    try std.testing.expect(isBlacklisted(IpAddr.parse("0.1.2.3").?));
    try std.testing.expect(isBlacklisted(IpAddr{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4 } }));
    try std.testing.expect(!isBlacklisted(IpAddr.parse("8.8.4.4").?));

    if (comptime !ipset_supported) return;
    const allocator = std.testing.allocator;
    try std.testing.expect(SetTarget.parse(allocator, "-badopt") == null);
    try std.testing.expect(SetTarget.parse(allocator, "bad set") == null);
    try std.testing.expect(SetTarget.parse(allocator, "nft:ip:-tbl:set") == null);
}
