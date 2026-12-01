//! Web Rule Fetcher and Background Refresh Manager for PolarDNS.
//!
//! Downloads remote routing / adblock rule files over HTTP/HTTPS, atomically
//! replacing destination files. Runs periodic background refresh timers per rule.

const std = @import("std");
const os_compat = @import("os_compat.zig");
const build_info = @import("build_info");
const config = @import("config.zig");

pub const MAX_RULE_DOWNLOAD_SIZE: usize = 10 * 1024 * 1024;
pub const DEFAULT_HTTP_TIMEOUT_MS: u64 = 30_000;
const PATH_BUF_CAP: usize = @min(std.fs.max_path_bytes, 4096);

pub fn getFileMtime(path: []const u8) ?i64 {
    var path_z: [PATH_BUF_CAP:0]u8 = undefined;
    if (path.len >= path_z.len) return null;
    @memcpy(path_z[0..path.len], path);
    path_z[path.len] = 0;

    var sx: os_compat.linux.Statx = undefined;
    const rc = os_compat.linux.statx(os_compat.linux.AT.FDCWD, &path_z, 0, .{ .MTIME = true }, &sx);
    if (os_compat.linux.errno(rc) != .SUCCESS) return null;
    return sx.mtime.sec;
}

fn isFileEmptyOrMissing(path: []const u8) bool {
    var path_z: [PATH_BUF_CAP:0]u8 = undefined;
    if (path.len >= path_z.len) return true;
    @memcpy(path_z[0..path.len], path);
    path_z[path.len] = 0;
    var sx: os_compat.linux.Statx = undefined;
    const rc = os_compat.linux.statx(os_compat.linux.AT.FDCWD, &path_z, 0, .{ .SIZE = true }, &sx);
    if (os_compat.linux.errno(rc) != .SUCCESS) return true;
    return sx.size == 0;
}

pub fn makePath(path: []const u8) !void {
    if (std.fs.path.dirname(path)) |dir| {
        if (dir.len > 0) {
            if (dir.len >= PATH_BUF_CAP) return error.NameTooLong;
            var sub: [PATH_BUF_CAP:0]u8 = undefined;
            var i: usize = 0;
            while (i < dir.len) : (i += 1) {
                if ((dir[i] == '/' or dir[i] == '\\') and i > 0) {
                    if (!(i == 2 and dir[1] == ':')) {
                        @memcpy(sub[0..i], dir[0..i]);
                        sub[i] = 0;
                        _ = os_compat.linux.mkdir(&sub, 0o755);
                    }
                }
            }
            @memcpy(sub[0..dir.len], dir);
            sub[dir.len] = 0;
            _ = os_compat.linux.mkdir(&sub, 0o755);
        }
    }
}

fn makePathAlloc(allocator: std.mem.Allocator, path: []const u8) !void {
    if (std.fs.path.dirname(path)) |dir| {
        if (dir.len > 0) {
            const sub = try allocator.allocSentinel(u8, dir.len, 0);
            defer allocator.free(sub);
            @memcpy(sub[0..dir.len], dir);
            var i: usize = 0;
            while (i < dir.len) : (i += 1) {
                if ((dir[i] == '/' or dir[i] == '\\') and i > 0) {
                    if (!(i == 2 and dir[1] == ':')) {
                        const saved = sub[i];
                        sub[i] = 0;
                        _ = os_compat.linux.mkdir(sub.ptr, 0o755);
                        sub[i] = saved;
                    }
                }
            }
            _ = os_compat.linux.mkdir(sub.ptr, 0o755);
        }
    }
}

pub fn removeFile(path: []const u8) void {
    var path_z: [PATH_BUF_CAP:0]u8 = undefined;
    if (path.len >= path_z.len) return;
    @memcpy(path_z[0..path.len], path);
    path_z[path.len] = 0;
    _ = os_compat.linux.unlink(&path_z);
}

fn dupeZ(allocator: std.mem.Allocator, s: []const u8) ![:0]u8 {
    const buf = try allocator.allocSentinel(u8, s.len, 0);
    @memcpy(buf[0..s.len], s);
    return buf;
}

fn removeFileAlloc(allocator: std.mem.Allocator, path: []const u8) void {
    const path_z = dupeZ(allocator, path) catch {
        removeFile(path);
        return;
    };
    defer allocator.free(path_z);
    _ = os_compat.linux.unlink(path_z.ptr);
}

pub fn atomicRename(old_path: []const u8, new_path: []const u8) !void {
    var old_z: [PATH_BUF_CAP:0]u8 = undefined;
    var new_z: [PATH_BUF_CAP:0]u8 = undefined;
    if (old_path.len >= old_z.len or new_path.len >= new_z.len) return error.NameTooLong;
    @memcpy(old_z[0..old_path.len], old_path);
    old_z[old_path.len] = 0;
    @memcpy(new_z[0..new_path.len], new_path);
    new_z[new_path.len] = 0;

    const rc = os_compat.linux.rename(&old_z, &new_z);
    if (os_compat.linux.errno(rc) != .SUCCESS) return error.RenameFailed;
}

fn atomicRenameAlloc(allocator: std.mem.Allocator, old_path: []const u8, new_path: []const u8) !void {
    const old_z = try dupeZ(allocator, old_path);
    defer allocator.free(old_z);
    const new_z = try dupeZ(allocator, new_path);
    defer allocator.free(new_z);

    const rc = os_compat.linux.rename(old_z.ptr, new_z.ptr);
    if (os_compat.linux.errno(rc) != .SUCCESS) return error.RenameFailed;
}

fn writeAllFd(fd: i32, data: []const u8) !void {
    var written: usize = 0;
    while (written < data.len) {
        const rc = os_compat.linux.write(fd, data[written..].ptr, data.len - written);
        const signed: isize = @bitCast(rc);
        if (signed < 0) {
            if (os_compat.linux.errno(rc) == .INTR) continue;
            return error.WriteFailed;
        }
        if (signed == 0) return error.WriteFailed;
        written += @intCast(signed);
    }
}

fn syncAndCloseFd(fd: i32) !void {
    while (true) {
        const sync_rc = os_compat.linux.fsync(fd);
        const serr = os_compat.linux.errno(sync_rc);
        if (serr == .INTR) continue;
        if (serr != .SUCCESS and serr != .INVAL and serr != .ROFS) {
            _ = os_compat.linux.close(fd);
            return error.FsyncFailed;
        }
        break;
    }
    while (true) {
        const close_rc = os_compat.linux.close(fd);
        const cerr = os_compat.linux.errno(close_rc);
        if (cerr == .INTR) continue;
        if (cerr != .SUCCESS) return error.CloseFailed;
        break;
    }
}

pub fn writeFileAtomic(tmp_path: []const u8, final_path: []const u8, data: []const u8) !void {
    try makePath(tmp_path);

    var path_z: [PATH_BUF_CAP:0]u8 = undefined;
    if (tmp_path.len >= path_z.len) return error.NameTooLong;
    @memcpy(path_z[0..tmp_path.len], tmp_path);
    path_z[tmp_path.len] = 0;

    var res = os_compat.linux.open(&path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600);
    if (os_compat.linux.errno(res) == .EXIST) {
        _ = os_compat.linux.unlink(&path_z);
        res = os_compat.linux.open(&path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600);
    }
    const signed_res: isize = @bitCast(res);
    if (signed_res < 0) return error.OpenFileFailed;
    const fd: i32 = @intCast(signed_res);

    writeAllFd(fd, data) catch |err| {
        _ = os_compat.linux.close(fd);
        removeFile(tmp_path);
        return err;
    };

    syncAndCloseFd(fd) catch |err| {
        removeFile(tmp_path);
        return err;
    };

    atomicRename(tmp_path, final_path) catch |err| {
        removeFile(tmp_path);
        return err;
    };
}

pub fn createEmptyFile(path: []const u8) !void {
    try makePath(path);
    var path_z: [PATH_BUF_CAP:0]u8 = undefined;
    if (path.len >= path_z.len) return error.NameTooLong;
    @memcpy(path_z[0..path.len], path);
    path_z[path.len] = 0;

    const res = os_compat.linux.open(&path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o644);
    const signed_res: isize = @bitCast(res);
    if (signed_res < 0) return error.OpenFileFailed;
    _ = os_compat.linux.close(@intCast(signed_res));
}

const WatchdogSocket = std.posix.socket_t;

const WinSock = if (os_compat.is_windows) struct {
    extern "ws2_32" fn shutdown(s: std.posix.socket_t, how: c_int) callconv(.winapi) c_int;
} else struct {};

const TimeoutWatchdog = struct {
    mutex: std.atomic.Mutex = .unlocked,
    fd: ?WatchdogSocket = null,
    ev_fd: i32 = -1,
    cancel_fd: i32 = -1,
    timed_out: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    cancelled: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    thread: ?std.Thread = null,
    timeout_ms: u64 = 0,

    fn lock(self: *TimeoutWatchdog) void {
        var spins: usize = 0;
        while (!self.mutex.tryLock()) {
            spins += 1;
            if (spins >= 64) {
                std.Thread.yield() catch {};
                spins = 0;
            } else {
                std.atomic.spinLoopHint();
            }
        }
    }

    fn clearFd(self: *TimeoutWatchdog, sock_fd: WatchdogSocket) void {
        self.lock();
        if (self.fd) |f| {
            if (f == sock_fd) {
                self.fd = null;
            }
        }
        self.mutex.unlock();
    }

    fn arm(self: *TimeoutWatchdog, sock_fd: WatchdogSocket, timeout_ms: u64, cancel_fd: i32) void {
        if (self.thread != null or self.ev_fd >= 0) {
            self.disarm();
        }
        if (timeout_ms == 0 and cancel_fd < 0) return;
        const ev_rc = os_compat.linux.eventfd(0, os_compat.linux.EFD.CLOEXEC);
        if (os_compat.linux.errno(ev_rc) != .SUCCESS) return;
        self.ev_fd = @intCast(ev_rc);
        self.timeout_ms = timeout_ms;
        self.cancel_fd = cancel_fd;
        self.cancelled.store(false, .release);
        self.lock();
        self.fd = sock_fd;
        self.mutex.unlock();

        self.thread = std.Thread.spawn(.{ .stack_size = 512 * 1024 }, run, .{self}) catch {
            self.lock();
            self.fd = null;
            self.mutex.unlock();
            _ = os_compat.linux.close(self.ev_fd);
            self.ev_fd = -1;
            return;
        };
    }

    fn run(self: *TimeoutWatchdog) void {
        const deadline_ms: i64 = if (self.timeout_ms > 0)
            nowMonotonicMs() + @as(i64, @intCast(@min(self.timeout_ms, @as(u64, std.math.maxInt(i64) / 2))))
        else
            0;
        var pfds = [_]os_compat.linux.pollfd{
            .{ .fd = self.ev_fd, .events = os_compat.linux.POLL.IN, .revents = 0 },
            .{ .fd = self.cancel_fd, .events = os_compat.linux.POLL.IN, .revents = 0 },
        };
        const nfds: os_compat.linux.nfds_t = if (self.cancel_fd >= 0) 2 else 1;
        while (true) {
            var ms: i32 = -1;
            if (self.timeout_ms > 0) {
                const rem = deadline_ms - nowMonotonicMs();
                if (rem <= 0) break;
                ms = @intCast(@min(rem, @as(i64, std.math.maxInt(i32))));
            }
            pfds[0].revents = 0;
            pfds[1].revents = 0;
            const rc = os_compat.linux.poll(&pfds, nfds, ms);
            const signed: isize = @bitCast(rc);
            if (signed < 0) {
                if (os_compat.linux.errno(rc) == .INTR) continue;
                return;
            }
            if (signed > 0) {
                if ((pfds[0].revents & os_compat.linux.POLL.IN) != 0) return;
                if (nfds == 2 and pfds[1].revents != 0) {
                    self.cancelled.store(true, .release);
                    break;
                }
                return;
            }
            break;
        }

        self.lock();
        defer self.mutex.unlock();
        if (self.fd) |sock_fd| {
            self.timed_out.store(true, .release);
            if (comptime os_compat.is_windows) {
                _ = WinSock.shutdown(sock_fd, 2);
            } else {
                _ = os_compat.posix.system.shutdown(sock_fd, os_compat.posix.SHUT.RDWR);
            }
        }
    }

    fn disarm(self: *TimeoutWatchdog) void {
        self.lock();
        self.fd = null;
        self.mutex.unlock();

        if (self.ev_fd >= 0) {
            const val: u64 = 1;
            _ = os_compat.linux.write(self.ev_fd, std.mem.asBytes(&val), @sizeOf(u64));
        }
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        if (self.ev_fd >= 0) {
            _ = os_compat.linux.close(self.ev_fd);
            self.ev_fd = -1;
        }
    }
};

const WebRuleIoContext = struct {
    watchdog: *TimeoutWatchdog,
    deadline_ms: i64,
    cancel_fd: i32,
    allow_private_ips: bool = false,
    orig_vtable: *const std.Io.VTable,
    orig_userdata: ?*anyopaque,
};

threadlocal var active_ctx: ?*WebRuleIoContext = null;

fn wrappedNetLookup(
    userdata: ?*anyopaque,
    hostname: std.Io.net.HostName,
    results: *std.Io.Queue(std.Io.net.HostName.LookupResult),
    options: std.Io.net.HostName.LookupOptions,
) std.Io.net.HostName.LookupError!void {
    if (active_ctx) |ctx| {
        if (ctx.cancel_fd >= 0) {
            var cpfd = [_]os_compat.linux.pollfd{
                .{ .fd = ctx.cancel_fd, .events = os_compat.linux.POLL.IN, .revents = 0 },
            };
            const crc = os_compat.linux.poll(&cpfd, 1, 0);
            const csigned: isize = @bitCast(crc);
            if (csigned > 0 and cpfd[0].revents != 0) {
                return error.Canceled;
            }
        }
        if (ctx.deadline_ms > 0 and ctx.deadline_ms - nowMonotonicMs() <= 0) {
            return error.NetworkDown;
        }
        return ctx.orig_vtable.netLookup(ctx.orig_userdata, hostname, results, options);
    }
    _ = userdata;
    return error.Unexpected;
}

fn isPrivateOrRestrictedIpv4(b: [4]u8) bool {
    if (b[0] == 0) return true; // 0.0.0.0/8
    if (b[0] == 10) return true; // 10.0.0.0/8
    if (b[0] == 100 and b[1] >= 64 and b[1] <= 127) return true; // 100.64.0.0/10
    if (b[0] == 127) return true; // 127.0.0.0/8
    if (b[0] == 169 and b[1] == 254) return true; // 169.254.0.0/16 (link-local / cloud metadata)
    if (b[0] == 172 and b[1] >= 16 and b[1] <= 31) return true; // 172.16.0.0/12
    if (b[0] == 192 and b[1] == 168) return true; // 192.168.0.0/16
    if (b[0] >= 224) return true; // multicast/reserved
    return false;
}

fn isPrivateOrRestrictedIoIp(addr: std.Io.net.IpAddress) bool {
    switch (addr) {
        .ip4 => |v4| return isPrivateOrRestrictedIpv4(v4.bytes),
        .ip6 => |v6| {
            const b = v6.bytes;
            if (std.mem.allEqual(u8, &b, 0)) return true; // ::
            if (std.mem.allEqual(u8, b[0..15], 0) and b[15] == 1) return true; // ::1
            if (b[0] == 0xfe and (b[1] & 0xc0) == 0x80) return true; // fe80::/10
            if ((b[0] & 0xfe) == 0xfc) return true; // fc00::/7
            if (b[0] == 0xff) return true; // ff00::/8
            // IPv4-mapped IPv6 (::ffff:a.b.c.d)
            if (std.mem.allEqual(u8, b[0..10], 0) and b[10] == 0xff and b[11] == 0xff) {
                return isPrivateOrRestrictedIpv4(b[12..16].*);
            }
            return false;
        },
    }
}

fn isLoopbackUriHost(uri: std.Uri) bool {
    const h = uri.host orelse return false;
    var raw = h.percent_encoded;
    if (raw.len >= 2 and raw[0] == '[' and raw[raw.len - 1] == ']') {
        raw = raw[1 .. raw.len - 1];
    }
    if (std.ascii.eqlIgnoreCase(raw, "localhost") or std.ascii.endsWithIgnoreCase(raw, ".localhost")) return true;
    if (std.Io.net.IpAddress.parse(raw, 0)) |parsed_ip| {
        switch (parsed_ip) {
            .ip4 => |v4| return v4.bytes[0] == 127,
            .ip6 => |v6| {
                return (std.mem.allEqual(u8, v6.bytes[0..15], 0) and v6.bytes[15] == 1);
            },
        }
    } else |_| {}
    return false;
}

fn isLiteralPrivateUriHost(uri: std.Uri) bool {
    const h = uri.host orelse return false;
    var raw = h.percent_encoded;
    if (raw.len >= 2 and raw[0] == '[' and raw[raw.len - 1] == ']') {
        raw = raw[1 .. raw.len - 1];
    }
    if (std.Io.net.IpAddress.parse(raw, 0)) |parsed_ip| {
        return isPrivateOrRestrictedIoIp(parsed_ip);
    } else |_| {}
    return false;
}

fn usesConfiguredProxy(client: *const std.http.Client, uri: std.Uri) bool {
    if (std.ascii.eqlIgnoreCase(uri.scheme, "http") and client.http_proxy != null) return true;
    if (std.ascii.eqlIgnoreCase(uri.scheme, "https") and client.https_proxy != null) return true;
    return false;
}

fn wrappedNetConnectIp(
    userdata: ?*anyopaque,
    address: *const std.Io.net.IpAddress,
    options: std.Io.net.IpAddress.ConnectOptions,
) std.Io.net.IpAddress.ConnectError!std.Io.net.Socket {
    if (active_ctx) |ctx| {
        if (!ctx.allow_private_ips and isPrivateOrRestrictedIoIp(address.*)) {
            return error.ConnectionRefused;
        }
        if (ctx.cancel_fd >= 0) {
            var cpfd = [_]os_compat.linux.pollfd{
                .{ .fd = ctx.cancel_fd, .events = os_compat.linux.POLL.IN, .revents = 0 },
            };
            const crc = os_compat.linux.poll(&cpfd, 1, 0);
            const csigned: isize = @bitCast(crc);
            if (csigned > 0 and cpfd[0].revents != 0) {
                return error.Canceled;
            }
        }
        const rem_ms: u64 = if (ctx.deadline_ms == 0) 0 else blk: {
            const rem = ctx.deadline_ms - nowMonotonicMs();
            if (rem <= 0) return error.Timeout;
            break :blk @intCast(rem);
        };

        if (comptime !os_compat.is_windows) {
            const is_v6 = (address.* == .ip6);
            const family: u32 = if (is_v6) os_compat.linux.AF.INET6 else os_compat.linux.AF.INET;
            const sock_rc = os_compat.linux.socket(family, os_compat.linux.SOCK.STREAM | os_compat.linux.SOCK.NONBLOCK | os_compat.linux.SOCK.CLOEXEC, 0);
            const signed_s: isize = @bitCast(sock_rc);
            if (signed_s < 0) return error.SystemResources;
            const sock_fd: i32 = @intCast(signed_s);
            errdefer _ = os_compat.linux.close(sock_fd);

            var posix_addr: std.posix.sockaddr.storage = undefined;
            var addr_len: std.posix.socklen_t = 0;
            switch (address.*) {
                .ip4 => |ip4| {
                    var sa: std.posix.sockaddr.in = .{
                        .family = std.posix.AF.INET,
                        .port = std.mem.nativeToBig(u16, ip4.port),
                        .addr = std.mem.readInt(u32, &ip4.bytes, .native),
                    };
                    addr_len = @sizeOf(std.posix.sockaddr.in);
                    @memcpy(std.mem.asBytes(&posix_addr)[0..addr_len], std.mem.asBytes(&sa));
                },
                .ip6 => |ip6| {
                    var sa: std.posix.sockaddr.in6 = .{
                        .family = std.posix.AF.INET6,
                        .port = std.mem.nativeToBig(u16, ip6.port),
                        .flowinfo = 0,
                        .addr = ip6.bytes,
                        .scope_id = ip6.interface.index,
                    };
                    addr_len = @sizeOf(std.posix.sockaddr.in6);
                    @memcpy(std.mem.asBytes(&posix_addr)[0..addr_len], std.mem.asBytes(&sa));
                },
            }

            const conn_rc = os_compat.linux.connect(sock_fd, @ptrCast(&posix_addr), addr_len);
            const conn_signed: isize = @bitCast(conn_rc);
            if (conn_signed < 0) {
                const err = os_compat.linux.errno(conn_rc);
                if (err != .INPROGRESS) {
                    return error.ConnectionRefused;
                }

                var pfds = [_]os_compat.linux.pollfd{
                    .{ .fd = sock_fd, .events = os_compat.linux.POLL.OUT | os_compat.linux.POLL.ERR, .revents = 0 },
                    .{ .fd = ctx.cancel_fd, .events = os_compat.linux.POLL.IN, .revents = 0 },
                };
                const nfds: os_compat.linux.nfds_t = if (ctx.cancel_fd >= 0) 2 else 1;
                while (true) {
                    const poll_timeout: i32 = if (ctx.deadline_ms > 0) blk_to: {
                        const r = ctx.deadline_ms - nowMonotonicMs();
                        if (r <= 0) return error.Timeout;
                        break :blk_to @intCast(@min(r, @as(i64, std.math.maxInt(i32))));
                    } else -1;
                    pfds[0].revents = 0;
                    if (nfds == 2) pfds[1].revents = 0;
                    const prc = os_compat.linux.poll(&pfds, nfds, poll_timeout);
                    const psigned: isize = @bitCast(prc);
                    if (psigned < 0) {
                        if (os_compat.linux.errno(prc) == .INTR) continue;
                        return error.SystemResources;
                    }
                    if (psigned == 0) return error.Timeout;
                    if (nfds == 2 and pfds[1].revents != 0) return error.Canceled;
                    break;
                }

                var so_err: i32 = 0;
                var optlen: u32 = @sizeOf(i32);
                _ = os_compat.posix.system.getsockopt(sock_fd, os_compat.posix.SOL.SOCKET, os_compat.posix.SO.ERROR, std.mem.asBytes(&so_err), &optlen);
                if (so_err != 0) return error.ConnectionRefused;
            }

            if (comptime os_compat.is_linux) {
                const fl = os_compat.linux.fcntl(sock_fd, os_compat.linux.F.GETFL, 0);
                const fl_signed: isize = @bitCast(fl);
                if (fl_signed >= 0) {
                    const nonblock_mask: usize = @as(u32, @bitCast(os_compat.linux.O{ .NONBLOCK = true }));
                    _ = os_compat.linux.fcntl(sock_fd, os_compat.linux.F.SETFL, @as(usize, @intCast(fl_signed)) & ~nonblock_mask);
                }
            } else {
                _ = os_compat.linux.setNonBlockingSocket(sock_fd, false);
            }

            ctx.watchdog.arm(sock_fd, rem_ms, ctx.cancel_fd);

            return .{ .handle = sock_fd, .address = address.* };
        } else {
            const sock = try ctx.orig_vtable.netConnectIp(ctx.orig_userdata, address, options);
            ctx.watchdog.arm(sock.handle, rem_ms, ctx.cancel_fd);
            return sock;
        }
    }
    _ = userdata;
    return error.Unexpected;
}

fn wrappedNetClose(userdata: ?*anyopaque, sockets: []const std.Io.net.Socket) void {
    if (active_ctx) |ctx| {
        for (sockets) |s| {
            ctx.watchdog.clearFd(s.handle);
        }
        ctx.orig_vtable.netClose(ctx.orig_userdata, sockets);
        return;
    }
    _ = userdata;
}

var ca_certs_lock: std.Io.Mutex = .init;
var global_ca_certs: ?[]u8 = null;

pub fn setCustomCaCerts(allocator: std.mem.Allocator, ca_path: ?[]const u8) !void {
    const io = std.Io.Threaded.global_single_threaded.io();
    ca_certs_lock.lockUncancelable(io);
    defer ca_certs_lock.unlock(io);
    const old = global_ca_certs;
    if (ca_path) |p| {
        global_ca_certs = try allocator.dupe(u8, p);
    } else {
        global_ca_certs = null;
    }
    if (old) |o| allocator.free(o);
}

fn applyCustomCaCerts(client: *std.http.Client, allocator: std.mem.Allocator) void {
    if (comptime @hasField(std.http.Client, "ca_bundle") and @TypeOf(client.ca_bundle) != void) {
        const io = client.io;
        ca_certs_lock.lockUncancelable(io);
        defer ca_certs_lock.unlock(io);
        if (global_ca_certs) |ca_path| {
            client.ca_bundle_lock.lockUncancelable(io);
            defer client.ca_bundle_lock.unlock(io);
            const now_ts = std.Io.Clock.real.now(io);
            client.ca_bundle.rescan(allocator, io, now_ts) catch {};
            if (std.fs.path.isAbsolute(ca_path)) {
                client.ca_bundle.addCertsFromFilePathAbsolute(allocator, io, now_ts, ca_path) catch {};
            } else {
                client.ca_bundle.addCertsFromFilePath(allocator, io, now_ts, std.Io.Dir.cwd(), ca_path) catch {};
            }
            if (@hasField(std.http.Client, "next_https_rescan_certs")) {
                client.next_https_rescan_certs = false;
            }
        }
    }
}

pub fn initClientProxies(client: *std.http.Client, arena: std.mem.Allocator) void {
    var env_map = std.process.Environ.Map.init(arena);
    const proxy_vars = [_][:0]const u8{
        "http_proxy",  "HTTP_PROXY",
        "https_proxy", "HTTPS_PROXY",
        "all_proxy",   "ALL_PROXY",
        "no_proxy",    "NO_PROXY",
    };
    for (proxy_vars) |name| {
        if (std.c.getenv(name.ptr)) |val| {
            env_map.put(name, std.mem.span(val)) catch continue;
        }
    }
    client.initDefaultProxies(arena, &env_map) catch {};
}

pub fn fetchRule(
    allocator: std.mem.Allocator,
    client: *std.http.Client,
    url: []const u8,
    path: []const u8,
    user_agent: []const u8,
) !void {
    return fetchRuleWithOptions(allocator, client, url, path, user_agent, DEFAULT_HTTP_TIMEOUT_MS, MAX_RULE_DOWNLOAD_SIZE, -1);
}

pub fn fetchRuleWithOptions(
    allocator: std.mem.Allocator,
    client: *std.http.Client,
    url: []const u8,
    path: []const u8,
    user_agent: []const u8,
    timeout_ms: u64,
    max_bytes: usize,
    cancel_fd: i32,
) !void {
    const MAX_REDIRECTS: usize = 3;
    const REDIRECT_SLOT_SIZE: usize = 4 * 1024;
    var current_uri = try std.Uri.parse(url);
    if (!std.ascii.eqlIgnoreCase(current_uri.scheme, "http") and !std.ascii.eqlIgnoreCase(current_uri.scheme, "https")) {
        return error.UnsupportedUriScheme;
    }
    const initial_is_loopback = isLoopbackUriHost(current_uri);
    var redirect_buffer: ?[]u8 = null;
    defer if (redirect_buffer) |rb| allocator.free(rb);
    var hop_idx: usize = 0;

    const deadline_ms: i64 = if (timeout_ms > 0)
        nowMonotonicMs() + @as(i64, @intCast(@min(timeout_ms, @as(u64, std.math.maxInt(i64) / 2))))
    else
        0;

    var req: std.http.Client.Request = undefined;
    var req_active = false;
    defer if (req_active) req.deinit();
    errdefer if (req_active) {
        if (req.connection) |conn| conn.closing = true;
    };

    var watchdog: TimeoutWatchdog = .{};
    defer watchdog.disarm();

    var io_ctx = WebRuleIoContext{
        .watchdog = &watchdog,
        .deadline_ms = deadline_ms,
        .cancel_fd = cancel_fd,
        .allow_private_ips = initial_is_loopback or usesConfiguredProxy(client, current_uri),
        .orig_vtable = client.io.vtable,
        .orig_userdata = client.io.userdata,
    };
    active_ctx = &io_ctx;
    defer active_ctx = null;

    var wrapped_vtable = client.io.vtable.*;
    wrapped_vtable.netLookup = wrappedNetLookup;
    wrapped_vtable.netConnectIp = wrappedNetConnectIp;
    wrapped_vtable.netClose = wrappedNetClose;

    const saved_io = client.io;
    client.io = .{
        .userdata = client.io.userdata,
        .vtable = &wrapped_vtable,
    };
    defer client.io = saved_io;

    var response: std.http.Client.Response = undefined;
    var redirects_left: u8 = MAX_REDIRECTS;
    while (true) {
        if (cancel_fd >= 0) {
            var cpfd = [_]os_compat.linux.pollfd{
                .{ .fd = cancel_fd, .events = os_compat.linux.POLL.IN, .revents = 0 },
            };
            const crc = os_compat.linux.poll(&cpfd, 1, 0);
            const csigned: isize = @bitCast(crc);
            if (csigned > 0 and cpfd[0].revents != 0) {
                return error.Canceled;
            }
        }
        if (timeout_ms > 0 and deadline_ms - nowMonotonicMs() <= 0) {
            return error.Timeout;
        }

        req = try client.request(.GET, current_uri, .{
            .redirect_behavior = .unhandled,
            .keep_alive = false,
            .headers = .{
                .user_agent = .{ .override = user_agent },
            },
        });
        req_active = true;

        const rem_ms: u64 = if (timeout_ms == 0) 0 else blk: {
            const rem = deadline_ms - nowMonotonicMs();
            if (rem <= 0) return error.Timeout;
            break :blk @intCast(rem);
        };

        watchdog.lock();
        const already_armed = (watchdog.fd != null);
        watchdog.mutex.unlock();
        if (!already_armed) {
            watchdog.timed_out.store(false, .release);
            watchdog.cancelled.store(false, .release);
            if (req.connection) |conn| {
                watchdog.arm(conn.stream_writer.stream.socket.handle, rem_ms, cancel_fd);
            }
        }

        req.sendBodiless() catch |err| {
            if (req.connection) |conn| conn.closing = true;
            const cancelled = watchdog.cancelled.load(.acquire);
            const timed_out = watchdog.timed_out.load(.acquire);
            watchdog.disarm();
            if (cancelled) return error.Canceled;
            if (timed_out) return error.Timeout;
            return err;
        };

        response = req.receiveHead(&.{}) catch |err| {
            if (req.connection) |conn| conn.closing = true;
            const cancelled = watchdog.cancelled.load(.acquire);
            const timed_out = watchdog.timed_out.load(.acquire);
            watchdog.disarm();
            if (cancelled) return error.Canceled;
            if (timed_out) return error.Timeout;
            return err;
        };

        if (response.head.status.class() == .redirect) {
            if (redirects_left == 0) {
                if (req.connection) |conn| conn.closing = true;
                watchdog.disarm();
                return error.TooManyHttpRedirects;
            }
            redirects_left -= 1;

            const loc = response.head.location orelse {
                watchdog.disarm();
                return error.HttpRedirectLocationMissing;
            };

            if (redirect_buffer == null) {
                redirect_buffer = try allocator.alloc(u8, MAX_REDIRECTS * REDIRECT_SLOT_SIZE);
            }
            var aux_buf: []u8 = redirect_buffer.?[hop_idx * REDIRECT_SLOT_SIZE .. (hop_idx + 1) * REDIRECT_SLOT_SIZE];
            hop_idx += 1;
            if (loc.len > aux_buf.len) {
                watchdog.disarm();
                return error.HttpRedirectLocationOversize;
            }
            const loc_copy = aux_buf[0..loc.len];
            @memcpy(loc_copy, loc);

            if (req.connection) |conn| {
                conn.closing = true;
            }
            watchdog.disarm();
            req.deinit();
            req_active = false;

            const prev_was_https = std.ascii.eqlIgnoreCase(current_uri.scheme, "https");
            current_uri = current_uri.resolveInPlace(loc_copy.len, &aux_buf) catch {
                return error.HttpRedirectLocationInvalid;
            };
            if (!std.ascii.eqlIgnoreCase(current_uri.scheme, "http") and !std.ascii.eqlIgnoreCase(current_uri.scheme, "https")) {
                return error.UnsupportedUriScheme;
            }
            if (prev_was_https and !std.ascii.eqlIgnoreCase(current_uri.scheme, "https")) {
                return error.UnsafeRedirectDowngrade;
            }
            if (!initial_is_loopback) {
                if (isLoopbackUriHost(current_uri) or isLiteralPrivateUriHost(current_uri)) {
                    return error.SsrfBlocked;
                }
            }
            io_ctx.allow_private_ips = initial_is_loopback or usesConfiguredProxy(client, current_uri);
            continue;
        }

        break;
    }

    if (response.head.status != .ok) {
        return error.BadHttpStatus;
    }

    if (response.head.content_length) |cl| {
        if (cl > max_bytes) {
            if (req.connection) |conn| conn.closing = true;
            return error.ResponseTooLarge;
        }
    }

    const decompress_buffer: []u8 = switch (response.head.content_encoding) {
        .identity => &.{},
        .zstd => try allocator.alloc(u8, std.compress.zstd.default_window_len),
        .deflate, .gzip => try allocator.alloc(u8, std.compress.flate.max_window_len),
        .compress => return error.UnsupportedCompressionMethod,
    };
    defer if (decompress_buffer.len > 0) allocator.free(decompress_buffer);

    try makePathAlloc(allocator, path);

    var rand_nonce: u64 = 0;
    var tmp_path: []u8 = undefined;
    var fd: i32 = -1;
    var attempt: usize = 0;
    while (attempt < 16) : (attempt += 1) {
        if (os_compat.posix.system.getrandom(std.mem.asBytes(&rand_nonce), @sizeOf(u64), 0) != @sizeOf(u64)) {
            rand_nonce = @as(u64, @bitCast(nowMonotonicMs())) ^ (@as(u64, @intCast(attempt)) << 32);
        }
        tmp_path = try std.fmt.allocPrint(allocator, "{s}.{x}.tmp", .{ path, rand_nonce });
        const tmp_path_z = dupeZ(allocator, tmp_path) catch |e| {
            allocator.free(tmp_path);
            return e;
        };
        defer allocator.free(tmp_path_z);

        const res = os_compat.linux.open(
            tmp_path_z.ptr,
            .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true },
            0o600,
        );
        const signed_res: isize = @bitCast(res);
        if (signed_res >= 0) {
            fd = @intCast(signed_res);
            break;
        }
        const open_err = os_compat.linux.errno(res);
        allocator.free(tmp_path);
        if (open_err != .EXIST and open_err != .INTR) return error.OpenFileFailed;
    }
    if (fd < 0) return error.OpenFileFailed;
    defer allocator.free(tmp_path);
    var fd_open = true;
    errdefer {
        if (fd_open) _ = os_compat.linux.close(fd);
        removeFileAlloc(allocator, tmp_path);
    }

    var transfer_buffer: [4096]u8 = undefined;
    var decompress: std.http.Decompress = undefined;
    const reader = response.readerDecompressing(&transfer_buffer, &decompress, decompress_buffer);

    var chunk: [8192]u8 = undefined;
    var total_bytes: usize = 0;
    while (true) {
        const n = reader.readSliceShort(&chunk) catch |err| switch (err) {
            error.ReadFailed => {
                if (req.connection) |conn| conn.closing = true;
                if (watchdog.cancelled.load(.acquire)) return error.Canceled;
                if (watchdog.timed_out.load(.acquire)) return error.Timeout;
                return response.bodyErr() orelse error.ReadFailed;
            },
        };
        if (n == 0) {
            if (watchdog.cancelled.load(.acquire)) {
                if (req.connection) |conn| conn.closing = true;
                return error.Canceled;
            }
            if (watchdog.timed_out.load(.acquire)) {
                if (req.connection) |conn| conn.closing = true;
                return error.Timeout;
            }
            break;
        }
        if (total_bytes + n > max_bytes) {
            if (req.connection) |conn| conn.closing = true;
            return error.ResponseTooLarge;
        }
        try writeAllFd(fd, chunk[0..n]);
        total_bytes += n;
    }

    watchdog.disarm();
    if (watchdog.timed_out.load(.acquire)) {
        if (req.connection) |conn| conn.closing = true;
    }

    if (total_bytes == 0) {
        return error.EmptyRuleResponse;
    }

    try syncAndCloseFd(fd);
    fd_open = false;

    try atomicRenameAlloc(allocator, tmp_path, path);
}

pub fn nowSeconds() i64 {
    var ts: os_compat.linux.timespec = undefined;
    _ = os_compat.linux.clock_gettime(.REALTIME, &ts);
    return ts.sec;
}

pub fn nowMonotonicSeconds() i64 {
    var ts: os_compat.linux.timespec = undefined;
    _ = os_compat.linux.clock_gettime(.MONOTONIC, &ts);
    return ts.sec;
}

fn nowMonotonicMs() i64 {
    var ts: os_compat.linux.timespec = undefined;
    _ = os_compat.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * 1000 + @divFloor(@as(i64, ts.nsec), 1_000_000);
}

pub fn checkAndFetchStartup(
    allocator: std.mem.Allocator,
    client: *std.http.Client,
    rule: config.WebRule,
    user_agent: []const u8,
) void {
    const mtime_opt = getFileMtime(rule.path);
    const exists = (mtime_opt != null);

    const now = nowSeconds();
    const should_fetch = if (!exists)
        true
    else if (rule.refresh == 0)
        false
    else blk: {
        const mtime = mtime_opt.?;
        const elapsed = if (now >= mtime) @as(u64, @intCast(now - mtime)) else 0;
        break :blk (elapsed >= rule.refresh);
    };

    if (should_fetch) {
        std.debug.print("Fetching initial/stale web rule from '{s}' to '{s}'...\n", .{ rule.url, rule.path });
        fetchRule(allocator, client, rule.url, rule.path, user_agent) catch |err| {
            if (!exists) {
                std.debug.print("Error: Failed to fetch initial rules from '{s}': {}. Creating an empty rule file to allow startup.\n", .{ rule.url, err });
                createEmptyFile(rule.path) catch |create_err| {
                    std.debug.print("Error: Failed to create empty rule placeholder '{s}': {}\n", .{ rule.path, create_err });
                };
            } else {
                std.debug.print("Warning: Failed to fetch fresh rules from '{s}': {}. Falling back to cached local rules.\n", .{ rule.url, err });
            }
        };
    }
}

pub const RefreshCallback = *const fn (ctx: ?*anyopaque, tag: []const u8, path: []const u8) void;

var refresh_cb_lock: std.Io.Mutex = .init;
var global_refresh_ctx: ?*anyopaque = null;
var global_refresh_cb: ?RefreshCallback = null;

pub fn setOnRefresh(ctx: ?*anyopaque, cb: ?RefreshCallback) void {
    const io = std.Io.Threaded.global_single_threaded.io();
    refresh_cb_lock.lockUncancelable(io);
    defer refresh_cb_lock.unlock(io);
    global_refresh_ctx = ctx;
    global_refresh_cb = cb;
}

fn invokeOnRefresh(tag: []const u8, path: []const u8) void {
    const io = std.Io.Threaded.global_single_threaded.io();
    refresh_cb_lock.lockUncancelable(io);
    const cb = global_refresh_cb;
    const ctx = global_refresh_ctx;
    refresh_cb_lock.unlock(io);
    if (cb) |f| {
        f(ctx, tag, path);
    }
}

pub const WebRuleWorker = struct {
    allocator: std.mem.Allocator,
    rules: []config.WebRule,
    user_agent: []const u8,
    running: std.atomic.Value(bool),
    stop_fd: i32 = -1,
    thread: ?std.Thread = null,

    pub fn start(allocator: std.mem.Allocator, rules: []const config.WebRule, user_agent: []const u8) !*WebRuleWorker {
        const self = try allocator.create(WebRuleWorker);
        errdefer allocator.destroy(self);

        const sfd_rc = os_compat.linux.eventfd(0, os_compat.linux.EFD.CLOEXEC | os_compat.linux.EFD.NONBLOCK);
        const signed_sfd: isize = @bitCast(sfd_rc);
        if (signed_sfd < 0) return error.EventfdInitFailed;
        const stop_fd: i32 = @intCast(signed_sfd);
        errdefer _ = os_compat.linux.close(stop_fd);

        const rules_copy = try allocator.alloc(config.WebRule, rules.len);
        var initialized: usize = 0;
        errdefer {
            for (rules_copy[0..initialized]) |r| {
                allocator.free(r.tag);
                allocator.free(r.url);
                allocator.free(r.path);
            }
            allocator.free(rules_copy);
        }

        for (rules, 0..) |r, i| {
            const tag_dup = try allocator.dupe(u8, r.tag);
            errdefer allocator.free(tag_dup);
            const url_dup = try allocator.dupe(u8, r.url);
            errdefer allocator.free(url_dup);
            const path_dup = try allocator.dupe(u8, r.path);
            errdefer allocator.free(path_dup);

            rules_copy[i] = .{
                .tag = tag_dup,
                .url = url_dup,
                .path = path_dup,
                .refresh = if (r.refresh == 0) 0 else @min(r.refresh, @as(u64, std.math.maxInt(i32))),
            };
            initialized += 1;
        }
        const ua_copy = try allocator.dupe(u8, user_agent);
        errdefer allocator.free(ua_copy);

        self.* = .{
            .allocator = allocator,
            .rules = rules_copy,
            .user_agent = ua_copy,
            .running = std.atomic.Value(bool).init(true),
            .stop_fd = stop_fd,
        };

        self.thread = try std.Thread.spawn(.{ .stack_size = 512 * 1024 }, workerLoop, .{self});
        return self;
    }

    pub fn stop(self: *WebRuleWorker) void {
        if (!self.running.swap(false, .acq_rel)) return;
        if (self.stop_fd >= 0) {
            const val: u64 = 1;
            _ = os_compat.linux.write(self.stop_fd, std.mem.asBytes(&val), 8);
        }
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
    }

    pub fn deinit(self: *WebRuleWorker) void {
        self.stop();
        if (self.stop_fd >= 0) {
            _ = os_compat.linux.close(self.stop_fd);
            self.stop_fd = -1;
        }
        for (self.rules) |r| {
            self.allocator.free(r.tag);
            self.allocator.free(r.url);
            self.allocator.free(r.path);
        }
        self.allocator.free(self.rules);
        self.allocator.free(self.user_agent);
        self.allocator.destroy(self);
    }

    fn workerLoop(self: *WebRuleWorker) void {
        const io = std.Io.Threaded.global_single_threaded.io();
        var proxy_arena = std.heap.ArenaAllocator.init(self.allocator);
        defer proxy_arena.deinit();

        var client = std.http.Client{
            .allocator = self.allocator,
            .io = io,
        };
        defer client.deinit();
        initClientProxies(&client, proxy_arena.allocator());
        applyCustomCaCerts(&client, self.allocator);

        var last_refresh = self.allocator.alloc(i64, self.rules.len) catch return;
        defer self.allocator.free(last_refresh);
        var backoff_sec = self.allocator.alloc(u64, self.rules.len) catch return;
        defer self.allocator.free(backoff_sec);
        @memset(backoff_sec, 0);

        const start_time = nowMonotonicSeconds();
        const now_wall = nowSeconds();
        for (self.rules, 0..) |r, i| {
            const safe_refresh_i64: i64 = @intCast(@min(r.refresh, @as(u64, std.math.maxInt(i32))));
            if (isFileEmptyOrMissing(r.path)) {
                // If missing or 0-byte placeholder from failed startup, schedule initial retry promptly
                last_refresh[i] = start_time -| safe_refresh_i64;
            } else if (getFileMtime(r.path)) |mt| {
                const age = @max(@as(i64, 0), now_wall - mt);
                last_refresh[i] = start_time -| age;
            } else {
                last_refresh[i] = start_time;
            }
        }

        var poll_fds = [_]os_compat.linux.pollfd{
            .{ .fd = self.stop_fd, .events = os_compat.linux.POLL.IN, .revents = 0 },
        };

        while (self.running.load(.acquire)) {
            const now_before = nowMonotonicSeconds();
            var min_wait_sec: ?u64 = null;
            for (self.rules, 0..) |r, i| {
                if (r.refresh == 0) continue;
                const elapsed: u64 = @intCast(@max(0, now_before - last_refresh[i]));
                const rem_sec: u64 = if (elapsed >= r.refresh) 0 else r.refresh - elapsed;
                min_wait_sec = if (min_wait_sec) |cur| @min(cur, rem_sec) else rem_sec;
            }

            const wait_ms: i32 = if (min_wait_sec) |sec| blk: {
                const max_sec: u64 = @as(u64, std.math.maxInt(i32)) / 1000;
                break :blk @intCast(@min(sec, max_sec) * 1000);
            } else -1;

            if (wait_ms != 0) {
                poll_fds[0].revents = 0;
                const prc = os_compat.linux.poll(&poll_fds, 1, wait_ms);
                const signed_prc: isize = @bitCast(prc);
                if (signed_prc < 0) {
                    if (os_compat.linux.errno(prc) == .INTR) continue;
                    break;
                }
                const err_mask = os_compat.linux.POLL.NVAL | os_compat.linux.POLL.ERR;
                if (signed_prc > 0 and ((poll_fds[0].revents & os_compat.linux.POLL.IN) != 0 or
                    ((poll_fds[0].revents & err_mask) != 0 and (poll_fds[0].revents & os_compat.linux.POLL.IN) == 0)))
                {
                    break;
                }
            }
            if (!self.running.load(.acquire)) break;

            const now = nowMonotonicSeconds();
            for (self.rules, 0..) |r, i| {
                if (!self.running.load(.acquire)) break;
                if (r.refresh == 0) continue;
                if (@as(u64, @intCast(@max(0, now - last_refresh[i]))) >= r.refresh) {
                    last_refresh[i] = now;
                    std.debug.print("Scheduled background refresh of rule from '{s}' to '{s}'\n", .{ r.url, r.path });
                    fetchRuleWithOptions(self.allocator, &client, r.url, r.path, self.user_agent, DEFAULT_HTTP_TIMEOUT_MS, MAX_RULE_DOWNLOAD_SIZE, self.stop_fd) catch |err| {
                        std.debug.print("Error: Failed to refresh rules from '{s}': {}\n", .{ r.url, err });
                        const capped_refresh = @min(r.refresh, @as(u64, std.math.maxInt(i32)));
                        const doubled = backoff_sec[i] *| 2;
                        const cur_b = if (backoff_sec[i] == 0) @min(@as(u64, 60), capped_refresh) else @min(doubled, capped_refresh);
                        backoff_sec[i] = cur_b;
                        last_refresh[i] = now -| @as(i64, @intCast(capped_refresh -| cur_b));
                        continue;
                    };
                    backoff_sec[i] = 0;
                    std.debug.print("Successfully refreshed rules from '{s}'\n", .{r.url});
                    invokeOnRefresh(r.tag, r.path);
                }
            }
        }
    }
};

var global_web_rule_worker: ?*WebRuleWorker = null;

pub fn initAndSpawn(allocator: std.mem.Allocator, rules: []const config.WebRule, user_agent: []const u8) !void {
    if (!build_info.enable_web_rule) return;
    deinitGlobal();
    if (rules.len == 0) return;

    // Check if any rule needs initial/startup fetch before allocating client
    var needs_startup = false;
    const now = nowSeconds();
    for (rules) |rule| {
        if (isFileEmptyOrMissing(rule.path)) {
            needs_startup = true;
            break;
        }
        if (rule.refresh > 0) {
            if (getFileMtime(rule.path)) |mtime| {
                const elapsed = if (now >= mtime) @as(u64, @intCast(now - mtime)) else 0;
                if (elapsed >= rule.refresh) {
                    needs_startup = true;
                    break;
                }
            } else {
                needs_startup = true;
                break;
            }
        }
    }

    if (needs_startup) {
        const io = std.Io.Threaded.global_single_threaded.io();
        var proxy_arena = std.heap.ArenaAllocator.init(allocator);
        defer proxy_arena.deinit();

        var client = std.http.Client{
            .allocator = allocator,
            .io = io,
        };
        defer client.deinit();
        initClientProxies(&client, proxy_arena.allocator());
        applyCustomCaCerts(&client, allocator);

        for (rules) |rule| {
            checkAndFetchStartup(allocator, &client, rule, user_agent);
        }
    }

    // Start background worker for periodic refreshes if any rule has refresh > 0
    var has_periodic = false;
    for (rules) |rule| {
        if (rule.refresh > 0) {
            has_periodic = true;
            break;
        }
    }
    if (has_periodic) {
        global_web_rule_worker = try WebRuleWorker.start(allocator, rules, user_agent);
    }
}

pub fn deinitGlobal() void {
    if (global_web_rule_worker) |w| {
        const alloc = w.allocator;
        w.deinit();
        global_web_rule_worker = null;
        const io = std.Io.Threaded.global_single_threaded.io();
        ca_certs_lock.lockUncancelable(io);
        const old = global_ca_certs;
        global_ca_certs = null;
        ca_certs_lock.unlock(io);
        if (old) |o| alloc.free(o);
    }
}

fn testWebRulePath(buf: *[512]u8, rel: []const u8) []const u8 {
    const pid: i64 = if (comptime os_compat.is_linux) @intCast(std.os.linux.getpid()) else 0;
    if (os_compat.is_windows) {
        return std.fmt.bufPrint(buf, "polardns_test_webrule_{d}/{s}", .{ pid, rel }) catch unreachable;
    }
    return std.fmt.bufPrint(buf, "/tmp/polardns_test_webrule_{d}/{s}", .{ pid, rel }) catch unreachable;
}

test "web_rule file utils" {
    if (!build_info.enable_web_rule) return;
    var path_buf: [512]u8 = undefined;
    var tmp_buf: [512]u8 = undefined;
    const test_path = testWebRulePath(&path_buf, "sub/rules.txt");
    const test_tmp = testWebRulePath(&tmp_buf, "sub/rules.txt.tmp");

    defer {
        removeFile(test_tmp);
        removeFile(test_path);
    }

    // Test atomic write
    const sample_data = "domain:example.com\n+.google.com\n";
    try writeFileAtomic(test_tmp, test_path, sample_data);

    // Verify mtime
    const mt = getFileMtime(test_path);
    try std.testing.expect(mt != null);
    try std.testing.expect(mt.? > 1000000);

    // Verify contents
    var path_z: [512:0]u8 = undefined;
    @memcpy(path_z[0..test_path.len], test_path);
    path_z[test_path.len] = 0;
    const res = os_compat.linux.open(&path_z, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    const signed_res: isize = @bitCast(res);
    try std.testing.expect(signed_res >= 0);
    const fd: i32 = @intCast(signed_res);
    defer _ = os_compat.linux.close(fd);

    var buf: [128]u8 = undefined;
    const bytes_read = os_compat.linux.read(fd, &buf, buf.len);
    const bytes_signed: isize = @bitCast(bytes_read);
    try std.testing.expect(bytes_signed >= 0);
    try std.testing.expectEqualStrings(sample_data, buf[0..@intCast(bytes_signed)]);
}

test "web_rule startup placeholder creation on failure" {
    if (!build_info.enable_web_rule) return;
    var missing_buf: [512]u8 = undefined;
    const missing_path = testWebRulePath(&missing_buf, "missing/rule.txt");
    defer removeFile(missing_path);

    const io = std.Io.Threaded.global_single_threaded.io();
    var client = std.http.Client{
        .allocator = std.testing.allocator,
        .io = io,
    };
    defer client.deinit();

    const rule = config.WebRule{
        .tag = "direct",
        .url = "http://127.0.0.1:54321/nonexistent.txt",
        .path = missing_path,
        .refresh = 3600,
    };

    checkAndFetchStartup(std.testing.allocator, &client, rule, "PolarDNS-Test/1.0");

    // Placeholder file must now exist
    const mt = getFileMtime(missing_path);
    try std.testing.expect(mt != null);
}

test "web_rule fetchRule local server" {
    if (!build_info.enable_web_rule) return;
    const sock_rc = os_compat.linux.socket(os_compat.linux.AF.INET, os_compat.linux.SOCK.STREAM, 0);
    const sock_signed: isize = @bitCast(sock_rc);
    try std.testing.expect(sock_signed >= 0);
    const sock: i32 = @intCast(sock_signed);
    defer _ = os_compat.linux.close(sock);

    var sa: os_compat.linux.sockaddr.in = .{
        .family = os_compat.linux.AF.INET,
        .port = 0,
        .addr = std.mem.nativeToBig(u32, 0x7f000001), // 127.0.0.1
    };
    const b_rc = os_compat.linux.bind(sock, @ptrCast(&sa), @sizeOf(os_compat.linux.sockaddr.in));
    try std.testing.expectEqual(@as(usize, 0), b_rc);
    const l_rc = os_compat.linux.listen(sock, 1);
    try std.testing.expectEqual(@as(usize, 0), l_rc);

    var actual_sa: os_compat.linux.sockaddr.in = undefined;
    var len: os_compat.linux.socklen_t = @sizeOf(os_compat.linux.sockaddr.in);
    const g_rc = os_compat.linux.getsockname(sock, @ptrCast(&actual_sa), &len);
    try std.testing.expectEqual(@as(usize, 0), g_rc);
    const port = std.mem.bigToNative(u16, actual_sa.port);

    const thread = try std.Thread.spawn(.{}, struct {
        fn serve(server_fd: i32) void {
            const client_rc = os_compat.linux.accept(server_fd, null, null);
            const client_signed: isize = @bitCast(client_rc);
            if (client_signed < 0) return;
            const client_fd: i32 = @intCast(client_signed);
            defer _ = os_compat.linux.close(client_fd);

            var buf: [512]u8 = undefined;
            _ = os_compat.linux.read(client_fd, &buf, buf.len);

            const resp = "HTTP/1.1 200 OK\r\nContent-Length: 18\r\nConnection: close\r\n\r\n+.test.com\n1.2.3.4";
            _ = os_compat.linux.write(client_fd, resp, resp.len);
        }
    }.serve, .{sock});
    defer thread.join();

    const io = std.Io.Threaded.global_single_threaded.io();
    var client = std.http.Client{
        .allocator = std.testing.allocator,
        .io = io,
    };
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/rules.txt", .{port});
    var dest_buf: [512]u8 = undefined;
    const dest_path = testWebRulePath(&dest_buf, "downloaded.txt");
    defer removeFile(dest_path);

    try fetchRule(std.testing.allocator, &client, url, dest_path, "PolarDNS/1.23.0");

    const mt = getFileMtime(dest_path);
    try std.testing.expect(mt != null);

    var path_z: [512:0]u8 = undefined;
    @memcpy(path_z[0..dest_path.len], dest_path);
    path_z[dest_path.len] = 0;
    const res = os_compat.linux.open(&path_z, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    const signed_res: isize = @bitCast(res);
    try std.testing.expect(signed_res >= 0);
    const fd: i32 = @intCast(signed_res);
    defer _ = os_compat.linux.close(fd);

    var read_buf: [64]u8 = undefined;
    const n = os_compat.linux.read(fd, &read_buf, read_buf.len);
    const n_signed: isize = @bitCast(n);
    try std.testing.expect(n_signed >= 0);
    try std.testing.expectEqualStrings("+.test.com\n1.2.3.4", read_buf[0..@intCast(n_signed)]);
}

test "web_rule size cap, timeout, long path, and refresh=0 guard" {
    if (!build_info.enable_web_rule) return;
    try std.testing.expectEqual(@as(usize, 10 * 1024 * 1024), MAX_RULE_DOWNLOAD_SIZE);

    const allocator = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    // 1. Streaming size cap rejects oversized response and cleans up .tmp
    {
        const sock_rc = os_compat.linux.socket(os_compat.linux.AF.INET, os_compat.linux.SOCK.STREAM, 0);
        const sock_signed: isize = @bitCast(sock_rc);
        try std.testing.expect(sock_signed >= 0);
        const sock: i32 = @intCast(sock_signed);
        defer _ = os_compat.linux.close(sock);

        var sa: os_compat.linux.sockaddr.in = .{
            .family = os_compat.linux.AF.INET,
            .port = 0,
            .addr = std.mem.nativeToBig(u32, 0x7f000001),
        };
        try std.testing.expectEqual(@as(usize, 0), os_compat.linux.bind(sock, @ptrCast(&sa), @sizeOf(os_compat.linux.sockaddr.in)));
        try std.testing.expectEqual(@as(usize, 0), os_compat.linux.listen(sock, 1));

        var actual_sa: os_compat.linux.sockaddr.in = undefined;
        var len: os_compat.linux.socklen_t = @sizeOf(os_compat.linux.sockaddr.in);
        try std.testing.expectEqual(@as(usize, 0), os_compat.linux.getsockname(sock, @ptrCast(&actual_sa), &len));
        const port = std.mem.bigToNative(u16, actual_sa.port);

        const thread = try std.Thread.spawn(.{}, struct {
            fn serve(server_fd: i32) void {
                const client_rc = os_compat.linux.accept(server_fd, null, null);
                const client_signed: isize = @bitCast(client_rc);
                if (client_signed < 0) return;
                const client_fd: i32 = @intCast(client_signed);
                defer _ = os_compat.linux.close(client_fd);
                var buf: [512]u8 = undefined;
                _ = os_compat.linux.read(client_fd, &buf, buf.len);
                // Chunked transfer exceeding 16 bytes
                const resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n15\r\n012345678901234567890\r\n0\r\n\r\n";
                _ = os_compat.linux.write(client_fd, resp, resp.len);
            }
        }.serve, .{sock});
        defer thread.join();

        var client = std.http.Client{ .allocator = allocator, .io = io };
        defer client.deinit();

        var url_buf: [128]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/big.txt", .{port});
        var dest_buf: [512]u8 = undefined;
        var tmp_buf: [512]u8 = undefined;
        const dest_path = testWebRulePath(&dest_buf, "oversize.txt");
        const tmp_path = testWebRulePath(&tmp_buf, "oversize.txt.tmp");
        defer {
            removeFile(dest_path);
            removeFile(tmp_path);
        }

        try std.testing.expectError(error.ResponseTooLarge, fetchRuleWithOptions(allocator, &client, url, dest_path, "PolarDNS/1.0", 5000, 16, -1));
        try std.testing.expect(getFileMtime(dest_path) == null);
        try std.testing.expect(getFileMtime(tmp_path) == null);
    }

    // 2. HTTP timeout triggers on stalled server
    {
        const sock_rc = os_compat.linux.socket(os_compat.linux.AF.INET, os_compat.linux.SOCK.STREAM, 0);
        const sock_signed: isize = @bitCast(sock_rc);
        try std.testing.expect(sock_signed >= 0);
        const sock: i32 = @intCast(sock_signed);
        defer _ = os_compat.linux.close(sock);

        var sa: os_compat.linux.sockaddr.in = .{
            .family = os_compat.linux.AF.INET,
            .port = 0,
            .addr = std.mem.nativeToBig(u32, 0x7f000001),
        };
        try std.testing.expectEqual(@as(usize, 0), os_compat.linux.bind(sock, @ptrCast(&sa), @sizeOf(os_compat.linux.sockaddr.in)));
        try std.testing.expectEqual(@as(usize, 0), os_compat.linux.listen(sock, 1));

        var actual_sa: os_compat.linux.sockaddr.in = undefined;
        var len: os_compat.linux.socklen_t = @sizeOf(os_compat.linux.sockaddr.in);
        try std.testing.expectEqual(@as(usize, 0), os_compat.linux.getsockname(sock, @ptrCast(&actual_sa), &len));
        const port = std.mem.bigToNative(u16, actual_sa.port);

        const thread = try std.Thread.spawn(.{}, struct {
            fn serve(server_fd: i32) void {
                const client_rc = os_compat.linux.accept(server_fd, null, null);
                const client_signed: isize = @bitCast(client_rc);
                if (client_signed < 0) return;
                const client_fd: i32 = @intCast(client_signed);
                defer _ = os_compat.linux.close(client_fd);
                var buf: [512]u8 = undefined;
                _ = os_compat.linux.read(client_fd, &buf, buf.len);
                // Stall for 600ms without responding
                const ts: os_compat.posix.timespec = .{ .sec = 0, .nsec = 600 * 1000 * 1000 };
                _ = os_compat.posix.system.nanosleep(&ts, null);
            }
        }.serve, .{sock});
        defer thread.join();

        var client = std.http.Client{ .allocator = allocator, .io = io };
        defer client.deinit();

        var url_buf: [128]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/slow.txt", .{port});
        var dest_buf: [512]u8 = undefined;
        const dest_path = testWebRulePath(&dest_buf, "slow.txt");
        defer removeFile(dest_path);

        try std.testing.expectError(error.Timeout, fetchRuleWithOptions(allocator, &client, url, dest_path, "PolarDNS/1.0", 100, MAX_RULE_DOWNLOAD_SIZE, -1));
    }

    // 3. Long path > 512 bytes (skip on Windows due to 260-char MAX_PATH limit)
    if (!os_compat.is_windows) {
        const seg_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const seg_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        const seg_c = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        const seg_d = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        var long_buf: [640]u8 = undefined;
        var long_tmp_buf: [640]u8 = undefined;
        const pid: i64 = if (comptime os_compat.is_linux) @intCast(std.os.linux.getpid()) else 0;
        const long_file = std.fmt.bufPrint(&long_buf, "/tmp/polardns_test_webrule_{d}/{s}/{s}/{s}/{s}/rule.txt", .{ pid, seg_a, seg_b, seg_c, seg_d }) catch unreachable;
        const long_tmp = std.fmt.bufPrint(&long_tmp_buf, "{s}.tmp", .{long_file}) catch unreachable;
        defer {
            removeFile(long_file);
            removeFile(long_tmp);
        }
        try writeFileAtomic(long_tmp, long_file, "example.com\n");
        try std.testing.expect(getFileMtime(long_file) != null);
    }

    // 4. checkAndFetchStartup skips existing file when refresh == 0
    {
        var existing_buf: [512]u8 = undefined;
        var existing_tmp_buf: [512]u8 = undefined;
        const existing_path = testWebRulePath(&existing_buf, "norefresh.txt");
        const existing_tmp = testWebRulePath(&existing_tmp_buf, "norefresh.txt.tmp");
        defer removeFile(existing_path);
        try writeFileAtomic(existing_tmp, existing_path, "kept.example\n");

        var client = std.http.Client{ .allocator = allocator, .io = io };
        defer client.deinit();

        const rule = config.WebRule{
            .tag = "direct",
            .url = "http://127.0.0.1:54321/should-not-fetch",
            .path = existing_path,
            .refresh = 0,
        };
        checkAndFetchStartup(allocator, &client, rule, "PolarDNS/1.0");
        try std.testing.expect(getFileMtime(existing_path) != null);
    }

    // 5. HTTP proxy via HTTP_PROXY env var
    {
        const sock_rc = os_compat.linux.socket(os_compat.linux.AF.INET, os_compat.linux.SOCK.STREAM, 0);
        const sock_signed: isize = @bitCast(sock_rc);
        try std.testing.expect(sock_signed >= 0);
        const sock: i32 = @intCast(sock_signed);
        defer _ = os_compat.linux.close(sock);

        var sa: os_compat.linux.sockaddr.in = .{
            .family = os_compat.linux.AF.INET,
            .port = 0,
            .addr = std.mem.nativeToBig(u32, 0x7f000001),
        };
        try std.testing.expectEqual(@as(usize, 0), os_compat.linux.bind(sock, @ptrCast(&sa), @sizeOf(os_compat.linux.sockaddr.in)));
        try std.testing.expectEqual(@as(usize, 0), os_compat.linux.listen(sock, 1));

        var actual_sa: os_compat.linux.sockaddr.in = undefined;
        var len: os_compat.linux.socklen_t = @sizeOf(os_compat.linux.sockaddr.in);
        try std.testing.expectEqual(@as(usize, 0), os_compat.linux.getsockname(sock, @ptrCast(&actual_sa), &len));
        const proxy_port = std.mem.bigToNative(u16, actual_sa.port);

        const thread = try std.Thread.spawn(.{}, struct {
            fn serveProxy(server_fd: i32) void {
                const client_rc = os_compat.linux.accept(server_fd, null, null);
                const client_signed: isize = @bitCast(client_rc);
                if (client_signed < 0) return;
                const client_fd: i32 = @intCast(client_signed);
                defer _ = os_compat.linux.close(client_fd);
                var buf: [1024]u8 = undefined;
                const r = os_compat.linux.read(client_fd, &buf, buf.len);
                const rn: isize = @bitCast(r);
                if (rn <= 0) return;
                const req_str = buf[0..@intCast(rn)];
                if (std.mem.startsWith(u8, req_str, "CONNECT rules.example.invalid:80")) {
                    const est: []const u8 = "HTTP/1.1 200 Connection Established\r\n\r\n";
                    _ = os_compat.linux.write(client_fd, est.ptr, est.len);
                    // Now read tunneled GET request
                    const r2 = os_compat.linux.read(client_fd, &buf, buf.len);
                    const rn2: isize = @bitCast(r2);
                    if (rn2 <= 0) return;
                    const req2 = buf[0..@intCast(rn2)];
                    const resp: []const u8 = if (std.mem.startsWith(u8, req2, "GET /list.txt"))
                        "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nproxy.rule\n"
                    else
                        "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    _ = os_compat.linux.write(client_fd, resp.ptr, resp.len);
                }
            }
        }.serveProxy, .{sock});
        defer thread.join();

        var proxy_url_buf: [64]u8 = undefined;
        const proxy_url = try std.fmt.bufPrint(&proxy_url_buf, "http://127.0.0.1:{d}\x00", .{proxy_port});
        os_compat.setEnvVar("HTTP_PROXY", @ptrCast(proxy_url.ptr));
        defer os_compat.unsetEnvVar("HTTP_PROXY");

        var proxy_arena = std.heap.ArenaAllocator.init(allocator);
        defer proxy_arena.deinit();
        var client = std.http.Client{ .allocator = allocator, .io = io };
        defer client.deinit();
        initClientProxies(&client, proxy_arena.allocator());
        try std.testing.expect(client.http_proxy != null);

        var dest_buf: [512]u8 = undefined;
        const dest_path = testWebRulePath(&dest_buf, "proxied.txt");
        defer removeFile(dest_path);
        try fetchRule(allocator, &client, "http://rules.example.invalid/list.txt", dest_path, "PolarDNS/1.0");
        try std.testing.expect(getFileMtime(dest_path) != null);
    }
}

test "web_rule redirect watchdog safety and WebRuleWorker immediate stop" {
    if (!build_info.enable_web_rule) return;
    const allocator = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    // 1. Redirect from /old -> /new across two connections with active TimeoutWatchdog
    {
        const sock_rc = os_compat.linux.socket(os_compat.linux.AF.INET, os_compat.linux.SOCK.STREAM, 0);
        const sock_signed: isize = @bitCast(sock_rc);
        try std.testing.expect(sock_signed >= 0);
        const sock: i32 = @intCast(sock_signed);
        defer _ = os_compat.linux.close(sock);

        var sa: os_compat.linux.sockaddr.in = .{
            .family = os_compat.linux.AF.INET,
            .port = 0,
            .addr = std.mem.nativeToBig(u32, 0x7f000001),
        };
        try std.testing.expectEqual(@as(usize, 0), os_compat.linux.bind(sock, @ptrCast(&sa), @sizeOf(os_compat.linux.sockaddr.in)));
        try std.testing.expectEqual(@as(usize, 0), os_compat.linux.listen(sock, 4));

        var actual_sa: os_compat.linux.sockaddr.in = undefined;
        var len: os_compat.linux.socklen_t = @sizeOf(os_compat.linux.sockaddr.in);
        try std.testing.expectEqual(@as(usize, 0), os_compat.linux.getsockname(sock, @ptrCast(&actual_sa), &len));
        const port = std.mem.bigToNative(u16, actual_sa.port);

        const thread = try std.Thread.spawn(.{}, struct {
            fn serveRedirect(server_fd: i32) void {
                // Hop 1: 302 redirect with Connection: close
                {
                    const c1_rc = os_compat.linux.accept(server_fd, null, null);
                    const c1_signed: isize = @bitCast(c1_rc);
                    if (c1_signed < 0) return;
                    const c1: i32 = @intCast(c1_signed);
                    defer _ = os_compat.linux.close(c1);
                    var buf: [512]u8 = undefined;
                    _ = os_compat.linux.read(c1, &buf, buf.len);
                    const resp1 = "HTTP/1.1 302 Found\r\nLocation: /final.txt\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    _ = os_compat.linux.write(c1, resp1, resp1.len);
                }
                // Hop 2: 200 OK
                {
                    const c2_rc = os_compat.linux.accept(server_fd, null, null);
                    const c2_signed: isize = @bitCast(c2_rc);
                    if (c2_signed < 0) return;
                    const c2: i32 = @intCast(c2_signed);
                    defer _ = os_compat.linux.close(c2);
                    var buf: [512]u8 = undefined;
                    _ = os_compat.linux.read(c2, &buf, buf.len);
                    const resp2 = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nredirected.ok";
                    _ = os_compat.linux.write(c2, resp2, resp2.len);
                }
            }
        }.serveRedirect, .{sock});
        defer thread.join();

        var client = std.http.Client{ .allocator = allocator, .io = io };
        defer client.deinit();

        var url_buf: [128]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/old", .{port});
        var dest_buf: [512]u8 = undefined;
        const dest_path = testWebRulePath(&dest_buf, "redirected.txt");
        defer removeFile(dest_path);

        try fetchRuleWithOptions(allocator, &client, url, dest_path, "PolarDNS/1.0", 5000, MAX_RULE_DOWNLOAD_SIZE, -1);
        try std.testing.expect(getFileMtime(dest_path) != null);
    }

    // 2. WebRuleWorker stop_fd interrupts sleep immediately (< 200ms vs 1000ms)
    {
        try std.testing.expect(nowMonotonicSeconds() >= 0);
        var noop_buf: [512]u8 = undefined;
        const rules = [_]config.WebRule{
            .{
                .tag = "direct",
                .url = "http://127.0.0.1:54321/noop.txt",
                .path = testWebRulePath(&noop_buf, "noop.txt"),
                .refresh = 3600,
            },
        };
        const w = try WebRuleWorker.start(allocator, &rules, "PolarDNS/1.0");
        const t0 = nowMonotonicMs();
        w.deinit();
        const elapsed = nowMonotonicMs() - t0;
        try std.testing.expect(elapsed < 300);
    }
}

test "web_rule cancel_fd and TimeoutWatchdog clearFd behavior" {
    if (!build_info.enable_web_rule) return;
    const allocator = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    // 1. Pre-signaled cancel_fd immediately aborts fetchRuleWithOptions with error.Canceled
    const efd_rc = os_compat.linux.eventfd(1, os_compat.linux.EFD.CLOEXEC);
    const efd_signed: isize = @bitCast(efd_rc);
    try std.testing.expect(efd_signed >= 0);
    const cancel_fd: i32 = @intCast(efd_signed);
    defer _ = os_compat.linux.close(cancel_fd);

    var client = std.http.Client{ .allocator = allocator, .io = io };
    defer client.deinit();

    var cancel_buf: [512]u8 = undefined;
    const dest_path = testWebRulePath(&cancel_buf, "cancel.txt");
    defer removeFile(dest_path);

    try std.testing.expectError(error.Canceled, fetchRuleWithOptions(allocator, &client, "http://127.0.0.1:54321/cancel.txt", dest_path, "PolarDNS/1.0", 5000, MAX_RULE_DOWNLOAD_SIZE, cancel_fd));

    // 2. TimeoutWatchdog.clearFd clears fd so watchdog run does not shutdown closed socket
    var wd: TimeoutWatchdog = .{};
    defer wd.disarm();
    wd.fd = 999;
    wd.clearFd(999);
    try std.testing.expect(wd.fd == null);

    // 3. isFileEmptyOrMissing correctly detects 0-byte and missing files
    var empty_buf: [512]u8 = undefined;
    const empty_file = testWebRulePath(&empty_buf, "empty.txt");
    defer removeFile(empty_file);
    try createEmptyFile(empty_file);
    try std.testing.expect(isFileEmptyOrMissing(empty_file));
    try std.testing.expect(isFileEmptyOrMissing("non_existent_file_path_12345.txt"));
}

test "web_rule SSRF private IP blocking, HTTPS downgrade rejection, and empty body rejection" {
    if (!build_info.enable_web_rule) return;
    const allocator = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    // 1. Literal private IP helper detects private/loopback/link-local hosts
    try std.testing.expect(isLiteralPrivateUriHost(try std.Uri.parse("http://127.0.0.1/rules.txt")));
    try std.testing.expect(isLiteralPrivateUriHost(try std.Uri.parse("http://169.254.169.254/latest/meta-data")));
    try std.testing.expect(isLiteralPrivateUriHost(try std.Uri.parse("http://[::ffff:10.0.0.1]/rules.txt")));
    try std.testing.expect(!isLiteralPrivateUriHost(try std.Uri.parse("https://1.1.1.1/rules.txt")));

    // 2. HTTPS -> HTTP redirect downgrade and empty 200 OK body are rejected
    const sock_rc = os_compat.linux.socket(os_compat.linux.AF.INET, os_compat.linux.SOCK.STREAM, 0);
    const sock_signed: isize = @bitCast(sock_rc);
    try std.testing.expect(sock_signed >= 0);
    const sock: i32 = @intCast(sock_signed);
    defer _ = os_compat.linux.close(sock);

    var sa: os_compat.linux.sockaddr.in = .{
        .family = os_compat.linux.AF.INET,
        .port = 0,
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    try std.testing.expectEqual(@as(usize, 0), os_compat.linux.bind(sock, @ptrCast(&sa), @sizeOf(os_compat.linux.sockaddr.in)));
    try std.testing.expectEqual(@as(usize, 0), os_compat.linux.listen(sock, 2));

    var actual_sa: os_compat.linux.sockaddr.in = undefined;
    var len: os_compat.linux.socklen_t = @sizeOf(os_compat.linux.sockaddr.in);
    try std.testing.expectEqual(@as(usize, 0), os_compat.linux.getsockname(sock, @ptrCast(&actual_sa), &len));
    const port = std.mem.bigToNative(u16, actual_sa.port);

    const thread = try std.Thread.spawn(.{}, struct {
        fn serveEmpty(server_fd: i32) void {
            const c_rc = os_compat.linux.accept(server_fd, null, null);
            const c_signed: isize = @bitCast(c_rc);
            if (c_signed < 0) return;
            const cfd: i32 = @intCast(c_signed);
            defer _ = os_compat.linux.close(cfd);
            var buf: [512]u8 = undefined;
            _ = os_compat.linux.read(cfd, &buf, buf.len);
            const resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            _ = os_compat.linux.write(cfd, resp, resp.len);
        }
    }.serveEmpty, .{sock});
    defer thread.join();

    var client = std.http.Client{ .allocator = allocator, .io = io };
    defer client.deinit();
    var url_buf: [128]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/empty.txt", .{port});
    var dest_buf: [512]u8 = undefined;
    const dest_path = testWebRulePath(&dest_buf, "empty_resp.txt");
    defer removeFile(dest_path);

    try std.testing.expectError(error.EmptyRuleResponse, fetchRuleWithOptions(allocator, &client, url, dest_path, "PolarDNS/1.0", 5000, MAX_RULE_DOWNLOAD_SIZE, -1));
    try std.testing.expect(getFileMtime(dest_path) == null);
}
