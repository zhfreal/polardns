//! Cross-platform OS and POSIX compatibility layer for PolarDNS (Zig 0.17.1).
//!
//! Targets supported:
//! - Linux: `x86_64-linux` (amd64), `x86_64-linux` with `-Dcpu=x86_64_v3` (amd64v3), `aarch64-linux` (arm64)
//! - Windows: `x86_64-windows-gnu` (amd64), `x86_64-windows-gnu` with `-Dcpu=x86_64_v3` (amd64v3), `aarch64-windows-gnu` (arm64)
//! - Darwin/macOS: `x86_64-macos` (amd64), `aarch64-macos` (arm64)

const std = @import("std");
const builtin = @import("builtin");

pub const is_linux = builtin.os.tag == .linux;
pub const is_macos = builtin.os.tag == .macos;
pub const is_windows = builtin.os.tag == .windows;

pub const linux = if (is_linux) std.os.linux else PortableLinux;
pub const posix = if (is_linux) std.posix else PortablePosix;

/// Portable directory removal (`SYS.rmdir` does not exist on `aarch64-linux`; uses `unlinkat` with `AT.REMOVEDIR`).
pub fn rmdir(path: [*:0]const u8) usize {
    if (is_linux) {
        return std.os.linux.unlinkat(std.os.linux.AT.FDCWD, path, std.os.linux.AT.REMOVEDIR);
    } else {
        return PortableLinux.rmdir(path);
    }
}

/// Portable executable access check (`X_OK`) that works across x86_64-linux, aarch64-linux, macOS, and Windows.
pub fn checkAccessXOk(path: [*:0]const u8) bool {
    if (is_linux) {
        const rc = std.os.linux.faccessat(std.os.linux.AT.FDCWD, path, std.posix.X_OK, 0);
        return std.os.linux.errno(rc) == .SUCCESS;
    } else if (is_macos) {
        return DarwinC.access(path, 1) == 0;
    } else if (is_windows) {
        return WinC._access(path, 0) == 0;
    } else {
        return false;
    }
}

/// Portable environment variable setter for tests (`setenv` on POSIX, `_putenv_s` on Windows).
pub fn setEnvVar(name: [*:0]const u8, value: [*:0]const u8) void {
    if (is_windows) {
        _ = WinC._putenv_s(name, value);
    } else {
        _ = PosixEnvC.setenv(name, value, 1);
    }
}

/// Portable environment variable unsetter for tests (`unsetenv` on POSIX, `_putenv_s(name, "")` on Windows).
pub fn unsetEnvVar(name: [*:0]const u8) void {
    if (is_windows) {
        _ = WinC._putenv_s(name, "");
    } else {
        _ = PosixEnvC.unsetenv(name);
    }
}

const PosixEnvC = struct {
    extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
    extern "c" fn unsetenv(name: [*:0]const u8) c_int;
};

// ============================================================================
// Portable Linux / POSIX Emulation for macOS (Darwin) and Windows
// ============================================================================
const DarwinC = struct {
    extern "c" fn open(path: [*:0]const u8, oflag: c_int, ...) c_int;
    extern "c" fn close(fd: c_int) c_int;
    extern "c" fn read(fd: c_int, buf: ?*anyopaque, nbyte: usize) isize;
    extern "c" fn write(fd: c_int, buf: ?*const anyopaque, nbyte: usize) isize;
    extern "c" fn lseek(fd: c_int, offset: i64, whence: c_int) i64;
    extern "c" fn fsync(fd: c_int) c_int;
    extern "c" fn unlink(path: [*:0]const u8) c_int;
    extern "c" fn rmdir(path: [*:0]const u8) c_int;
    extern "c" fn mkdir(path: [*:0]const u8, mode: u16) c_int;
    extern "c" fn rename(old: [*:0]const u8, new: [*:0]const u8) c_int;
    extern "c" fn access(path: [*:0]const u8, mode: c_int) c_int;
    extern "c" fn dup(fd: c_int) c_int;
    extern "c" fn dup2(oldfd: c_int, newfd: c_int) c_int;
    extern "c" fn pipe(fds: *[2]c_int) c_int;
    extern "c" fn fcntl(fd: c_int, cmd: c_int, ...) c_int;
    extern "c" fn ioctl(fd: c_int, request: c_ulong, ...) c_int;
    extern "c" fn socket(domain: c_int, sock_type: c_int, protocol: c_int) c_int;
    extern "c" fn bind(fd: c_int, addr: ?*const anyopaque, len: u32) c_int;
    extern "c" fn listen(fd: c_int, backlog: c_int) c_int;
    extern "c" fn accept(fd: c_int, addr: ?*anyopaque, len: ?*u32) c_int;
    extern "c" fn connect(fd: c_int, addr: ?*const anyopaque, len: u32) c_int;
    extern "c" fn getsockname(fd: c_int, addr: ?*anyopaque, len: *u32) c_int;
    extern "c" fn getsockopt(fd: c_int, level: c_int, optname: c_int, optval: ?*anyopaque, optlen: *u32) c_int;
    extern "c" fn setsockopt(fd: c_int, level: c_int, optname: c_int, optval: ?*const anyopaque, optlen: u32) c_int;
    extern "c" fn recv(fd: c_int, buf: ?*anyopaque, len: usize, flags: c_int) isize;
    extern "c" fn send(fd: c_int, buf: ?*const anyopaque, len: usize, flags: c_int) isize;
    extern "c" fn recvfrom(fd: c_int, buf: ?*anyopaque, len: usize, flags: c_int, addr: ?*anyopaque, addrlen: ?*u32) isize;
    extern "c" fn sendto(fd: c_int, buf: ?*const anyopaque, len: usize, flags: c_int, addr: ?*const anyopaque, addrlen: u32) isize;
    extern "c" fn shutdown(fd: c_int, how: c_int) c_int;
    extern "c" fn poll(fds: [*]PortableLinux.pollfd, nfds: u32, timeout: c_int) c_int;
    extern "c" fn clock_gettime(clk_id: c_int, tp: *PortableLinux.timespec) c_int;
    extern "c" fn nanosleep(rqtp: *const PortableLinux.timespec, rmtp: ?*PortableLinux.timespec) c_int;
    extern "c" fn sched_yield() c_int;
    extern "c" fn arc4random_buf(buf: ?*anyopaque, nbytes: usize) void;
    extern "c" fn __error() *c_int;
};

const WinC = struct {
    pub const WSADATA = extern struct {
        wVersion: u16 = 0,
        wHighVersion: u16 = 0,
        szDescription: [257]u8 = @splat(0),
        szSystemStatus: [129]u8 = @splat(0),
        iMaxSockets: u16 = 0,
        iMaxUdpDg: u16 = 0,
        lpVendorInfo: ?*u8 = null,
    };

    pub const WSAPOLLFD = extern struct {
        fd: usize,
        events: i16,
        revents: i16,
    };

    pub const FILETIME = extern struct {
        dwLowDateTime: u32,
        dwHighDateTime: u32,
    };

    pub const WIN32_FILE_ATTRIBUTE_DATA = extern struct {
        dwFileAttributes: u32,
        ftCreationTime: FILETIME,
        ftLastAccessTime: FILETIME,
        ftLastWriteTime: FILETIME,
        nFileSizeHigh: u32,
        nFileSizeLow: u32,
    };

    extern "c" fn _open(path: [*:0]const u8, oflag: c_int, pmode: c_int) c_int;
    extern "c" fn _close(fd: c_int) c_int;
    extern "c" fn _read(fd: c_int, buf: ?*anyopaque, cnt: c_uint) c_int;
    extern "c" fn _write(fd: c_int, buf: ?*const anyopaque, cnt: c_uint) c_int;
    extern "c" fn _lseeki64(fd: c_int, offset: i64, origin: c_int) i64;
    extern "c" fn _commit(fd: c_int) c_int;
    extern "c" fn _unlink(path: [*:0]const u8) c_int;
    extern "c" fn _rmdir(path: [*:0]const u8) c_int;
    extern "c" fn _mkdir(path: [*:0]const u8) c_int;
    extern "c" fn rename(old: [*:0]const u8, new: [*:0]const u8) c_int;
    extern "c" fn _access(path: [*:0]const u8, mode: c_int) c_int;
    extern "c" fn _dup(fd: c_int) c_int;
    extern "c" fn _dup2(fd1: c_int, fd2: c_int) c_int;
    extern "c" fn _pipe(pfds: *[2]c_int, psize: c_uint, textmode: c_int) c_int;
    extern "c" fn _errno() *c_int;
    extern "c" fn _putenv_s(name: [*:0]const u8, value: [*:0]const u8) c_int;

    extern "ws2_32" fn WSAStartup(wVersionRequested: u16, lpWSAData: *WSADATA) callconv(.winapi) c_int;
    extern "ws2_32" fn WSAGetLastError() callconv(.winapi) c_int;
    extern "ws2_32" fn socket(af: c_int, sock_type: c_int, protocol: c_int) callconv(.winapi) usize;
    extern "ws2_32" fn closesocket(s: usize) callconv(.winapi) c_int;
    extern "ws2_32" fn bind(s: usize, name: ?*const anyopaque, namelen: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn listen(s: usize, backlog: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn accept(s: usize, addr: ?*anyopaque, addrlen: ?*c_int) callconv(.winapi) usize;
    extern "ws2_32" fn connect(s: usize, name: ?*const anyopaque, namelen: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn getsockname(s: usize, name: ?*anyopaque, namelen: *c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn getsockopt(s: usize, level: c_int, optname: c_int, optval: ?*anyopaque, optlen: *c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn setsockopt(s: usize, level: c_int, optname: c_int, optval: ?*const anyopaque, optlen: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn ioctlsocket(s: usize, cmd: c_long, argp: *c_ulong) callconv(.winapi) c_int;
    extern "ws2_32" fn recv(s: usize, buf: ?*anyopaque, len: c_int, flags: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn send(s: usize, buf: ?*const anyopaque, len: c_int, flags: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn recvfrom(s: usize, buf: ?*anyopaque, len: c_int, flags: c_int, from: ?*anyopaque, fromlen: ?*c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn sendto(s: usize, buf: ?*const anyopaque, len: c_int, flags: c_int, to: ?*const anyopaque, tolen: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn shutdown(s: usize, how: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn WSAPoll(fdArray: [*]WSAPOLLFD, fds: c_ulong, timeout: c_int) callconv(.winapi) c_int;

    extern "kernel32" fn Sleep(dwMilliseconds: u32) callconv(.winapi) void;
    extern "kernel32" fn SwitchToThread() callconv(.winapi) c_int;
    extern "kernel32" fn GetSystemTimeAsFileTime(lpSystemTimeAsFileTime: *u64) callconv(.winapi) void;
    extern "kernel32" fn QueryPerformanceCounter(lpPerformanceCount: *i64) callconv(.winapi) c_int;
    extern "kernel32" fn QueryPerformanceFrequency(lpFrequency: *i64) callconv(.winapi) c_int;
    extern "kernel32" fn GetFileAttributesExA(lpFileName: [*:0]const u8, fInfoLevelId: c_int, lpFileInformation: *WIN32_FILE_ATTRIBUTE_DATA) callconv(.winapi) c_int;
    extern "kernel32" fn GetLastError() callconv(.winapi) u32;
    extern "advapi32" fn SystemFunction036(RandomBuffer: ?*anyopaque, RandomBufferLength: u32) callconv(.winapi) u8;
};

var wsa_initialized: std.atomic.Value(bool) = .init(false);
fn ensureWsa() void {
    if (!is_windows) return;
    if (!wsa_initialized.load(.acquire)) {
        var data: WinC.WSADATA = .{};
        _ = WinC.WSAStartup(0x0202, &data);
        wsa_initialized.store(true, .release);
    }
}

// Disjoint synthetic FD ranges on non-Linux targets (fits positive i32):
// - CRT file descriptors: 0 ..< WIN_SOCK_FD_BASE
// - Mapped Windows Winsock SOCKET handles: WIN_SOCK_FD_BASE ..< EPOLL_FD_BASE
// - Synthetic epoll instances (macOS & Windows): >= EPOLL_FD_BASE
const WIN_SOCK_FD_BASE: i32 = 0x1000_0000;
const EPOLL_FD_BASE: i32 = 0x4000_0000;

fn spinLock(flag: *std.atomic.Value(bool)) void {
    while (flag.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
        std.atomic.spinLoopHint();
    }
}

fn spinUnlock(flag: *std.atomic.Value(bool)) void {
    flag.store(false, .release);
}

// Dynamic CRT file descriptor tracking on Windows (no 4096 cap)
var win_crt_lock: std.atomic.Value(bool) = .init(false);
var win_crt_fd_bits: std.ArrayListUnmanaged(u64) = .empty;

fn markWinCrtFd(fd: i32, is_crt: bool) void {
    if (fd < 3 or fd >= WIN_SOCK_FD_BASE) return;
    const idx: usize = @intCast(fd);
    const word_idx = idx >> 6;
    const bit: u64 = @as(u64, 1) << @as(u6, @intCast(idx & 63));
    spinLock(&win_crt_lock);
    defer spinUnlock(&win_crt_lock);
    if (is_crt) {
        if (word_idx >= win_crt_fd_bits.items.len) {
            const old_len = win_crt_fd_bits.items.len;
            win_crt_fd_bits.resize(std.heap.c_allocator, word_idx + 1) catch return;
            @memset(win_crt_fd_bits.items[old_len..], 0);
        }
        win_crt_fd_bits.items[word_idx] |= bit;
    } else if (word_idx < win_crt_fd_bits.items.len) {
        win_crt_fd_bits.items[word_idx] &= ~bit;
    }
}

fn isWinCrtFd(fd: i32) bool {
    if (fd < 0 or fd >= WIN_SOCK_FD_BASE) return false;
    if (fd <= 2) return true;
    const idx: usize = @intCast(fd);
    const word_idx = idx >> 6;
    const bit: u64 = @as(u64, 1) << @as(u6, @intCast(idx & 63));
    spinLock(&win_crt_lock);
    defer spinUnlock(&win_crt_lock);
    if (word_idx >= win_crt_fd_bits.items.len) return false;
    return (win_crt_fd_bits.items[word_idx] & bit) != 0;
}

// Windows Winsock SOCKET (usize) <-> synthetic positive i32 handle mapping table
const WinSocketSlot = struct {
    in_use: bool = false,
    sock: usize = ~@as(usize, 0),
};
var win_sock_lock: std.atomic.Value(bool) = .init(false);
var win_sock_table: std.ArrayListUnmanaged(WinSocketSlot) = .empty;
var win_sock_free: std.ArrayListUnmanaged(usize) = .empty;

fn allocWinSocketFd(sock: usize) ?i32 {
    spinLock(&win_sock_lock);
    defer spinUnlock(&win_sock_lock);
    if (win_sock_free.items.len > 0) {
        const idx = win_sock_free.pop().?;
        win_sock_table.items[idx] = .{ .in_use = true, .sock = sock };
        return WIN_SOCK_FD_BASE + @as(i32, @intCast(idx));
    }
    const idx = win_sock_table.items.len;
    if (idx >= @as(usize, @intCast(EPOLL_FD_BASE - WIN_SOCK_FD_BASE))) return null;
    win_sock_table.append(std.heap.c_allocator, .{ .in_use = true, .sock = sock }) catch return null;
    return WIN_SOCK_FD_BASE + @as(i32, @intCast(idx));
}

fn winSocketFromFd(fd: i32) usize {
    if (fd >= WIN_SOCK_FD_BASE and fd < EPOLL_FD_BASE) {
        const idx: usize = @intCast(fd - WIN_SOCK_FD_BASE);
        spinLock(&win_sock_lock);
        defer spinUnlock(&win_sock_lock);
        if (idx < win_sock_table.items.len and win_sock_table.items[idx].in_use) {
            return win_sock_table.items[idx].sock;
        }
        return ~@as(usize, 0);
    }
    if (fd >= 0 and fd < WIN_SOCK_FD_BASE) return @intCast(fd);
    return ~@as(usize, 0);
}

fn releaseWinSocketFd(fd: i32) ?usize {
    if (fd >= WIN_SOCK_FD_BASE and fd < EPOLL_FD_BASE) {
        const idx: usize = @intCast(fd - WIN_SOCK_FD_BASE);
        spinLock(&win_sock_lock);
        defer spinUnlock(&win_sock_lock);
        if (idx < win_sock_table.items.len and win_sock_table.items[idx].in_use) {
            const sock = win_sock_table.items[idx].sock;
            win_sock_table.items[idx] = .{};
            win_sock_free.append(std.heap.c_allocator, idx) catch {};
            return sock;
        }
        return null;
    }
    if (fd >= 0 and fd < WIN_SOCK_FD_BASE) return @intCast(fd);
    return null;
}

/// Returns the underlying Winsock SOCKET handle for a mapped Windows fd.
pub fn toWinSocket(fd: i32) usize {
    return winSocketFromFd(fd);
}

fn negErrno(e: PortableLinux.E) usize {
    const code: isize = -@as(isize, @intCast(@backingInt(e)));
    return @bitCast(code);
}

fn mapPosixErrno(err: c_int) PortableLinux.E {
    if (err <= 0) return .SUCCESS;
    if (is_macos) {
        return switch (err) {
            1 => .PERM,
            2 => .NOENT,
            4 => .INTR,
            5 => .IO,
            9 => .BADF,
            12 => .NOMEM,
            13 => .ACCES,
            17 => .EXIST,
            22 => .INVAL,
            32 => .PIPE,
            34 => .RANGE,
            35, 36 => .AGAIN, // EAGAIN / EINPROGRESS
            37 => .ALREADY,
            47 => .AFNOSUPPORT,
            48 => .ADDRINUSE,
            49 => .ADDRNOTAVAIL,
            51 => .NETUNREACH,
            53 => .CONNABORTED,
            54 => .CONNRESET,
            55 => .NOBUFS,
            56 => .ISCONN,
            57 => .NOTCONN,
            60 => .TIMEDOUT,
            61 => .CONNREFUSED,
            65 => .HOSTUNREACH,
            78 => .NOSYS,
            else => .INVAL,
        };
    }
    return switch (err) {
        1 => .PERM,
        2 => .NOENT,
        4 => .INTR,
        5 => .IO,
        9 => .BADF,
        11 => .AGAIN,
        12 => .NOMEM,
        13 => .ACCES,
        17 => .EXIST,
        22 => .INVAL,
        32 => .PIPE,
        34 => .RANGE,
        else => .INVAL,
    };
}

fn mapWsaError(wsa: c_int) PortableLinux.E {
    return switch (wsa) {
        0 => .SUCCESS,
        10004 => .INTR,
        10009 => .BADF,
        10013 => .ACCES,
        10022 => .INVAL,
        10035, 10036 => .AGAIN, // WSAEWOULDBLOCK / WSAEINPROGRESS
        10037 => .ALREADY,
        10047 => .AFNOSUPPORT,
        10048 => .ADDRINUSE,
        10049 => .ADDRNOTAVAIL,
        10051 => .NETUNREACH,
        10053 => .CONNABORTED,
        10054 => .CONNRESET,
        10055 => .NOBUFS,
        10056 => .ISCONN,
        10057 => .NOTCONN,
        10060 => .TIMEDOUT,
        10061 => .CONNREFUSED,
        10065 => .HOSTUNREACH,
        else => .INVAL,
    };
}

// Convert portable sockaddr (u16 family) to/from BSD sockaddr (u8 len, u8 family) on macOS
fn toNativeSockaddr(addr: ?*const anyopaque, len: u32, out_buf: *[128]u8) ?*const anyopaque {
    const ptr = addr orelse return null;
    if (!is_macos or len < 2 or len > 128) return ptr;
    const src: [*]const u8 = @ptrCast(ptr);
    @memcpy(out_buf[0..len], src[0..len]);
    const fam_u16 = std.mem.readInt(u16, out_buf[0..2], .little);
    if (fam_u16 <= 255 and out_buf[1] == 0) {
        out_buf[0] = @intCast(len);
        out_buf[1] = @intCast(fam_u16);
    }
    return @ptrCast(out_buf);
}

fn fromNativeSockaddr(addr: ?*anyopaque, len: u32) void {
    if (!is_macos or addr == null or len < 2) return;
    const dst: [*]u8 = @ptrCast(addr.?);
    if (dst[1] != 0) {
        const fam: u16 = dst[1];
        std.mem.writeInt(u16, dst[0..2], fam, .little);
    }
}

// Portable Epoll Emulation Table (backed by poll / WSAPoll on macOS & Windows)
pub const MAX_EPOLL_INSTANCES = 64;
pub const MAX_EPOLL_FDS = 1024;

const EpollSlotEntry = struct {
    in_use: bool = false,
    fd: i32 = -1,
    events: u32 = 0,
    data: PortableLinux.epoll_data = .{ .u64 = 0 },
};

const EpollInstance = struct {
    active: bool = false,
    entries: std.ArrayListUnmanaged(EpollSlotEntry) = .empty,
};

var epoll_table_lock: std.atomic.Value(bool) = .init(false);
var epoll_table: std.ArrayListUnmanaged(EpollInstance) = .empty;

fn lockEpollTable() void {
    spinLock(&epoll_table_lock);
}

fn unlockEpollTable() void {
    spinUnlock(&epoll_table_lock);
}

pub const PortableLinux = struct {
    pub const fd_t = i32;
    pub const socklen_t = u32;
    pub const nfds_t = usize;

    pub const E = enum(u16) {
        SUCCESS = 0,
        PERM = 1,
        NOENT = 2,
        INTR = 4,
        IO = 5,
        BADF = 9,
        AGAIN = 11,
        NOMEM = 12,
        ACCES = 13,
        EXIST = 17,
        INVAL = 22,
        PIPE = 32,
        RANGE = 34,
        NOSYS = 38,
        AFNOSUPPORT = 97,
        ADDRINUSE = 98,
        ADDRNOTAVAIL = 99,
        NETUNREACH = 101,
        CONNABORTED = 103,
        CONNRESET = 104,
        NOBUFS = 105,
        ISCONN = 106,
        NOTCONN = 107,
        TIMEDOUT = 110,
        CONNREFUSED = 111,
        HOSTUNREACH = 113,
        ALREADY = 114,
        INPROGRESS = 115,
        _,
    };

    pub const CLOCK = enum(i32) {
        REALTIME = 0,
        MONOTONIC = if (is_macos) 6 else 1,
    };

    pub const timespec = extern struct {
        sec: isize,
        nsec: isize,
    };

    pub const timeval = extern struct {
        sec: isize,
        usec: isize,
    };

    pub const AT = struct {
        pub const FDCWD: i32 = -100;
        pub const REMOVEDIR: u32 = 0x200;
    };

    pub const O = packed struct(u32) {
        ACCMODE: AccMode = .RDONLY,
        _pad1: u4 = 0,
        CREAT: bool = false,
        EXCL: bool = false,
        NOCTTY: bool = false,
        TRUNC: bool = false,
        APPEND: bool = false,
        NONBLOCK: bool = false,
        _pad2: u20 = 0,

        pub const AccMode = enum(u2) {
            RDONLY = 0,
            WRONLY = 1,
            RDWR = 2,
        };
    };

    pub const F = struct {
        pub const GETFL: i32 = 3;
        pub const SETFL: i32 = 4;
    };

    pub const AF = struct {
        pub const UNSPEC: u16 = 0;
        pub const UNIX: u16 = 1;
        pub const INET: u16 = 2;
        pub const INET6: u16 = if (is_macos) 30 else if (is_windows) 23 else 10;
        pub const NETLINK: u16 = 16;
    };

    pub const SOCK = struct {
        pub const STREAM: u32 = 1;
        pub const DGRAM: u32 = 2;
        pub const RAW: u32 = 3;
        pub const NONBLOCK: u32 = 0x800;
        pub const CLOEXEC: u32 = 0x80000;
    };

    pub const IPPROTO = struct {
        pub const IP: u32 = 0;
        pub const TCP: u32 = 6;
        pub const UDP: u32 = 17;
        pub const IPV6: u32 = 41;
    };

    pub const SOL = struct {
        pub const SOCKET: i32 = 0xffff;
    };

    pub const SO = struct {
        pub const REUSEADDR: u32 = 0x0004;
        pub const KEEPALIVE: u32 = 0x0008;
        pub const REUSEPORT: u32 = if (is_macos) 0x0200 else 0x0004;
        pub const SNDBUF: u32 = 0x1001;
        pub const RCVBUF: u32 = 0x1002;
        pub const SNDTIMEO: u32 = 0x1005;
        pub const RCVTIMEO: u32 = 0x1006;
        pub const ERROR: u32 = 0x1007;
        pub const BINDTODEVICE: u32 = 25;
        pub const MARK: u32 = 36;
    };

    pub const IP = struct {
        pub const PKTINFO: u32 = if (is_macos) 26 else 19;
        pub const FREEBIND: u32 = 15;
    };

    pub const IPV6 = struct {
        pub const V6ONLY: u32 = 27;
        pub const RECVPKTINFO: u32 = if (is_macos) 61 else 19;
        pub const FREEBIND: u32 = 78;
    };

    pub const TCP = struct {
        pub const NODELAY: u32 = 1;
        pub const KEEPIDLE: u32 = if (is_macos) 0x10 else 3;
        pub const KEEPINTVL: u32 = if (is_macos) 0x101 else 17;
        pub const KEEPCNT: u32 = if (is_macos) 0x102 else 16;
    };

    pub const MSG = struct {
        pub const PEEK: u32 = 2;
        pub const DONTWAIT: u32 = if (is_macos) 0x80 else 0;
        pub const NOSIGNAL: u32 = if (is_macos) 0x20000 else 0;
    };

    pub const SHUT = struct {
        pub const RD: u32 = 0;
        pub const WR: u32 = 1;
        pub const RDWR: u32 = 2;
    };

    pub const POLL = struct {
        pub const IN: i16 = if (is_windows) 0x0100 else 0x0001;
        pub const OUT: i16 = if (is_windows) 0x0010 else 0x0004;
        pub const ERR: i16 = if (is_windows) 0x0001 else 0x0008;
        pub const HUP: i16 = if (is_windows) 0x0002 else 0x0010;
        pub const NVAL: i16 = if (is_windows) 0x0004 else 0x0020;
    };

    pub const pollfd = extern struct {
        fd: i32,
        events: i16,
        revents: i16,
    };

    pub const EFD = struct {
        pub const CLOEXEC: u32 = 0x80000;
        pub const NONBLOCK: u32 = 0x800;
    };

    pub const EPOLL = struct {
        pub const IN: u32 = 0x001;
        pub const OUT: u32 = 0x004;
        pub const ERR: u32 = 0x008;
        pub const HUP: u32 = 0x010;
        pub const RDHUP: u32 = 0x2000;
        pub const ET: u32 = 1 << 31;
        pub const ONESHOT: u32 = 1 << 30;
        pub const CLOEXEC: u32 = 0x80000;
        pub const CTL_ADD: u32 = 1;
        pub const CTL_DEL: u32 = 2;
        pub const CTL_MOD: u32 = 3;
    };

    pub const epoll_data = extern union {
        ptr: usize,
        fd: i32,
        u32: u32,
        u64: u64,
    };

    pub const epoll_event = extern struct {
        events: u32,
        data: epoll_data,
    };

    pub const IN = struct {
        pub const ACCESS: u32 = 0x00000001;
        pub const MODIFY: u32 = 0x00000002;
        pub const ATTRIB: u32 = 0x00000004;
        pub const CLOSE_WRITE: u32 = 0x00000008;
        pub const CLOSE_NOWRITE: u32 = 0x00000010;
        pub const OPEN: u32 = 0x00000020;
        pub const MOVED_FROM: u32 = 0x00000040;
        pub const MOVED_TO: u32 = 0x00000080;
        pub const CREATE: u32 = 0x00000100;
        pub const DELETE: u32 = 0x00000200;
        pub const DELETE_SELF: u32 = 0x00000400;
        pub const MOVE_SELF: u32 = 0x00000800;
        pub const UNMOUNT: u32 = 0x00002000;
        pub const Q_OVERFLOW: u32 = 0x00004000;
        pub const IGNORED: u32 = 0x00008000;
        pub const NONBLOCK: u32 = 0x800;
        pub const CLOEXEC: u32 = 0x80000;
    };

    pub const inotify_event = extern struct {
        wd: i32,
        mask: u32,
        cookie: u32,
        len: u32,
    };

    pub const NETLINK = struct {
        pub const ROUTE: u32 = 0;
        pub const NETFILTER: u32 = 12;
    };

    pub const NetlinkMessageType = enum(u16) { _ };

    pub const nlmsghdr = extern struct {
        len: u32,
        type: NetlinkMessageType,
        flags: u16,
        seq: u32,
        pid: u32,
    };

    pub const ifinfomsg = extern struct {
        family: u8 = 0,
        __pad: u8 = 0,
        type: u16 = 0,
        index: i32 = 0,
        flags: u32 = 0,
        change: u32 = 0,
    };

    pub const rtattr = extern struct {
        len: u16,
        type: extern union {
            addr: enum(u16) { _ },
            link: enum(u16) { _ },
            route: enum(u16) { _ },
            raw: u16,
        },
    };

    pub const sockaddr = extern struct {
        family: u16,
        data: [14]u8,

        pub const in = extern struct {
            family: u16 = AF.INET,
            port: u16 = 0,
            addr: u32 = 0,
            zero: [8]u8 = @splat(0),
        };

        pub const in6 = extern struct {
            family: u16 = AF.INET6,
            port: u16 = 0,
            flowinfo: u32 = 0,
            addr: [16]u8 = @splat(0),
            scope_id: u32 = 0,
        };

        pub const un = extern struct {
            family: u16 = AF.UNIX,
            path: [if (is_macos) 104 else 108]u8 = @splat(0),
        };

        pub const nl = extern struct {
            family: u16 = AF.NETLINK,
            __pad1: u16 = 0,
            pid: u32 = 0,
            groups: u32 = 0,
        };

        pub const storage = extern struct {
            family: u16 = 0,
            padding: [126]u8 = @splat(0),
        };
    };

    pub const iovec = extern struct {
        base: [*]u8,
        len: usize,
    };

    pub const iovec_const = extern struct {
        base: [*]const u8,
        len: usize,
    };

    pub const msghdr = extern struct {
        name: ?*sockaddr,
        namelen: socklen_t,
        iov: [*]iovec,
        iovlen: usize,
        control: ?*anyopaque,
        controllen: usize,
        flags: i32,
    };

    pub const msghdr_const = extern struct {
        name: ?*const sockaddr,
        namelen: socklen_t,
        iov: [*]const iovec_const,
        iovlen: usize,
        control: ?*const anyopaque,
        controllen: usize,
        flags: i32,
    };

    pub const mmsghdr = extern struct {
        hdr: msghdr,
        len: u32,
    };

    pub const StatxTimestamp = extern struct {
        sec: i64 = 0,
        nsec: u32 = 0,
        __reserved: i32 = 0,
    };

    pub const Statx = extern struct {
        mtime: StatxTimestamp = .{},
        size: u64 = 0,
    };

    pub fn errno(rc: anytype) E {
        const signed: isize = switch (@typeInfo(@TypeOf(rc))) {
            .int => if (@typeInfo(@TypeOf(rc)).int.signedness == .signed) @as(isize, @intCast(rc)) else @as(isize, @bitCast(@as(usize, @intCast(rc)))),
            else => 0,
        };
        if (signed >= 0) return .SUCCESS;
        const code: u16 = @intCast(@min(-signed, 65535));
        return @fromBackingInt(code);
    }

    pub fn prctl(_: c_int, _: usize, _: usize, _: usize, _: usize) usize {
        return 0;
    }

    pub fn open(path: [*:0]const u8, flags: O, mode: usize) usize {
        if (is_macos) {
            var oflag: c_int = switch (flags.ACCMODE) {
                .RDONLY => 0,
                .WRONLY => 1,
                .RDWR => 2,
            };
            if (flags.CREAT) oflag |= 0x0200;
            if (flags.TRUNC) oflag |= 0x0400;
            if (flags.EXCL) oflag |= 0x0800;
            if (flags.APPEND) oflag |= 0x0008;
            if (flags.NONBLOCK) oflag |= 0x0004;
            const fd = DarwinC.open(path, oflag, @as(c_int, @intCast(mode)));
            if (fd < 0) return negErrno(mapPosixErrno(DarwinC.__error().*));
            return @intCast(fd);
        } else if (is_windows) {
            var oflag: c_int = switch (flags.ACCMODE) {
                .RDONLY => 0x0000,
                .WRONLY => 0x0001,
                .RDWR => 0x0002,
            };
            oflag |= 0x8000; // _O_BINARY
            if (flags.CREAT) oflag |= 0x0100;
            if (flags.TRUNC) oflag |= 0x0200;
            if (flags.EXCL) oflag |= 0x0400;
            if (flags.APPEND) oflag |= 0x0008;
            const fd = WinC._open(path, oflag, 0o666);
            if (fd < 0) return negErrno(mapPosixErrno(WinC._errno().*));
            markWinCrtFd(fd, true);
            return @intCast(fd);
        }
        return negErrno(.NOSYS);
    }

    pub fn close(fd: i32) usize {
        if (fd < 0) return negErrno(.BADF);
        if (fd >= EPOLL_FD_BASE) {
            const idx: usize = @intCast(fd - EPOLL_FD_BASE);
            lockEpollTable();
            defer unlockEpollTable();
            if (idx < epoll_table.items.len and epoll_table.items[idx].active) {
                epoll_table.items[idx].entries.deinit(std.heap.c_allocator);
                epoll_table.items[idx] = .{};
                return 0;
            }
            return negErrno(.BADF);
        }
        if (is_macos) {
            const rc = DarwinC.close(fd);
            return if (rc == 0) 0 else negErrno(mapPosixErrno(DarwinC.__error().*));
        } else if (is_windows) {
            if (isWinCrtFd(fd)) {
                markWinCrtFd(fd, false);
                const rc = WinC._close(fd);
                return if (rc == 0) 0 else negErrno(.BADF);
            } else {
                const sock = releaseWinSocketFd(fd) orelse return negErrno(.BADF);
                const rc = WinC.closesocket(sock);
                return if (rc == 0) 0 else negErrno(mapWsaError(WinC.WSAGetLastError()));
            }
        }
        return 0;
    }

    pub fn read(fd: i32, buf: [*]u8, count: usize) usize {
        if (fd < 0) return negErrno(.BADF);
        if (is_macos) {
            const n = DarwinC.read(fd, buf, count);
            if (n < 0) return negErrno(mapPosixErrno(DarwinC.__error().*));
            return @intCast(n);
        } else if (is_windows) {
            if (isWinCrtFd(fd)) {
                const n = WinC._read(fd, buf, @intCast(@min(count, 0x7fffffff)));
                if (n < 0) return negErrno(mapPosixErrno(WinC._errno().*));
                return @intCast(n);
            } else {
                const n = WinC.recv(winSocketFromFd(fd), buf, @intCast(@min(count, 0x7fffffff)), 0);
                if (n < 0) return negErrno(mapWsaError(WinC.WSAGetLastError()));
                return @intCast(n);
            }
        }
        return negErrno(.NOSYS);
    }

    pub fn write(fd: i32, buf: [*]const u8, count: usize) usize {
        if (fd < 0) return negErrno(.BADF);
        if (is_macos) {
            const n = DarwinC.write(fd, buf, count);
            if (n < 0) return negErrno(mapPosixErrno(DarwinC.__error().*));
            return @intCast(n);
        } else if (is_windows) {
            if (isWinCrtFd(fd)) {
                const n = WinC._write(fd, buf, @intCast(@min(count, 0x7fffffff)));
                if (n < 0) return negErrno(mapPosixErrno(WinC._errno().*));
                return @intCast(n);
            } else {
                const n = WinC.send(winSocketFromFd(fd), buf, @intCast(@min(count, 0x7fffffff)), 0);
                if (n < 0) return negErrno(mapWsaError(WinC.WSAGetLastError()));
                return @intCast(n);
            }
        }
        return negErrno(.NOSYS);
    }

    pub fn lseek(fd: i32, offset: i64, whence: c_int) usize {
        if (is_macos) {
            const pos = DarwinC.lseek(fd, offset, whence);
            if (pos < 0) return negErrno(mapPosixErrno(DarwinC.__error().*));
            return @intCast(pos);
        } else if (is_windows) {
            const pos = WinC._lseeki64(fd, offset, whence);
            if (pos < 0) return negErrno(.INVAL);
            return @intCast(pos);
        }
        return 0;
    }

    pub fn fsync(fd: i32) usize {
        if (is_macos) {
            return if (DarwinC.fsync(fd) == 0) 0 else negErrno(.IO);
        } else if (is_windows) {
            return if (WinC._commit(fd) == 0) 0 else negErrno(.IO);
        }
        return 0;
    }

    pub fn unlink(path: [*:0]const u8) usize {
        if (is_macos) {
            return if (DarwinC.unlink(path) == 0) 0 else negErrno(mapPosixErrno(DarwinC.__error().*));
        } else if (is_windows) {
            return if (WinC._unlink(path) == 0) 0 else negErrno(mapPosixErrno(WinC._errno().*));
        }
        return 0;
    }

    pub fn rmdir(path: [*:0]const u8) usize {
        if (is_macos) {
            return if (DarwinC.rmdir(path) == 0) 0 else negErrno(mapPosixErrno(DarwinC.__error().*));
        } else if (is_windows) {
            return if (WinC._rmdir(path) == 0) 0 else negErrno(mapPosixErrno(WinC._errno().*));
        }
        return 0;
    }

    pub fn mkdir(path: [*:0]const u8, mode: u32) usize {
        if (is_macos) {
            return if (DarwinC.mkdir(path, @intCast(mode)) == 0) 0 else negErrno(mapPosixErrno(DarwinC.__error().*));
        } else if (is_windows) {
            return if (WinC._mkdir(path) == 0) 0 else negErrno(mapPosixErrno(WinC._errno().*));
        }
        return 0;
    }

    pub fn rename(old: [*:0]const u8, new: [*:0]const u8) usize {
        if (is_macos) {
            return if (DarwinC.rename(old, new) == 0) 0 else negErrno(mapPosixErrno(DarwinC.__error().*));
        } else if (is_windows) {
            _ = WinC._unlink(new);
            return if (WinC.rename(old, new) == 0) 0 else negErrno(mapPosixErrno(WinC._errno().*));
        }
        return 0;
    }

    pub fn statx(dirfd: i32, path: [*:0]const u8, _: u32, _: anytype, sx: *Statx) usize {
        if (is_macos) {
            var st: std.c.Stat = undefined;
            const rc = if (dirfd == AT.FDCWD)
                std.c.stat(path, &st)
            else
                std.c.fstatat(dirfd, path, &st, 0);
            if (rc != 0) return negErrno(mapPosixErrno(DarwinC.__error().*));
            const mt = st.mtime();
            sx.* = .{
                .mtime = .{
                    .sec = @intCast(mt.sec),
                    .nsec = if (mt.nsec >= 0) @intCast(mt.nsec) else 0,
                },
                .size = if (st.size > 0) @intCast(st.size) else 0,
            };
            return 0;
        } else if (is_windows) {
            var attr: WinC.WIN32_FILE_ATTRIBUTE_DATA = undefined;
            if (WinC.GetFileAttributesExA(path, 0, &attr) == 0) {
                const err = WinC.GetLastError();
                return negErrno(switch (err) {
                    2, 3 => .NOENT,
                    5 => .ACCES,
                    else => .INVAL,
                });
            }
            const ft: u64 = (@as(u64, attr.ftLastWriteTime.dwHighDateTime) << 32) | attr.ftLastWriteTime.dwLowDateTime;
            const unix_100ns = ft -| 116444736000000000;
            sx.* = .{
                .mtime = .{
                    .sec = @intCast(unix_100ns / 10_000_000),
                    .nsec = @intCast((unix_100ns % 10_000_000) * 100),
                },
                .size = (@as(u64, attr.nFileSizeHigh) << 32) | attr.nFileSizeLow,
            };
            return 0;
        }
        return negErrno(.NOSYS);
    }

    pub fn dup(fd: i32) usize {
        if (is_macos) {
            const r = DarwinC.dup(fd);
            return if (r >= 0) @intCast(r) else negErrno(mapPosixErrno(DarwinC.__error().*));
        } else if (is_windows) {
            const r = WinC._dup(fd);
            if (r >= 0) {
                markWinCrtFd(r, true);
                return @intCast(r);
            }
            return negErrno(.BADF);
        }
        return negErrno(.NOSYS);
    }

    pub fn dup2(oldfd: i32, newfd: i32) usize {
        if (is_macos) {
            const r = DarwinC.dup2(oldfd, newfd);
            return if (r >= 0) @intCast(r) else negErrno(mapPosixErrno(DarwinC.__error().*));
        } else if (is_windows) {
            if (oldfd < 0 or newfd < 0) return negErrno(.BADF);
            const r = WinC._dup2(oldfd, newfd);
            if (r >= 0) {
                markWinCrtFd(newfd, isWinCrtFd(oldfd));
                return @intCast(newfd);
            }
            return negErrno(.BADF);
        }
        return negErrno(.NOSYS);
    }

    pub fn pipe2(fds: *[2]i32, _: anytype) usize {
        if (is_macos) {
            if (DarwinC.pipe(fds) == 0) return 0;
            return negErrno(mapPosixErrno(DarwinC.__error().*));
        } else if (is_windows) {
            if (WinC._pipe(fds, 4096, 0x8000) == 0) {
                markWinCrtFd(fds[0], true);
                markWinCrtFd(fds[1], true);
                return 0;
            }
            return negErrno(.INVAL);
        }
        return negErrno(.NOSYS);
    }

    pub fn clock_gettime(clk: CLOCK, ts: *timespec) usize {
        if (is_macos) {
            _ = DarwinC.clock_gettime(@intFromEnum(clk), ts);
            return 0;
        } else if (is_windows) {
            switch (clk) {
                .REALTIME => {
                    var ft: u64 = 0;
                    WinC.GetSystemTimeAsFileTime(&ft);
                    const unix_100ns = ft -| 116444736000000000;
                    ts.sec = @intCast(unix_100ns / 10_000_000);
                    ts.nsec = @intCast((unix_100ns % 10_000_000) * 100);
                },
                .MONOTONIC => {
                    var cnt: i64 = 0;
                    var freq: i64 = 1;
                    _ = WinC.QueryPerformanceCounter(&cnt);
                    _ = WinC.QueryPerformanceFrequency(&freq);
                    if (freq <= 0) freq = 1;
                    ts.sec = @intCast(@divTrunc(cnt, freq));
                    ts.nsec = @intCast(@divTrunc(@rem(cnt, freq) * 1_000_000_000, freq));
                },
            }
            return 0;
        }
        return 0;
    }

    pub fn nanosleep(req: *const timespec, rem: ?*timespec) usize {
        if (is_macos) {
            _ = DarwinC.nanosleep(req, rem);
            return 0;
        } else if (is_windows) {
            const ms: u32 = @intCast(@max(0, req.sec * 1000 + @divTrunc(req.nsec, 1_000_000)));
            WinC.Sleep(if (ms == 0 and req.nsec > 0) 1 else ms);
            if (rem) |r| r.* = .{ .sec = 0, .nsec = 0 };
            return 0;
        }
        return 0;
    }

    pub fn getrandom(buf: [*]u8, len: usize, _: u32) usize {
        if (is_macos) {
            DarwinC.arc4random_buf(buf, len);
            return len;
        } else if (is_windows) {
            if (WinC.SystemFunction036(buf, @intCast(len)) != 0) return len;
            return 0;
        }
        return 0;
    }

    pub fn sched_yield() usize {
        if (is_macos) {
            _ = DarwinC.sched_yield();
        } else if (is_windows) {
            _ = WinC.SwitchToThread();
        }
        return 0;
    }

    pub fn setNonBlockingSocket(fd: i32, enable: bool) usize {
        if (is_macos) {
            const flags = DarwinC.fcntl(fd, F.GETFL, @as(c_int, 0));
            if (flags < 0) return negErrno(mapPosixErrno(DarwinC.__error().*));
            const new_flags: c_int = if (enable) (flags | 0x0004) else (flags & ~@as(c_int, 0x0004));
            if (DarwinC.fcntl(fd, F.SETFL, new_flags) < 0) return negErrno(mapPosixErrno(DarwinC.__error().*));
            return 0;
        } else if (is_windows) {
            var mode: c_ulong = if (enable) 1 else 0;
            const FIONBIO: c_long = @bitCast(@as(c_ulong, 0x8004667e));
            if (WinC.ioctlsocket(winSocketFromFd(fd), FIONBIO, &mode) != 0) {
                return negErrno(mapWsaError(WinC.WSAGetLastError()));
            }
            return 0;
        }
        return 0;
    }

    pub fn socket(domain: u32, sock_type: u32, protocol: u32) usize {
        if (domain == AF.NETLINK) return negErrno(.AFNOSUPPORT);
        const base_type: c_int = @intCast(sock_type & 0xFF);
        const nonblock = (sock_type & SOCK.NONBLOCK) != 0;

        if (is_macos) {
            const s = DarwinC.socket(@intCast(domain), base_type, @intCast(protocol));
            if (s < 0) return negErrno(mapPosixErrno(DarwinC.__error().*));
            // Prevent SIGPIPE on macOS sockets via SO_NOSIGPIPE (0x1022)
            const one: c_int = 1;
            _ = DarwinC.setsockopt(s, SOL.SOCKET, 0x1022, &one, @sizeOf(c_int));
            if (nonblock) _ = setNonBlockingSocket(s, true);
            return @intCast(s);
        } else if (is_windows) {
            if (domain == AF.UNIX and base_type == @as(c_int, SOCK.DGRAM)) return negErrno(.AFNOSUPPORT);
            ensureWsa();
            const s = WinC.socket(@intCast(domain), base_type, @intCast(protocol));
            if (s == ~@as(usize, 0)) return negErrno(mapWsaError(WinC.WSAGetLastError()));
            const fd = allocWinSocketFd(s) orelse {
                _ = WinC.closesocket(s);
                return negErrno(.NOMEM);
            };
            if (nonblock) _ = setNonBlockingSocket(fd, true);
            return @intCast(fd);
        }
        return negErrno(.NOSYS);
    }

    pub fn bind(fd: i32, addr: ?*const anyopaque, len: socklen_t) usize {
        var native_buf: [128]u8 = undefined;
        const native_ptr = toNativeSockaddr(addr, len, &native_buf);
        if (is_macos) {
            if (DarwinC.bind(fd, native_ptr, len) == 0) return 0;
            return negErrno(mapPosixErrno(DarwinC.__error().*));
        } else if (is_windows) {
            if (WinC.bind(winSocketFromFd(fd), native_ptr, @intCast(len)) == 0) return 0;
            return negErrno(mapWsaError(WinC.WSAGetLastError()));
        }
        return negErrno(.NOSYS);
    }

    pub fn listen(fd: i32, backlog: u32) usize {
        if (is_macos) {
            if (DarwinC.listen(fd, @intCast(backlog)) == 0) return 0;
            return negErrno(mapPosixErrno(DarwinC.__error().*));
        } else if (is_windows) {
            if (WinC.listen(winSocketFromFd(fd), @intCast(backlog)) == 0) return 0;
            return negErrno(mapWsaError(WinC.WSAGetLastError()));
        }
        return negErrno(.NOSYS);
    }

    pub fn accept(fd: i32, addr: ?*anyopaque, len: ?*socklen_t) usize {
        return accept4(fd, addr, len, 0);
    }

    pub fn accept4(fd: i32, addr: ?*anyopaque, len: ?*socklen_t, flags: u32) usize {
        const nonblock = (flags & SOCK.NONBLOCK) != 0;
        if (is_macos) {
            var native_len: u32 = if (len) |l| l.* else 0;
            const cfd = DarwinC.accept(fd, addr, if (len != null) &native_len else null);
            if (cfd < 0) return negErrno(mapPosixErrno(DarwinC.__error().*));
            if (len) |l| {
                l.* = native_len;
                fromNativeSockaddr(addr, native_len);
            }
            const one: c_int = 1;
            _ = DarwinC.setsockopt(cfd, SOL.SOCKET, 0x1022, &one, @sizeOf(c_int));
            if (nonblock) _ = setNonBlockingSocket(cfd, true);
            return @intCast(cfd);
        } else if (is_windows) {
            var native_len: c_int = if (len) |l| @intCast(l.*) else 0;
            const cs = WinC.accept(winSocketFromFd(fd), addr, if (len != null) &native_len else null);
            if (cs == ~@as(usize, 0)) return negErrno(mapWsaError(WinC.WSAGetLastError()));
            if (len) |l| l.* = @intCast(native_len);
            const cfd = allocWinSocketFd(cs) orelse {
                _ = WinC.closesocket(cs);
                return negErrno(.NOMEM);
            };
            if (nonblock) _ = setNonBlockingSocket(cfd, true);
            return @intCast(cfd);
        }
        return negErrno(.NOSYS);
    }

    pub fn connect(fd: i32, addr: ?*const anyopaque, len: socklen_t) usize {
        var native_buf: [128]u8 = undefined;
        const native_ptr = toNativeSockaddr(addr, len, &native_buf);
        if (is_macos) {
            if (DarwinC.connect(fd, native_ptr, len) == 0) return 0;
            return negErrno(mapPosixErrno(DarwinC.__error().*));
        } else if (is_windows) {
            if (WinC.connect(winSocketFromFd(fd), native_ptr, @intCast(len)) == 0) return 0;
            return negErrno(mapWsaError(WinC.WSAGetLastError()));
        }
        return negErrno(.NOSYS);
    }

    pub fn getsockname(fd: i32, addr: ?*anyopaque, len: *socklen_t) usize {
        if (is_macos) {
            if (DarwinC.getsockname(fd, addr, len) == 0) {
                fromNativeSockaddr(addr, len.*);
                return 0;
            }
            return negErrno(mapPosixErrno(DarwinC.__error().*));
        } else if (is_windows) {
            var wlen: c_int = @intCast(len.*);
            if (WinC.getsockname(winSocketFromFd(fd), addr, &wlen) == 0) {
                len.* = @intCast(wlen);
                return 0;
            }
            return negErrno(mapWsaError(WinC.WSAGetLastError()));
        }
        return negErrno(.NOSYS);
    }

    pub fn getsockopt(fd: i32, level: i32, optname: u32, optval: ?*anyopaque, optlen: *socklen_t) usize {
        if (is_macos) {
            if (DarwinC.getsockopt(fd, level, @intCast(optname), optval, optlen) == 0) return 0;
            return negErrno(mapPosixErrno(DarwinC.__error().*));
        } else if (is_windows) {
            var wlen: c_int = @intCast(optlen.*);
            if (WinC.getsockopt(winSocketFromFd(fd), level, @intCast(optname), optval, &wlen) == 0) {
                optlen.* = @intCast(wlen);
                return 0;
            }
            return negErrno(mapWsaError(WinC.WSAGetLastError()));
        }
        return negErrno(.NOSYS);
    }

    pub fn setsockopt(fd: i32, level: i32, optname: u32, optval: [*]const u8, optlen: socklen_t) usize {
        if (is_macos) {
            if (DarwinC.setsockopt(fd, level, @intCast(optname), optval, optlen) == 0) return 0;
            return negErrno(mapPosixErrno(DarwinC.__error().*));
        } else if (is_windows) {
            if (WinC.setsockopt(winSocketFromFd(fd), level, @intCast(optname), optval, @intCast(optlen)) == 0) return 0;
            return negErrno(mapWsaError(WinC.WSAGetLastError()));
        }
        return negErrno(.NOSYS);
    }

    pub fn recv(fd: i32, buf: [*]u8, len: usize, flags: u32) usize {
        return recvfrom(fd, buf, len, flags, null, null);
    }

    pub fn recvfrom(fd: i32, buf: [*]u8, len: usize, flags: u32, addr: ?*anyopaque, addrlen: ?*socklen_t) usize {
        if (is_macos) {
            const n = DarwinC.recvfrom(fd, buf, len, @intCast(flags), addr, addrlen);
            if (n < 0) return negErrno(mapPosixErrno(DarwinC.__error().*));
            if (addrlen) |al| fromNativeSockaddr(addr, al.*);
            return @intCast(n);
        } else if (is_windows) {
            const wflags: c_int = @intCast(flags & MSG.PEEK);
            var wlen: c_int = if (addrlen) |al| @intCast(al.*) else 0;
            const n = WinC.recvfrom(winSocketFromFd(fd), buf, @intCast(@min(len, 0x7fffffff)), wflags, addr, if (addrlen != null) &wlen else null);
            if (n < 0) return negErrno(mapWsaError(WinC.WSAGetLastError()));
            if (addrlen) |al| al.* = @intCast(wlen);
            return @intCast(n);
        }
        return negErrno(.NOSYS);
    }

    pub fn sendto(fd: i32, buf: [*]const u8, len: usize, flags: u32, addr: ?*const anyopaque, addrlen: socklen_t) usize {
        var native_buf: [128]u8 = undefined;
        const native_ptr = toNativeSockaddr(addr, addrlen, &native_buf);
        if (is_macos) {
            const n = DarwinC.sendto(fd, buf, len, @intCast(flags & ~MSG.NOSIGNAL), native_ptr, addrlen);
            if (n < 0) return negErrno(mapPosixErrno(DarwinC.__error().*));
            return @intCast(n);
        } else if (is_windows) {
            const ws = winSocketFromFd(fd);
            const n = if (native_ptr != null and addrlen > 0)
                WinC.sendto(ws, buf, @intCast(@min(len, 0x7fffffff)), 0, native_ptr, @intCast(addrlen))
            else
                WinC.send(ws, buf, @intCast(@min(len, 0x7fffffff)), 0);
            if (n < 0) return negErrno(mapWsaError(WinC.WSAGetLastError()));
            return @intCast(n);
        }
        return negErrno(.NOSYS);
    }

    pub fn recvmsg(fd: i32, msg: *msghdr, flags: u32) usize {
        if (msg.iovlen == 0) return 0;
        var namelen: socklen_t = msg.namelen;
        const rc = recvfrom(fd, msg.iov[0].base, msg.iov[0].len, flags, msg.name, if (msg.name != null) &namelen else null);
        if (errno(rc) == .SUCCESS) {
            msg.namelen = namelen;
            msg.controllen = 0;
        }
        return rc;
    }

    pub fn sendmsg(fd: i32, msg: *const msghdr_const, flags: u32) usize {
        if (msg.iovlen == 0) return 0;
        return sendto(fd, msg.iov[0].base, msg.iov[0].len, flags, msg.name, msg.namelen);
    }

    pub fn recvmmsg(fd: i32, msgvec: [*]mmsghdr, vlen: u32, flags: u32, _: ?*timespec) usize {
        if (vlen == 0) return 0;
        const rc = recvmsg(fd, &msgvec[0].hdr, flags);
        if (errno(rc) != .SUCCESS) return rc;
        msgvec[0].len = @intCast(rc);
        return 1;
    }

    pub fn shutdown(fd: i32, how: u32) usize {
        if (is_macos) {
            return if (DarwinC.shutdown(fd, @intCast(how)) == 0) 0 else negErrno(mapPosixErrno(DarwinC.__error().*));
        } else if (is_windows) {
            return if (WinC.shutdown(winSocketFromFd(fd), @intCast(how)) == 0) 0 else negErrno(mapWsaError(WinC.WSAGetLastError()));
        }
        return 0;
    }

    pub fn poll(fds: [*]pollfd, nfds: nfds_t, timeout_ms: i32) usize {
        if (is_macos) {
            const rc = DarwinC.poll(fds, @intCast(nfds), timeout_ms);
            if (rc < 0) return negErrno(mapPosixErrno(DarwinC.__error().*));
            return @intCast(rc);
        } else if (is_windows) {
            ensureWsa();
            if (nfds == 0) {
                if (timeout_ms > 0) WinC.Sleep(@intCast(timeout_ms));
                return 0;
            }
            var stack_wfds: [128]WinC.WSAPOLLFD = undefined;
            const heap_wfds: ?[]WinC.WSAPOLLFD = if (nfds > stack_wfds.len)
                std.heap.c_allocator.alloc(WinC.WSAPOLLFD, nfds) catch return negErrno(.NOMEM)
            else
                null;
            defer if (heap_wfds) |hw| std.heap.c_allocator.free(hw);
            const wfds: []WinC.WSAPOLLFD = if (heap_wfds) |hw| hw else stack_wfds[0..nfds];

            for (0..nfds) |i| {
                wfds[i] = .{
                    .fd = if (fds[i].fd < 0) ~@as(usize, 0) else winSocketFromFd(fds[i].fd),
                    .events = fds[i].events & (POLL.IN | POLL.OUT),
                    .revents = 0,
                };
            }
            const rc = WinC.WSAPoll(wfds.ptr, @intCast(nfds), timeout_ms);
            if (rc < 0) return negErrno(mapWsaError(WinC.WSAGetLastError()));
            for (0..nfds) |i| {
                fds[i].revents = wfds[i].revents;
            }
            return @intCast(rc);
        }
        return 0;
    }

    /// Portable `eventfd` implemented via a self-connected non-blocking loopback UDP socket.
    pub fn eventfd(_: u32, _: u32) usize {
        const s_rc = socket(AF.INET, SOCK.DGRAM | SOCK.NONBLOCK | SOCK.CLOEXEC, 0);
        if (errno(s_rc) != .SUCCESS) return s_rc;
        const fd: i32 = @intCast(s_rc);

        var sa = sockaddr.in{
            .family = AF.INET,
            .port = 0,
            .addr = @bitCast([4]u8{ 127, 0, 0, 1 }),
        };
        if (errno(bind(fd, &sa, @sizeOf(sockaddr.in))) != .SUCCESS) {
            _ = close(fd);
            return negErrno(.INVAL);
        }
        var bound_sa: sockaddr.in = undefined;
        var sa_len: socklen_t = @sizeOf(sockaddr.in);
        if (errno(getsockname(fd, &bound_sa, &sa_len)) != .SUCCESS) {
            _ = close(fd);
            return negErrno(.INVAL);
        }
        if (errno(connect(fd, &bound_sa, @sizeOf(sockaddr.in))) != .SUCCESS) {
            _ = close(fd);
            return negErrno(.INVAL);
        }
        return @intCast(fd);
    }

    /// Portable `epoll_create1` backed by `poll` / `WSAPoll`.
    pub fn epoll_create1(_: u32) usize {
        lockEpollTable();
        defer unlockEpollTable();
        for (epoll_table.items, 0..) |*inst, idx| {
            if (!inst.active) {
                inst.* = .{ .active = true };
                return @as(usize, @intCast(EPOLL_FD_BASE)) + idx;
            }
        }
        const idx = epoll_table.items.len;
        if (idx > @as(usize, @intCast(std.math.maxInt(i32) - EPOLL_FD_BASE))) return negErrno(.NOMEM);
        epoll_table.append(std.heap.c_allocator, .{ .active = true }) catch return negErrno(.NOMEM);
        return @as(usize, @intCast(EPOLL_FD_BASE)) + idx;
    }

    pub fn epoll_ctl(epfd: i32, op: u32, fd: i32, event: ?*epoll_event) usize {
        if (epfd < EPOLL_FD_BASE) return negErrno(.BADF);
        const idx: usize = @intCast(epfd - EPOLL_FD_BASE);
        lockEpollTable();
        defer unlockEpollTable();
        if (idx >= epoll_table.items.len or !epoll_table.items[idx].active) return negErrno(.BADF);
        var inst = &epoll_table.items[idx];

        switch (op) {
            EPOLL.CTL_ADD => {
                const ev = event orelse return negErrno(.INVAL);
                for (inst.entries.items) |*e| {
                    if (e.in_use and e.fd == fd) {
                        e.events = ev.events;
                        e.data = ev.data;
                        return 0;
                    }
                }
                for (inst.entries.items) |*e| {
                    if (!e.in_use) {
                        e.* = .{ .in_use = true, .fd = fd, .events = ev.events, .data = ev.data };
                        return 0;
                    }
                }
                inst.entries.append(std.heap.c_allocator, .{
                    .in_use = true,
                    .fd = fd,
                    .events = ev.events,
                    .data = ev.data,
                }) catch return negErrno(.NOMEM);
                return 0;
            },
            EPOLL.CTL_MOD => {
                const ev = event orelse return negErrno(.INVAL);
                for (inst.entries.items) |*e| {
                    if (e.in_use and e.fd == fd) {
                        e.events = ev.events;
                        e.data = ev.data;
                        return 0;
                    }
                }
                return negErrno(.NOENT);
            },
            EPOLL.CTL_DEL => {
                for (inst.entries.items) |*e| {
                    if (e.in_use and e.fd == fd) {
                        e.* = .{};
                        return 0;
                    }
                }
                return negErrno(.NOENT);
            },
            else => return negErrno(.INVAL),
        }
    }

    pub fn translatePollReventsToEpoll(rev: i16, req_ev: u32) u32 {
        var epev: u32 = 0;
        if ((rev & POLL.IN) != 0) epev |= EPOLL.IN;
        if ((rev & POLL.OUT) != 0) epev |= EPOLL.OUT;
        if ((rev & (POLL.ERR | POLL.NVAL)) != 0) epev |= EPOLL.ERR;
        if ((rev & POLL.HUP) != 0) {
            if ((rev & POLL.IN) != 0 or (req_ev & EPOLL.RDHUP) != 0) {
                epev |= EPOLL.RDHUP;
            } else {
                epev |= EPOLL.HUP;
            }
        }
        return epev;
    }

    pub fn epoll_wait(epfd: i32, events: [*]epoll_event, maxevents: u32, timeout: i32) usize {
        if (epfd < EPOLL_FD_BASE or maxevents == 0) return negErrno(.INVAL);
        const idx: usize = @intCast(epfd - EPOLL_FD_BASE);

        var stack_pfds: [128]pollfd = undefined;
        var stack_req: [128]u32 = undefined;
        var stack_datas: [128]epoll_data = undefined;

        var heap_pfds: ?[]pollfd = null;
        var heap_req: ?[]u32 = null;
        var heap_datas: ?[]epoll_data = null;
        defer {
            if (heap_pfds) |hp| std.heap.c_allocator.free(hp);
            if (heap_req) |hr| std.heap.c_allocator.free(hr);
            if (heap_datas) |hd| std.heap.c_allocator.free(hd);
        }

        var pfds: []pollfd = &stack_pfds;
        var req_events: []u32 = &stack_req;
        var datas: []epoll_data = &stack_datas;
        var count: usize = 0;

        while (true) {
            var need_cap: usize = 0;
            {
                lockEpollTable();
                defer unlockEpollTable();
                if (idx >= epoll_table.items.len or !epoll_table.items[idx].active) return negErrno(.BADF);
                const inst = &epoll_table.items[idx];
                var active_count: usize = 0;
                for (inst.entries.items) |e| {
                    if (e.in_use) active_count += 1;
                }
                if (active_count <= pfds.len) {
                    count = 0;
                    for (inst.entries.items) |e| {
                        if (e.in_use) {
                            var pev: i16 = 0;
                            if ((e.events & EPOLL.IN) != 0) pev |= POLL.IN;
                            if ((e.events & EPOLL.OUT) != 0) pev |= POLL.OUT;
                            pfds[count] = .{
                                .fd = e.fd,
                                .events = pev,
                                .revents = 0,
                            };
                            req_events[count] = e.events;
                            datas[count] = e.data;
                            count += 1;
                        }
                    }
                    break;
                }
                need_cap = active_count;
            }
            if (heap_pfds) |hp| {
                std.heap.c_allocator.free(hp);
                heap_pfds = null;
            }
            if (heap_req) |hr| {
                std.heap.c_allocator.free(hr);
                heap_req = null;
            }
            if (heap_datas) |hd| {
                std.heap.c_allocator.free(hd);
                heap_datas = null;
            }
            heap_pfds = std.heap.c_allocator.alloc(pollfd, need_cap) catch return negErrno(.NOMEM);
            heap_req = std.heap.c_allocator.alloc(u32, need_cap) catch return negErrno(.NOMEM);
            heap_datas = std.heap.c_allocator.alloc(epoll_data, need_cap) catch return negErrno(.NOMEM);
            pfds = heap_pfds.?;
            req_events = heap_req.?;
            datas = heap_datas.?;
        }

        if (count == 0) {
            if (timeout > 0) {
                var ts = timespec{ .sec = @intCast(@divTrunc(timeout, 1000)), .nsec = @intCast(@rem(timeout, 1000) * 1_000_000) };
                _ = nanosleep(&ts, null);
            }
            return 0;
        }

        const prc = poll(pfds.ptr, count, timeout);
        if (errno(prc) != .SUCCESS) return prc;
        const ready_total: usize = prc;
        if (ready_total == 0) return 0;

        var out_idx: usize = 0;
        for (0..count) |i| {
            if (out_idx >= maxevents) break;
            const rev = pfds[i].revents;
            if (rev != 0) {
                const epev = translatePollReventsToEpoll(rev, req_events[i]);
                if (epev != 0) {
                    events[out_idx] = .{
                        .events = epev,
                        .data = datas[i],
                    };
                    out_idx += 1;
                }
            }
        }
        return out_idx;
    }

    pub fn inotify_init1(_: u32) usize {
        return eventfd(0, EFD.CLOEXEC | EFD.NONBLOCK);
    }

    pub fn inotify_add_watch(_: i32, _: [*:0]const u8, _: u32) usize {
        return 1;
    }
};

pub const PortablePosix = struct {
    pub const fd_t = i32;
    pub const socket_t = i32;
    pub const socklen_t = u32;
    pub const STDIN_FILENO: i32 = 0;
    pub const STDOUT_FILENO: i32 = 1;
    pub const STDERR_FILENO: i32 = 2;
    pub const X_OK: u32 = 1;

    pub const E = PortableLinux.E;
    pub const CLOCK = PortableLinux.CLOCK;
    pub const timespec = PortableLinux.timespec;
    pub const timeval = PortableLinux.timeval;
    pub const AT = PortableLinux.AT;
    pub const O = PortableLinux.O;
    pub const F = PortableLinux.F;
    pub const AF = PortableLinux.AF;
    pub const SOCK = PortableLinux.SOCK;
    pub const IPPROTO = PortableLinux.IPPROTO;
    pub const SOL = PortableLinux.SOL;
    pub const SO = PortableLinux.SO;
    pub const IP = PortableLinux.IP;
    pub const IPV6 = PortableLinux.IPV6;
    pub const TCP = PortableLinux.TCP;
    pub const MSG = PortableLinux.MSG;
    pub const SHUT = PortableLinux.SHUT;
    pub const POLL = PortableLinux.POLL;
    pub const pollfd = PortableLinux.pollfd;
    pub const sockaddr = PortableLinux.sockaddr;
    pub const iovec = PortableLinux.iovec;
    pub const iovec_const = PortableLinux.iovec_const;
    pub const errno = PortableLinux.errno;

    pub const addrinfo = extern struct {
        flags: i32 = 0,
        family: i32 = 0,
        socktype: i32 = 0,
        protocol: i32 = 0,
        addrlen: socklen_t = 0,
        addr: ?*sockaddr = null,
        canonname: ?[*:0]u8 = null,
        next: ?*addrinfo = null,
    };

    pub const system = struct {
        pub const fd_t = i32;
        pub const open = PortableLinux.open;
        pub const close = PortableLinux.close;
        pub const read = PortableLinux.read;
        pub const write = PortableLinux.write;
        pub const lseek = PortableLinux.lseek;
        pub const dup = PortableLinux.dup;
        pub const dup2 = PortableLinux.dup2;
        pub const clock_gettime = PortableLinux.clock_gettime;
        pub const nanosleep = PortableLinux.nanosleep;
        pub const getrandom = PortableLinux.getrandom;
        pub const sched_yield = PortableLinux.sched_yield;
        pub const socket = PortableLinux.socket;
        pub const bind = PortableLinux.bind;
        pub const listen = PortableLinux.listen;
        pub const accept = PortableLinux.accept;
        pub const connect = PortableLinux.connect;
        pub const getsockname = PortableLinux.getsockname;
        pub const getsockopt = PortableLinux.getsockopt;
        pub const setsockopt = PortableLinux.setsockopt;
        pub const recv = PortableLinux.recv;
        pub const recvfrom = PortableLinux.recvfrom;
        pub const sendto = PortableLinux.sendto;
        pub const shutdown = PortableLinux.shutdown;

        pub fn access(path: [*:0]const u8, _: u32) usize {
            return if (checkAccessXOk(path)) 0 else negErrno(.NOENT);
        }

        pub fn fcntl(fd: i32, cmd: i32, arg: usize) usize {
            if (cmd == F.GETFL) return 0;
            if (cmd == F.SETFL) {
                const nonblock = (arg & @as(usize, @as(u32, @bitCast(O{ .NONBLOCK = true })))) != 0;
                return PortableLinux.setNonBlockingSocket(fd, nonblock);
            }
            return 0;
        }

        pub fn ioctl(_: i32, _: u32, _: usize) usize {
            return negErrno(.NOSYS);
        }
    };

    pub fn openat(_: i32, path: [:0]const u8, flags: O, mode: usize) !fd_t {
        const rc = PortableLinux.open(path.ptr, flags, mode);
        if (PortableLinux.errno(rc) != .SUCCESS) return error.OpenFailed;
        return @intCast(rc);
    }

    pub fn setsockopt(fd: fd_t, level: i32, optname: u32, optval: []const u8) !void {
        const rc = PortableLinux.setsockopt(fd, level, optname, optval.ptr, @intCast(optval.len));
        switch (PortableLinux.errno(rc)) {
            .SUCCESS => {},
            .ACCES, .PERM => return error.PermissionDenied,
            else => return error.SetsockoptFailed,
        }
    }

    pub fn poll(fds: []pollfd, timeout_ms: i32) !usize {
        const rc = PortableLinux.poll(fds.ptr, fds.len, timeout_ms);
        if (PortableLinux.errno(rc) != .SUCCESS) return error.PollFailed;
        return rc;
    }
};

test "os_compat: clock_gettime, getrandom, and eventfd" {
    var ts: posix.timespec = undefined;
    _ = posix.system.clock_gettime(.MONOTONIC, &ts);
    try std.testing.expect(ts.sec >= 0);

    var rand_bytes: [8]u8 = @splat(0);
    try std.testing.expect(posix.system.getrandom(&rand_bytes, 8, 0) == 8);

    const ev_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
    try std.testing.expect(linux.errno(ev_rc) == .SUCCESS);
    const ev_fd: i32 = @intCast(ev_rc);
    defer _ = linux.close(ev_fd);

    const val: u64 = 1;
    _ = linux.write(ev_fd, std.mem.asBytes(&val), 8);
    var out: u64 = 0;
    _ = linux.read(ev_fd, std.mem.asBytes(&out), 8);
    try std.testing.expect(out >= 1);
}

test "os_compat: PortableLinux StatxTimestamp, sockaddr.un, and epoll/poll mapping" {
    const sx = PortableLinux.Statx{
        .mtime = .{ .sec = 1700000000, .nsec = 123 },
        .size = 42,
    };
    try std.testing.expectEqual(@as(i64, 1700000000), sx.mtime.sec);
    try std.testing.expectEqual(@as(u32, 123), sx.mtime.nsec);

    if (is_macos) {
        try std.testing.expectEqual(@as(usize, 106), @sizeOf(PortableLinux.sockaddr.un));
    } else {
        try std.testing.expectEqual(@as(usize, 110), @sizeOf(PortableLinux.sockaddr.un));
    }

    // POLL.HUP with POLL.IN or EPOLL.RDHUP must not inject premature EPOLL.HUP
    const ev1 = PortableLinux.translatePollReventsToEpoll(
        PortableLinux.POLL.IN | PortableLinux.POLL.HUP,
        PortableLinux.EPOLL.IN | PortableLinux.EPOLL.RDHUP,
    );
    try std.testing.expect((ev1 & PortableLinux.EPOLL.IN) != 0);
    try std.testing.expect((ev1 & PortableLinux.EPOLL.RDHUP) != 0);
    try std.testing.expect((ev1 & PortableLinux.EPOLL.HUP) == 0);

    // POLL.NVAL maps to EPOLL.ERR
    const ev2 = PortableLinux.translatePollReventsToEpoll(
        PortableLinux.POLL.NVAL,
        PortableLinux.EPOLL.IN,
    );
    try std.testing.expect((ev2 & PortableLinux.EPOLL.ERR) != 0);

    // PortableLinux epoll supports >= 1024 fds dynamically and uses EPOLL_FD_BASE
    const ep_rc = PortableLinux.epoll_create1(0);
    try std.testing.expect(PortableLinux.errno(ep_rc) == .SUCCESS);
    const epfd: i32 = @intCast(ep_rc);
    try std.testing.expect(epfd >= EPOLL_FD_BASE);
    defer _ = PortableLinux.close(epfd);

    for (0..300) |i| {
        var ev = PortableLinux.epoll_event{
            .events = PortableLinux.EPOLL.IN | PortableLinux.EPOLL.RDHUP,
            .data = .{ .u64 = i },
        };
        const rc = PortableLinux.epoll_ctl(epfd, PortableLinux.EPOLL.CTL_ADD, @intCast(i + 10), &ev);
        try std.testing.expect(PortableLinux.errno(rc) == .SUCCESS);
    }
}
