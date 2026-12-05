//! Cross-platform OS and POSIX compatibility layer for PolarDNS (Zig 0.17.1).
//!
//! Targets supported:
//! - Linux: `x86_64-linux` (amd64), `x86_64-linux` with `-Dcpu=x86_64_v3` (amd64v3), `aarch64-linux` (arm64), `x86-linux-musl` (i686/x86), `arm-linux-musleabihf` (armv7)
//! - Windows: `x86_64-windows-gnu` (amd64), `x86_64-windows-gnu` with `-Dcpu=x86_64_v3` (amd64v3), `aarch64-windows-gnu` (arm64), `x86-windows-gnu` (x86)
//! - Darwin/macOS: `x86_64-macos` (amd64), `aarch64-macos` (arm64)

const std = @import("std");
const builtin = @import("builtin");

pub const is_linux = builtin.os.tag == .linux;
pub const is_macos = builtin.os.tag == .macos;
pub const is_windows = builtin.os.tag == .windows;

pub const linux = if (is_linux) std.os.linux else PortableLinux;
pub const posix = if (is_linux) std.posix else PortablePosix;

/// Portable 64-bit atomic integer emulated via a seqlock over 32-bit atomics.
/// Used on 32-bit targets where Zig's `std.atomic.Value(T)` only supports <=32-bit integers.
pub fn Atomic64Emulated(comptime T: type) type {
    comptime {
        if (@typeInfo(T) != .int or @bitSizeOf(T) != 64) {
            @compileError("Atomic64 requires a 64-bit integer type");
        }
    }

    return struct {
        seq: std.atomic.Value(u32) = .init(0),
        lo: std.atomic.Value(u32),
        hi: std.atomic.Value(u32),

        const Self = @This();

        pub fn init(value: T) Self {
            const bits: u64 = @bitCast(value);
            return .{
                .seq = .init(0),
                .lo = .init(@truncate(bits)),
                .hi = .init(@truncate(bits >> 32)),
            };
        }

        inline fn readParts(self: *const Self) T {
            const l = self.lo.load(.seq_cst);
            const h = self.hi.load(.seq_cst);
            const bits: u64 = (@as(u64, h) << 32) | @as(u64, l);
            return @bitCast(bits);
        }

        inline fn writeParts(self: *Self, value: T) void {
            const bits: u64 = @bitCast(value);
            self.lo.store(@truncate(bits), .seq_cst);
            self.hi.store(@truncate(bits >> 32), .seq_cst);
        }

        fn lockWrite(self: *Self) u32 {
            var spins: u32 = 0;
            while (true) {
                const s = self.seq.load(.seq_cst);
                if ((s & 1) == 0) {
                    if (self.seq.cmpxchgWeak(s, s +% 1, .seq_cst, .seq_cst) == null) {
                        return s;
                    }
                }
                if (spins < 64) {
                    std.atomic.spinLoopHint();
                    spins += 1;
                } else {
                    std.Thread.yield() catch {};
                    spins = 0;
                }
            }
        }

        inline fn unlockWrite(self: *Self, old_seq: u32) void {
            self.seq.store(old_seq +% 2, .seq_cst);
        }

        pub fn load(self: *const Self, comptime _: std.builtin.AtomicOrder) T {
            var spins: u32 = 0;
            while (true) {
                const s1 = self.seq.load(.seq_cst);
                if ((s1 & 1) != 0) {
                    if (spins < 64) {
                        std.atomic.spinLoopHint();
                        spins += 1;
                    } else {
                        std.Thread.yield() catch {};
                        spins = 0;
                    }
                    continue;
                }
                const val = self.readParts();
                const s2 = self.seq.load(.seq_cst);
                if (s1 == s2) return val;
            }
        }

        pub fn store(self: *Self, value: T, comptime _: std.builtin.AtomicOrder) void {
            const s = self.lockWrite();
            self.writeParts(value);
            self.unlockWrite(s);
        }

        pub fn swap(self: *Self, operand: T, comptime _: std.builtin.AtomicOrder) T {
            const s = self.lockWrite();
            const old = self.readParts();
            self.writeParts(operand);
            self.unlockWrite(s);
            return old;
        }

        pub fn cmpxchgStrong(
            self: *Self,
            expected_value: T,
            new_value: T,
            comptime _: std.builtin.AtomicOrder,
            comptime _: std.builtin.AtomicOrder,
        ) ?T {
            const s = self.lockWrite();
            const curr = self.readParts();
            if (curr == expected_value) {
                self.writeParts(new_value);
                self.unlockWrite(s);
                return null;
            }
            self.unlockWrite(s);
            return curr;
        }

        pub fn cmpxchgWeak(
            self: *Self,
            expected_value: T,
            new_value: T,
            comptime success_order: std.builtin.AtomicOrder,
            comptime fail_order: std.builtin.AtomicOrder,
        ) ?T {
            return self.cmpxchgStrong(expected_value, new_value, success_order, fail_order);
        }
    };
}

/// Portable 64-bit atomic integer: uses native `std.atomic.Value(T)` on 64-bit targets
/// and `Atomic64Emulated(T)` on 32-bit targets.
pub fn Atomic64(comptime T: type) type {
    comptime {
        if (@typeInfo(T) != .int or @bitSizeOf(T) != 64) {
            @compileError("Atomic64 requires a 64-bit integer type");
        }
    }
    if (@sizeOf(usize) >= 8) {
        return std.atomic.Value(T);
    }
    return Atomic64Emulated(T);
}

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

/// Returns the current OS process ID for per-process temp path isolation in tests.
pub fn currentPid() u32 {
    if (is_linux) {
        return @intCast(@max(0, std.os.linux.getpid()));
    } else if (is_windows) {
        return WinC.GetCurrentProcessId();
    } else {
        return @intCast(@max(0, PosixEnvC.getpid()));
    }
}

/// Formats a process-isolated temporary path (`[:0]const u8`) into `buf`.
pub fn testTempPath(buf: []u8, rel_name: []const u8) [:0]const u8 {
    if (is_windows) {
        return std.mem.printSentinel(buf, "polardns_t{d}_{s}", .{ currentPid(), rel_name }, 0) catch unreachable;
    } else {
        return std.mem.printSentinel(buf, "/tmp/polardns_t{d}_{s}", .{ currentPid(), rel_name }, 0) catch unreachable;
    }
}

const PosixEnvC = struct {
    extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
    extern "c" fn unsetenv(name: [*:0]const u8) c_int;
    extern "c" fn getpid() c_int;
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
    pub const WSADATA = if (@sizeOf(usize) == 8) extern struct {
        wVersion: u16 = 0,
        wHighVersion: u16 = 0,
        iMaxSockets: u16 = 0,
        iMaxUdpDg: u16 = 0,
        lpVendorInfo: ?*u8 = null,
        szDescription: [257]u8 = @splat(0),
        szSystemStatus: [129]u8 = @splat(0),
    } else extern struct {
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

    extern "c" fn _get_osfhandle(fd: c_int) isize;
    extern "kernel32" fn SetStdHandle(nStdHandle: u32, hHandle: ?*anyopaque) callconv(.winapi) c_int;
    extern "kernel32" fn SetNamedPipeHandleState(hNamedPipe: ?*anyopaque, lpMode: ?*u32, lpMaxCollectionCount: ?*u32, lpCollectDataTimeout: ?*u32) callconv(.winapi) c_int;
    extern "kernel32" fn Sleep(dwMilliseconds: u32) callconv(.winapi) void;
    extern "kernel32" fn SwitchToThread() callconv(.winapi) c_int;
    extern "kernel32" fn GetSystemTimeAsFileTime(lpSystemTimeAsFileTime: *u64) callconv(.winapi) void;
    extern "kernel32" fn QueryPerformanceCounter(lpPerformanceCount: *i64) callconv(.winapi) c_int;
    extern "kernel32" fn QueryPerformanceFrequency(lpFrequency: *i64) callconv(.winapi) c_int;
    extern "kernel32" fn GetFileAttributesExA(lpFileName: [*:0]const u8, fInfoLevelId: c_int, lpFileInformation: *WIN32_FILE_ATTRIBUTE_DATA) callconv(.winapi) c_int;
    extern "kernel32" fn MoveFileExA(lpExistingFileName: [*:0]const u8, lpNewFileName: [*:0]const u8, dwFlags: u32) callconv(.winapi) c_int;
    extern "kernel32" fn GetLastError() callconv(.winapi) u32;
    extern "kernel32" fn GetCurrentProcessId() callconv(.winapi) u32;
    extern "advapi32" fn SystemFunction036(RandomBuffer: ?*anyopaque, RandomBufferLength: u32) callconv(.winapi) u8;

    pub const SOCKET_ADDRESS = extern struct {
        lpSockaddr: ?[*]const u8,
        iSockaddrLength: c_int,
    };

    pub const IP_ADAPTER_UNICAST_ADDRESS_LH = extern struct {
        Length: u32,
        Flags: u32,
        Next: ?*IP_ADAPTER_UNICAST_ADDRESS_LH,
        Address: SOCKET_ADDRESS,
        PrefixOrigin: u32,
        SuffixOrigin: u32,
        DadState: u32,
        ValidLifetime: u32,
        PreferredLifetime: u32,
        LeaseLifetime: u32,
        OnLinkPrefixLength: u8,
    };

    pub const IP_ADAPTER_ADDRESSES_LH = extern struct {
        Length: u32,
        IfIndex: u32,
        Next: ?*IP_ADAPTER_ADDRESSES_LH,
        AdapterName: ?[*:0]const u8,
        FirstUnicastAddress: ?*IP_ADAPTER_UNICAST_ADDRESS_LH,
        FirstAnycastAddress: ?*anyopaque,
        FirstMulticastAddress: ?*anyopaque,
        FirstDnsServerAddress: ?*anyopaque,
        DnsSuffix: ?[*:0]const u16,
        Description: ?[*:0]const u16,
        FriendlyName: ?[*:0]const u16,
        PhysicalAddress: [8]u8,
        PhysicalAddressLength: u32,
        Flags: u32,
        Mtu: u32,
        IfType: u32,
        OperStatus: u32,
        Ipv6IfIndex: u32,
    };

    extern "iphlpapi" fn GetAdaptersAddresses(Family: u32, Flags: u32, Reserved: ?*anyopaque, AdapterAddresses: ?[*]u8, SizePointer: *u32) callconv(.winapi) u32;
    extern "iphlpapi" fn if_nametoindex(InterfaceName: [*:0]const u8) callconv(.winapi) u32;
    extern "iphlpapi" fn if_indextoname(InterfaceIndex: u32, InterfaceName: [*]u8) callconv(.winapi) ?[*:0]u8;
    extern "iphlpapi" fn ConvertInterfaceAliasToLuid(InterfaceAlias: [*:0]const u16, InterfaceLuid: *u64) callconv(.winapi) u32;
    extern "iphlpapi" fn ConvertInterfaceLuidToAlias(InterfaceLuid: *const u64, InterfaceAlias: [*]u16, Length: usize) callconv(.winapi) u32;
    extern "iphlpapi" fn ConvertInterfaceLuidToIndex(InterfaceLuid: *const u64, InterfaceIndex: *u32) callconv(.winapi) u32;
    extern "iphlpapi" fn ConvertInterfaceIndexToLuid(InterfaceIndex: u32, InterfaceLuid: *u64) callconv(.winapi) u32;
};

var wsa_initialized: std.atomic.Value(bool) = .init(false);
var wsa_lock: std.atomic.Value(bool) = .init(false);
var win_qpc_freq: Atomic64(i64) = .init(0);

fn ensureWsa() void {
    if (!is_windows) return;
    if (wsa_initialized.load(.acquire)) return;
    spinLock(&wsa_lock);
    defer spinUnlock(&wsa_lock);
    if (!wsa_initialized.load(.acquire)) {
        var data: WinC.WSADATA = .{};
        if (WinC.WSAStartup(0x0202, &data) == 0) {
            wsa_initialized.store(true, .release);
        }
    }
}

// Disjoint synthetic FD ranges on non-Linux targets (fits positive i32):
// - CRT file descriptors: 0 ..< WIN_SOCK_FD_BASE
// - Mapped Windows Winsock SOCKET handles: WIN_SOCK_FD_BASE ..< EPOLL_FD_BASE
// - Synthetic epoll instances (macOS & Windows): >= EPOLL_FD_BASE
const WIN_SOCK_FD_BASE: i32 = 0x1000_0000;
const EPOLL_FD_BASE: i32 = 0x4000_0000;

fn spinLock(flag: *std.atomic.Value(bool)) void {
    var spins: u32 = 0;
    while (flag.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
        if (spins < 64) {
            std.atomic.spinLoopHint();
            spins += 1;
        } else {
            std.Thread.yield() catch {};
            spins = 0;
        }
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
        while (win_crt_fd_bits.items.len > 4 and win_crt_fd_bits.items[win_crt_fd_bits.items.len - 1] == 0) {
            _ = win_crt_fd_bits.pop();
        }
        if (win_crt_fd_bits.capacity > 64 and win_crt_fd_bits.items.len * 4 <= win_crt_fd_bits.capacity) {
            win_crt_fd_bits.shrinkToLen(std.heap.c_allocator) catch {};
        }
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
var win_sock_active: usize = 0;
var win_sock_orphan_free: bool = false;

fn allocWinSocketFd(sock: usize) ?i32 {
    spinLock(&win_sock_lock);
    defer spinUnlock(&win_sock_lock);
    if (win_sock_free.items.len > 0) {
        const idx = win_sock_free.pop().?;
        win_sock_table.items[idx] = .{ .in_use = true, .sock = sock };
        win_sock_active += 1;
        return WIN_SOCK_FD_BASE + @as(i32, @intCast(idx));
    }
    if (win_sock_orphan_free) {
        for (win_sock_table.items, 0..) |*slot, idx| {
            if (!slot.in_use) {
                slot.* = .{ .in_use = true, .sock = sock };
                win_sock_active += 1;
                return WIN_SOCK_FD_BASE + @as(i32, @intCast(idx));
            }
        }
        win_sock_orphan_free = false;
    }
    const idx = win_sock_table.items.len;
    if (idx >= @as(usize, @intCast(EPOLL_FD_BASE - WIN_SOCK_FD_BASE))) return null;
    win_sock_table.append(std.heap.c_allocator, .{ .in_use = true, .sock = sock }) catch return null;
    win_sock_active += 1;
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
            win_sock_active -= 1;
            if (win_sock_active == 0) {
                win_sock_table.deinit(std.heap.c_allocator);
                win_sock_table = .empty;
                win_sock_free.deinit(std.heap.c_allocator);
                win_sock_free = .empty;
                win_sock_orphan_free = false;
                return sock;
            }
            if (idx + 1 == win_sock_table.items.len) {
                while (win_sock_table.items.len > 0 and !win_sock_table.items[win_sock_table.items.len - 1].in_use) {
                    _ = win_sock_table.pop();
                }
                const new_len = win_sock_table.items.len;
                var fi: usize = win_sock_free.items.len;
                while (fi > 0) {
                    fi -= 1;
                    if (win_sock_free.items[fi] >= new_len) {
                        _ = win_sock_free.swapRemove(fi);
                    }
                }
                if (win_sock_table.capacity > WIN_SOCK_SHRINK_THRESHOLD and new_len * TABLE_SHRINK_RATIO <= win_sock_table.capacity) {
                    win_sock_table.shrinkToLen(std.heap.c_allocator) catch {};
                }
                if (win_sock_free.capacity > WIN_SOCK_SHRINK_THRESHOLD and win_sock_free.items.len * TABLE_SHRINK_RATIO <= win_sock_free.capacity) {
                    win_sock_free.shrinkToLen(std.heap.c_allocator) catch {};
                }
            } else {
                win_sock_free.append(std.heap.c_allocator, idx) catch {
                    win_sock_orphan_free = true;
                };
            }
            return sock;
        }
        return null;
    }
    return null;
}

/// Returns the underlying Winsock SOCKET handle for a mapped Windows fd.
pub fn toWinSocket(fd: i32) usize {
    return winSocketFromFd(fd);
}

/// Returns the native OS socket descriptor suitable for `SSL_set_fd`.
/// On Windows, maps synthetic Winsock FDs back to the underlying Winsock SOCKET handle.
pub fn nativeSocketForSsl(fd: posix.system.fd_t) c_int {
    if (is_windows) {
        const sock = winSocketFromFd(fd);
        if (sock == ~@as(usize, 0) or sock > @as(usize, std.math.maxInt(c_int))) return -1;
        return @intCast(sock);
    }
    return fd;
}

pub const WinAdapterEntry = struct {
    ifindex: u32,
    is_up: bool,
    family: u16, // AF.INET, AF.INET6, or 0 (interface state entry with no unicast IP)
    addr_bytes: [16]u8 = @splat(0),
    name_buf: [64]u8 = @splat(0),
    name_len: u8 = 0,

    pub fn name(self: *const WinAdapterEntry) []const u8 {
        return self.name_buf[0..self.name_len];
    }
};

fn writeUtf8TruncatedName(dst: *[64]u8, utf16_ptr: ?[*:0]const u16, ansi_fallback: ?[*:0]const u8) u8 {
    if (utf16_ptr) |wp| {
        const span = std.mem.sliceTo(wp, 0);
        const capped = span[0..@min(span.len, 256)];
        var utf8_tmp: [256 * 3]u8 = undefined;
        if (std.unicode.utf16LeToUtf8(&utf8_tmp, capped)) |n| {
            if (n > 0) {
                var take: usize = @min(n, dst.len);
                // Do not split a multi-byte UTF-8 sequence when truncating at 64 bytes.
                if (take < n) {
                    while (take > 0 and (utf8_tmp[take] & 0xC0) == 0x80) {
                        take -= 1;
                    }
                }
                if (take > 0) {
                    @memcpy(dst[0..take], utf8_tmp[0..take]);
                    return @intCast(take);
                }
            }
        } else |_| {}
    }
    if (ansi_fallback) |ap| {
        const span = std.mem.sliceTo(ap, 0);
        const take: usize = @min(span.len, dst.len);
        if (take > 0) {
            @memcpy(dst[0..take], span[0..take]);
            return @intCast(take);
        }
    }
    return 0;
}

/// Enumerate active/down Windows network adapters and their unicast IPv4/IPv6 addresses via `iphlpapi`.
pub fn winEnumerateAdapters(allocator: std.mem.Allocator, out: *std.ArrayListUnmanaged(WinAdapterEntry)) !void {
    if (!is_windows) return;
    ensureWsa();
    // GAA_FLAG_SKIP_ANYCAST (0x2) | GAA_FLAG_SKIP_MULTICAST (0x4) | GAA_FLAG_SKIP_DNS_SERVER (0x8)
    const flags: u32 = 0x0002 | 0x0004 | 0x0008;
    const addr_align: std.mem.Alignment = comptime .fromByteUnits(@alignOf(WinC.IP_ADAPTER_ADDRESSES_LH));
    var buf_len: u32 = 16384;
    var buf = try allocator.alignedAlloc(u8, addr_align, buf_len);
    defer allocator.free(buf);

    var ok = false;
    var attempt: usize = 0;
    while (attempt < 4) : (attempt += 1) {
        const rc = WinC.GetAdaptersAddresses(0, flags, null, buf.ptr, &buf_len);
        if (rc == 0) {
            ok = true;
            break;
        }
        if (rc == 111 and buf_len > buf.len and buf_len <= WIN_ADAPTER_BUF_MAX_BYTES) { // ERROR_BUFFER_OVERFLOW
            const new_buf = try allocator.alignedAlloc(u8, addr_align, buf_len);
            allocator.free(buf);
            buf = new_buf;
            continue;
        }
        return error.Unexpected;
    }
    if (!ok) return error.Unexpected;

    var cur_opt: ?*const WinC.IP_ADAPTER_ADDRESSES_LH = @ptrCast(@alignCast(buf.ptr));
    if (buf_len < @sizeOf(WinC.IP_ADAPTER_ADDRESSES_LH)) cur_opt = null;
    while (cur_opt) |aa| : (cur_opt = aa.Next) {
        const ifindex: u32 = if (aa.IfIndex != 0) aa.IfIndex else aa.Ipv6IfIndex;
        if (ifindex == 0) continue;
        const is_up = aa.OperStatus == 1; // IfOperStatusUp
        var name_buf: [64]u8 = @splat(0);
        const name_len = writeUtf8TruncatedName(&name_buf, aa.FriendlyName, aa.AdapterName);
        if (name_len == 0) continue;

        var emitted_any = false;
        var ua_opt = aa.FirstUnicastAddress;
        while (ua_opt) |ua| : (ua_opt = ua.Next) {
            const sa_ptr = ua.Address.lpSockaddr orelse continue;
            const sa_len = ua.Address.iSockaddrLength;
            if (sa_len < 4) continue;
            const fam = std.mem.readInt(u16, sa_ptr[0..2], .little);
            if (fam == PortableLinux.AF.INET and sa_len >= 8) {
                var entry = WinAdapterEntry{
                    .ifindex = ifindex,
                    .is_up = is_up,
                    .family = PortableLinux.AF.INET,
                    .name_buf = name_buf,
                    .name_len = name_len,
                };
                @memcpy(entry.addr_bytes[0..4], sa_ptr[4..8]);
                try out.append(allocator, entry);
                emitted_any = true;
            } else if (fam == PortableLinux.AF.INET6 and sa_len >= 24) {
                var entry = WinAdapterEntry{
                    .ifindex = ifindex,
                    .is_up = is_up,
                    .family = PortableLinux.AF.INET6,
                    .name_buf = name_buf,
                    .name_len = name_len,
                };
                @memcpy(entry.addr_bytes[0..16], sa_ptr[8..24]);
                try out.append(allocator, entry);
                emitted_any = true;
            }
        }
        if (!emitted_any) {
            try out.append(allocator, .{
                .ifindex = ifindex,
                .is_up = is_up,
                .family = 0,
                .name_buf = name_buf,
                .name_len = name_len,
            });
        }
    }
}

/// Resolve a Windows network interface friendly alias or canonical name to its interface index.
pub fn winIfNameToIndex(ifname: []const u8) u32 {
    if (!is_windows or ifname.len == 0 or ifname.len >= 256) return 0;
    var name_z: [256]u8 = undefined;
    @memcpy(name_z[0..ifname.len], ifname);
    name_z[ifname.len] = 0;

    const direct = WinC.if_nametoindex(@ptrCast(&name_z));
    if (direct != 0) return direct;

    var alias_w: [257]u16 = undefined;
    const wlen = std.unicode.utf8ToUtf16Le(alias_w[0..256], ifname) catch return 0;
    alias_w[wlen] = 0;
    var luid: u64 = 0;
    if (WinC.ConvertInterfaceAliasToLuid(@ptrCast(&alias_w), &luid) == 0) {
        var idx: u32 = 0;
        if (WinC.ConvertInterfaceLuidToIndex(&luid, &idx) == 0) return idx;
    }
    return 0;
}

/// Resolve a Windows interface index to its UTF-8 friendly alias (or canonical name fallback).
pub fn winIfIndexToName(ifindex: u32, out_buf: []u8) ?[]const u8 {
    if (!is_windows or ifindex == 0 or out_buf.len == 0) return null;
    var luid: u64 = 0;
    if (WinC.ConvertInterfaceIndexToLuid(ifindex, &luid) == 0) {
        var alias_w: [257]u16 = undefined;
        if (WinC.ConvertInterfaceLuidToAlias(&luid, &alias_w, alias_w.len) == 0) {
            const span = std.mem.sliceTo(@as([*:0]const u16, @ptrCast(&alias_w)), 0);
            var utf8_tmp: [256 * 3]u8 = undefined;
            if (std.unicode.utf16LeToUtf8(&utf8_tmp, span)) |n| {
                if (n > 0) {
                    var take = @min(n, out_buf.len);
                    if (take < n) {
                        while (take > 0 and (utf8_tmp[take] & 0xC0) == 0x80) {
                            take -= 1;
                        }
                    }
                    if (take > 0) {
                        @memcpy(out_buf[0..take], utf8_tmp[0..take]);
                        return out_buf[0..take];
                    }
                }
            } else |_| {}
        }
    }
    var ansi_buf: [256]u8 = @splat(0);
    if (WinC.if_indextoname(ifindex, &ansi_buf)) |p| {
        const span = std.mem.sliceTo(p, 0);
        const take = @min(span.len, out_buf.len);
        @memcpy(out_buf[0..take], span[0..take]);
        return out_buf[0..take];
    }
    return null;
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
            23 => .NFILE,
            24 => .MFILE,
            28 => .NOSPC,
            30 => .ROFS,
            32 => .PIPE,
            34 => .RANGE,
            35 => .AGAIN,
            36 => .INPROGRESS,
            37 => .ALREADY,
            38 => .NOTSOCK,
            40 => .MSGSIZE,
            41 => .PROTOTYPE,
            42 => .NOPROTOOPT,
            43 => .PROTONOSUPPORT,
            45, 102 => .OPNOTSUPP,
            47 => .AFNOSUPPORT,
            48 => .ADDRINUSE,
            49 => .ADDRNOTAVAIL,
            50 => .NETDOWN,
            51 => .NETUNREACH,
            52 => .NETRESET,
            53 => .CONNABORTED,
            54 => .CONNRESET,
            55 => .NOBUFS,
            56 => .ISCONN,
            57 => .NOTCONN,
            60 => .TIMEDOUT,
            61 => .CONNREFUSED,
            63 => .NAMETOOLONG,
            64 => .HOSTDOWN,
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
        23 => .NFILE,
        24 => .MFILE,
        28 => .NOSPC,
        32 => .PIPE,
        34 => .RANGE,
        else => .INVAL,
    };
}

fn mapWsaError(wsa: c_int) PortableLinux.E {
    return switch (wsa) {
        0 => .SUCCESS,
        10004 => .INTR,
        10009, 10093 => .BADF, // WSAEBADF / WSANOTINITIALISED
        10013 => .ACCES,
        10022 => .INVAL,
        10024 => .MFILE,
        10035 => .AGAIN, // WSAEWOULDBLOCK
        10036 => .INPROGRESS, // WSAEINPROGRESS
        10037 => .ALREADY,
        10038 => .NOTSOCK,
        10040 => .MSGSIZE,
        10041 => .PROTOTYPE,
        10042 => .NOPROTOOPT,
        10043 => .PROTONOSUPPORT,
        10045 => .OPNOTSUPP,
        10047 => .AFNOSUPPORT,
        10048 => .ADDRINUSE,
        10049 => .ADDRNOTAVAIL,
        10050 => .NETDOWN,
        10051 => .NETUNREACH,
        10052 => .NETRESET,
        10053 => .CONNABORTED,
        10054 => .CONNRESET,
        10055 => .NOBUFS,
        10056 => .ISCONN,
        10057 => .NOTCONN,
        10060 => .TIMEDOUT,
        10061 => .CONNREFUSED,
        10064 => .HOSTDOWN,
        10065 => .HOSTUNREACH,
        10101 => .CONNRESET, // WSAEDISCON
        else => .INVAL,
    };
}

// Convert portable sockaddr (u16 family) to/from BSD sockaddr (u8 len, u8 family) on macOS
pub fn toNativeSockaddr(addr: ?*const anyopaque, len: u32, out_buf: *[128]u8) ?*const anyopaque {
    const ptr = addr orelse return null;
    if (len > 128) return null;
    if (!is_macos or len < 2) return ptr;
    const src: [*]const u8 = @ptrCast(ptr);
    @memcpy(out_buf[0..len], src[0..len]);
    const fam_u16 = std.mem.readInt(u16, out_buf[0..2], .little);
    if (fam_u16 <= 255 and out_buf[1] == 0) {
        out_buf[0] = @intCast(len);
        out_buf[1] = @intCast(fam_u16);
    }
    return @ptrCast(out_buf);
}

pub fn fromNativeSockaddr(addr: ?*anyopaque, len: u32) void {
    if (!is_macos or addr == null or len < 2) return;
    const dst: [*]u8 = @ptrCast(addr.?);
    const fam: u16 = dst[1];
    std.mem.writeInt(u16, dst[0..2], fam, .little);
}

// Portable Epoll Emulation Table (backed by poll / WSAPoll on macOS & Windows)
pub const MAX_EPOLL_INSTANCES = 64;
pub const MAX_EPOLL_FDS = 1024;
const WIN_SOCK_SHRINK_THRESHOLD: usize = 256;
const EPOLL_ENTRIES_SHRINK_THRESHOLD: usize = 256;
const EPOLL_TABLE_SHRINK_THRESHOLD: usize = 128;
const EPOLL_SCRATCH_SHRINK_THRESHOLD: usize = 256;
const EPOLL_SCRATCH_DEFER_SHRINK_THRESHOLD: usize = 512;
const TABLE_SHRINK_RATIO: usize = 4;
const WIN_ADAPTER_BUF_MAX_BYTES: usize = 16 * 1024 * 1024;
const EPOLL_TABLE_MIN_RETAIN_LEN: usize = 16;

const EpollSlotEntry = struct {
    in_use: bool = false,
    disarmed: bool = false,
    fd: i32 = -1,
    events: u32 = 0,
    mod_seq: u64 = 0,
    data: PortableLinux.epoll_data = .{ .u64 = 0 },
};

const EpollInstance = struct {
    active: bool = false,
    generation: u64 = 0,
    rr_cursor: usize = 0,
    wake_fds: [2]i32 = .{ -1, -1 },
    entries: std.ArrayListUnmanaged(EpollSlotEntry) = .empty,
    scratch_pfds: std.ArrayListUnmanaged(PortableLinux.pollfd) = .empty,
    scratch_req: std.ArrayListUnmanaged(u32) = .empty,
    scratch_mod_seqs: std.ArrayListUnmanaged(u64) = .empty,
    scratch_datas: std.ArrayListUnmanaged(PortableLinux.epoll_data) = .empty,

    fn closeWakePipe(self: *EpollInstance) void {
        if (self.wake_fds[0] >= 0) {
            _ = PortableLinux.close(self.wake_fds[0]);
            self.wake_fds[0] = -1;
        }
        if (self.wake_fds[1] >= 0) {
            _ = PortableLinux.close(self.wake_fds[1]);
            self.wake_fds[1] = -1;
        }
    }

    fn signalWakePipe(self: *const EpollInstance) void {
        if (self.wake_fds[1] >= 0) {
            const b = [1]u8{1};
            _ = PortableLinux.write(self.wake_fds[1], &b, 1);
        }
    }

    fn deinitScratch(self: *EpollInstance) void {
        self.scratch_pfds.deinit(std.heap.c_allocator);
        self.scratch_req.deinit(std.heap.c_allocator);
        self.scratch_mod_seqs.deinit(std.heap.c_allocator);
        self.scratch_datas.deinit(std.heap.c_allocator);
    }

    fn shrinkEntriesIfNeeded(self: *EpollInstance) void {
        if (self.entries.items.len == 0) {
            if (self.entries.capacity > 0) {
                self.entries.deinit(std.heap.c_allocator);
                self.entries = .empty;
            }
        } else if (self.entries.capacity > EPOLL_ENTRIES_SHRINK_THRESHOLD and self.entries.items.len * TABLE_SHRINK_RATIO <= self.entries.capacity) {
            self.entries.shrinkToLen(std.heap.c_allocator) catch {};
        }
    }
};

var epoll_table_lock: std.atomic.Value(bool) = .init(false);
var epoll_table: std.ArrayListUnmanaged(EpollInstance) = .empty;
var epoll_change_seq: std.atomic.Value(u32) = .init(0);

fn wakeEpollWaiters() void {
    _ = epoll_change_seq.fetchAdd(1, .release);
    const io = std.Io.Threaded.global_single_threaded.io();
    io.futexWake(u32, &epoll_change_seq.raw, std.math.maxInt(u32));
}

fn lockEpollTable() void {
    spinLock(&epoll_table_lock);
}

fn unlockEpollTable() void {
    spinUnlock(&epoll_table_lock);
}

fn purgeFdFromEpollTables(fd: i32) void {
    var removed_any = false;
    {
        lockEpollTable();
        defer unlockEpollTable();
        for (epoll_table.items) |*inst| {
            if (!inst.active) continue;
            var inst_removed = false;
            var i: usize = inst.entries.items.len;
            while (i > 0) {
                i -= 1;
                const e = inst.entries.items[i];
                if (e.in_use and e.fd == fd) {
                    _ = inst.entries.swapRemove(i);
                    removed_any = true;
                    inst_removed = true;
                }
            }
            if (inst_removed) inst.signalWakePipe();
            inst.shrinkEntriesIfNeeded();
        }
    }
    if (removed_any) wakeEpollWaiters();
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
        NFILE = 23,
        MFILE = 24,
        NOSPC = 28,
        ROFS = 30,
        PIPE = 32,
        RANGE = 34,
        NAMETOOLONG = 36,
        NOSYS = 38,
        NOTSOCK = 88,
        MSGSIZE = 90,
        PROTOTYPE = 91,
        NOPROTOOPT = 92,
        PROTONOSUPPORT = 93,
        OPNOTSUPP = 95,
        AFNOSUPPORT = 97,
        ADDRINUSE = 98,
        ADDRNOTAVAIL = 99,
        NETDOWN = 100,
        NETUNREACH = 101,
        NETRESET = 102,
        CONNABORTED = 103,
        CONNRESET = 104,
        NOBUFS = 105,
        ISCONN = 106,
        NOTCONN = 107,
        TIMEDOUT = 110,
        CONNREFUSED = 111,
        HOSTDOWN = 112,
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
        sec: if (is_windows) i64 else isize,
        nsec: isize,
    };

    pub const timeval = extern struct {
        sec: if (is_windows) c_long else isize,
        usec: if (is_macos or is_windows) i32 else isize,
    };

    pub const AT = struct {
        pub const FDCWD: i32 = if (is_macos) -2 else -100;
        pub const SYMLINK_NOFOLLOW: u32 = if (is_macos) 0x0020 else 0x100;
        pub const REMOVEDIR: u32 = if (is_macos) 0x0080 else 0x200;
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
        _pad2: u6 = 0,
        NOFOLLOW: bool = false,
        CLOEXEC: bool = false,
        _pad3: u12 = 0,

        pub const AccMode = enum(u2) {
            RDONLY = 0,
            WRONLY = 1,
            RDWR = 2,
        };
    };

    pub const F = struct {
        pub const GETFD: i32 = 1;
        pub const SETFD: i32 = 2;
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
        pub const NOSIGNAL: u32 = if (is_macos) 0x80000 else 0;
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
        const code: u16 = @intCast(@min(@abs(signed), 65535));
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
            if (flags.NOFOLLOW) oflag |= 0x0100;
            if (flags.CLOEXEC) oflag |= 0x1000000; // O_CLOEXEC on macOS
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
            if (flags.CLOEXEC) oflag |= 0x0080; // _O_NOINHERIT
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
            var closed = false;
            {
                lockEpollTable();
                defer unlockEpollTable();
                if (idx < epoll_table.items.len and epoll_table.items[idx].active) {
                    const next_gen = epoll_table.items[idx].generation +% 1;
                    epoll_table.items[idx].closeWakePipe();
                    epoll_table.items[idx].entries.deinit(std.heap.c_allocator);
                    epoll_table.items[idx].deinitScratch();
                    epoll_table.items[idx] = .{ .generation = next_gen };
                    while (epoll_table.items.len > EPOLL_TABLE_MIN_RETAIN_LEN and !epoll_table.items[epoll_table.items.len - 1].active) {
                        _ = epoll_table.pop();
                    }
                    if (epoll_table.capacity > EPOLL_TABLE_SHRINK_THRESHOLD and epoll_table.items.len * TABLE_SHRINK_RATIO <= epoll_table.capacity) {
                        epoll_table.shrinkToLen(std.heap.c_allocator) catch {};
                    }
                    closed = true;
                }
            }
            if (closed) {
                wakeEpollWaiters();
                return 0;
            }
            return negErrno(.BADF);
        }
        purgeFdFromEpollTables(fd);
        if (is_macos) {
            const rc = DarwinC.close(fd);
            return if (rc == 0) 0 else negErrno(mapPosixErrno(DarwinC.__error().*));
        } else if (is_windows) {
            if (isWinCrtFd(fd)) {
                markWinCrtFd(fd, false);
                const rc = WinC._close(fd);
                return if (rc == 0) 0 else negErrno(mapPosixErrno(WinC._errno().*));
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
            if (!isWinCrtFd(fd)) return negErrno(.BADF);
            const pos = WinC._lseeki64(fd, offset, whence);
            if (pos < 0 or pos > std.math.maxInt(isize)) return negErrno(.INVAL);
            return @intCast(pos);
        }
        return 0;
    }

    pub fn fsync(fd: i32) usize {
        if (is_macos) {
            return if (DarwinC.fsync(fd) == 0) 0 else negErrno(.IO);
        } else if (is_windows) {
            if (!isWinCrtFd(fd)) return negErrno(.BADF);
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
            // Atomic replace on Windows (MOVEFILE_REPLACE_EXISTING = 0x1)
            if (WinC.MoveFileExA(old, new, 0x1) != 0) return 0;
            const err = WinC.GetLastError();
            return negErrno(switch (err) {
                2, 3 => .NOENT,
                5 => .ACCES,
                183 => .EXIST,
                else => .INVAL,
            });
        }
        return 0;
    }

    pub fn statx(dirfd: i32, path: [*:0]const u8, flags: u32, _: anytype, sx: *Statx) usize {
        if (is_macos) {
            var st: std.c.Stat = undefined;
            const at_flags: u32 = flags & AT.SYMLINK_NOFOLLOW;
            const rc = if (dirfd == AT.FDCWD and at_flags == 0)
                std.c.stat(path, &st)
            else
                std.c.fstatat(dirfd, path, &st, at_flags);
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
        if (is_linux) {
            return std.os.linux.dup(fd);
        } else if (is_macos) {
            const r = DarwinC.dup(fd);
            return if (r >= 0) @intCast(r) else negErrno(mapPosixErrno(DarwinC.__error().*));
        } else if (is_windows) {
            if (!isWinCrtFd(fd)) return negErrno(.BADF);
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
        if (is_linux) {
            return std.os.linux.dup2(oldfd, newfd);
        } else if (is_macos) {
            const r = DarwinC.dup2(oldfd, newfd);
            return if (r >= 0) @intCast(r) else negErrno(mapPosixErrno(DarwinC.__error().*));
        } else if (is_windows) {
            if (!isWinCrtFd(oldfd) or newfd < 0 or newfd >= WIN_SOCK_FD_BASE) return negErrno(.BADF);
            const r = WinC._dup2(oldfd, newfd);
            if (r >= 0) {
                markWinCrtFd(newfd, true);
                if (newfd >= 0 and newfd <= 2) {
                    const std_id: u32 = switch (newfd) {
                        0 => @bitCast(@as(i32, -10)), // STD_INPUT_HANDLE
                        1 => @bitCast(@as(i32, -11)), // STD_OUTPUT_HANDLE
                        else => @bitCast(@as(i32, -12)), // STD_ERROR_HANDLE
                    };
                    const h_int = WinC._get_osfhandle(newfd);
                    if (h_int != -1) {
                        _ = WinC.SetStdHandle(std_id, @ptrFromInt(@as(usize, @bitCast(h_int))));
                    }
                }
                return @intCast(newfd);
            }
            return negErrno(mapPosixErrno(WinC._errno().*));
        }
        return negErrno(.NOSYS);
    }

    pub fn pipe2(fds: *[2]i32, flags: anytype) usize {
        const want_cloexec = blk: {
            const T = @TypeOf(flags);
            if (@typeInfo(T) == .@"struct" and @hasField(T, "CLOEXEC")) {
                break :blk flags.CLOEXEC;
            } else if (@typeInfo(T) == .int or @typeInfo(T) == .comptime_int) {
                break :blk (@as(u32, @intCast(flags)) & SOCK.CLOEXEC) != 0;
            }
            break :blk false;
        };
        const want_nonblock = blk: {
            const T = @TypeOf(flags);
            if (@typeInfo(T) == .@"struct" and @hasField(T, "NONBLOCK")) {
                break :blk flags.NONBLOCK;
            } else if (@typeInfo(T) == .int or @typeInfo(T) == .comptime_int) {
                break :blk (@as(u32, @intCast(flags)) & SOCK.NONBLOCK) != 0;
            }
            break :blk false;
        };
        if (is_macos) {
            if (DarwinC.pipe(fds) == 0) {
                if (want_cloexec) {
                    _ = DarwinC.fcntl(fds[0], 2, @as(c_int, 1));
                    _ = DarwinC.fcntl(fds[1], 2, @as(c_int, 1));
                }
                if (want_nonblock) {
                    _ = setNonBlockingSocket(fds[0], true);
                    _ = setNonBlockingSocket(fds[1], true);
                }
                return 0;
            }
            return negErrno(mapPosixErrno(DarwinC.__error().*));
        } else if (is_windows) {
            if (WinC._pipe(fds, 4096, 0x8000) == 0) {
                markWinCrtFd(fds[0], true);
                markWinCrtFd(fds[1], true);
                if (want_nonblock) {
                    var pipe_mode: u32 = 0x1; // PIPE_NOWAIT
                    inline for (0..2) |k| {
                        const h_int = WinC._get_osfhandle(fds[k]);
                        if (h_int != -1) {
                            _ = WinC.SetNamedPipeHandleState(
                                @ptrFromInt(@as(usize, @bitCast(h_int))),
                                &pipe_mode,
                                null,
                                null,
                            );
                        }
                    }
                }
                return 0;
            }
            return negErrno(mapPosixErrno(WinC._errno().*));
        }
        return negErrno(.NOSYS);
    }

    pub fn clock_gettime(clk: CLOCK, ts: *timespec) usize {
        if (is_macos) {
            if (DarwinC.clock_gettime(@backingInt(clk), ts) != 0) {
                ts.* = .{ .sec = 0, .nsec = 0 };
                return negErrno(mapPosixErrno(DarwinC.__error().*));
            }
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
                    _ = WinC.QueryPerformanceCounter(&cnt);
                    var freq: i64 = win_qpc_freq.load(.acquire);
                    if (freq <= 0) {
                        var queried: i64 = 0;
                        if (WinC.QueryPerformanceFrequency(&queried) != 0 and queried > 0) {
                            win_qpc_freq.store(queried, .release);
                            freq = queried;
                        } else {
                            freq = 1;
                        }
                    }
                    ts.sec = @intCast(@divTrunc(cnt, freq));
                    const rem_ticks: i128 = @rem(cnt, freq);
                    ts.nsec = @intCast(@divTrunc(rem_ticks * 1_000_000_000, @as(i128, freq)));
                },
            }
            return 0;
        }
        return 0;
    }

    pub fn nanosleep(req: *const timespec, rem: ?*timespec) usize {
        if (is_macos) {
            if (DarwinC.nanosleep(req, rem) != 0) {
                return negErrno(mapPosixErrno(DarwinC.__error().*));
            }
            return 0;
        } else if (is_windows) {
            if (req.sec < 0 or req.nsec < 0 or req.nsec >= 1_000_000_000) {
                return negErrno(.INVAL);
            }
            const total_ms_i128: i128 = @as(i128, req.sec) * 1000 + @divTrunc(@as(i128, req.nsec), 1_000_000);
            const clamped_ms: u32 = if (total_ms_i128 <= 0)
                (if (req.sec == 0 and req.nsec > 0) 1 else 0)
            else if (total_ms_i128 > std.math.maxInt(u32) - 1)
                std.math.maxInt(u32) - 1
            else
                @intCast(total_ms_i128);
            WinC.Sleep(clamped_ms);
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
            var offset: usize = 0;
            while (offset < len) {
                const chunk: u32 = @intCast(@min(len - offset, @as(usize, std.math.maxInt(u32))));
                if (WinC.SystemFunction036(buf + offset, chunk) == 0) {
                    return negErrno(.IO);
                }
                offset += chunk;
            }
            return len;
        }
        return negErrno(.NOSYS);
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
        const cloexec = (sock_type & SOCK.CLOEXEC) != 0;

        if (is_macos) {
            const s = DarwinC.socket(@intCast(domain), base_type, @intCast(protocol));
            if (s < 0) return negErrno(mapPosixErrno(DarwinC.__error().*));
            // Prevent SIGPIPE on macOS sockets via SO_NOSIGPIPE (0x1022)
            const one: c_int = 1;
            _ = DarwinC.setsockopt(s, SOL.SOCKET, 0x1022, &one, @sizeOf(c_int));
            if (cloexec) _ = DarwinC.fcntl(s, 2, @as(c_int, 1));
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
        const native_ptr = toNativeSockaddr(addr, len, &native_buf) orelse return negErrno(.INVAL);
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
        const cloexec = (flags & SOCK.CLOEXEC) != 0;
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
            if (cloexec) _ = DarwinC.fcntl(cfd, 2, @as(c_int, 1));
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
        const native_ptr = toNativeSockaddr(addr, len, &native_buf) orelse return negErrno(.INVAL);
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
            if (level == SOL.SOCKET and (optname == SO.RCVTIMEO or optname == SO.SNDTIMEO) and optval != null and optlen.* >= @sizeOf(timeval)) {
                var ms: u32 = 0;
                var mslen: c_int = @sizeOf(u32);
                if (WinC.getsockopt(winSocketFromFd(fd), level, @intCast(optname), &ms, &mslen) == 0) {
                    var tv = timeval{
                        .sec = @intCast(ms / 1000),
                        .usec = @intCast((ms % 1000) * 1000),
                    };
                    const dst: [*]u8 = @ptrCast(optval.?);
                    @memcpy(dst[0..@sizeOf(timeval)], std.mem.asBytes(&tv));
                    optlen.* = @sizeOf(timeval);
                    return 0;
                }
                return negErrno(mapWsaError(WinC.WSAGetLastError()));
            }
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
            if (level == SOL.SOCKET and (optname == SO.RCVTIMEO or optname == SO.SNDTIMEO) and optlen == @sizeOf(timeval)) {
                var tv: timeval = undefined;
                @memcpy(std.mem.asBytes(&tv), optval[0..@sizeOf(timeval)]);
                var ms_i128: i128 = @as(i128, tv.sec) * 1000 + @divTrunc(@as(i128, tv.usec) + 999, 1000);
                if (ms_i128 < 0) ms_i128 = 0;
                const ms: u32 = @intCast(@min(ms_i128, @as(i128, std.math.maxInt(u32))));
                if (WinC.setsockopt(winSocketFromFd(fd), level, @intCast(optname), &ms, @sizeOf(u32)) == 0) return 0;
                return negErrno(mapWsaError(WinC.WSAGetLastError()));
            }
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
        if (addr != null and addrlen > 128) return negErrno(.INVAL);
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
        if (msg.iovlen == 1) {
            const rc = recvfrom(fd, msg.iov[0].base, msg.iov[0].len, flags, msg.name, if (msg.name != null) &namelen else null);
            if (errno(rc) == .SUCCESS) {
                msg.namelen = namelen;
                msg.controllen = 0;
            }
            return rc;
        }
        var total_len: usize = 0;
        for (0..msg.iovlen) |i| {
            total_len = total_len +| msg.iov[i].len;
        }
        if (total_len == 0) {
            const rc = recvfrom(fd, msg.iov[0].base, 0, flags, msg.name, if (msg.name != null) &namelen else null);
            if (errno(rc) == .SUCCESS) {
                msg.namelen = namelen;
                msg.controllen = 0;
            }
            return rc;
        }
        var stack_buf: [4096]u8 = undefined;
        const heap_buf: ?[]u8 = if (total_len > stack_buf.len)
            std.heap.c_allocator.alloc(u8, total_len) catch return negErrno(.NOMEM)
        else
            null;
        defer if (heap_buf) |hb| std.heap.c_allocator.free(hb);
        const tmp_buf: []u8 = if (heap_buf) |hb| hb else stack_buf[0..total_len];

        const rc = recvfrom(fd, tmp_buf.ptr, total_len, flags, msg.name, if (msg.name != null) &namelen else null);
        if (errno(rc) == .SUCCESS) {
            var copied: usize = 0;
            for (0..msg.iovlen) |i| {
                if (copied >= rc) break;
                const n = @min(rc - copied, msg.iov[i].len);
                if (n > 0) {
                    @memcpy(msg.iov[i].base[0..n], tmp_buf[copied .. copied + n]);
                    copied += n;
                }
            }
            msg.namelen = namelen;
            msg.controllen = 0;
        }
        return rc;
    }

    pub fn sendmsg(fd: i32, msg: *const msghdr_const, flags: u32) usize {
        if (msg.iovlen == 0) return 0;
        if (msg.iovlen == 1) {
            return sendto(fd, msg.iov[0].base, msg.iov[0].len, flags, msg.name, msg.namelen);
        }
        var total_len: usize = 0;
        for (0..msg.iovlen) |i| {
            total_len = total_len +| msg.iov[i].len;
        }
        if (total_len == 0) {
            return sendto(fd, msg.iov[0].base, 0, flags, msg.name, msg.namelen);
        }
        var stack_buf: [4096]u8 = undefined;
        const heap_buf: ?[]u8 = if (total_len > stack_buf.len)
            std.heap.c_allocator.alloc(u8, total_len) catch return negErrno(.NOMEM)
        else
            null;
        defer if (heap_buf) |hb| std.heap.c_allocator.free(hb);
        const tmp_buf: []u8 = if (heap_buf) |hb| hb else stack_buf[0..total_len];

        var off: usize = 0;
        for (0..msg.iovlen) |i| {
            const len = msg.iov[i].len;
            if (len > 0) {
                @memcpy(tmp_buf[off .. off + len], msg.iov[i].base[0..len]);
                off += len;
            }
        }
        return sendto(fd, tmp_buf.ptr, total_len, flags, msg.name, msg.namelen);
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
                if (timeout_ms > 0) {
                    WinC.Sleep(@intCast(timeout_ms));
                } else if (timeout_ms < 0) {
                    WinC.Sleep(200);
                }
                return 0;
            }
            var stack_wfds: [128]WinC.WSAPOLLFD = undefined;
            const heap_wfds: ?[]WinC.WSAPOLLFD = if (nfds > stack_wfds.len)
                std.heap.c_allocator.alloc(WinC.WSAPOLLFD, nfds) catch return negErrno(.NOMEM)
            else
                null;
            defer if (heap_wfds) |hw| std.heap.c_allocator.free(hw);
            const wfds: []WinC.WSAPOLLFD = if (heap_wfds) |hw| hw else stack_wfds[0..nfds];

            var valid_count: usize = 0;
            var invalid_count: usize = 0;
            for (0..nfds) |i| {
                fds[i].revents = 0;
                if (fds[i].fd < 0) {
                    wfds[i] = .{ .fd = ~@as(usize, 0), .events = 0, .revents = 0 };
                    continue;
                }
                const sock = winSocketFromFd(fds[i].fd);
                if (sock == ~@as(usize, 0)) {
                    invalid_count += 1;
                    fds[i].revents = POLL.NVAL;
                    wfds[i] = .{ .fd = ~@as(usize, 0), .events = 0, .revents = 0 };
                } else {
                    valid_count += 1;
                    wfds[i] = .{
                        .fd = sock,
                        .events = fds[i].events & (POLL.IN | POLL.OUT),
                        .revents = 0,
                    };
                }
            }
            if (valid_count == 0) {
                if (invalid_count > 0) return invalid_count;
                if (timeout_ms > 0) {
                    WinC.Sleep(@intCast(timeout_ms));
                } else if (timeout_ms < 0) {
                    WinC.Sleep(200);
                }
                return 0;
            }
            const wsa_timeout: c_int = if (invalid_count > 0) 0 else timeout_ms;
            var rc = WinC.WSAPoll(wfds.ptr, @intCast(nfds), wsa_timeout);
            if (rc < 0) {
                const wsa_err = WinC.WSAGetLastError();
                if (wsa_err != 10038) return negErrno(mapWsaError(wsa_err));
                // Isolate any socket that closed concurrently after winSocketFromFd lookup.
                var newly_invalid: usize = 0;
                for (0..nfds) |i| {
                    if (wfds[i].fd == ~@as(usize, 0)) continue;
                    const cur_sock = winSocketFromFd(fds[i].fd);
                    var is_bad = (cur_sock == ~@as(usize, 0) or cur_sock != wfds[i].fd);
                    if (!is_bad) {
                        var probe = [1]WinC.WSAPOLLFD{wfds[i]};
                        probe[0].revents = 0;
                        if (WinC.WSAPoll(&probe, 1, 0) < 0 and WinC.WSAGetLastError() == 10038) {
                            is_bad = true;
                        }
                    }
                    if (is_bad) {
                        fds[i].revents = POLL.NVAL;
                        wfds[i] = .{ .fd = ~@as(usize, 0), .events = 0, .revents = 0 };
                        invalid_count += 1;
                        valid_count -= 1;
                        newly_invalid += 1;
                    }
                }
                if (newly_invalid == 0) return negErrno(.NOTSOCK);
                if (valid_count == 0) return invalid_count;
                rc = WinC.WSAPoll(wfds.ptr, @intCast(nfds), 0);
                if (rc < 0) return negErrno(mapWsaError(WinC.WSAGetLastError()));
            }
            for (0..nfds) |i| {
                if (fds[i].revents == 0) {
                    fds[i].revents = wfds[i].revents;
                }
            }
            return @as(usize, @intCast(rc)) + invalid_count;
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
        var wake_fds: [2]i32 = .{ -1, -1 };
        if (comptime is_macos) {
            if (errno(pipe2(&wake_fds, .{ .CLOEXEC = true, .NONBLOCK = true })) != .SUCCESS) {
                wake_fds = .{ -1, -1 };
            }
        }
        lockEpollTable();
        defer unlockEpollTable();
        for (epoll_table.items, 0..) |*inst, idx| {
            if (!inst.active) {
                const next_gen = inst.generation +% 1;
                inst.* = .{ .active = true, .generation = next_gen, .wake_fds = wake_fds };
                return @as(usize, @intCast(EPOLL_FD_BASE)) + idx;
            }
        }
        const idx = epoll_table.items.len;
        if (idx > @as(usize, @intCast(std.math.maxInt(i32) - EPOLL_FD_BASE))) {
            if (wake_fds[0] >= 0) _ = close(wake_fds[0]);
            if (wake_fds[1] >= 0) _ = close(wake_fds[1]);
            return negErrno(.NOMEM);
        }
        epoll_table.append(std.heap.c_allocator, .{ .active = true, .generation = 1, .wake_fds = wake_fds }) catch {
            if (wake_fds[0] >= 0) _ = close(wake_fds[0]);
            if (wake_fds[1] >= 0) _ = close(wake_fds[1]);
            return negErrno(.NOMEM);
        };
        return @as(usize, @intCast(EPOLL_FD_BASE)) + idx;
    }

    pub fn epoll_ctl(epfd: i32, op: u32, fd: i32, event: ?*epoll_event) usize {
        if (epfd < EPOLL_FD_BASE) return negErrno(.BADF);
        const idx: usize = @intCast(epfd - EPOLL_FD_BASE);
        var need_wake = false;
        const rc: usize = blk: {
            lockEpollTable();
            defer unlockEpollTable();
            if (idx >= epoll_table.items.len or !epoll_table.items[idx].active) break :blk negErrno(.BADF);
            var inst = &epoll_table.items[idx];

            switch (op) {
                EPOLL.CTL_ADD => {
                    const ev = event orelse break :blk negErrno(.INVAL);
                    for (inst.entries.items) |*e| {
                        if (e.in_use and e.fd == fd) {
                            e.disarmed = false;
                            e.events = ev.events;
                            e.mod_seq +%= 1;
                            e.data = ev.data;
                            need_wake = true;
                            inst.signalWakePipe();
                            break :blk 0;
                        }
                    }
                    inst.entries.append(std.heap.c_allocator, .{
                        .in_use = true,
                        .disarmed = false,
                        .fd = fd,
                        .events = ev.events,
                        .mod_seq = 1,
                        .data = ev.data,
                    }) catch break :blk negErrno(.NOMEM);
                    need_wake = true;
                    inst.signalWakePipe();
                    break :blk 0;
                },
                EPOLL.CTL_MOD => {
                    const ev = event orelse break :blk negErrno(.INVAL);
                    for (inst.entries.items) |*e| {
                        if (e.in_use and e.fd == fd) {
                            e.disarmed = false;
                            e.events = ev.events;
                            e.mod_seq +%= 1;
                            e.data = ev.data;
                            need_wake = true;
                            inst.signalWakePipe();
                            break :blk 0;
                        }
                    }
                    break :blk negErrno(.NOENT);
                },
                EPOLL.CTL_DEL => {
                    for (inst.entries.items, 0..) |e, i| {
                        if (e.in_use and e.fd == fd) {
                            _ = inst.entries.swapRemove(i);
                            inst.shrinkEntriesIfNeeded();
                            need_wake = true;
                            inst.signalWakePipe();
                            break :blk 0;
                        }
                    }
                    break :blk negErrno(.NOENT);
                },
                else => break :blk negErrno(.INVAL),
            }
        };
        if (need_wake) wakeEpollWaiters();
        return rc;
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
        var stack_mod_seqs: [128]u64 = undefined;
        var stack_datas: [128]epoll_data = undefined;

        var taken_scratch = false;
        var local_pfds: std.ArrayListUnmanaged(pollfd) = .empty;
        var local_req: std.ArrayListUnmanaged(u32) = .empty;
        var local_mod_seqs: std.ArrayListUnmanaged(u64) = .empty;
        var local_datas: std.ArrayListUnmanaged(epoll_data) = .empty;
        var inst_gen: u64 = 0;
        defer if (taken_scratch) {
            lockEpollTable();
            defer unlockEpollTable();
            const can_return = idx < epoll_table.items.len and
                epoll_table.items[idx].active and
                epoll_table.items[idx].generation == inst_gen and
                epoll_table.items[idx].scratch_pfds.capacity == 0;
            if (can_return) {
                if (local_pfds.capacity > EPOLL_SCRATCH_DEFER_SHRINK_THRESHOLD and local_pfds.items.len * TABLE_SHRINK_RATIO <= local_pfds.capacity) {
                    local_pfds.shrinkToLen(std.heap.c_allocator) catch {};
                    local_req.shrinkToLen(std.heap.c_allocator) catch {};
                    local_mod_seqs.shrinkToLen(std.heap.c_allocator) catch {};
                    local_datas.shrinkToLen(std.heap.c_allocator) catch {};
                }
                epoll_table.items[idx].scratch_pfds = local_pfds;
                epoll_table.items[idx].scratch_req = local_req;
                epoll_table.items[idx].scratch_mod_seqs = local_mod_seqs;
                epoll_table.items[idx].scratch_datas = local_datas;
            } else {
                local_pfds.deinit(std.heap.c_allocator);
                local_req.deinit(std.heap.c_allocator);
                local_mod_seqs.deinit(std.heap.c_allocator);
                local_datas.deinit(std.heap.c_allocator);
            }
        };

        var pfds: []pollfd = &stack_pfds;
        var req_events: []u32 = &stack_req;
        var mod_seqs: []u64 = &stack_mod_seqs;
        var datas: []epoll_data = &stack_datas;
        var count: usize = 0;
        var poll_count: usize = 0;
        var wake_fd_read: i32 = -1;
        var rr_start: usize = 0;

        while (true) {
            var obs_seq: u32 = 0;
            {
                lockEpollTable();
                defer unlockEpollTable();
                if (idx >= epoll_table.items.len or !epoll_table.items[idx].active) return negErrno(.BADF);
                obs_seq = epoll_change_seq.load(.acquire);
                const inst = &epoll_table.items[idx];
                inst_gen = inst.generation;
                rr_start = inst.rr_cursor;
                wake_fd_read = inst.wake_fds[0];
                const extra_wake: usize = if (wake_fd_read >= 0) 1 else 0;
                var active_count: usize = 0;
                for (inst.entries.items) |e| {
                    if (e.in_use and !e.disarmed) active_count += 1;
                }
                if (active_count == 0) {
                    count = 0;
                    poll_count = 0;
                } else if (active_count + extra_wake <= stack_pfds.len) {
                    count = 0;
                    for (inst.entries.items) |e| {
                        if (e.in_use and !e.disarmed) {
                            var pev: i16 = 0;
                            if ((e.events & EPOLL.IN) != 0) pev |= POLL.IN;
                            if ((e.events & EPOLL.OUT) != 0) pev |= POLL.OUT;
                            stack_pfds[count] = .{
                                .fd = e.fd,
                                .events = pev,
                                .revents = 0,
                            };
                            stack_req[count] = e.events;
                            stack_mod_seqs[count] = e.mod_seq;
                            stack_datas[count] = e.data;
                            count += 1;
                        }
                    }
                    poll_count = count;
                    if (wake_fd_read >= 0) {
                        stack_pfds[poll_count] = .{
                            .fd = wake_fd_read,
                            .events = POLL.IN,
                            .revents = 0,
                        };
                        poll_count += 1;
                    }
                    pfds = stack_pfds[0..poll_count];
                    req_events = stack_req[0..count];
                    mod_seqs = stack_mod_seqs[0..count];
                    datas = stack_datas[0..count];
                } else {
                    local_pfds = inst.scratch_pfds;
                    local_req = inst.scratch_req;
                    local_mod_seqs = inst.scratch_mod_seqs;
                    local_datas = inst.scratch_datas;
                    inst.scratch_pfds = .empty;
                    inst.scratch_req = .empty;
                    inst.scratch_mod_seqs = .empty;
                    inst.scratch_datas = .empty;
                    taken_scratch = true;

                    if (local_pfds.capacity > EPOLL_SCRATCH_SHRINK_THRESHOLD and (active_count + extra_wake) * TABLE_SHRINK_RATIO <= local_pfds.capacity) {
                        local_pfds.clearAndFree(std.heap.c_allocator);
                        local_req.clearAndFree(std.heap.c_allocator);
                        local_mod_seqs.clearAndFree(std.heap.c_allocator);
                        local_datas.clearAndFree(std.heap.c_allocator);
                    } else {
                        local_pfds.clearRetainingCapacity();
                        local_req.clearRetainingCapacity();
                        local_mod_seqs.clearRetainingCapacity();
                        local_datas.clearRetainingCapacity();
                    }
                    local_pfds.ensureTotalCapacity(std.heap.c_allocator, active_count + extra_wake) catch return negErrno(.NOMEM);
                    local_req.ensureTotalCapacity(std.heap.c_allocator, active_count) catch return negErrno(.NOMEM);
                    local_mod_seqs.ensureTotalCapacity(std.heap.c_allocator, active_count) catch return negErrno(.NOMEM);
                    local_datas.ensureTotalCapacity(std.heap.c_allocator, active_count) catch return negErrno(.NOMEM);

                    for (inst.entries.items) |e| {
                        if (e.in_use and !e.disarmed) {
                            var pev: i16 = 0;
                            if ((e.events & EPOLL.IN) != 0) pev |= POLL.IN;
                            if ((e.events & EPOLL.OUT) != 0) pev |= POLL.OUT;
                            local_pfds.appendAssumeCapacity(.{
                                .fd = e.fd,
                                .events = pev,
                                .revents = 0,
                            });
                            local_req.appendAssumeCapacity(e.events);
                            local_mod_seqs.appendAssumeCapacity(e.mod_seq);
                            local_datas.appendAssumeCapacity(e.data);
                        }
                    }
                    count = local_req.items.len;
                    if (wake_fd_read >= 0) {
                        local_pfds.appendAssumeCapacity(.{
                            .fd = wake_fd_read,
                            .events = POLL.IN,
                            .revents = 0,
                        });
                    }
                    poll_count = local_pfds.items.len;
                    pfds = local_pfds.items;
                    req_events = local_req.items;
                    mod_seqs = local_mod_seqs.items;
                    datas = local_datas.items;
                }
            }

            if (count > 0) {
                const prc = poll(pfds.ptr, poll_count, timeout);
                if (errno(prc) != .SUCCESS) return prc;
                if (wake_fd_read >= 0 and poll_count > count and (pfds[count].revents & POLL.IN) != 0) {
                    var drain: [64]u8 = undefined;
                    while (errno(read(wake_fd_read, &drain, drain.len)) == .SUCCESS) {}
                    if (prc == 1) continue;
                }
                break;
            }
            if (timeout == 0) return 0;
            if (wake_fd_read >= 0) {
                var wpfd = [1]pollfd{.{ .fd = wake_fd_read, .events = POLL.IN, .revents = 0 }};
                const wrc = poll(&wpfd, 1, timeout);
                if (errno(wrc) != .SUCCESS) return wrc;
                if (wrc == 0) return 0;
                var drain: [64]u8 = undefined;
                while (errno(read(wake_fd_read, &drain, drain.len)) == .SUCCESS) {}
                continue;
            }
            if (timeout > 0) {
                var ts = timespec{ .sec = @intCast(@divTrunc(timeout, 1000)), .nsec = @intCast(@rem(timeout, 1000) * 1_000_000) };
                _ = nanosleep(&ts, null);
                return 0;
            }
            const io = std.Io.Threaded.global_single_threaded.io();
            io.futexWaitUncancelable(u32, &epoll_change_seq.raw, obs_seq);
        }

        const start_idx: usize = rr_start % count;
        var out_idx: usize = 0;
        var next_cursor: usize = start_idx;
        var disarm_any = false;
        for (0..count) |step| {
            if (out_idx >= maxevents) break;
            const i = (start_idx + step) % count;
            const rev = pfds[i].revents;
            if (rev != 0) {
                const epev = translatePollReventsToEpoll(rev, req_events[i]);
                if (epev != 0) {
                    events[out_idx] = .{
                        .events = epev,
                        .data = datas[i],
                    };
                    out_idx += 1;
                    next_cursor = (i + 1) % count;
                    if ((req_events[i] & EPOLL.ONESHOT) != 0) {
                        pfds[i].events = -1; // Marker to disarm under lock below
                        disarm_any = true;
                    }
                }
            }
        }
        if (out_idx > 0) {
            lockEpollTable();
            defer unlockEpollTable();
            if (idx < epoll_table.items.len and epoll_table.items[idx].active and epoll_table.items[idx].generation == inst_gen) {
                const inst = &epoll_table.items[idx];
                inst.rr_cursor = next_cursor;
                if (disarm_any) {
                    for (pfds[0..count], 0..) |pfd, p_i| {
                        if (pfd.events != -1) continue;
                        for (inst.entries.items) |*e| {
                            if (e.in_use and e.fd == pfd.fd and e.mod_seq == mod_seqs[p_i] and (e.events & EPOLL.ONESHOT) != 0) {
                                e.disarmed = true;
                            }
                        }
                    }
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

    pub const addrinfo = if (is_macos or is_windows) extern struct {
        flags: i32 = 0,
        family: i32 = 0,
        socktype: i32 = 0,
        protocol: i32 = 0,
        addrlen: if (is_windows) usize else socklen_t = 0,
        canonname: ?[*:0]u8 = null,
        addr: ?*sockaddr = null,
        next: ?*addrinfo = null,
    } else extern struct {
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

        pub fn access(path: [*:0]const u8, mode: u32) usize {
            if (is_macos) {
                if (DarwinC.access(path, @intCast(mode)) == 0) return 0;
                return negErrno(mapPosixErrno(DarwinC.__error().*));
            } else if (is_windows) {
                const win_mode: c_int = @intCast(mode & 6);
                if (WinC._access(path, win_mode) == 0) return 0;
                return negErrno(mapPosixErrno(WinC._errno().*));
            }
            return if (checkAccessXOk(path)) 0 else negErrno(.NOENT);
        }

        pub fn fcntl(fd: i32, cmd: i32, arg: usize) usize {
            if (cmd == F.GETFD) {
                if (is_macos) {
                    const rc = DarwinC.fcntl(fd, F.GETFD, @as(c_int, 0));
                    if (rc < 0) return negErrno(mapPosixErrno(DarwinC.__error().*));
                    return @intCast(rc);
                } else if (is_windows) {
                    return if (isWinCrtFd(fd) or winSocketFromFd(fd) != ~@as(usize, 0)) 0 else negErrno(.BADF);
                }
                return 0;
            }
            if (cmd == F.SETFD) {
                if (is_macos) {
                    const rc = DarwinC.fcntl(fd, F.SETFD, @as(c_int, @intCast(arg)));
                    if (rc < 0) return negErrno(mapPosixErrno(DarwinC.__error().*));
                    return 0;
                } else if (is_windows) {
                    return if (isWinCrtFd(fd) or winSocketFromFd(fd) != ~@as(usize, 0)) 0 else negErrno(.BADF);
                }
                return 0;
            }
            if (cmd == F.GETFL) {
                if (is_macos) {
                    const rc = DarwinC.fcntl(fd, F.GETFL, @as(c_int, 0));
                    if (rc < 0) return negErrno(mapPosixErrno(DarwinC.__error().*));
                    const raw: u32 = @intCast(rc);
                    const acc: PortableLinux.O.AccMode = switch (raw & 0x3) {
                        1 => .WRONLY,
                        2 => .RDWR,
                        else => .RDONLY,
                    };
                    const out = PortableLinux.O{
                        .ACCMODE = acc,
                        .NONBLOCK = (raw & 0x0004) != 0,
                        .APPEND = (raw & 0x0008) != 0,
                    };
                    return @as(usize, @as(u32, @bitCast(out)));
                }
                return 0;
            }
            if (cmd == F.SETFL) {
                const o: PortableLinux.O = @bitCast(@as(u32, @truncate(arg)));
                if (is_macos) {
                    const cur = DarwinC.fcntl(fd, F.GETFL, @as(c_int, 0));
                    if (cur < 0) return negErrno(mapPosixErrno(DarwinC.__error().*));
                    var new_flags: c_int = cur & ~@as(c_int, 0x0004 | 0x0008);
                    if (o.NONBLOCK) new_flags |= 0x0004;
                    if (o.APPEND) new_flags |= 0x0008;
                    if (DarwinC.fcntl(fd, F.SETFL, new_flags) < 0) {
                        return negErrno(mapPosixErrno(DarwinC.__error().*));
                    }
                    return 0;
                }
                return PortableLinux.setNonBlockingSocket(fd, o.NONBLOCK);
            }
            return negErrno(.NOSYS);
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
        switch (PortableLinux.errno(rc)) {
            .SUCCESS => return rc,
            .INTR => return error.Interrupted,
            else => return error.PollFailed,
        }
    }

    pub const dup2 = system.dup2;
};

pub const dup2 = PortableLinux.dup2;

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

    const dup_rc = dup2(ev_fd, 99);
    try std.testing.expect(posix.errno(dup_rc) == .SUCCESS);
    _ = linux.close(99);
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

test "os_compat: timeval ABI, Darwin MSG_NOSIGNAL, and epoll ABA/ONESHOT contracts" {
    if (is_windows) {
        try std.testing.expectEqual(@as(usize, 8), @sizeOf(PortableLinux.timeval));
        try std.testing.expectEqual(@TypeOf(@as(PortableLinux.timeval, undefined).sec), c_long);
        try std.testing.expectEqual(@TypeOf(@as(PortableLinux.timeval, undefined).usec), i32);
        try std.testing.expect(PortableLinux.errno(PortableLinux.nanosleep(&.{ .sec = -1, .nsec = 0 }, null)) == .INVAL);
        try std.testing.expect(PortableLinux.errno(PortableLinux.nanosleep(&.{ .sec = 0, .nsec = 1_000_000_000 }, null)) == .INVAL);
    } else if (is_macos) {
        try std.testing.expectEqual(@as(u32, 0x80000), PortableLinux.MSG.NOSIGNAL);
        try std.testing.expectEqual(@as(usize, 16), @sizeOf(PortableLinux.timeval));
        try std.testing.expectEqual(@TypeOf(@as(PortableLinux.timeval, undefined).usec), i32);
    }

    // PortableLinux epoll ABA generation increment on close + reuse
    const ep1_rc = PortableLinux.epoll_create1(0);
    try std.testing.expect(PortableLinux.errno(ep1_rc) == .SUCCESS);
    const ep1: i32 = @intCast(ep1_rc);
    const idx1: usize = @intCast(ep1 - EPOLL_FD_BASE);
    const gen1 = blk: {
        lockEpollTable();
        defer unlockEpollTable();
        break :blk epoll_table.items[idx1].generation;
    };
    try std.testing.expectEqual(@as(usize, 0), PortableLinux.close(ep1));

    const ep2_rc = PortableLinux.epoll_create1(0);
    try std.testing.expect(PortableLinux.errno(ep2_rc) == .SUCCESS);
    const ep2: i32 = @intCast(ep2_rc);
    defer _ = PortableLinux.close(ep2);
    const idx2: usize = @intCast(ep2 - EPOLL_FD_BASE);
    const gen2 = blk: {
        lockEpollTable();
        defer unlockEpollTable();
        break :blk epoll_table.items[idx2].generation;
    };
    if (idx1 == idx2) {
        try std.testing.expect(gen2 != gen1);
    }

    // Native linux.epoll EPOLL.ONESHOT fires once and requires CTL_MOD to re-arm
    const nat_ep_rc = linux.epoll_create1(linux.EPOLL.CLOEXEC);
    try std.testing.expect(linux.errno(nat_ep_rc) == .SUCCESS);
    const nat_ep: i32 = @intCast(nat_ep_rc);
    defer _ = linux.close(nat_ep);

    const ev_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
    try std.testing.expect(linux.errno(ev_rc) == .SUCCESS);
    const ev_fd: i32 = @intCast(ev_rc);
    defer _ = linux.close(ev_fd);

    const one: u64 = 1;
    _ = linux.write(ev_fd, std.mem.asBytes(&one), 8);

    var req_ev = linux.epoll_event{
        .events = linux.EPOLL.IN | linux.EPOLL.ONESHOT,
        .data = .{ .u64 = 77 },
    };
    try std.testing.expect(linux.errno(linux.epoll_ctl(nat_ep, linux.EPOLL.CTL_ADD, ev_fd, &req_ev)) == .SUCCESS);

    var ready: [4]linux.epoll_event = undefined;
    const n1 = linux.epoll_wait(nat_ep, &ready, 4, 0);
    try std.testing.expectEqual(@as(usize, 1), n1);
    try std.testing.expectEqual(@as(u64, 77), ready[0].data.u64);

    // Without CTL_MOD, ONESHOT must remain disarmed
    const n2 = linux.epoll_wait(nat_ep, &ready, 4, 0);
    try std.testing.expectEqual(@as(usize, 0), n2);

    // Re-arm via CTL_MOD wakes again because eventfd value wasn't drained
    try std.testing.expect(linux.errno(linux.epoll_ctl(nat_ep, linux.EPOLL.CTL_MOD, ev_fd, &req_ev)) == .SUCCESS);
    const n3 = linux.epoll_wait(nat_ep, &ready, 4, 0);
    try std.testing.expectEqual(@as(usize, 1), n3);
}

test "os_compat: Atomic64 and Atomic64Emulated basic and concurrent operations" {
    inline for (.{ Atomic64(i64), Atomic64Emulated(i64) }) |ImplI64| {
        var a = ImplI64.init(-5000);
        try std.testing.expectEqual(@as(i64, -5000), a.load(.acquire));

        a.store(std.math.maxInt(i64), .release);
        try std.testing.expectEqual(std.math.maxInt(i64), a.load(.monotonic));

        a.store(std.math.minInt(i64), .release);
        try std.testing.expectEqual(std.math.minInt(i64), a.load(.acquire));

        const prev = a.swap(0x1234_5678_9abc_def0, .acq_rel);
        try std.testing.expectEqual(std.math.minInt(i64), prev);
        try std.testing.expectEqual(@as(i64, 0x1234_5678_9abc_def0), a.load(.acquire));

        try std.testing.expectEqual(@as(?i64, 0x1234_5678_9abc_def0), a.cmpxchgStrong(0, 1, .acq_rel, .monotonic));
        try std.testing.expectEqual(@as(?i64, null), a.cmpxchgStrong(0x1234_5678_9abc_def0, -9876543210123, .acq_rel, .monotonic));
        try std.testing.expectEqual(@as(i64, -9876543210123), a.load(.acquire));
        try std.testing.expectEqual(@as(?i64, null), a.cmpxchgWeak(-9876543210123, 42, .acq_rel, .monotonic));
        try std.testing.expectEqual(@as(i64, 42), a.load(.acquire));
    }

    inline for (.{ Atomic64(u64), Atomic64Emulated(u64) }) |ImplU64| {
        var u = ImplU64.init(0xfedc_ba98_7654_3210);
        try std.testing.expectEqual(@as(u64, 0xfedc_ba98_7654_3210), u.load(.acquire));
        u.store(1 << 32, .release);

        const Worker = struct {
            fn writer(val: *ImplU64, tag: u64) void {
                for (0..500) |i| {
                    const next: u64 = (tag << 32) | @as(u64, @intCast(i));
                    _ = val.swap(next, .acq_rel);
                    var cur = val.load(.acquire);
                    while (val.cmpxchgWeak(cur, cur ^ 0x0000_0001_0000_0000, .acq_rel, .acquire)) |actual| {
                        cur = actual;
                    }
                }
            }

            fn reader(val: *const ImplU64, stop: *const std.atomic.Value(bool)) !void {
                while (!stop.load(.acquire)) {
                    const v = val.load(.acquire);
                    const hi: u32 = @truncate(v >> 32);
                    // Only tags 1..=2 with optional bit 0 flip (so hi in {0,1,2,3}) are ever written
                    try std.testing.expect(hi <= 3);
                }
            }
        };

        var stop = std.atomic.Value(bool).init(false);
        const r = try std.Thread.spawn(.{}, Worker.reader, .{ &u, &stop });
        const w1 = try std.Thread.spawn(.{}, Worker.writer, .{ &u, 1 });
        const w2 = try std.Thread.spawn(.{}, Worker.writer, .{ &u, 2 });
        w1.join();
        w2.join();
        stop.store(true, .release);
        r.join();
    }
}
