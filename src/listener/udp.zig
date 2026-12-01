//! High-Performance UDP DNS Server for PolarDNS.
//!
//! Features:
//! - Multi-packet batch I/O using Linux `recvmmsg` and `sendmmsg`
//! - Fallback to standard `recvfrom` and `sendto`
//! - SO_REUSEPORT support for multi-worker scaling
//! - Configurable receive and send buffer sizes

const std = @import("std");
const os_compat = @import("../os_compat.zig");
const linux = os_compat.linux;
const posix = os_compat.posix;
const iface_watcher = @import("../iface_watcher.zig");
const IpAddr = iface_watcher.IpAddr;
const SocketAddr = iface_watcher.SocketAddr;
const utils = @import("../utils.zig");
const event_loop = @import("../event_loop.zig");
const timer = @import("../timer.zig");

pub const DNS_MAX_PACKET_SIZE: usize = 4096;
pub const BATCH_SIZE: usize = 16;

/// Shared worker pool, response scratch pool, and optional global connection counter passed by ListenerManager.
pub const SharedPools = struct {
    worker_pool: *event_loop.TaskWorkerPool,
    resp_pool: *RespBufPool,
    global_conn_count: ?*std.atomic.Value(usize) = null,
};

/// Reusable per-server pool of response scratch buffers for worker threads,
/// keeping 64KB DNS response buffers off small (e.g. 64KB) worker thread stacks.
pub const RespBufPool = struct {
    lock: timer.SpinLock = .{},
    bufs: [16]?[]u8 = @splat(null),
    count: usize = 0,

    pub fn acquire(self: *RespBufPool, allocator: std.mem.Allocator, size: usize) ?[]u8 {
        while (true) {
            self.lock.lock();
            if (self.count == 0) {
                self.lock.unlock();
                break;
            }
            self.count -= 1;
            const buf = self.bufs[self.count].?;
            self.bufs[self.count] = null;
            self.lock.unlock();
            if (buf.len >= size) return buf;
            allocator.free(buf);
        }
        return allocator.alloc(u8, size) catch null;
    }

    pub fn release(self: *RespBufPool, allocator: std.mem.Allocator, buf: []u8) void {
        self.lock.lock();
        if (self.count < self.bufs.len) {
            self.bufs[self.count] = buf;
            self.count += 1;
            self.lock.unlock();
            return;
        }
        self.lock.unlock();
        allocator.free(buf);
    }

    pub fn deinit(self: *RespBufPool, allocator: std.mem.Allocator) void {
        self.lock.lock();
        for (0..self.count) |i| {
            if (self.bufs[i]) |buf| {
                allocator.free(buf);
                self.bufs[i] = null;
            }
        }
        self.count = 0;
        self.lock.unlock();
    }
};

pub fn toIoIpAddress(addr: SocketAddr) std.Io.net.IpAddress {
    return switch (addr.ip) {
        .v4 => |v4| .{ .ip4 = .{
            .bytes = v4,
            .port = addr.port,
        } },
        .v6 => |v6| .{ .ip6 = .{
            .bytes = v6,
            .port = addr.port,
            .flow = 0,
            .interface = if (addr.scope_id) |sid| .{ .index = sid } else .none,
        } },
    };
}

pub const QueryHandlerFn = *const fn (
    ctx: *anyopaque,
    query_data: []const u8,
    client_addr: SocketAddr,
    is_udp: bool,
    resp_buf: []u8,
) ?usize;

pub const UdpServer = struct {
    fd: i32,
    stop_fd: i32,
    addr: SocketAddr,
    is_wildcard: bool,
    iface: ?[]const u8,
    running: std.atomic.Value(bool),
    thread: ?std.Thread = null,
    handler: QueryHandlerFn,
    handler_ctx: *anyopaque,
    allocator: std.mem.Allocator,

    pub fn init(
        allocator: std.mem.Allocator,
        addr: SocketAddr,
        iface: ?[]const u8,
        reuse_port: bool,
        buffer_size: usize,
        handler: QueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*UdpServer {
        const is_v6 = (addr.ip == .v6);
        const domain: u32 = if (is_v6) linux.AF.INET6 else linux.AF.INET;
        const sock_type: u32 = linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;

        const fd_raw = linux.socket(domain, sock_type, 0);
        if (linux.errno(fd_raw) != .SUCCESS) {
            return error.SocketCreationFailed;
        }
        const fd: i32 = @intCast(fd_raw);
        errdefer _ = linux.close(fd);

        const stop_raw = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(stop_raw) != .SUCCESS) {
            return error.EventFdCreateFailed;
        }
        const stop_fd: i32 = @intCast(stop_raw);
        errdefer _ = linux.close(stop_fd);

        // Configure listener options including IP_PKTINFO / IPV6_RECVPKTINFO for wildcard UDP
        const io_addr = toIoIpAddress(addr);
        utils.configureListenerSocket(fd, io_addr, iface, true, iface != null) catch {
            if (iface != null) return error.AddressNotAvailable;
        };
        utils.setReusePort(fd, reuse_port) catch {};

        // Clamp and apply socket buffer sizes
        if (buffer_size > 0) {
            const buf_int: c_int = @intCast(@min(buffer_size, std.math.maxInt(c_int)));
            _ = posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVBUF, std.mem.asBytes(&buf_int)) catch {};
            _ = posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&buf_int)) catch {};
        }

        // Bind
        var sa_storage: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
        const sa_len = fillSockAddr(addr, &sa_storage);

        const bind_rc = linux.bind(fd, @ptrCast(&sa_storage), sa_len);
        const err = linux.errno(bind_rc);
        if (err != .SUCCESS) {
            return switch (err) {
                .ADDRINUSE => error.AddressInUse,
                .ADDRNOTAVAIL => error.AddressNotAvailable,
                .ACCES, .PERM => error.AccessDenied,
                else => error.BindFailed,
            };
        }

        const self = try allocator.create(UdpServer);
        errdefer allocator.destroy(self);
        const iface_copy: ?[]const u8 = if (iface) |i| try allocator.dupe(u8, i) else null;
        errdefer if (iface_copy) |ic| allocator.free(ic);

        self.* = .{
            .fd = fd,
            .stop_fd = stop_fd,
            .addr = addr,
            .is_wildcard = addr.isUnspecified(),
            .iface = iface_copy,
            .running = std.atomic.Value(bool).init(true),
            .thread = null,
            .handler = handler,
            .handler_ctx = handler_ctx,
            .allocator = allocator,
        };

        self.thread = try std.Thread.spawn(.{ .stack_size = event_loop.getDefaultStackSize() }, workerLoop, .{self});
        return self;
    }

    pub fn deinit(self: *UdpServer) void {
        self.running.store(false, .release);
        const one: u64 = 1;
        _ = posix.system.write(self.stop_fd, std.mem.asBytes(&one).ptr, 8);
        if (self.thread) |t| {
            t.join();
        }
        _ = linux.close(self.fd);
        _ = linux.close(self.stop_fd);
        if (self.iface) |i| {
            self.allocator.free(i);
        }
        self.allocator.destroy(self);
    }

    fn isValidPktInfoCmsg(is_v4: bool, flags: u32, ctrl: []const u8, ctrl_len: usize) bool {
        if (comptime !os_compat.is_linux) return false;
        if ((flags & linux.MSG.CTRUNC) != 0) return false;
        const cap = @min(ctrl_len, ctrl.len);
        const CmsgHdr = extern struct {
            cmsg_len: usize,
            cmsg_level: c_int,
            cmsg_type: c_int,
        };
        const hdr_size = @sizeOf(CmsgHdr);
        const align_mask: usize = @alignOf(usize) - 1;
        var off: usize = 0;
        while (off + hdr_size <= cap) {
            var hdr: CmsgHdr = undefined;
            @memcpy(std.mem.asBytes(&hdr), ctrl[off .. off + hdr_size]);
            if (hdr.cmsg_len < hdr_size or hdr.cmsg_len > cap - off) return false;
            const valid_v4 = is_v4 and hdr.cmsg_level == @as(c_int, @intCast(posix.IPPROTO.IP)) and hdr.cmsg_type == @as(c_int, @intCast(linux.IP.PKTINFO));
            const valid_v6 = !is_v4 and hdr.cmsg_level == @as(c_int, @intCast(posix.IPPROTO.IPV6)) and hdr.cmsg_type == @as(c_int, @intCast(linux.IPV6.PKTINFO));
            if (valid_v4 or valid_v6) return true;
            const step = (hdr.cmsg_len + align_mask) & ~align_mask;
            if (step == 0 or step > cap - off) break;
            off += step;
        }
        return false;
    }

    fn sendReply(
        self: *UdpServer,
        payload: []const u8,
        peer_sa: *const linux.sockaddr.storage,
        peer_len: linux.socklen_t,
        ctrl_ptr: ?*anyopaque,
        ctrl_len: usize,
    ) void {
        if (self.is_wildcard and ctrl_ptr != null and ctrl_len > 0) {
            var iov = os_compat.posix.iovec_const{
                .base = payload.ptr,
                .len = payload.len,
            };
            const msg = linux.msghdr_const{
                .name = @ptrCast(peer_sa),
                .namelen = peer_len,
                .iov = @ptrCast(&iov),
                .iovlen = 1,
                .control = ctrl_ptr,
                .controllen = @intCast(ctrl_len),
                .flags = 0,
            };
            while (true) {
                const rc = linux.sendmsg(self.fd, &msg, 0);
                const err = linux.errno(rc);
                if (err == .INTR) continue;
                if (err == .SUCCESS or err == .AGAIN or err == .NOBUFS) return;
                break;
            }
        }
        while (true) {
            const rc = linux.sendto(
                self.fd,
                payload.ptr,
                payload.len,
                0,
                @ptrCast(peer_sa),
                peer_len,
            );
            if (linux.errno(rc) == .INTR) continue;
            break;
        }
    }

    fn workerLoop(self: *UdpServer) void {
        if (comptime !os_compat.is_linux) {
            while (self.running.load(.acquire)) {
                var pfds = [2]linux.pollfd{
                    .{ .fd = self.fd, .events = linux.POLL.IN, .revents = 0 },
                    .{ .fd = self.stop_fd, .events = linux.POLL.IN, .revents = 0 },
                };

                const poll_rc = linux.poll(&pfds, 2, -1);
                const poll_err = linux.errno(poll_rc);
                if (poll_err == .INTR) continue;
                if (poll_err != .SUCCESS) break;
                if (poll_rc == 0) continue;

                if ((pfds[1].revents & (linux.POLL.IN | linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL)) != 0) break;
                if ((pfds[0].revents & linux.POLL.NVAL) != 0) break;
                if ((pfds[0].revents & linux.POLL.ERR) != 0) {
                    var sock_err: c_int = 0;
                    var opt_len: posix.socklen_t = @sizeOf(c_int);
                    _ = posix.system.getsockopt(self.fd, posix.SOL.SOCKET, posix.SO.ERROR, &sock_err, &opt_len);
                }
                if ((pfds[0].revents & linux.POLL.IN) == 0) continue;

                if (!self.fallbackSingleRecv()) break;
            }
            return;
        }

        const rx_buffers_opt: ?[][DNS_MAX_PACKET_SIZE]u8 = self.allocator.alloc([DNS_MAX_PACKET_SIZE]u8, BATCH_SIZE) catch null;
        defer if (rx_buffers_opt) |bufs| self.allocator.free(bufs);
        const has_sendmmsg = comptime os_compat.is_linux and @hasField(linux.SYS, "sendmmsg");
        const tx_buffers_opt: ?[][DNS_MAX_PACKET_SIZE]u8 = if (has_sendmmsg)
            self.allocator.alloc([DNS_MAX_PACKET_SIZE]u8, BATCH_SIZE) catch null
        else
            null;
        defer if (tx_buffers_opt) |bufs| self.allocator.free(bufs);
        var tx_buffer: [DNS_MAX_PACKET_SIZE]u8 = undefined;
        var sockaddrs: [BATCH_SIZE]linux.sockaddr.storage = undefined;
        var ctrl_buffers: [BATCH_SIZE][128]u8 align(@alignOf(usize)) = undefined;
        var iovs: [BATCH_SIZE]posix.iovec = undefined;
        var msgvec: [BATCH_SIZE]linux.mmsghdr = undefined;
        var tx_iovs: [BATCH_SIZE]posix.iovec = undefined;
        var tx_msgvec: [BATCH_SIZE]linux.mmsghdr = undefined;
        var tx_indices: [BATCH_SIZE]usize = undefined;

        if (rx_buffers_opt) |rx_buffers| {
            for (0..BATCH_SIZE) |i| {
                iovs[i] = .{
                    .base = &rx_buffers[i],
                    .len = DNS_MAX_PACKET_SIZE,
                };
                msgvec[i].hdr = .{
                    .name = @ptrCast(&sockaddrs[i]),
                    .namelen = @sizeOf(linux.sockaddr.storage),
                    .iov = @ptrCast(&iovs[i]),
                    .iovlen = 1,
                    .control = if (self.is_wildcard) &ctrl_buffers[i] else null,
                    .controllen = if (self.is_wildcard) ctrl_buffers[i].len else 0,
                    .flags = 0,
                };
                msgvec[i].len = 0;
            }
        }

        var no_recvmmsg = (rx_buffers_opt == null);
        var no_sendmmsg = !has_sendmmsg or (tx_buffers_opt == null);
        while (self.running.load(.acquire)) {
            var pfds = [2]linux.pollfd{
                .{ .fd = self.fd, .events = linux.POLL.IN, .revents = 0 },
                .{ .fd = self.stop_fd, .events = linux.POLL.IN, .revents = 0 },
            };

            const poll_rc = linux.poll(&pfds, 2, -1);
            const poll_err = linux.errno(poll_rc);
            if (poll_err == .INTR) continue;
            if (poll_err != .SUCCESS) break;
            if (poll_rc == 0) continue;

            if ((pfds[1].revents & (linux.POLL.IN | linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL)) != 0) break;
            if ((pfds[0].revents & linux.POLL.NVAL) != 0) break;
            if ((pfds[0].revents & linux.POLL.ERR) != 0) {
                var sock_err: c_int = 0;
                var opt_len: posix.socklen_t = @sizeOf(c_int);
                _ = posix.system.getsockopt(self.fd, posix.SOL.SOCKET, posix.SO.ERROR, &sock_err, &opt_len);
            }
            if ((pfds[0].revents & linux.POLL.IN) == 0) continue;

            if (no_recvmmsg) {
                if (!self.fallbackSingleRecv()) break;
                continue;
            }
            const rx_buffers = rx_buffers_opt.?;

            var fatal_err = false;
            while (self.running.load(.acquire)) {
                const count_raw = linux.recvmmsg(self.fd, &msgvec, BATCH_SIZE, linux.MSG.DONTWAIT, null);
                const recvmmsg_err = linux.errno(count_raw);
                if (recvmmsg_err == .AGAIN) break;
                if (recvmmsg_err == .INTR) continue;
                if (recvmmsg_err == .CONNRESET or recvmmsg_err == .CONNREFUSED or recvmmsg_err == .HOSTUNREACH or recvmmsg_err == .NETUNREACH) continue;
                if (recvmmsg_err == .BADF) {
                    fatal_err = true;
                    break;
                }
                if (recvmmsg_err == .NOSYS) {
                    no_recvmmsg = true;
                    if (!self.fallbackSingleRecv()) fatal_err = true;
                    break;
                }
                if (recvmmsg_err != .SUCCESS) break;

                const signed_count: isize = @bitCast(count_raw);
                if (signed_count <= 0) break;

                const packets_received: usize = @min(@as(usize, @intCast(signed_count)), BATCH_SIZE);
                var tx_count: usize = 0;
                for (0..packets_received) |i| {
                    const pkt_len = msgvec[i].len;
                    const recv_ctrl_len = msgvec[i].hdr.controllen;
                    const cmsg_valid = self.is_wildcard and isValidPktInfoCmsg(self.addr.ip.isIpv4(), msgvec[i].hdr.flags, &ctrl_buffers[i], recv_ctrl_len);
                    const reply_ctrl_len: usize = if (cmsg_valid) recv_ctrl_len else 0;

                    if (pkt_len >= 12) {
                        const client_addr = parseSockAddrStorageLen(&sockaddrs[i], msgvec[i].hdr.namelen);
                        const query_slice = rx_buffers[i][0..pkt_len];

                        if (!no_sendmmsg) {
                            const tx_buffers = tx_buffers_opt.?;
                            if (self.handler(self.handler_ctx, query_slice, client_addr, true, &tx_buffers[tx_count])) |resp_len| {
                                if (resp_len > 0 and resp_len <= DNS_MAX_PACKET_SIZE) {
                                    tx_iovs[tx_count] = .{
                                        .base = &tx_buffers[tx_count],
                                        .len = resp_len,
                                    };
                                    tx_msgvec[tx_count] = .{
                                        .hdr = .{
                                            .name = @ptrCast(&sockaddrs[i]),
                                            .namelen = msgvec[i].hdr.namelen,
                                            .iov = @ptrCast(&tx_iovs[tx_count]),
                                            .iovlen = 1,
                                            .control = if (cmsg_valid) &ctrl_buffers[i] else null,
                                            .controllen = reply_ctrl_len,
                                            .flags = 0,
                                        },
                                        .len = 0,
                                    };
                                    tx_indices[tx_count] = i;
                                    tx_count += 1;
                                }
                            }
                        } else {
                            if (self.handler(self.handler_ctx, query_slice, client_addr, true, &tx_buffer)) |resp_len| {
                                if (resp_len > 0 and resp_len <= DNS_MAX_PACKET_SIZE) {
                                    self.sendReply(
                                        tx_buffer[0..resp_len],
                                        &sockaddrs[i],
                                        msgvec[i].hdr.namelen,
                                        if (cmsg_valid) &ctrl_buffers[i] else null,
                                        reply_ctrl_len,
                                    );
                                }
                            }
                        }
                    }
                }

                if (comptime has_sendmmsg) {
                    if (tx_count > 0) {
                        const tx_buffers = tx_buffers_opt.?;
                        var sent: usize = 0;
                        while (sent < tx_count) {
                            const s_rc = linux.sendmmsg(
                                self.fd,
                                @ptrCast(&tx_msgvec[sent]),
                                @intCast(tx_count - sent),
                                0,
                            );
                            const s_err = linux.errno(s_rc);
                            if (s_err == .INTR) continue;
                            if (s_err == .NOSYS) {
                                no_sendmmsg = true;
                                break;
                            }
                            if (s_err == .AGAIN or s_err == .NOBUFS) {
                                sent = tx_count;
                                break;
                            }
                            if (s_err != .SUCCESS) break;
                            const s_signed: isize = @bitCast(s_rc);
                            if (s_signed <= 0) break;
                            sent += @min(@as(usize, @intCast(s_signed)), tx_count - sent);
                        }
                        while (sent < tx_count) : (sent += 1) {
                            const idx = tx_indices[sent];
                            const r_ctrl_len = msgvec[idx].hdr.controllen;
                            const r_cmsg_ok = self.is_wildcard and isValidPktInfoCmsg(self.addr.ip.isIpv4(), msgvec[idx].hdr.flags, &ctrl_buffers[idx], r_ctrl_len);
                            self.sendReply(
                                tx_buffers[sent][0..tx_iovs[sent].len],
                                &sockaddrs[idx],
                                msgvec[idx].hdr.namelen,
                                if (r_cmsg_ok) &ctrl_buffers[idx] else null,
                                if (r_cmsg_ok) r_ctrl_len else 0,
                            );
                        }
                    }
                }

                // Reset namelen and controllen for next batch
                for (0..packets_received) |i| {
                    msgvec[i].hdr.namelen = @sizeOf(linux.sockaddr.storage);
                    msgvec[i].hdr.controllen = if (self.is_wildcard) ctrl_buffers[i].len else 0;
                }
            }
            if (fatal_err) break;
        }
    }

    fn fallbackSingleRecv(self: *UdpServer) bool {
        var buf: [DNS_MAX_PACKET_SIZE]u8 = undefined;
        var resp_buf: [DNS_MAX_PACKET_SIZE]u8 = undefined;
        var from_sa: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
        var ctrl_buf: [128]u8 align(@alignOf(usize)) = undefined;

        while (self.running.load(.acquire)) {
            from_sa.family = 0;
            var iov = posix.iovec{ .base = &buf, .len = buf.len };
            var msg = linux.msghdr{
                .name = @ptrCast(&from_sa),
                .namelen = @sizeOf(linux.sockaddr.storage),
                .iov = @ptrCast(&iov),
                .iovlen = 1,
                .control = if (self.is_wildcard) &ctrl_buf else null,
                .controllen = if (self.is_wildcard) ctrl_buf.len else 0,
                .flags = 0,
            };

            const n = linux.recvmsg(self.fd, &msg, linux.MSG.DONTWAIT);
            const err = linux.errno(n);
            if (err == .AGAIN) break;
            if (err == .INTR) continue;
            if (err == .CONNRESET or err == .CONNREFUSED or err == .HOSTUNREACH or err == .NETUNREACH) continue;
            if (err == .BADF) return false;
            if (err != .SUCCESS) break;

            const signed_n: isize = @bitCast(n);
            if (signed_n >= 12 and signed_n <= buf.len) {
                const client_addr = parseSockAddrStorageLen(&from_sa, msg.namelen);
                const query_slice = buf[0..@intCast(signed_n)];
                const msg_flags: u32 = if (@TypeOf(msg.flags) == u32) msg.flags else @bitCast(msg.flags);
                const fb_cmsg_ok = self.is_wildcard and isValidPktInfoCmsg(self.addr.ip.isIpv4(), msg_flags, &ctrl_buf, msg.controllen);
                if (self.handler(self.handler_ctx, query_slice, client_addr, true, &resp_buf)) |resp_len| {
                    if (resp_len > 0 and resp_len <= DNS_MAX_PACKET_SIZE) {
                        self.sendReply(
                            resp_buf[0..resp_len],
                            &from_sa,
                            msg.namelen,
                            if (fb_cmsg_ok) &ctrl_buf else null,
                            if (fb_cmsg_ok) msg.controllen else 0,
                        );
                    }
                }
            }
        }
        return true;
    }
};

pub fn fillSockAddr(addr: SocketAddr, storage: *linux.sockaddr.storage) linux.socklen_t {
    storage.* = std.mem.zeroes(linux.sockaddr.storage);
    switch (addr.ip) {
        .v4 => |v4| {
            var in: linux.sockaddr.in = std.mem.zeroes(linux.sockaddr.in);
            in.family = linux.AF.INET;
            in.port = std.mem.nativeToBig(u16, addr.port);
            @memcpy(std.mem.asBytes(&in.addr), &v4);
            @memcpy(std.mem.asBytes(storage)[0..@sizeOf(linux.sockaddr.in)], std.mem.asBytes(&in));
            return @sizeOf(linux.sockaddr.in);
        },
        .v6 => |v6| {
            var in6: linux.sockaddr.in6 = std.mem.zeroes(linux.sockaddr.in6);
            in6.family = linux.AF.INET6;
            in6.port = std.mem.nativeToBig(u16, addr.port);
            in6.flowinfo = 0;
            @memcpy(&in6.addr, &v6);
            in6.scope_id = addr.scope_id orelse 0;
            @memcpy(std.mem.asBytes(storage)[0..@sizeOf(linux.sockaddr.in6)], std.mem.asBytes(&in6));
            return @sizeOf(linux.sockaddr.in6);
        },
    }
}

pub fn parseSockAddrStorage(storage: *const linux.sockaddr.storage) SocketAddr {
    return parseSockAddrStorageLen(storage, @sizeOf(linux.sockaddr.storage));
}

pub fn parseSockAddrStorageLen(storage: *const linux.sockaddr.storage, sa_len: linux.socklen_t) SocketAddr {
    if (sa_len < @sizeOf(u16)) {
        return SocketAddr{
            .ip = .{ .v4 = .{ 0, 0, 0, 0 } },
            .port = 0,
            .scope_id = null,
        };
    }
    const family = storage.family;
    if (family == linux.AF.INET and sa_len >= @sizeOf(linux.sockaddr.in)) {
        var in: linux.sockaddr.in = undefined;
        @memcpy(std.mem.asBytes(&in), std.mem.asBytes(storage)[0..@sizeOf(linux.sockaddr.in)]);
        var v4: [4]u8 = undefined;
        @memcpy(&v4, std.mem.asBytes(&in.addr));
        return SocketAddr{
            .ip = .{ .v4 = v4 },
            .port = std.mem.bigToNative(u16, in.port),
            .scope_id = null,
        };
    } else if (family == linux.AF.INET6 and sa_len >= @sizeOf(linux.sockaddr.in6)) {
        var in6: linux.sockaddr.in6 = undefined;
        @memcpy(std.mem.asBytes(&in6), std.mem.asBytes(storage)[0..@sizeOf(linux.sockaddr.in6)]);
        return SocketAddr{
            .ip = .{ .v6 = in6.addr },
            .port = std.mem.bigToNative(u16, in6.port),
            .scope_id = if (in6.scope_id != 0) in6.scope_id else null,
        };
    }
    return SocketAddr{
        .ip = .{ .v4 = .{ 0, 0, 0, 0 } },
        .port = 0,
        .scope_id = null,
    };
}

// --------------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------------

fn mockUdpHandler(
    _: *anyopaque,
    query_data: []const u8,
    _: SocketAddr,
    _: bool,
    resp_buf: []u8,
) ?usize {
    if (query_data.len < 12) return null;
    @memcpy(resp_buf[0..query_data.len], query_data);
    // Set QR bit (response)
    resp_buf[2] |= 0x80;
    return query_data.len;
}

test "UdpServer init, echo query, and deinit" {
    const allocator = std.testing.allocator;
    const addr = SocketAddr.parse("127.0.0.1:0", 0).?;

    var dummy: u8 = 0;
    const server = try UdpServer.init(
        allocator,
        addr,
        null,
        false,
        65536,
        mockUdpHandler,
        &dummy,
    );
    defer server.deinit();

    // Query our dynamically bound port using a client socket
    var bound_sa: linux.sockaddr.storage = undefined;
    var sa_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
    _ = linux.getsockname(server.fd, @ptrCast(&bound_sa), &sa_len);
    const server_addr = parseSockAddrStorage(&bound_sa);
    try std.testing.expect(server_addr.port > 0);

    const client_fd_raw = linux.socket(linux.AF.INET, linux.SOCK.DGRAM, 0);
    try std.testing.expect(linux.errno(client_fd_raw) == .SUCCESS);
    const client_fd: i32 = @intCast(client_fd_raw);
    defer _ = linux.close(client_fd);

    var target_sa: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
    const target_len = fillSockAddr(server_addr, &target_sa);

    // Standard 12-byte DNS query header
    const dns_query = [_]u8{
        0x12, 0x34, // ID
        0x01, 0x00, // Flags (standard query)
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, // ANCOUNT = 0
        0x00, 0x00, // NSCOUNT = 0
        0x00, 0x00, // ARCOUNT = 0
    };

    _ = linux.sendto(client_fd, &dns_query, dns_query.len, 0, @ptrCast(&target_sa), target_len);

    var pfd = [1]linux.pollfd{.{
        .fd = client_fd,
        .events = linux.POLL.IN,
        .revents = 0,
    }};
    const poll_res = linux.poll(&pfd, 1, 1000);
    try std.testing.expect(poll_res > 0);

    var resp_buf: [512]u8 = undefined;
    const n = linux.recvfrom(client_fd, &resp_buf, resp_buf.len, 0, null, null);
    try std.testing.expect(n >= 12);
    // Response QR bit must be set
    try std.testing.expect((resp_buf[2] & 0x80) != 0);
    try std.testing.expectEqual(@as(u8, 0x12), resp_buf[0]);
    try std.testing.expectEqual(@as(u8, 0x34), resp_buf[1]);
}

test "UdpServer wildcard 0.0.0.0 with IP_PKTINFO and large buffer clamp" {
    const allocator = std.testing.allocator;
    const addr = SocketAddr.parse("0.0.0.0:0", 0).?;

    var dummy: u8 = 0;
    const server = try UdpServer.init(
        allocator,
        addr,
        null,
        false,
        @as(usize, std.math.maxInt(c_int)) + 1024,
        mockUdpHandler,
        &dummy,
    );
    defer server.deinit();

    var bound_sa: linux.sockaddr.storage = undefined;
    var sa_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
    _ = linux.getsockname(server.fd, @ptrCast(&bound_sa), &sa_len);
    const bound_port = parseSockAddrStorage(&bound_sa).port;
    try std.testing.expect(bound_port > 0);

    const client_fd_raw = linux.socket(linux.AF.INET, linux.SOCK.DGRAM, 0);
    try std.testing.expect(linux.errno(client_fd_raw) == .SUCCESS);
    const client_fd: i32 = @intCast(client_fd_raw);
    defer _ = linux.close(client_fd);

    const target_sa_addr = SocketAddr.parse("127.0.0.1:0", bound_port).?;
    var target_sa: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
    const target_len = fillSockAddr(.{ .ip = target_sa_addr.ip, .port = bound_port }, &target_sa);

    const dns_query = [_]u8{ 0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    _ = linux.sendto(client_fd, &dns_query, dns_query.len, 0, @ptrCast(&target_sa), target_len);

    var pfd = [1]linux.pollfd{.{ .fd = client_fd, .events = linux.POLL.IN, .revents = 0 }};
    try std.testing.expect(linux.poll(&pfd, 1, 1000) > 0);

    var resp_buf: [128]u8 = undefined;
    const n = linux.recvfrom(client_fd, &resp_buf, resp_buf.len, 0, null, null);
    try std.testing.expect(n >= 12);
    try std.testing.expectEqual(@as(u8, 0xab), resp_buf[0]);
    try std.testing.expectEqual(@as(u8, 0xcd), resp_buf[1]);
    try std.testing.expect((resp_buf[2] & 0x80) != 0);
}

test "parseSockAddrStorageLen rejects truncated sockaddr lengths" {
    var storage: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
    storage.family = linux.AF.INET;
    const truncated_v4 = parseSockAddrStorageLen(&storage, 4);
    try std.testing.expectEqual(@as(u16, 0), truncated_v4.port);

    storage.family = linux.AF.INET6;
    const truncated_v6 = parseSockAddrStorageLen(&storage, @sizeOf(linux.sockaddr.in));
    try std.testing.expect(truncated_v6.ip == .v4);
    try std.testing.expectEqual(@as(u16, 0), truncated_v6.port);
}
