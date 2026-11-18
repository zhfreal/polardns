//! High-Performance Non-Blocking Epoll TCP DNS Server for PolarDNS.
//!
//! Features:
//! - Non-blocking Linux epoll reactor + bounded TaskWorkerPool (no detached per-connection threads)
//! - Standard RFC 1035 2-byte big-endian framing up to 65535 bytes
//! - TCP keepalive configuration (TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_KEEPCNT)
//! - TCP_NODELAY optimization
//! - Idle & write timeouts, accept error backoff (10ms), EINTR retries, connection close on handler null
//! - Safe teardown ordering (join threads before closing listening fd)

const std = @import("std");
const os_compat = @import("../os_compat.zig");
const linux = os_compat.linux;
const posix = os_compat.posix;
const iface_watcher = @import("../iface_watcher.zig");
const SocketAddr = iface_watcher.SocketAddr;
const udp = @import("udp.zig");
const utils = @import("../utils.zig");
const event_loop = @import("../event_loop.zig");
const timer = @import("../timer.zig");

pub const DNS_MAX_PACKET_SIZE: usize = 65535;
pub const INITIAL_CONN_BUF_SIZE: usize = 4096;
pub const SERVER_TCP_KEEPALIVE_IDLE_SECS: c_int = 60;
pub const SERVER_TCP_KEEPALIVE_INTVL_SECS: c_int = 10;
pub const SERVER_TCP_KEEPALIVE_CNT: c_int = 3;
pub const ACCEPT_ERROR_BACKOFF_MS: u64 = 10;

pub const TcpQueryHandlerFn = *const fn (
    ctx: *anyopaque,
    query_data: []const u8,
    client_addr: SocketAddr,
    is_udp: bool,
    resp_buf: []u8,
) ?usize;

const TcpConn = struct {
    id: u64,
    fd: i32,
    client_addr: SocketAddr,
    read_buf: []u8,
    read_len: usize = 0,
    write_buf: std.ArrayListUnmanaged(u8) = .empty,
    write_off: usize = 0,
    in_flight: bool = false,
    events: u32 = linux.EPOLL.IN | linux.EPOLL.RDHUP,
    last_activity_ms: i64,
    write_started_ms: ?i64 = null,

    fn deinit(self: *TcpConn, allocator: std.mem.Allocator) void {
        _ = linux.close(self.fd);
        allocator.free(self.read_buf);
        self.write_buf.deinit(allocator);
        allocator.destroy(self);
    }
};

const TcpQueryJob = struct {
    server: *TcpServer,
    conn_id: u64,
    fd: i32,
    client_addr: SocketAddr,
    query: []u8,
    resp_data: ?[]u8 = null,
};

pub const TcpServer = struct {
    fd: i32,
    stop_fd: i32,
    notify_fd: i32,
    epoll_fd: i32,
    addr: SocketAddr,
    iface: ?[]const u8,
    running: std.atomic.Value(bool),
    accept_thread: ?std.Thread = null,
    worker_pool: *event_loop.TaskWorkerPool,
    handler: TcpQueryHandlerFn,
    handler_ctx: *anyopaque,
    idle_timeout_ms: u32,
    max_client_connections: usize = 1024,
    active_connections: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    conns: std.AutoHashMapUnmanaged(i32, *TcpConn) = .empty,
    next_conn_id: u64 = 1,
    completed_lock: timer.SpinLock = .{},
    completed_jobs: std.ArrayListUnmanaged(*TcpQueryJob) = .empty,
    submitted_jobs: usize = 0,
    resp_pool: udp.RespBufPool = .{},
    allocator: std.mem.Allocator,

    pub fn init(
        allocator: std.mem.Allocator,
        addr: SocketAddr,
        iface: ?[]const u8,
        reuse_port: bool,
        idle_timeout_ms: u32,
        max_client_connections: usize,
        handler: TcpQueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*TcpServer {
        const is_v6 = (addr.ip == .v6);
        const domain: u32 = if (is_v6) linux.AF.INET6 else linux.AF.INET;
        const sock_type: u32 = linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;

        const fd_raw = linux.socket(domain, sock_type, 0);
        if (linux.errno(fd_raw) != .SUCCESS) {
            return error.SocketCreationFailed;
        }
        const fd: i32 = @intCast(fd_raw);
        errdefer _ = linux.close(fd);

        const stop_raw = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(stop_raw) != .SUCCESS) return error.EventFdCreateFailed;
        const stop_fd: i32 = @intCast(stop_raw);
        errdefer _ = linux.close(stop_fd);

        const notify_raw = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(notify_raw) != .SUCCESS) return error.EventFdCreateFailed;
        const notify_fd: i32 = @intCast(notify_raw);
        errdefer _ = linux.close(notify_fd);

        const ep_raw = linux.epoll_create1(linux.EPOLL.CLOEXEC);
        if (linux.errno(ep_raw) != .SUCCESS) return error.EpollCreateFailed;
        const epoll_fd: i32 = @intCast(ep_raw);
        errdefer _ = linux.close(epoll_fd);

        const io_addr = udp.toIoIpAddress(addr);
        utils.configureListenerSocket(fd, io_addr, iface, false, iface != null) catch {};
        utils.setReusePort(fd, reuse_port) catch {};

        var sa_storage: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
        const sa_len = udp.fillSockAddr(addr, &sa_storage);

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

        const listen_rc = linux.listen(fd, 128);
        if (linux.errno(listen_rc) != .SUCCESS) {
            return error.ListenFailed;
        }

        var ev_listen = linux.epoll_event{ .events = linux.EPOLL.IN, .data = .{ .fd = fd } };
        if (linux.errno(linux.epoll_ctl(epoll_fd, linux.EPOLL.CTL_ADD, fd, &ev_listen)) != .SUCCESS) {
            return error.EpollCtlFailed;
        }
        var ev_stop = linux.epoll_event{ .events = linux.EPOLL.IN, .data = .{ .fd = stop_fd } };
        if (linux.errno(linux.epoll_ctl(epoll_fd, linux.EPOLL.CTL_ADD, stop_fd, &ev_stop)) != .SUCCESS) {
            return error.EpollCtlFailed;
        }
        var ev_notify = linux.epoll_event{ .events = linux.EPOLL.IN, .data = .{ .fd = notify_fd } };
        if (linux.errno(linux.epoll_ctl(epoll_fd, linux.EPOLL.CTL_ADD, notify_fd, &ev_notify)) != .SUCCESS) {
            return error.EpollCtlFailed;
        }

        const worker_pool = try event_loop.TaskWorkerPool.init(allocator, 0);
        errdefer worker_pool.deinit();

        const self = try allocator.create(TcpServer);
        errdefer allocator.destroy(self);
        const iface_copy: ?[]const u8 = if (iface) |i| try allocator.dupe(u8, i) else null;
        errdefer if (iface_copy) |ic| allocator.free(ic);

        self.* = .{
            .fd = fd,
            .stop_fd = stop_fd,
            .notify_fd = notify_fd,
            .epoll_fd = epoll_fd,
            .addr = addr,
            .iface = iface_copy,
            .running = std.atomic.Value(bool).init(true),
            .accept_thread = null,
            .worker_pool = worker_pool,
            .handler = handler,
            .handler_ctx = handler_ctx,
            .idle_timeout_ms = if (idle_timeout_ms > 0) idle_timeout_ms else 10000,
            .max_client_connections = if (max_client_connections > 0) max_client_connections else 1024,
            .active_connections = std.atomic.Value(usize).init(0),
            .allocator = allocator,
        };

        self.accept_thread = try std.Thread.spawn(.{ .stack_size = event_loop.getDefaultStackSize() }, reactorLoop, .{self});
        return self;
    }

    pub fn deinit(self: *TcpServer) void {
        self.running.store(false, .release);
        const one: u64 = 1;
        _ = posix.system.write(self.stop_fd, std.mem.asBytes(&one).ptr, 8);
        if (self.accept_thread) |t| {
            t.join();
        }

        // Join bounded workers before freeing jobs/connections or closing server fd
        self.worker_pool.deinit();
        self.resp_pool.deinit(self.allocator);

        self.completed_lock.lock();
        for (self.completed_jobs.items) |job| {
            self.freeQueryJob(job);
        }
        self.completed_jobs.deinit(self.allocator);
        self.completed_lock.unlock();

        var it = self.conns.valueIterator();
        while (it.next()) |conn_ptr| {
            conn_ptr.*.deinit(self.allocator);
        }
        self.conns.deinit(self.allocator);
        self.active_connections.store(0, .release);

        _ = linux.close(self.epoll_fd);
        _ = linux.close(self.fd);
        _ = linux.close(self.stop_fd);
        _ = linux.close(self.notify_fd);

        if (self.iface) |i| {
            self.allocator.free(i);
        }
        self.allocator.destroy(self);
    }

    fn closeConn(self: *TcpServer, fd: i32) void {
        if (self.conns.fetchRemove(fd)) |kv| {
            _ = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_DEL, fd, null);
            kv.value.deinit(self.allocator);
            _ = self.active_connections.fetchSub(1, .release);
        }
    }

    fn updateConnEvents(self: *TcpServer, conn: *TcpConn, desired_events: u32) void {
        if (conn.events == desired_events) return;
        var ev = linux.epoll_event{
            .events = desired_events,
            .data = .{ .fd = conn.fd },
        };
        _ = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_MOD, conn.fd, &ev);
        conn.events = desired_events;
    }

    fn syncConnEvents(self: *TcpServer, conn: *TcpConn) void {
        const allow_in = !(conn.in_flight and conn.read_len >= conn.read_buf.len);
        const need_out = conn.write_off < conn.write_buf.items.len;
        var desired: u32 = linux.EPOLL.RDHUP;
        if (allow_in) desired |= linux.EPOLL.IN;
        if (need_out) desired |= linux.EPOLL.OUT;
        self.updateConnEvents(conn, desired);
    }

    fn reactorLoop(self: *TcpServer) void {
        var events_buf: [64]linux.epoll_event = undefined;
        var last_sweep_ms = timer.nowMs();

        while (self.running.load(.acquire)) {
            const rc = linux.epoll_wait(self.epoll_fd, &events_buf, events_buf.len, 100);
            const ep_err = linux.errno(rc);
            if (ep_err == .INTR) continue;
            if (ep_err != .SUCCESS) break;

            const count: usize = @intCast(rc);
            for (events_buf[0..count]) |ev| {
                const ev_fd = ev.data.fd;
                if (ev_fd == self.stop_fd) {
                    return;
                } else if (ev_fd == self.notify_fd) {
                    self.handleCompletedJobs();
                } else if (ev_fd == self.fd) {
                    self.acceptPending();
                } else {
                    self.handleConnEvent(ev_fd, ev.events);
                }
            }

            const now = timer.nowMs();
            if (now - last_sweep_ms >= 100) {
                last_sweep_ms = now;
                self.sweepTimeouts(now);
            }
        }
    }

    fn acceptPending(self: *TcpServer) void {
        while (self.running.load(.acquire)) {
            var client_sa: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
            var sa_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);

            const client_fd_raw = linux.accept4(
                self.fd,
                @ptrCast(&client_sa),
                &sa_len,
                linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC,
            );
            const err = linux.errno(client_fd_raw);
            if (err == .AGAIN) break;
            if (err == .INTR) continue;
            if (err != .SUCCESS) {
                event_loop.sleepMs(ACCEPT_ERROR_BACKOFF_MS);
                break;
            }
            const client_fd: i32 = @intCast(client_fd_raw);

            if (self.max_client_connections > 0 and self.active_connections.load(.monotonic) >= self.max_client_connections) {
                _ = linux.close(client_fd);
                continue;
            }

            const opt_one: c_int = 1;
            _ = posix.setsockopt(client_fd, posix.SOL.SOCKET, posix.SO.KEEPALIVE, std.mem.asBytes(&opt_one)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.KEEPIDLE, std.mem.asBytes(&SERVER_TCP_KEEPALIVE_IDLE_SECS)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.KEEPINTVL, std.mem.asBytes(&SERVER_TCP_KEEPALIVE_INTVL_SECS)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.KEEPCNT, std.mem.asBytes(&SERVER_TCP_KEEPALIVE_CNT)) catch {};
            _ = posix.setsockopt(client_fd, posix.IPPROTO.TCP, linux.TCP.NODELAY, std.mem.asBytes(&opt_one)) catch {};

            const read_buf = self.allocator.alloc(u8, INITIAL_CONN_BUF_SIZE) catch {
                _ = linux.close(client_fd);
                continue;
            };
            const conn = self.allocator.create(TcpConn) catch {
                self.allocator.free(read_buf);
                _ = linux.close(client_fd);
                continue;
            };
            const conn_id = self.next_conn_id;
            self.next_conn_id +%= 1;

            conn.* = .{
                .id = conn_id,
                .fd = client_fd,
                .client_addr = udp.parseSockAddrStorage(&client_sa),
                .read_buf = read_buf,
                .last_activity_ms = timer.nowMs(),
            };

            self.conns.put(self.allocator, client_fd, conn) catch {
                conn.deinit(self.allocator);
                continue;
            };
            var ev = linux.epoll_event{ .events = conn.events, .data = .{ .fd = client_fd } };
            if (linux.errno(linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_ADD, client_fd, &ev)) != .SUCCESS) {
                _ = self.conns.remove(client_fd);
                conn.deinit(self.allocator);
                continue;
            }
            _ = self.active_connections.fetchAdd(1, .release);
        }
    }

    fn handleConnEvent(self: *TcpServer, fd: i32, events: u32) void {
        const conn = self.conns.get(fd) orelse return;
        const now = timer.nowMs();

        if ((events & (linux.EPOLL.ERR | linux.EPOLL.HUP)) != 0) {
            self.closeConn(fd);
            return;
        }

        if ((events & linux.EPOLL.IN) != 0) {
            var eof = false;
            while (conn.read_len < conn.read_buf.len) {
                const n = linux.read(fd, conn.read_buf[conn.read_len..].ptr, conn.read_buf.len - conn.read_len);
                const err = linux.errno(n);
                if (err == .AGAIN) break;
                if (err == .INTR) continue;
                if (err != .SUCCESS) {
                    self.closeConn(fd);
                    return;
                }
                const signed_n: isize = @bitCast(n);
                if (signed_n == 0) {
                    eof = true;
                    break;
                }
                conn.read_len += @intCast(signed_n);
                conn.last_activity_ms = now;
            }

            if (!self.tryDispatchFrame(conn)) {
                self.closeConn(fd);
                return;
            }
            self.syncConnEvents(conn);
            if (eof and !conn.in_flight and conn.write_off >= conn.write_buf.items.len) {
                self.closeConn(fd);
                return;
            }
        }

        if ((events & linux.EPOLL.OUT) != 0) {
            if (!self.flushConnWrites(conn, now)) {
                self.closeConn(fd);
                return;
            }
        }

        if ((events & linux.EPOLL.RDHUP) != 0 and !conn.in_flight and conn.write_off >= conn.write_buf.items.len) {
            self.closeConn(fd);
        }
    }

    fn tryDispatchFrame(self: *TcpServer, conn: *TcpConn) bool {
        if (conn.in_flight) return true;
        if (conn.read_len < 2) return true;

        const query_len = (@as(usize, conn.read_buf[0]) << 8) | @as(usize, conn.read_buf[1]);
        if (query_len < 12 or query_len > DNS_MAX_PACKET_SIZE) {
            return false;
        }
        if (2 + query_len > conn.read_buf.len) {
            conn.read_buf = self.allocator.realloc(conn.read_buf, 2 + query_len) catch return false;
        }
        if (conn.read_len < 2 + query_len) return true;

        const query_copy = self.allocator.alloc(u8, query_len) catch return false;
        @memcpy(query_copy, conn.read_buf[2 .. 2 + query_len]);

        const job = self.allocator.create(TcpQueryJob) catch {
            self.allocator.free(query_copy);
            return false;
        };
        job.* = .{
            .server = self,
            .conn_id = conn.id,
            .fd = conn.fd,
            .client_addr = conn.client_addr,
            .query = query_copy,
            .resp_data = null,
        };

        self.completed_lock.lock();
        self.completed_jobs.ensureTotalCapacity(self.allocator, self.submitted_jobs + 1) catch {
            self.completed_lock.unlock();
            self.allocator.free(query_copy);
            self.allocator.destroy(job);
            return false;
        };
        self.submitted_jobs += 1;
        self.completed_lock.unlock();

        const consumed = 2 + query_len;
        if (conn.read_len > consumed) {
            std.mem.copyForwards(u8, conn.read_buf[0 .. conn.read_len - consumed], conn.read_buf[consumed..conn.read_len]);
            conn.read_len -= consumed;
        } else {
            conn.read_len = 0;
            event_loop.shrinkSliceToInitial(self.allocator, &conn.read_buf, INITIAL_CONN_BUF_SIZE);
        }

        conn.in_flight = true;
        self.worker_pool.submit(executeQueryJob, @ptrCast(job)) catch {
            self.completed_lock.lock();
            if (self.submitted_jobs > 0) self.submitted_jobs -= 1;
            self.completed_lock.unlock();
            self.allocator.free(query_copy);
            self.allocator.destroy(job);
            conn.in_flight = false;
            return false;
        };
        return true;
    }

    fn executeQueryJob(ctx: *anyopaque) void {
        const job: *TcpQueryJob = @ptrCast(@alignCast(ctx));
        const self = job.server;
        if (self.resp_pool.acquire(self.allocator, DNS_MAX_PACKET_SIZE)) |resp_buf| {
            defer self.resp_pool.release(self.allocator, resp_buf);
            if (self.handler(self.handler_ctx, job.query, job.client_addr, false, resp_buf)) |r_len| {
                if (r_len > 0 and r_len <= DNS_MAX_PACKET_SIZE) {
                    job.resp_data = self.allocator.dupe(u8, resp_buf[0..r_len]) catch null;
                }
            }
        }

        self.completed_lock.lock();
        self.completed_jobs.appendAssumeCapacity(job);
        self.completed_lock.unlock();

        const one: u64 = 1;
        _ = posix.system.write(self.notify_fd, std.mem.asBytes(&one).ptr, 8);
    }

    fn freeQueryJob(self: *TcpServer, job: *TcpQueryJob) void {
        self.allocator.free(job.query);
        if (job.resp_data) |rd| self.allocator.free(rd);
        self.allocator.destroy(job);
    }

    fn finishCompletedJob(self: *TcpServer, job: *TcpQueryJob) void {
        defer self.freeQueryJob(job);

        const conn = self.conns.get(job.fd) orelse return;
        if (conn.id != job.conn_id) return;

        conn.in_flight = false;
        const now = timer.nowMs();
        conn.last_activity_ms = now;

        if (job.resp_data) |resp_slice| {
            if (resp_slice.len > 0 and resp_slice.len <= DNS_MAX_PACKET_SIZE) {
                const r_len_u16: u16 = @intCast(resp_slice.len);
                const prefix = [2]u8{ @intCast(r_len_u16 >> 8), @intCast(r_len_u16 & 0xFF) };
                conn.write_buf.appendSlice(self.allocator, &prefix) catch {
                    self.closeConn(conn.fd);
                    return;
                };
                conn.write_buf.appendSlice(self.allocator, resp_slice) catch {
                    self.closeConn(conn.fd);
                    return;
                };
                if (conn.write_started_ms == null) conn.write_started_ms = now;
                if (!self.flushConnWrites(conn, now)) {
                    self.closeConn(conn.fd);
                    return;
                }
                if (!self.tryDispatchFrame(conn)) {
                    self.closeConn(conn.fd);
                    return;
                }
                self.syncConnEvents(conn);
            } else {
                self.closeConn(conn.fd);
            }
        } else {
            // Close connection when handler returns null
            self.closeConn(conn.fd);
        }
    }

    fn handleCompletedJobs(self: *TcpServer) void {
        var drain: u64 = 0;
        _ = posix.system.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);

        var batch: std.ArrayListUnmanaged(*TcpQueryJob) = .empty;
        if (event_loop.swapCompletedBatch(*TcpQueryJob, self.allocator, &self.completed_lock, &self.completed_jobs, &self.submitted_jobs, &batch)) {
            var processed: usize = 0;
            defer {
                for (batch.items[processed..]) |rem| self.freeQueryJob(rem);
                batch.deinit(self.allocator);
            }
            for (batch.items) |job| {
                processed += 1;
                self.finishCompletedJob(job);
            }
            return;
        }

        while (true) {
            const job_opt: ?*TcpQueryJob = blk: {
                self.completed_lock.lock();
                defer self.completed_lock.unlock();
                if (self.completed_jobs.items.len == 0) break :blk null;
                if (self.submitted_jobs > 0) self.submitted_jobs -= 1;
                break :blk self.completed_jobs.orderedRemove(0);
            };
            const job = job_opt orelse break;
            self.finishCompletedJob(job);
        }
    }

    fn flushConnWrites(self: *TcpServer, conn: *TcpConn, now: i64) bool {
        while (conn.write_off < conn.write_buf.items.len) {
            const rem = conn.write_buf.items[conn.write_off..];
            const n = linux.write(conn.fd, rem.ptr, rem.len);
            const err = linux.errno(n);
            if (err == .AGAIN) {
                self.syncConnEvents(conn);
                return true;
            }
            if (err == .INTR) continue;
            if (err != .SUCCESS) return false;
            const signed_n: isize = @bitCast(n);
            if (signed_n <= 0) return false;
            conn.write_off += @intCast(signed_n);
            conn.last_activity_ms = now;
        }
        event_loop.resetAndShrinkList(u8, self.allocator, &conn.write_buf, 4096);
        conn.write_off = 0;
        conn.write_started_ms = null;
        self.syncConnEvents(conn);
        return true;
    }

    fn sweepTimeouts(self: *TcpServer, now: i64) void {
        var expired: [64]i32 = undefined;
        var count: usize = 0;

        var it = self.conns.valueIterator();
        while (it.next()) |conn_ptr| {
            const conn = conn_ptr.*;
            const write_expired = if (conn.write_started_ms) |ws|
                (now - ws >= @as(i64, @intCast(self.idle_timeout_ms)))
            else
                false;
            const read_idle_expired = (!conn.in_flight and conn.write_started_ms == null and
                (now - conn.last_activity_ms >= @as(i64, @intCast(self.idle_timeout_ms))));
            if (write_expired or read_idle_expired) {
                if (count < expired.len) {
                    expired[count] = conn.fd;
                    count += 1;
                }
            }
        }
        for (expired[0..count]) |fd| {
            self.closeConn(fd);
        }
    }
};

// --------------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------------

fn mockTcpHandler(
    _: *anyopaque,
    query_data: []const u8,
    _: SocketAddr,
    _: bool,
    resp_buf: []u8,
) ?usize {
    if (query_data.len < 12) return null;
    @memcpy(resp_buf[0..query_data.len], query_data);
    resp_buf[2] |= 0x80; // QR bit
    return query_data.len;
}

fn nullTcpHandler(
    _: *anyopaque,
    _: []const u8,
    _: SocketAddr,
    _: bool,
    _: []u8,
) ?usize {
    return null;
}

fn largeTcpHandler(
    _: *anyopaque,
    query_data: []const u8,
    _: SocketAddr,
    _: bool,
    resp_buf: []u8,
) ?usize {
    if (query_data.len < 12) return null;
    const target_len: usize = 8192;
    if (resp_buf.len < target_len) return null;
    @memset(resp_buf[0..target_len], 0xAA);
    @memcpy(resp_buf[0..12], query_data[0..12]);
    resp_buf[2] |= 0x80;
    return target_len;
}

test "TcpServer 2-byte framing query and response" {
    const allocator = std.testing.allocator;
    const addr = SocketAddr.parse("127.0.0.1:0", 0).?;

    var dummy: u8 = 0;
    const server = try TcpServer.init(
        allocator,
        addr,
        null,
        false,
        5000,
        1024,
        mockTcpHandler,
        &dummy,
    );
    defer server.deinit();

    var bound_sa: linux.sockaddr.storage = undefined;
    var sa_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
    _ = linux.getsockname(server.fd, @ptrCast(&bound_sa), &sa_len);
    const server_addr = udp.parseSockAddrStorage(&bound_sa);
    try std.testing.expect(server_addr.port > 0);

    const client_fd_raw = linux.socket(linux.AF.INET, linux.SOCK.STREAM, 0);
    try std.testing.expect(linux.errno(client_fd_raw) == .SUCCESS);
    const client_fd: i32 = @intCast(client_fd_raw);
    defer _ = linux.close(client_fd);

    var target_sa: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
    const target_len = udp.fillSockAddr(server_addr, &target_sa);

    const connect_rc = linux.connect(client_fd, @ptrCast(&target_sa), target_len);
    try std.testing.expect(linux.errno(connect_rc) == .SUCCESS);

    const raw_dns = [_]u8{
        0x56, 0x78, // ID
        0x01, 0x00, // Flags
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, // ANCOUNT = 0
        0x00, 0x00, // NSCOUNT = 0
        0x00, 0x00, // ARCOUNT = 0
    };
    const prefix = [2]u8{ 0, raw_dns.len };

    _ = linux.write(client_fd, &prefix, 2);
    _ = linux.write(client_fd, &raw_dns, raw_dns.len);

    var resp_prefix: [2]u8 = undefined;
    var total_read: usize = 0;
    while (total_read < 2) {
        const n = linux.read(client_fd, resp_prefix[total_read..].ptr, 2 - total_read);
        try std.testing.expect(n > 0);
        total_read += @intCast(n);
    }
    const resp_len = (@as(usize, resp_prefix[0]) << 8) | @as(usize, resp_prefix[1]);
    try std.testing.expectEqual(raw_dns.len, resp_len);

    var resp_data: [12]u8 = undefined;
    total_read = 0;
    while (total_read < resp_len) {
        const n = linux.read(client_fd, resp_data[total_read..].ptr, resp_len - total_read);
        try std.testing.expect(n > 0);
        total_read += @intCast(n);
    }

    try std.testing.expectEqual(@as(u8, 0x56), resp_data[0]);
    try std.testing.expectEqual(@as(u8, 0x78), resp_data[1]);
    try std.testing.expect((resp_data[2] & 0x80) != 0);
}

test "TcpServer max_client_connections limits concurrency and drains cleanly" {
    const allocator = std.testing.allocator;
    const addr = SocketAddr.parse("127.0.0.1:0", 0).?;

    var dummy: u8 = 0;
    const server = try TcpServer.init(
        allocator,
        addr,
        null,
        false,
        5000,
        1,
        mockTcpHandler,
        &dummy,
    );
    defer server.deinit();

    var bound_sa: linux.sockaddr.storage = undefined;
    var sa_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
    _ = linux.getsockname(server.fd, @ptrCast(&bound_sa), &sa_len);
    const server_addr = udp.parseSockAddrStorage(&bound_sa);

    const cli1_raw = linux.socket(linux.AF.INET, linux.SOCK.STREAM, 0);
    const cli1: i32 = @intCast(cli1_raw);
    defer _ = linux.close(cli1);

    var target_sa: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
    const target_len = udp.fillSockAddr(server_addr, &target_sa);
    _ = linux.connect(cli1, @ptrCast(&target_sa), target_len);

    const raw_dns = [_]u8{ 0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    const prefix = [2]u8{ 0, raw_dns.len };
    _ = linux.write(cli1, &prefix, 2);
    _ = linux.write(cli1, &raw_dns, raw_dns.len);

    var resp_prefix: [2]u8 = undefined;
    _ = linux.read(cli1, &resp_prefix, 2);

    try std.testing.expectEqual(@as(usize, 1), server.active_connections.load(.acquire));

    const cli2_raw = linux.socket(linux.AF.INET, linux.SOCK.STREAM, 0);
    const cli2: i32 = @intCast(cli2_raw);
    defer _ = linux.close(cli2);
    _ = linux.connect(cli2, @ptrCast(&target_sa), target_len);

    var eof_buf: [1]u8 = undefined;
    event_loop.sleepMs(50);
    const n = linux.read(cli2, &eof_buf, 1);
    try std.testing.expectEqual(@as(usize, 0), @as(usize, @intCast(@max(0, n))));
}

test "TcpServer closes connection when handler returns null and supports >4KB replies" {
    const allocator = std.testing.allocator;
    const addr = SocketAddr.parse("127.0.0.1:0", 0).?;
    var dummy: u8 = 0;

    // 1. Handler returns null -> closes client socket
    {
        const server = try TcpServer.init(allocator, addr, null, false, 5000, 64, nullTcpHandler, &dummy);
        defer server.deinit();

        var bound_sa: linux.sockaddr.storage = undefined;
        var sa_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
        _ = linux.getsockname(server.fd, @ptrCast(&bound_sa), &sa_len);
        const server_addr = udp.parseSockAddrStorage(&bound_sa);

        const cli_fd: i32 = @intCast(linux.socket(linux.AF.INET, linux.SOCK.STREAM, 0));
        defer _ = linux.close(cli_fd);
        var target_sa: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
        const target_len = udp.fillSockAddr(server_addr, &target_sa);
        try std.testing.expectEqual(posix.E.SUCCESS, linux.errno(linux.connect(cli_fd, @ptrCast(&target_sa), target_len)));

        const raw_dns = [_]u8{ 0x01, 0x02, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
        const prefix = [2]u8{ 0, raw_dns.len };
        _ = linux.write(cli_fd, &prefix, 2);
        _ = linux.write(cli_fd, &raw_dns, raw_dns.len);

        var eof_buf: [1]u8 = undefined;
        const r = linux.read(cli_fd, &eof_buf, 1);
        try std.testing.expectEqual(@as(isize, 0), @as(isize, @bitCast(r)));
    }

    // 2. Large 8KB response (>4096 bytes)
    {
        const server = try TcpServer.init(allocator, addr, null, false, 5000, 64, largeTcpHandler, &dummy);
        defer server.deinit();

        var bound_sa: linux.sockaddr.storage = undefined;
        var sa_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
        _ = linux.getsockname(server.fd, @ptrCast(&bound_sa), &sa_len);
        const server_addr = udp.parseSockAddrStorage(&bound_sa);

        const cli_fd: i32 = @intCast(linux.socket(linux.AF.INET, linux.SOCK.STREAM, 0));
        defer _ = linux.close(cli_fd);
        var target_sa: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
        const target_len = udp.fillSockAddr(server_addr, &target_sa);
        try std.testing.expectEqual(posix.E.SUCCESS, linux.errno(linux.connect(cli_fd, @ptrCast(&target_sa), target_len)));

        const raw_dns = [_]u8{ 0x33, 0x44, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
        const prefix = [2]u8{ 0, raw_dns.len };
        _ = linux.write(cli_fd, &prefix, 2);
        _ = linux.write(cli_fd, &raw_dns, raw_dns.len);

        var resp_prefix: [2]u8 = undefined;
        var off: usize = 0;
        while (off < 2) {
            const n = linux.read(cli_fd, resp_prefix[off..].ptr, 2 - off);
            try std.testing.expect(n > 0);
            off += @intCast(n);
        }
        const resp_len = (@as(usize, resp_prefix[0]) << 8) | @as(usize, resp_prefix[1]);
        try std.testing.expectEqual(@as(usize, 8192), resp_len);

        var body: [8192]u8 = undefined;
        off = 0;
        while (off < 8192) {
            const n = linux.read(cli_fd, body[off..].ptr, 8192 - off);
            try std.testing.expect(n > 0);
            off += @intCast(n);
        }
        try std.testing.expectEqual(@as(u8, 0x33), body[0]);
        try std.testing.expect((body[2] & 0x80) != 0);
    }
}
