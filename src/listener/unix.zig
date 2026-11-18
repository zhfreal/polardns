//! Unix Domain Socket Listeners (Stream and Datagram) for PolarDNS.
//!
//! Supports:
//! - Unix Stream Sockets (`unix:/path/to/socket`): non-blocking epoll + bounded worker pool, RFC 1035 2-byte framing up to 65535B
//! - Unix Datagram Sockets (`unixgram:/path/to/socket`): min(cpus, 8) multi-worker non-blocking datagram servers
//! - Automatic unlinking of stale socket files before binding and safe teardown ordering

const std = @import("std");
const os_compat = @import("../os_compat.zig");
const linux = os_compat.linux;
const posix = os_compat.posix;
const iface_watcher = @import("../iface_watcher.zig");
const SocketAddr = iface_watcher.SocketAddr;
const udp = @import("udp.zig");
const event_loop = @import("../event_loop.zig");
const timer = @import("../timer.zig");

pub const DNS_MAX_PACKET_SIZE: usize = 65535;
pub const INITIAL_CONN_BUF_SIZE: usize = 4096;
pub const ACCEPT_ERROR_BACKOFF_MS: u64 = 10;
pub const MAX_SUN_PATH: usize = @typeInfo(@FieldType(linux.sockaddr.un, "path")).array.len;

pub const UnixQueryHandlerFn = *const fn (
    ctx: *anyopaque,
    query_data: []const u8,
    client_addr: SocketAddr,
    is_udp: bool,
    resp_buf: []u8,
) ?usize;

pub fn unlinkFile(path: []const u8) void {
    if (path.len >= 256) return;
    var buf: [256]u8 = undefined;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    _ = linux.unlink(@ptrCast(&buf));
}

const UnixConn = struct {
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

    fn deinit(self: *UnixConn, allocator: std.mem.Allocator) void {
        _ = linux.close(self.fd);
        allocator.free(self.read_buf);
        self.write_buf.deinit(allocator);
        allocator.destroy(self);
    }
};

const UnixQueryJob = struct {
    server: *UnixStreamServer,
    conn_id: u64,
    fd: i32,
    client_addr: SocketAddr,
    query: []u8,
    resp_data: ?[]u8 = null,
};

pub const UnixStreamServer = struct {
    fd: i32,
    stop_fd: i32,
    notify_fd: i32,
    epoll_fd: i32,
    path: []const u8,
    running: std.atomic.Value(bool),
    thread: ?std.Thread = null,
    worker_pool: *event_loop.TaskWorkerPool,
    handler: UnixQueryHandlerFn,
    handler_ctx: *anyopaque,
    tcp_idle_timeout_ms: u32,
    max_client_connections: usize = 1024,
    active_connections: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    conns: std.AutoHashMapUnmanaged(i32, *UnixConn) = .empty,
    next_conn_id: u64 = 1,
    completed_lock: timer.SpinLock = .{},
    completed_jobs: std.ArrayListUnmanaged(*UnixQueryJob) = .empty,
    submitted_jobs: usize = 0,
    resp_pool: udp.RespBufPool = .{},
    allocator: std.mem.Allocator,

    pub fn init(
        allocator: std.mem.Allocator,
        path_raw: []const u8,
        tcp_idle_timeout_ms: u32,
        max_client_connections: usize,
        handler: UnixQueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*UnixStreamServer {
        const path = if (std.mem.startsWith(u8, path_raw, "unix:"))
            path_raw["unix:".len..]
        else
            path_raw;

        if (path.len == 0 or path.len >= MAX_SUN_PATH) return error.InvalidPath;

        unlinkFile(path);

        const fd_raw = linux.socket(
            linux.AF.UNIX,
            linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC,
            0,
        );
        if (linux.errno(fd_raw) != .SUCCESS) return error.SocketCreationFailed;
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

        var addr_un: linux.sockaddr.un = std.mem.zeroes(linux.sockaddr.un);
        addr_un.family = linux.AF.UNIX;
        @memcpy(addr_un.path[0..path.len], path);

        const bind_rc = linux.bind(fd, @ptrCast(&addr_un), @sizeOf(linux.sockaddr.un));
        if (linux.errno(bind_rc) != .SUCCESS) return error.BindFailed;
        errdefer unlinkFile(path);

        const listen_rc = linux.listen(fd, 128);
        if (linux.errno(listen_rc) != .SUCCESS) return error.ListenFailed;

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

        const self = try allocator.create(UnixStreamServer);
        errdefer allocator.destroy(self);
        const path_copy = try allocator.dupe(u8, path);
        errdefer allocator.free(path_copy);

        self.* = .{
            .fd = fd,
            .stop_fd = stop_fd,
            .notify_fd = notify_fd,
            .epoll_fd = epoll_fd,
            .path = path_copy,
            .running = std.atomic.Value(bool).init(true),
            .thread = null,
            .worker_pool = worker_pool,
            .handler = handler,
            .handler_ctx = handler_ctx,
            .tcp_idle_timeout_ms = if (tcp_idle_timeout_ms > 0) tcp_idle_timeout_ms else 10000,
            .max_client_connections = if (max_client_connections > 0) max_client_connections else 1024,
            .active_connections = std.atomic.Value(usize).init(0),
            .allocator = allocator,
        };

        self.thread = try std.Thread.spawn(.{ .stack_size = event_loop.getDefaultStackSize() }, reactorLoop, .{self});
        return self;
    }

    pub fn deinit(self: *UnixStreamServer) void {
        self.running.store(false, .release);
        const one: u64 = 1;
        _ = posix.system.write(self.stop_fd, std.mem.asBytes(&one).ptr, 8);
        if (self.thread) |t| {
            t.join();
        }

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

        unlinkFile(self.path);
        self.allocator.free(self.path);
        self.allocator.destroy(self);
    }

    fn closeConn(self: *UnixStreamServer, fd: i32) void {
        if (self.conns.fetchRemove(fd)) |kv| {
            _ = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_DEL, fd, null);
            kv.value.deinit(self.allocator);
            _ = self.active_connections.fetchSub(1, .release);
        }
    }

    fn updateConnEvents(self: *UnixStreamServer, conn: *UnixConn, desired: u32) void {
        if (conn.events == desired) return;
        var ev = linux.epoll_event{ .events = desired, .data = .{ .fd = conn.fd } };
        _ = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_MOD, conn.fd, &ev);
        conn.events = desired;
    }

    fn syncConnEvents(self: *UnixStreamServer, conn: *UnixConn) void {
        const allow_in = !(conn.in_flight and conn.read_len >= conn.read_buf.len);
        const need_out = conn.write_off < conn.write_buf.items.len;
        var desired: u32 = linux.EPOLL.RDHUP;
        if (allow_in) desired |= linux.EPOLL.IN;
        if (need_out) desired |= linux.EPOLL.OUT;
        self.updateConnEvents(conn, desired);
    }

    fn reactorLoop(self: *UnixStreamServer) void {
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

    fn acceptPending(self: *UnixStreamServer) void {
        const dummy_addr = SocketAddr{
            .ip = .{ .v4 = .{ 0, 0, 0, 0 } },
            .port = 0,
        };

        while (self.running.load(.acquire)) {
            const client_fd_raw = linux.accept4(
                self.fd,
                null,
                null,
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

            const read_buf = self.allocator.alloc(u8, INITIAL_CONN_BUF_SIZE) catch {
                _ = linux.close(client_fd);
                continue;
            };
            const conn = self.allocator.create(UnixConn) catch {
                self.allocator.free(read_buf);
                _ = linux.close(client_fd);
                continue;
            };
            const conn_id = self.next_conn_id;
            self.next_conn_id +%= 1;

            conn.* = .{
                .id = conn_id,
                .fd = client_fd,
                .client_addr = dummy_addr,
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

    fn handleConnEvent(self: *UnixStreamServer, fd: i32, events: u32) void {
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

    fn tryDispatchFrame(self: *UnixStreamServer, conn: *UnixConn) bool {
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

        const job = self.allocator.create(UnixQueryJob) catch {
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
        const job: *UnixQueryJob = @ptrCast(@alignCast(ctx));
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

    fn freeQueryJob(self: *UnixStreamServer, job: *UnixQueryJob) void {
        self.allocator.free(job.query);
        if (job.resp_data) |rd| self.allocator.free(rd);
        self.allocator.destroy(job);
    }

    fn finishCompletedJob(self: *UnixStreamServer, job: *UnixQueryJob) void {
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
            self.closeConn(conn.fd);
        }
    }

    fn handleCompletedJobs(self: *UnixStreamServer) void {
        var drain: u64 = 0;
        _ = posix.system.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);

        var batch: std.ArrayListUnmanaged(*UnixQueryJob) = .empty;
        if (event_loop.swapCompletedBatch(*UnixQueryJob, self.allocator, &self.completed_lock, &self.completed_jobs, &self.submitted_jobs, &batch)) {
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
            const job_opt: ?*UnixQueryJob = blk: {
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

    fn flushConnWrites(self: *UnixStreamServer, conn: *UnixConn, now: i64) bool {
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

    fn sweepTimeouts(self: *UnixStreamServer, now: i64) void {
        var expired: [64]i32 = undefined;
        var count: usize = 0;

        var it = self.conns.valueIterator();
        while (it.next()) |conn_ptr| {
            const conn = conn_ptr.*;
            const write_expired = if (conn.write_started_ms) |ws|
                (now - ws >= @as(i64, @intCast(self.tcp_idle_timeout_ms)))
            else
                false;
            const read_idle_expired = (!conn.in_flight and conn.write_started_ms == null and
                (now - conn.last_activity_ms >= @as(i64, @intCast(self.tcp_idle_timeout_ms))));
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

pub const UnixDatagramServer = struct {
    fd: i32,
    stop_fd: i32,
    path: []const u8,
    running: std.atomic.Value(bool),
    threads: []std.Thread,
    handler: UnixQueryHandlerFn,
    handler_ctx: *anyopaque,
    allocator: std.mem.Allocator,

    pub fn init(
        allocator: std.mem.Allocator,
        path_raw: []const u8,
        handler: UnixQueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*UnixDatagramServer {
        const path = if (std.mem.startsWith(u8, path_raw, "unixgram:"))
            path_raw["unixgram:".len..]
        else
            path_raw;

        if (path.len == 0 or path.len >= MAX_SUN_PATH) return error.InvalidPath;

        unlinkFile(path);

        const fd_raw = linux.socket(
            linux.AF.UNIX,
            linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC,
            0,
        );
        if (linux.errno(fd_raw) != .SUCCESS) return error.SocketCreationFailed;
        const fd: i32 = @intCast(fd_raw);
        errdefer _ = linux.close(fd);

        const stop_raw = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(stop_raw) != .SUCCESS) return error.EventFdCreateFailed;
        const stop_fd: i32 = @intCast(stop_raw);
        errdefer _ = linux.close(stop_fd);

        var addr_un: linux.sockaddr.un = std.mem.zeroes(linux.sockaddr.un);
        addr_un.family = linux.AF.UNIX;
        @memcpy(addr_un.path[0..path.len], path);

        const bind_rc = linux.bind(fd, @ptrCast(&addr_un), @sizeOf(linux.sockaddr.un));
        if (linux.errno(bind_rc) != .SUCCESS) return error.BindFailed;
        errdefer unlinkFile(path);

        const cpus = std.Thread.getCpuCount() catch 1;
        const worker_count: usize = @min(@max(cpus, 1), 8);

        const self = try allocator.create(UnixDatagramServer);
        errdefer allocator.destroy(self);
        const path_copy = try allocator.dupe(u8, path);
        errdefer allocator.free(path_copy);
        const threads = try allocator.alloc(std.Thread, worker_count);
        errdefer allocator.free(threads);

        self.* = .{
            .fd = fd,
            .stop_fd = stop_fd,
            .path = path_copy,
            .running = std.atomic.Value(bool).init(true),
            .threads = threads,
            .handler = handler,
            .handler_ctx = handler_ctx,
            .allocator = allocator,
        };

        var spawned: usize = 0;
        errdefer {
            self.running.store(false, .release);
            const one: u64 = 1;
            _ = posix.system.write(stop_fd, std.mem.asBytes(&one).ptr, 8);
            for (threads[0..spawned]) |t| t.join();
        }
        for (0..worker_count) |i| {
            threads[i] = try std.Thread.spawn(.{ .stack_size = event_loop.getDefaultStackSize() }, workerLoop, .{self});
            spawned += 1;
        }
        return self;
    }

    pub fn deinit(self: *UnixDatagramServer) void {
        self.running.store(false, .release);
        const one: u64 = 1;
        _ = posix.system.write(self.stop_fd, std.mem.asBytes(&one).ptr, 8);
        for (self.threads) |t| {
            t.join();
        }
        _ = linux.close(self.fd);
        _ = linux.close(self.stop_fd);
        unlinkFile(self.path);
        self.allocator.free(self.threads);
        self.allocator.free(self.path);
        self.allocator.destroy(self);
    }

    fn workerLoop(self: *UnixDatagramServer) void {
        const query_buf = self.allocator.alloc(u8, 4096) catch return;
        defer self.allocator.free(query_buf);
        const resp_buf = self.allocator.alloc(u8, 4096) catch return;
        defer self.allocator.free(resp_buf);

        var peer_sa: linux.sockaddr.un = std.mem.zeroes(linux.sockaddr.un);
        var sa_len: linux.socklen_t = @sizeOf(linux.sockaddr.un);

        const dummy_addr = SocketAddr{
            .ip = .{ .v4 = .{ 0, 0, 0, 0 } },
            .port = 0,
        };

        while (self.running.load(.acquire)) {
            var pfds = [2]linux.pollfd{
                .{ .fd = self.fd, .events = linux.POLL.IN, .revents = 0 },
                .{ .fd = self.stop_fd, .events = linux.POLL.IN, .revents = 0 },
            };

            const poll_rc = linux.poll(&pfds, 2, 500);
            if (linux.errno(poll_rc) != .SUCCESS or poll_rc == 0) continue;
            if ((pfds[1].revents & linux.POLL.IN) != 0) break;
            if ((pfds[0].revents & linux.POLL.IN) == 0) continue;

            while (self.running.load(.acquire)) {
                sa_len = @sizeOf(linux.sockaddr.un);
                const n = linux.recvfrom(
                    self.fd,
                    query_buf.ptr,
                    query_buf.len,
                    linux.MSG.DONTWAIT,
                    @ptrCast(&peer_sa),
                    &sa_len,
                );
                const err = linux.errno(n);
                if (err == .AGAIN) break;
                if (err == .INTR) continue;
                if (err != .SUCCESS) break;

                const signed_n: isize = @bitCast(n);
                if (signed_n < 12 or signed_n > query_buf.len) continue;

                const query_len: usize = @intCast(signed_n);
                if (self.handler(self.handler_ctx, query_buf[0..query_len], dummy_addr, true, resp_buf)) |resp_len| {
                    if (resp_len > 0 and resp_len <= resp_buf.len and sa_len > 2) {
                        _ = linux.sendto(self.fd, resp_buf.ptr, resp_len, 0, @ptrCast(&peer_sa), sa_len);
                    }
                }
            }
        }
    }
};

// --------------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------------

fn mockUnixHandler(
    _: *anyopaque,
    query_data: []const u8,
    _: SocketAddr,
    _: bool,
    resp_buf: []u8,
) ?usize {
    if (query_data.len < 12) return null;
    @memcpy(resp_buf[0..query_data.len], query_data);
    resp_buf[2] |= 0x80; // QR
    return query_data.len;
}

test "UnixStreamServer query and response" {
    if (os_compat.is_windows) return;
    const allocator = std.testing.allocator;
    const test_sock = "/tmp/test_dns_stream.sock";

    var dummy: u8 = 0;
    const server = try UnixStreamServer.init(allocator, test_sock, 10000, 1024, mockUnixHandler, &dummy);
    defer server.deinit();

    const client_fd_raw = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM, 0);
    try std.testing.expect(linux.errno(client_fd_raw) == .SUCCESS);
    const client_fd: i32 = @intCast(client_fd_raw);
    defer _ = linux.close(client_fd);

    var target_sa: linux.sockaddr.un = std.mem.zeroes(linux.sockaddr.un);
    target_sa.family = linux.AF.UNIX;
    @memcpy(target_sa.path[0..test_sock.len], test_sock);

    const connect_rc = linux.connect(client_fd, @ptrCast(&target_sa), @sizeOf(linux.sockaddr.un));
    try std.testing.expect(linux.errno(connect_rc) == .SUCCESS);

    const raw_dns = [_]u8{ 0x99, 0x88, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    const prefix = [2]u8{ 0, raw_dns.len };
    _ = linux.write(client_fd, &prefix, 2);
    _ = linux.write(client_fd, &raw_dns, raw_dns.len);

    var resp_prefix: [2]u8 = undefined;
    _ = linux.read(client_fd, &resp_prefix, 2);
    const resp_len = (@as(usize, resp_prefix[0]) << 8) | @as(usize, resp_prefix[1]);
    try std.testing.expectEqual(raw_dns.len, resp_len);

    var resp_buf: [12]u8 = undefined;
    _ = linux.read(client_fd, &resp_buf, 12);
    try std.testing.expectEqual(@as(u8, 0x99), resp_buf[0]);
    try std.testing.expect((resp_buf[2] & 0x80) != 0);
}

test "UnixDatagramServer query and response with multi-worker pool" {
    if (os_compat.is_windows) return;
    const allocator = std.testing.allocator;
    const srv_sock = "/tmp/test_dns_dgram_srv.sock";
    const cli_sock = "/tmp/test_dns_dgram_cli.sock";

    var dummy: u8 = 0;
    const server = try UnixDatagramServer.init(allocator, srv_sock, mockUnixHandler, &dummy);
    defer server.deinit();

    try std.testing.expect(server.threads.len >= 1 and server.threads.len <= 8);

    unlinkFile(cli_sock);
    defer unlinkFile(cli_sock);

    const client_fd_raw = linux.socket(linux.AF.UNIX, linux.SOCK.DGRAM, 0);
    try std.testing.expect(linux.errno(client_fd_raw) == .SUCCESS);
    const client_fd: i32 = @intCast(client_fd_raw);
    defer _ = linux.close(client_fd);

    var client_sa: linux.sockaddr.un = std.mem.zeroes(linux.sockaddr.un);
    client_sa.family = linux.AF.UNIX;
    @memcpy(client_sa.path[0..cli_sock.len], cli_sock);
    const bind_rc = linux.bind(client_fd, @ptrCast(&client_sa), @sizeOf(linux.sockaddr.un));
    try std.testing.expect(linux.errno(bind_rc) == .SUCCESS);

    var srv_sa: linux.sockaddr.un = std.mem.zeroes(linux.sockaddr.un);
    srv_sa.family = linux.AF.UNIX;
    @memcpy(srv_sa.path[0..srv_sock.len], srv_sock);

    const raw_dns = [_]u8{ 0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    _ = linux.sendto(client_fd, &raw_dns, raw_dns.len, 0, @ptrCast(&srv_sa), @sizeOf(linux.sockaddr.un));

    var pfd = [1]linux.pollfd{.{
        .fd = client_fd,
        .events = linux.POLL.IN,
        .revents = 0,
    }};
    const poll_rc = linux.poll(&pfd, 1, 1000);
    try std.testing.expect(poll_rc > 0);

    var resp_buf: [128]u8 = undefined;
    const n = linux.recvfrom(client_fd, &resp_buf, resp_buf.len, 0, null, null);
    try std.testing.expect(n >= 12);
    try std.testing.expectEqual(@as(u8, 0x11), resp_buf[0]);
    try std.testing.expect((resp_buf[2] & 0x80) != 0);
}
