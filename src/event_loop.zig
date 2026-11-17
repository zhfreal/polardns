//! Non-blocking Linux epoll reactor and worker thread loop for PolarDNS.

const std = @import("std");
const timer = @import("timer.zig");
const linux = std.os.linux;

pub const EPOLLIN: u32 = linux.EPOLL.IN;
pub const EPOLLOUT: u32 = linux.EPOLL.OUT;
pub const EPOLLERR: u32 = linux.EPOLL.ERR;
pub const EPOLLHUP: u32 = linux.EPOLL.HUP;
pub const EPOLLRDHUP: u32 = linux.EPOLL.RDHUP;
pub const EPOLLET: u32 = linux.EPOLL.ET;
pub const EPOLLONESHOT: u32 = linux.EPOLL.ONESHOT;

/// Callback for I/O readiness notifications.
pub const EventHandler = *const fn (ctx: ?*anyopaque, events: u32) void;

pub const HandlerRegistration = struct {
    handler: EventHandler,
    ctx: ?*anyopaque,
    events: u32,
};

/// High-performance non-blocking Linux epoll reactor.
pub const EventLoop = struct {
    epoll_fd: std.posix.system.fd_t,
    wakeup_fd: std.posix.system.fd_t,
    handlers: std.AutoHashMap(std.posix.system.fd_t, HandlerRegistration),
    timers: timer.TimerHeap,
    lock: timer.SpinLock,
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) !*EventLoop {
        const ep_rc = linux.epoll_create1(linux.EPOLL.CLOEXEC);
        if (linux.errno(ep_rc) != .SUCCESS) return error.EpollCreateFailed;
        const epoll_fd: std.posix.system.fd_t = @intCast(ep_rc);
        errdefer _ = std.posix.system.close(epoll_fd);

        const w_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(w_rc) != .SUCCESS) return error.EventFdCreateFailed;
        const wakeup_fd: std.posix.system.fd_t = @intCast(w_rc);
        errdefer _ = std.posix.system.close(wakeup_fd);

        const self = try allocator.create(EventLoop);
        errdefer allocator.destroy(self);

        self.* = .{
            .epoll_fd = epoll_fd,
            .wakeup_fd = wakeup_fd,
            .handlers = std.AutoHashMap(std.posix.system.fd_t, HandlerRegistration).init(allocator),
            .timers = timer.TimerHeap.init(allocator),
            .lock = .{},
            .allocator = allocator,
        };

        // Register internal wakeup_fd for EPOLLIN
        var ev = linux.epoll_event{
            .events = linux.EPOLL.IN | linux.EPOLL.ET,
            .data = .{ .fd = wakeup_fd },
        };
        const ctl_rc = linux.epoll_ctl(epoll_fd, linux.EPOLL.CTL_ADD, wakeup_fd, &ev);
        if (linux.errno(ctl_rc) != .SUCCESS) {
            self.deinit();
            return error.EpollCtlFailed;
        }

        return self;
    }

    pub fn deinit(self: *EventLoop) void {
        _ = std.posix.system.close(self.wakeup_fd);
        _ = std.posix.system.close(self.epoll_fd);

        self.handlers.deinit();
        self.timers.deinit();

        const alloc = self.allocator;
        alloc.destroy(self);
    }

    /// Register a file descriptor with the reactor.
    pub fn register(
        self: *EventLoop,
        fd: std.posix.system.fd_t,
        events: u32,
        handler: EventHandler,
        ctx: ?*anyopaque,
    ) !void {
        self.lock.lock();
        defer self.lock.unlock();

        var ev = linux.epoll_event{
            .events = events,
            .data = .{ .fd = fd },
        };

        const rc = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_ADD, fd, &ev);
        if (linux.errno(rc) != .SUCCESS) return error.EpollCtlFailed;

        try self.handlers.put(fd, .{
            .handler = handler,
            .ctx = ctx,
            .events = events,
        });
    }

    /// Modify registered events for a file descriptor.
    pub fn modify(self: *EventLoop, fd: std.posix.system.fd_t, events: u32) !void {
        self.lock.lock();
        defer self.lock.unlock();

        const reg = self.handlers.getPtr(fd) orelse return error.NotFound;

        var ev = linux.epoll_event{
            .events = events,
            .data = .{ .fd = fd },
        };

        const rc = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_MOD, fd, &ev);
        if (linux.errno(rc) != .SUCCESS) return error.EpollCtlFailed;

        reg.events = events;
    }

    /// Unregister a file descriptor from the reactor.
    pub fn unregister(self: *EventLoop, fd: std.posix.system.fd_t) !void {
        self.lock.lock();
        defer self.lock.unlock();

        _ = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_DEL, fd, null);
        _ = self.handlers.remove(fd);
    }

    /// Signal the reactor to wake up from epoll_wait immediately.
    pub fn wakeup(self: *EventLoop) void {
        const val: u64 = 1;
        _ = std.posix.system.write(self.wakeup_fd, std.mem.asBytes(&val).ptr, 8);
    }

    /// Schedule a one-shot timer on this reactor loop.
    pub fn addTimer(self: *EventLoop, duration_ms: u64, callback: timer.TimerCallback, ctx: ?*anyopaque) !timer.TimerId {
        self.lock.lock();
        defer self.lock.unlock();
        const id = try self.timers.addTimer(duration_ms, callback, ctx);
        self.wakeup();
        return id;
    }

    /// Schedule a recurring timer on this reactor loop.
    pub fn addPeriodic(self: *EventLoop, interval_ms: u64, callback: timer.TimerCallback, ctx: ?*anyopaque) !timer.TimerId {
        self.lock.lock();
        defer self.lock.unlock();
        const id = try self.timers.addPeriodic(interval_ms, callback, ctx);
        self.wakeup();
        return id;
    }

    /// Cancel an active timer.
    pub fn cancelTimer(self: *EventLoop, id: timer.TimerId) bool {
        self.lock.lock();
        defer self.lock.unlock();
        return self.timers.cancel(id);
    }

    /// Execute a single reactor step. Wait for epoll events up to next timer deadline or override.
    pub fn step(self: *EventLoop, max_events: usize) !usize {
        return self.stepTimeout(max_events, null);
    }

    /// Execute a single reactor step with an explicit timeout in milliseconds.
    pub fn stepTimeout(self: *EventLoop, max_events: usize, override_timeout_ms: ?i32) !usize {
        var events_buf: [64]linux.epoll_event = undefined;
        const count = @min(max_events, events_buf.len);

        const now = timer.nowMs();
        const timeout_ms: i32 = t: {
            self.lock.lock();
            defer self.lock.unlock();
            const timer_timeout = self.timers.nextTimeoutMs(now);
            if (override_timeout_ms) |override| {
                if (timer_timeout) |tt| {
                    break :t @min(override, tt);
                } else {
                    break :t override;
                }
            } else {
                break :t timer_timeout orelse -1;
            }
        };

        const rc = linux.epoll_wait(self.epoll_fd, &events_buf, @intCast(count), timeout_ms);
        const err = linux.errno(rc);
        if (err != .SUCCESS and err != .INTR) {
            return error.EpollWaitFailed;
        }

        const num_events: usize = if (err == .SUCCESS) @intCast(rc) else 0;

        // Process triggered I/O events
        for (events_buf[0..num_events]) |ev| {
            const fd: std.posix.system.fd_t = ev.data.fd;
            if (fd == self.wakeup_fd) {
                // Drain wakeup eventfd
                var drain_buf: [8]u8 = undefined;
                _ = std.posix.system.read(self.wakeup_fd, &drain_buf, 8);
                continue;
            }

            const reg = r: {
                self.lock.lock();
                defer self.lock.unlock();
                break :r self.handlers.get(fd);
            };

            if (reg) |r| {
                r.handler(r.ctx, ev.events);
            }
        }

        // Fire any expired timers outside the lock to prevent deadlock if callback modifies timers/handlers
        while (true) {
            var batch: [32]timer.ExpiredTimer = undefined;
            const after_now = timer.nowMs();
            const n = blk: {
                self.lock.lock();
                defer self.lock.unlock();
                break :blk self.timers.popExpiredBatch(after_now, &batch);
            };
            if (n == 0) break;
            for (batch[0..n]) |item| {
                item.callback(item.ctx);
            }
        }

        return num_events;
    }
};

/// ThreadPool wrapper that runs the reactor.
pub const WorkerPool = struct {
    loop: *EventLoop,
    threads: std.ArrayListUnmanaged(std.Thread),
    allocator: std.mem.Allocator,
    running: std.atomic.Value(bool),

    pub fn init(allocator: std.mem.Allocator, thread_count: usize) !*WorkerPool {
        const loop = try EventLoop.init(allocator);
        errdefer loop.deinit();

        const self = try allocator.create(WorkerPool);
        errdefer allocator.destroy(self);

        self.* = .{
            .loop = loop,
            .threads = .empty,
            .allocator = allocator,
            .running = .init(true),
        };

        var i: usize = 0;
        while (i < thread_count) : (i += 1) {
            const thread = try std.Thread.spawn(.{}, reactorThreadMain, .{self});
            try self.threads.append(allocator, thread);
        }

        return self;
    }

    pub fn deinit(self: *WorkerPool) void {
        self.running.store(false, .release);
        // Wakeup to ensure threads exit
        self.loop.wakeup();
        for (self.threads.items) |t| {
            t.join();
        }
        self.threads.deinit(self.allocator);
        self.loop.deinit();
        self.allocator.destroy(self);
    }

    fn reactorThreadMain(self: *WorkerPool) void {
        while (self.running.load(.acquire)) {
            _ = self.loop.step(64) catch break;
        }
    }
};

pub const TaskFn = *const fn (ctx: *anyopaque) void;

pub const TaskJob = struct {
    func: TaskFn,
    ctx: *anyopaque,
};

/// Bounded worker thread pool backed by SpinLock queue and eventfd wakeup.
pub const TaskWorkerPool = struct {
    allocator: std.mem.Allocator,
    threads: []std.Thread,
    notify_fd: i32,
    stop_fd: i32,
    lock: timer.SpinLock = .{},
    queue: std.ArrayListUnmanaged(TaskJob) = .empty,
    running: std.atomic.Value(bool),

    pub fn defaultWorkerCount() usize {
        const cpus = std.Thread.getCpuCount() catch 4;
        return @min(@max(cpus * 2, 4), 16);
    }

    pub fn init(allocator: std.mem.Allocator, num_threads: usize) !*TaskWorkerPool {
        const count = if (num_threads > 0) num_threads else defaultWorkerCount();
        const n_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(n_rc) != .SUCCESS) return error.EventFdCreateFailed;
        const notify_fd: i32 = @intCast(n_rc);
        errdefer _ = linux.close(notify_fd);

        const s_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(s_rc) != .SUCCESS) return error.EventFdCreateFailed;
        const stop_fd: i32 = @intCast(s_rc);
        errdefer _ = linux.close(stop_fd);

        const self = try allocator.create(TaskWorkerPool);
        errdefer allocator.destroy(self);

        const threads = try allocator.alloc(std.Thread, count);
        errdefer allocator.free(threads);

        self.* = .{
            .allocator = allocator,
            .threads = threads,
            .notify_fd = notify_fd,
            .stop_fd = stop_fd,
            .running = std.atomic.Value(bool).init(true),
        };

        var spawned: usize = 0;
        errdefer {
            self.running.store(false, .release);
            const one: u64 = 1;
            _ = std.posix.system.write(stop_fd, std.mem.asBytes(&one).ptr, 8);
            for (threads[0..spawned]) |t| t.join();
        }
        for (0..count) |i| {
            threads[i] = try std.Thread.spawn(.{}, workerMain, .{self});
            spawned += 1;
        }
        return self;
    }

    pub fn deinit(self: *TaskWorkerPool) void {
        self.running.store(false, .release);
        const one: u64 = 1;
        _ = std.posix.system.write(self.stop_fd, std.mem.asBytes(&one).ptr, 8);
        for (self.threads) |t| {
            t.join();
        }
        self.lock.lock();
        self.queue.deinit(self.allocator);
        self.lock.unlock();
        _ = linux.close(self.notify_fd);
        _ = linux.close(self.stop_fd);
        self.allocator.free(self.threads);
        self.allocator.destroy(self);
    }

    pub fn submit(self: *TaskWorkerPool, func: TaskFn, ctx: *anyopaque) !void {
        self.lock.lock();
        defer self.lock.unlock();
        if (!self.running.load(.acquire)) return error.PoolStopped;
        try self.queue.append(self.allocator, .{ .func = func, .ctx = ctx });
        const one: u64 = 1;
        _ = std.posix.system.write(self.notify_fd, std.mem.asBytes(&one).ptr, 8);
    }

    fn workerMain(self: *TaskWorkerPool) void {
        while (self.running.load(.acquire)) {
            var job_opt: ?TaskJob = null;
            self.lock.lock();
            if (self.queue.items.len > 0) {
                job_opt = self.queue.orderedRemove(0);
                if (self.queue.items.len == 0) {
                    var drain: u64 = 0;
                    _ = std.posix.system.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);
                }
            }
            self.lock.unlock();

            if (job_opt) |job| {
                job.func(job.ctx);
                continue;
            }

            var pfds = [2]linux.pollfd{
                .{ .fd = self.notify_fd, .events = linux.POLL.IN, .revents = 0 },
                .{ .fd = self.stop_fd, .events = linux.POLL.IN, .revents = 0 },
            };
            const rc = linux.poll(&pfds, 2, 500);
            if (rc > 0 and (pfds[1].revents & linux.POLL.IN) != 0) break;
        }
    }
};

pub fn sleepMs(ms: u64) void {
    var req = std.posix.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    var rem: std.posix.timespec = undefined;
    while (true) {
        const rc = std.posix.system.nanosleep(&req, &rem);
        if (std.posix.errno(rc) == .INTR) {
            req = rem;
            continue;
        }
        break;
    }
}

// --------------------------------------------------------------------------------
// Unit Tests
// --------------------------------------------------------------------------------

const TestHandlerContext = struct {
    read_count: usize = 0,
    last_events: u32 = 0,

    pub fn onEvent(ctx_ptr: ?*anyopaque, events: u32) void {
        const self: *TestHandlerContext = @ptrCast(@alignCast(ctx_ptr.?));
        self.read_count += 1;
        self.last_events = events;
    }
};

test "event_loop: basic registration and event handling" {
    const allocator = std.testing.allocator;
    const loop = try EventLoop.init(allocator);
    defer loop.deinit();

    // Create a non-blocking eventfd as test descriptor
    const rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
    try std.testing.expect(linux.errno(rc) == .SUCCESS);
    const test_fd: std.posix.system.fd_t = @intCast(rc);
    defer _ = std.posix.system.close(test_fd);

    var ctx = TestHandlerContext{};
    try loop.register(test_fd, EPOLLIN, TestHandlerContext.onEvent, &ctx);

    // Initial step: no events
    const initial_events = try loop.stepTimeout(16, 0);
    try std.testing.expectEqual(@as(usize, 0), initial_events);
    try std.testing.expectEqual(@as(usize, 0), ctx.read_count);

    // Trigger test_fd
    const val: u64 = 1;
    _ = std.posix.system.write(test_fd, std.mem.asBytes(&val).ptr, 8);

    // Step loop: should trigger onEvent
    const triggered_events = try loop.stepTimeout(16, 100);
    try std.testing.expectEqual(@as(usize, 1), triggered_events);
    try std.testing.expectEqual(@as(usize, 1), ctx.read_count);
    try std.testing.expect(ctx.last_events & EPOLLIN != 0);

    // Unregister and ensure no further calls
    try loop.unregister(test_fd);
}

test "event_loop: timer integration" {
    const allocator = std.testing.allocator;
    const loop = try EventLoop.init(allocator);
    defer loop.deinit();

    var fired: bool = false;
    const Callback = struct {
        fn onTimer(ctx_ptr: ?*anyopaque) void {
            const f: *bool = @ptrCast(@alignCast(ctx_ptr.?));
            f.* = true;
        }
    };

    _ = try loop.addTimer(10, Callback.onTimer, &fired);

    // Step after a short sleep
    sleepMs(15);
    _ = try loop.step(16);

    try std.testing.expect(fired);
}

test "event_loop: worker thread stop and join" {
    const allocator = std.testing.allocator;
    const worker = try WorkerPool.init(allocator, 1);
    defer worker.deinit();

    // Let worker run briefly
    sleepMs(10);
}

test "event_loop: timer callback reentrancy does not deadlock" {
    const allocator = std.testing.allocator;
    const loop = try EventLoop.init(allocator);
    defer loop.deinit();

    const ReentrantContext = struct {
        loop: *EventLoop,
        reentrant_fired: bool = false,

        pub fn onTimer(ctx_ptr: ?*anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr.?));
            _ = self.loop.addTimer(50, dummyTimer, null) catch {};
            self.reentrant_fired = true;
        }

        pub fn dummyTimer(_: ?*anyopaque) void {}
    };

    var ctx = ReentrantContext{ .loop = loop };
    _ = try loop.addTimer(0, ReentrantContext.onTimer, &ctx);

    // Step loop: should fire without deadlocking
    sleepMs(5);
    _ = try loop.step(16);

    try std.testing.expect(ctx.reentrant_fired);
}
