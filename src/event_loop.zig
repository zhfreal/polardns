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
    running: std.atomic.Value(bool),
    handlers: std.AutoHashMap(std.posix.system.fd_t, HandlerRegistration),
    timers: timer.TimerHeap,
    lock: timer.SpinLock,
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) !*EventLoop {
        const ep_rc = linux.epoll_create1(linux.EPOLL.CLOEXEC);
        if (std.posix.errno(ep_rc) != .SUCCESS) return error.EpollCreateFailed;
        const epoll_fd: std.posix.system.fd_t = @intCast(ep_rc);
        errdefer _ = std.posix.system.close(epoll_fd);

        const w_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (std.posix.errno(w_rc) != .SUCCESS) return error.EventFdCreateFailed;
        const wakeup_fd: std.posix.system.fd_t = @intCast(w_rc);
        errdefer _ = std.posix.system.close(wakeup_fd);

        const self = try allocator.create(EventLoop);
        errdefer allocator.destroy(self);

        self.* = .{
            .epoll_fd = epoll_fd,
            .wakeup_fd = wakeup_fd,
            .running = .init(false),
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
        if (std.posix.errno(ctl_rc) != .SUCCESS) {
            self.deinit();
            return error.EpollCtlFailed;
        }

        return self;
    }

    pub fn deinit(self: *EventLoop) void {
        self.stop();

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
        if (std.posix.errno(rc) != .SUCCESS) return error.EpollCtlFailed;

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
        if (std.posix.errno(rc) != .SUCCESS) return error.EpollCtlFailed;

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

    /// Stop the reactor worker loop.
    pub fn stop(self: *EventLoop) void {
        self.running.store(false, .release);
        self.wakeup();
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
        const err = std.posix.errno(rc);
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

        // Fire any expired timers
        {
            const after_now = timer.nowMs();
            self.lock.lock();
            defer self.lock.unlock();
            _ = self.timers.fireExpired(after_now);
        }

        return num_events;
    }

    /// Run the reactor event loop until stopped.
    pub fn run(self: *EventLoop) !void {
        while (self.running.load(.acquire)) {
            _ = try self.step(64);
        }
    }
};

/// Dedicated worker thread hosting an EventLoop.
pub const WorkerThread = struct {
    loop: *EventLoop,
    thread: ?std.Thread,
    allocator: std.mem.Allocator,

    pub fn start(allocator: std.mem.Allocator) !*WorkerThread {
        const loop = try EventLoop.init(allocator);
        errdefer loop.deinit();

        const self = try allocator.create(WorkerThread);
        errdefer allocator.destroy(self);

        self.* = .{
            .loop = loop,
            .thread = null,
            .allocator = allocator,
        };

        loop.running.store(true, .release);
        self.thread = try std.Thread.spawn(.{}, threadMain, .{loop});
        return self;
    }

    fn threadMain(loop: *EventLoop) void {
        loop.run() catch {};
    }

    pub fn stop(self: *WorkerThread) void {
        self.loop.stop();
    }

    pub fn join(self: *WorkerThread) void {
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
    }

    pub fn deinit(self: *WorkerThread) void {
        self.stop();
        self.join();
        self.loop.deinit();

        const alloc = self.allocator;
        alloc.destroy(self);
    }
};

pub fn sleepMs(ms: u64) void {
    var req = std.posix.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    var rem: std.posix.timespec = undefined;
    _ = std.posix.system.nanosleep(&req, &rem);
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
    try std.testing.expect(std.posix.errno(rc) == .SUCCESS);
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
    const worker = try WorkerThread.start(allocator);
    defer worker.deinit();

    // Let worker run briefly
    sleepMs(10);
}
