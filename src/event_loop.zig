//! Non-blocking Linux epoll reactor and worker thread loop for PolarDNS.

const std = @import("std");
const os_compat = @import("os_compat.zig");
const timer = @import("timer.zig");
const linux = os_compat.linux;

pub const MIN_STACK_SIZE: usize = 512 * 1024;

var configured_worker_threads: std.atomic.Value(usize) = std.atomic.Value(usize).init(0);
var configured_stack_size: std.atomic.Value(usize) = std.atomic.Value(usize).init(512 * 1024);

pub fn setRuntimeConfig(worker_threads: ?usize, stack_size: usize) void {
    const clamped_wt: usize = if (worker_threads) |wt| std.math.clamp(wt, 1, 256) else 0;
    configured_worker_threads.store(clamped_wt, .release);
    const effective = if (stack_size > 0) @max(stack_size, MIN_STACK_SIZE) else 512 * 1024;
    configured_stack_size.store(effective, .release);
}

pub fn getDefaultStackSize() usize {
    const sz = configured_stack_size.load(.acquire);
    return if (sz > 0) @max(sz, MIN_STACK_SIZE) else 512 * 1024;
}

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
    gen_id: u64 = 0,
    dispatching_tid: ?std.Thread.Id = null,
    dispatching: bool = false,
};

/// High-performance non-blocking Linux epoll reactor.
pub const EventLoop = struct {
    epoll_fd: os_compat.posix.system.fd_t,
    wakeup_fd: os_compat.posix.system.fd_t,
    stop_fd: os_compat.posix.system.fd_t,
    handlers: std.AutoHashMap(os_compat.posix.system.fd_t, HandlerRegistration),
    timers: timer.TimerHeap,
    lock: timer.SpinLock,
    allocator: std.mem.Allocator,
    next_gen_id: u64 = 1,

    pub fn init(allocator: std.mem.Allocator) !*EventLoop {
        const ep_rc = linux.epoll_create1(linux.EPOLL.CLOEXEC);
        if (linux.errno(ep_rc) != .SUCCESS) return error.EpollCreateFailed;
        const epoll_fd: os_compat.posix.system.fd_t = @intCast(ep_rc);
        errdefer _ = os_compat.posix.system.close(epoll_fd);

        const w_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(w_rc) != .SUCCESS) return error.EventFdCreateFailed;
        const wakeup_fd: os_compat.posix.system.fd_t = @intCast(w_rc);
        errdefer _ = os_compat.posix.system.close(wakeup_fd);

        const s_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(s_rc) != .SUCCESS) return error.EventFdCreateFailed;
        const stop_fd: os_compat.posix.system.fd_t = @intCast(s_rc);
        errdefer _ = os_compat.posix.system.close(stop_fd);

        const self = try allocator.create(EventLoop);
        errdefer allocator.destroy(self);

        self.* = .{
            .epoll_fd = epoll_fd,
            .wakeup_fd = wakeup_fd,
            .stop_fd = stop_fd,
            .handlers = std.AutoHashMap(os_compat.posix.system.fd_t, HandlerRegistration).init(allocator),
            .timers = timer.TimerHeap.init(allocator),
            .lock = .{},
            .allocator = allocator,
        };
        errdefer {
            self.handlers.deinit();
            self.timers.deinit();
        }

        // Register internal wakeup_fd for EPOLLIN (edge-triggered, drained)
        var ev = linux.epoll_event{
            .events = linux.EPOLL.IN | linux.EPOLL.ET,
            .data = .{ .fd = wakeup_fd },
        };
        const ctl_rc = linux.epoll_ctl(epoll_fd, linux.EPOLL.CTL_ADD, wakeup_fd, &ev);
        if (linux.errno(ctl_rc) != .SUCCESS) {
            return error.EpollCtlFailed;
        }

        // Register dedicated non-drained stop_fd (level-triggered) so ALL WorkerPool threads wake on stop
        var stop_ev = linux.epoll_event{
            .events = linux.EPOLL.IN,
            .data = .{ .fd = stop_fd },
        };
        const stop_ctl_rc = linux.epoll_ctl(epoll_fd, linux.EPOLL.CTL_ADD, stop_fd, &stop_ev);
        if (linux.errno(stop_ctl_rc) != .SUCCESS) {
            return error.EpollCtlFailed;
        }

        return self;
    }

    pub fn deinit(self: *EventLoop) void {
        _ = os_compat.posix.system.close(self.stop_fd);
        _ = os_compat.posix.system.close(self.wakeup_fd);
        _ = os_compat.posix.system.close(self.epoll_fd);

        self.handlers.deinit();
        self.timers.deinit();

        const alloc = self.allocator;
        alloc.destroy(self);
    }

    /// Register a file descriptor with the reactor.
    pub fn register(
        self: *EventLoop,
        fd: os_compat.posix.system.fd_t,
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
        errdefer _ = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_DEL, fd, null);

        const gen_id = self.next_gen_id;
        self.next_gen_id +%= 1;
        if (self.next_gen_id == 0) self.next_gen_id = 1;

        try self.handlers.put(fd, .{
            .handler = handler,
            .ctx = ctx,
            .events = events,
            .gen_id = gen_id,
        });
    }

    /// Modify registered events for a file descriptor.
    pub fn modify(self: *EventLoop, fd: os_compat.posix.system.fd_t, events: u32) !void {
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

    /// Unregister a file descriptor from the reactor, waiting for any active
    /// handler invocation on another thread to finish before returning.
    pub fn unregister(self: *EventLoop, fd: os_compat.posix.system.fd_t) !void {
        self.lock.lock();
        defer self.lock.unlock();

        _ = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_DEL, fd, null);
        const my_tid = std.Thread.getCurrentId();
        var wait_spins: usize = 0;
        while (wait_spins < 1000) : (wait_spins += 1) {
            const ptr = self.handlers.getPtr(fd) orelse break;
            if (!ptr.dispatching) break;
            if (ptr.dispatching_tid) |tid| {
                if (tid == my_tid) break;
            }
            const target_gen = ptr.gen_id;
            self.lock.unlock();
            if (wait_spins < 16) {
                std.atomic.spinLoopHint();
            } else {
                std.Thread.yield() catch {};
            }
            self.lock.lock();
            if (self.handlers.getPtr(fd)) |ptr2| {
                if (ptr2.gen_id != target_gen) break;
            } else break;
        }
        _ = self.handlers.remove(fd);

        const cnt = self.handlers.count();
        const cap = self.handlers.capacity();
        const HANDLERS_EMPTY_SHRINK_THRESHOLD: usize = 64;
        const HANDLERS_COMPACT_SHRINK_THRESHOLD: usize = 256;
        const HANDLERS_SHRINK_RATIO: usize = 4;
        if (cnt == 0 and cap > HANDLERS_EMPTY_SHRINK_THRESHOLD) {
            self.handlers.clearAndFree();
        } else if (cap > HANDLERS_COMPACT_SHRINK_THRESHOLD and cnt * HANDLERS_SHRINK_RATIO <= cap) {
            var compact = std.AutoHashMap(os_compat.posix.system.fd_t, HandlerRegistration).init(self.allocator);
            const target_cap: u32 = @max(@as(u32, 16), @as(u32, @intCast(cnt * 2)));
            if (compact.ensureTotalCapacity(target_cap)) |_| {
                var it = self.handlers.iterator();
                while (it.next()) |kv| {
                    compact.putAssumeCapacity(kv.key_ptr.*, kv.value_ptr.*);
                }
                self.handlers.deinit();
                self.handlers = compact;
            } else |_| {
                compact.deinit();
            }
        }
    }

    /// Signal the reactor to wake up from epoll_wait immediately.
    pub fn wakeup(self: *EventLoop) void {
        const val: u64 = 1;
        _ = os_compat.posix.system.write(self.wakeup_fd, std.mem.asBytes(&val).ptr, 8);
    }

    /// Signal permanent stop to all threads blocked in epoll_wait (level-triggered, not drained).
    pub fn stop(self: *EventLoop) void {
        const val: u64 = 1;
        _ = os_compat.posix.system.write(self.stop_fd, std.mem.asBytes(&val).ptr, 8);
    }

    /// Schedule a one-shot timer on this reactor loop.
    pub fn addTimer(self: *EventLoop, duration_ms: u64, callback: timer.TimerCallback, ctx: ?*anyopaque) !timer.TimerId {
        const id = blk: {
            self.lock.lock();
            defer self.lock.unlock();
            break :blk try self.timers.addTimer(duration_ms, callback, ctx);
        };
        self.wakeup();
        return id;
    }

    /// Schedule a recurring timer on this reactor loop.
    pub fn addPeriodic(self: *EventLoop, interval_ms: u64, callback: timer.TimerCallback, ctx: ?*anyopaque) !timer.TimerId {
        const id = blk: {
            self.lock.lock();
            defer self.lock.unlock();
            break :blk try self.timers.addPeriodic(interval_ms, callback, ctx);
        };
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
        if (count == 0) return 0;

        const has_timers_before: bool = blk: {
            self.lock.lock();
            defer self.lock.unlock();
            break :blk self.timers.heap.items.len > 0;
        };
        const now: i64 = if (has_timers_before) timer.nowMs() else 0;
        const timeout_ms: i32 = t: {
            self.lock.lock();
            defer self.lock.unlock();
            const timer_timeout = if (self.timers.heap.items.len > 0)
                self.timers.nextTimeoutMs(if (has_timers_before) now else timer.nowMs())
            else
                null;
            if (override_timeout_ms) |override| {
                if (override < 0) {
                    break :t timer_timeout orelse -1;
                } else if (timer_timeout) |tt| {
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
            const fd: os_compat.posix.system.fd_t = ev.data.fd;
            if (fd == self.stop_fd) {
                // Intentionally non-drained level-triggered stop signal so all WorkerPool threads wake up.
                continue;
            }
            if (fd == self.wakeup_fd) {
                // Drain wakeup fd (single read for Linux eventfd; drain pipe until EAGAIN on non-Linux)
                var drain_buf: [8]u8 = undefined;
                if (os_compat.is_linux) {
                    _ = os_compat.posix.system.read(self.wakeup_fd, &drain_buf, 8);
                } else {
                    while (true) {
                        const r = os_compat.posix.system.read(self.wakeup_fd, &drain_buf, drain_buf.len);
                        if (os_compat.posix.errno(r) != .SUCCESS or r == 0) break;
                    }
                }
                continue;
            }

            const my_tid = std.Thread.getCurrentId();
            const reg_opt: ?HandlerRegistration = r: {
                self.lock.lock();
                defer self.lock.unlock();
                const ptr = self.handlers.getPtr(fd) orelse break :r null;
                if (ptr.dispatching) break :r null;
                ptr.dispatching = true;
                ptr.dispatching_tid = my_tid;
                break :r ptr.*;
            };

            if (reg_opt) |r| {
                defer {
                    self.lock.lock();
                    defer self.lock.unlock();
                    if (self.handlers.getPtr(fd)) |ptr| {
                        if (ptr.gen_id == r.gen_id) {
                            ptr.dispatching = false;
                            ptr.dispatching_tid = null;
                        }
                    }
                }
                r.handler(r.ctx, ev.events);
            }
        }

        // Fire any expired timers outside the lock to prevent deadlock if callback modifies timers/handlers
        const has_timers_after: bool = blk: {
            self.lock.lock();
            defer self.lock.unlock();
            break :blk self.timers.heap.items.len > 0;
        };
        if (has_timers_after) {
            const after_now = timer.nowMs();
            while (true) {
                var batch: [32]timer.ExpiredTimer = undefined;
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

        errdefer {
            self.running.store(false, .release);
            self.loop.stop();
            for (self.threads.items) |t| t.join();
            self.threads.deinit(allocator);
        }

        try self.threads.ensureTotalCapacity(allocator, thread_count);
        var i: usize = 0;
        while (i < thread_count) : (i += 1) {
            const thread = try std.Thread.spawn(.{ .stack_size = getDefaultStackSize() }, reactorThreadMain, .{self});
            self.threads.appendAssumeCapacity(thread);
        }

        return self;
    }

    pub fn deinit(self: *WorkerPool) void {
        self.running.store(false, .release);
        // Signal non-drained level-triggered stop_fd so all worker threads exit epoll_wait
        self.loop.stop();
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

/// Shared tunable thresholds for listener batch & write buffer compaction/shrinking.
pub const SCRATCH_BATCH_SHRINK_KEEP: usize = 128;
pub const WRITE_BUF_COMPACT_THRESHOLD: usize = 4096;
pub const WRITE_BUF_SHRINK_KEEP: usize = 4096;

/// Clear an ArrayListUnmanaged and shrink oversized idle capacity back down to `max_keep`.
pub fn resetAndShrinkList(
    comptime T: type,
    allocator: std.mem.Allocator,
    list: *std.ArrayListUnmanaged(T),
    max_keep: usize,
) void {
    list.clearRetainingCapacity();
    if (list.capacity > max_keep) {
        // ArrayListUnmanaged.shrinkAndFree asserts new_len <= items.len, which panics on empty lists.
        const old_mem = list.allocatedSlice();
        if (allocator.remap(old_mem, max_keep)) |new_mem| {
            list.items.ptr = new_mem.ptr;
            list.capacity = new_mem.len;
        } else {
            list.clearAndFree(allocator);
        }
    }
}

/// Shrink an oversized slice buffer back to `target_len`, preserving the existing slice on OOM.
pub fn shrinkSliceToInitial(allocator: std.mem.Allocator, buf: *[]u8, target_len: usize) void {
    if (buf.len <= target_len) return;
    if (allocator.realloc(buf.*, target_len)) |shrunk| {
        buf.* = shrunk;
    } else |_| {}
}

/// Swap completed jobs out of `completed_jobs` in O(1) under `lock` while preserving
/// enough capacity in `completed_jobs` for remaining in-flight workers (`appendAssumeCapacity`).
/// Returns `false` only on OOM when growing `out_batch` outside the lock.
pub fn swapCompletedBatch(
    comptime T: type,
    allocator: std.mem.Allocator,
    lock: *timer.SpinLock,
    completed_jobs: *std.ArrayListUnmanaged(T),
    submitted_jobs: *usize,
    out_batch: *std.ArrayListUnmanaged(T),
) bool {
    while (true) {
        var need_cap: usize = 0;
        {
            lock.lock();
            defer lock.unlock();
            const done_count = completed_jobs.items.len;
            if (done_count == 0) return true;
            const remaining = if (submitted_jobs.* >= done_count) submitted_jobs.* - done_count else 0;
            if (out_batch.capacity >= remaining) {
                std.mem.swap(std.ArrayListUnmanaged(T), completed_jobs, out_batch);
                submitted_jobs.* = remaining;
                return true;
            }
            need_cap = remaining;
        }
        out_batch.ensureTotalCapacity(allocator, need_cap) catch return false;
    }
}

/// Bounded worker thread pool backed by SpinLock queue and eventfd wakeup.
pub const TaskWorkerPool = struct {
    allocator: std.mem.Allocator,
    threads: []std.Thread,
    notify_fd: i32,
    stop_fd: i32,
    lock: timer.SpinLock = .{},
    queue: std.ArrayListUnmanaged(TaskJob) = .empty,
    head: usize = 0,
    max_queue_len: usize = 4096,
    running: std.atomic.Value(bool),
    waiting_workers: std.atomic.Value(usize) = .init(0),

    pub fn defaultWorkerCount() usize {
        const cfg = configured_worker_threads.load(.acquire);
        if (cfg > 0) return cfg;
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
            _ = os_compat.posix.system.write(stop_fd, std.mem.asBytes(&one).ptr, 8);
            for (threads[0..spawned]) |t| t.join();
        }
        for (0..count) |i| {
            threads[i] = try std.Thread.spawn(.{ .stack_size = getDefaultStackSize() }, workerMain, .{self});
            spawned += 1;
        }
        return self;
    }

    pub fn deinit(self: *TaskWorkerPool) void {
        self.running.store(false, .release);
        const one: u64 = 1;
        _ = os_compat.posix.system.write(self.stop_fd, std.mem.asBytes(&one).ptr, 8);
        for (self.threads) |t| {
            t.join();
        }
        self.lock.lock();
        self.queue.deinit(self.allocator);
        self.head = 0;
        self.lock.unlock();
        _ = linux.close(self.notify_fd);
        _ = linux.close(self.stop_fd);
        self.allocator.free(self.threads);
        self.allocator.destroy(self);
    }

    pub fn deinitWithCleanup(self: *TaskWorkerPool, cleanup: *const fn (ctx: *anyopaque) void) void {
        self.running.store(false, .release);
        const one: u64 = 1;
        _ = os_compat.posix.system.write(self.stop_fd, std.mem.asBytes(&one).ptr, 8);
        for (self.threads) |t| {
            t.join();
        }
        self.lock.lock();
        if (self.head < self.queue.items.len) {
            for (self.queue.items[self.head..]) |task| {
                cleanup(task.ctx);
            }
        }
        self.queue.deinit(self.allocator);
        self.head = 0;
        self.lock.unlock();
        _ = linux.close(self.notify_fd);
        _ = linux.close(self.stop_fd);
        self.allocator.free(self.threads);
        self.allocator.destroy(self);
    }

    pub fn submit(self: *TaskWorkerPool, func: TaskFn, ctx: *anyopaque) !void {
        {
            self.lock.lock();
            defer self.lock.unlock();
            if (!self.running.load(.acquire)) return error.PoolStopped;
            if (self.queue.items.len - self.head >= self.max_queue_len) return error.QueueFull;
            try self.queue.append(self.allocator, .{ .func = func, .ctx = ctx });
        }
        if (self.waiting_workers.load(.acquire) > 0) {
            const one: u64 = 1;
            _ = os_compat.posix.system.write(self.notify_fd, std.mem.asBytes(&one).ptr, 8);
        }
    }

    fn workerMain(self: *TaskWorkerPool) void {
        while (self.running.load(.acquire)) {
            var job_opt: ?TaskJob = null;
            var has_more = false;
            {
                self.lock.lock();
                defer self.lock.unlock();
                if (self.head < self.queue.items.len) {
                    job_opt = self.queue.items[self.head];
                    self.head += 1;
                    if (self.head == self.queue.items.len) {
                        self.head = 0;
                        resetAndShrinkList(TaskJob, self.allocator, &self.queue, 64);
                    } else {
                        has_more = true;
                        if (self.head >= 64 and self.head * 2 >= self.queue.items.len) {
                            const rem = self.queue.items.len - self.head;
                            std.mem.copyForwards(TaskJob, self.queue.items[0..rem], self.queue.items[self.head..]);
                            self.queue.items.len = rem;
                            self.head = 0;
                        }
                    }
                }
            }

            if (job_opt) |job| {
                if (has_more and self.waiting_workers.load(.acquire) > 0) {
                    const one: u64 = 1;
                    _ = os_compat.posix.system.write(self.notify_fd, std.mem.asBytes(&one).ptr, 8);
                }
                job.func(job.ctx);
                continue;
            }

            _ = self.waiting_workers.fetchAdd(1, .acq_rel);
            defer _ = self.waiting_workers.fetchSub(1, .acq_rel);

            {
                self.lock.lock();
                defer self.lock.unlock();
                if (!self.running.load(.acquire) or self.head < self.queue.items.len) {
                    continue;
                }
            }

            var pfds = [2]linux.pollfd{
                .{ .fd = self.notify_fd, .events = linux.POLL.IN, .revents = 0 },
                .{ .fd = self.stop_fd, .events = linux.POLL.IN, .revents = 0 },
            };
            const rc = linux.poll(&pfds, 2, -1);
            const p_err = linux.errno(rc);
            if (p_err != .SUCCESS) {
                if (p_err == .INTR) continue;
                if (p_err == .NOMEM or p_err == .AGAIN) {
                    sleepMs(10);
                    continue;
                }
                break;
            }
            if (rc > 0) {
                if ((pfds[1].revents & (linux.POLL.IN | linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL)) != 0) break;
                if ((pfds[0].revents & (linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL)) != 0) break;
                if ((pfds[0].revents & linux.POLL.IN) != 0) {
                    var drain: u64 = 0;
                    if (os_compat.is_linux) {
                        _ = os_compat.posix.system.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);
                    } else {
                        while (true) {
                            const r = os_compat.posix.system.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);
                            if (os_compat.posix.errno(r) != .SUCCESS or r == 0) break;
                        }
                    }
                }
            }
        }
    }
};

pub fn sleepMs(ms: u64) void {
    var req = os_compat.posix.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    var rem: os_compat.posix.timespec = undefined;
    while (true) {
        const rc = os_compat.posix.system.nanosleep(&req, &rem);
        if (os_compat.posix.errno(rc) == .INTR) {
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
    const test_fd: os_compat.posix.system.fd_t = @intCast(rc);
    defer _ = os_compat.posix.system.close(test_fd);

    var ctx = TestHandlerContext{};
    try loop.register(test_fd, EPOLLIN, TestHandlerContext.onEvent, &ctx);

    // Initial step: no events
    const initial_events = try loop.stepTimeout(16, 0);
    try std.testing.expectEqual(@as(usize, 0), initial_events);
    try std.testing.expectEqual(@as(usize, 0), ctx.read_count);

    // Trigger test_fd
    const val: u64 = 1;
    _ = os_compat.posix.system.write(test_fd, std.mem.asBytes(&val).ptr, 8);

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

test "event_loop: multi-worker pool stop and join without deadlock" {
    const allocator = std.testing.allocator;
    const worker = try WorkerPool.init(allocator, 4);
    defer worker.deinit();

    // Let all 4 workers enter epoll_wait(..., -1) before deinit
    sleepMs(20);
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

test "event_loop: TaskWorkerPool processes >64 tasks with compaction and shrink" {
    const allocator = std.testing.allocator;
    const pool = try TaskWorkerPool.init(allocator, 4);
    defer pool.deinit();

    const TaskCounter = struct {
        done: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

        fn run(ctx_ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            _ = self.done.fetchAdd(1, .acq_rel);
        }
    };

    var counter = TaskCounter{};
    const total_tasks: usize = 200;
    for (0..total_tasks) |_| {
        try pool.submit(TaskCounter.run, &counter);
    }

    var waited_ms: usize = 0;
    while (counter.done.load(.acquire) < total_tasks and waited_ms < 2000) : (waited_ms += 5) {
        sleepMs(5);
    }
    try std.testing.expectEqual(total_tasks, counter.done.load(.acquire));

    // Verify idle queue capacity shrunk back <= 64
    pool.lock.lock();
    const cap = pool.queue.capacity;
    pool.lock.unlock();
    try std.testing.expect(cap <= 64);
}

test "event_loop: stepTimeout(0) returns 0 and unregister shrinks handlers map" {
    const allocator = std.testing.allocator;
    const loop = try EventLoop.init(allocator);
    defer loop.deinit();

    try std.testing.expectEqual(@as(usize, 0), try loop.stepTimeout(0, 0));

    var evfds: [300]os_compat.posix.system.fd_t = undefined;
    var reg_count: usize = 0;
    defer for (evfds[0..reg_count]) |fd| {
        _ = os_compat.posix.system.close(fd);
    };

    const dummyCb = struct {
        fn onEv(_: ?*anyopaque, _: u32) void {}
    }.onEv;

    for (0..evfds.len) |i| {
        const rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        try std.testing.expect(linux.errno(rc) == .SUCCESS);
        evfds[i] = @intCast(rc);
        reg_count = i + 1;
        try loop.register(evfds[i], EPOLLIN, dummyCb, null);
    }

    for (evfds[0..reg_count]) |fd| {
        try loop.unregister(fd);
    }

    loop.lock.lock();
    const cap = loop.handlers.capacity();
    const cnt = loop.handlers.count();
    loop.lock.unlock();
    try std.testing.expectEqual(@as(@TypeOf(cnt), 0), cnt);
    try std.testing.expect(cap <= 64);
}

test "event_loop: unregister inside callback does not deadlock and gen_id increments" {
    const allocator = std.testing.allocator;
    const loop = try EventLoop.init(allocator);
    defer loop.deinit();

    const rc = linux.eventfd(1, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
    try std.testing.expect(linux.errno(rc) == .SUCCESS);
    const fd: os_compat.posix.system.fd_t = @intCast(rc);
    defer _ = os_compat.posix.system.close(fd);

    const Ctx = struct {
        loop: *EventLoop,
        fd: os_compat.posix.system.fd_t,
        ran: bool = false,

        fn onEv(raw: ?*anyopaque, _: u32) void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.ran = true;
            self.loop.unregister(self.fd) catch {};
        }
    };

    var ctx = Ctx{ .loop = loop, .fd = fd };
    const gen_before = loop.next_gen_id;
    try loop.register(fd, EPOLLIN, Ctx.onEv, &ctx);
    try std.testing.expect(loop.next_gen_id > gen_before);
    _ = try loop.stepTimeout(8, 50);
    try std.testing.expect(ctx.ran);

    loop.lock.lock();
    const still_present = loop.handlers.contains(fd);
    loop.lock.unlock();
    try std.testing.expect(!still_present);
}
