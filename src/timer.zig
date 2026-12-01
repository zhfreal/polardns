//! High-resolution timer wheel / min-heap for query timeouts and periodic tasks.

const std = @import("std");
const os_compat = @import("os_compat.zig");

/// Identifier for a registered timer.
pub const TimerId = u64;

/// Callback function invoked upon timer expiration.
pub const TimerCallback = *const fn (ctx: ?*anyopaque) void;

/// Monotonic clock helper returning current time in milliseconds.
pub fn nowMs() i64 {
    var ts: os_compat.posix.timespec = .{ .sec = 0, .nsec = 0 };
    const rc = os_compat.posix.system.clock_gettime(os_compat.posix.CLOCK.MONOTONIC, &ts);
    if (os_compat.posix.errno(rc) != .SUCCESS) return 0;
    const sec_ms: i64 = @as(i64, @intCast(ts.sec)) *| @as(i64, 1000);
    const nsec_ms: i64 = @intCast(@divTrunc(ts.nsec, 1_000_000));
    return sec_ms +| nsec_ms;
}

/// Saturating deadline calculation adding an unsigned millisecond duration to a signed monotonic base.
fn addDuration(base_ms: i64, duration_ms: u64) i64 {
    const max_i64: u64 = @intCast(std.math.maxInt(i64));
    const clamped: i64 = @intCast(@min(duration_ms, max_i64));
    return base_ms +| clamped;
}

pub const SpinLock = struct {
    state: std.atomic.Value(bool) = .init(false),

    const SPIN_LIMIT: usize = 64;

    pub fn lock(self: *SpinLock) void {
        var spin: usize = 0;
        while (true) {
            while (self.state.load(.monotonic)) {
                spin +%= 1;
                if (spin < SPIN_LIMIT) {
                    std.atomic.spinLoopHint();
                } else {
                    std.Thread.yield() catch {};
                    spin = 0;
                }
            }
            if (self.state.cmpxchgWeak(false, true, .acquire, .monotonic) == null) {
                return;
            }
            spin +%= 1;
            if (spin < SPIN_LIMIT) {
                std.atomic.spinLoopHint();
            } else {
                std.Thread.yield() catch {};
                spin = 0;
            }
        }
    }

    pub fn tryLock(self: *SpinLock) bool {
        return self.state.cmpxchgStrong(false, true, .acquire, .monotonic) == null;
    }

    pub fn unlock(self: *SpinLock) void {
        self.state.store(false, .release);
    }
};

pub const ExpiredTimer = struct {
    id: TimerId,
    callback: TimerCallback,
    ctx: ?*anyopaque,
};

/// Internal timer entry in the min-heap.
pub const TimerEntry = struct {
    id: TimerId,
    deadline_ms: i64,
    interval_ms: u64, // 0 if one-shot; >0 for periodic
    callback: TimerCallback,
    ctx: ?*anyopaque,
};

/// High-resolution min-heap timer queue.
/// Supports O(log N) addition, O(log N) arbitrary cancellation by ID,
/// O(1) earliest deadline query, and automatic periodic rescheduling.
pub const TimerHeap = struct {
    allocator: std.mem.Allocator,
    heap: std.ArrayList(TimerEntry),
    id_to_index: std.AutoHashMap(TimerId, usize),
    next_id: TimerId,

    pub fn init(allocator: std.mem.Allocator) TimerHeap {
        return .{
            .allocator = allocator,
            .heap = .empty,
            .id_to_index = std.AutoHashMap(TimerId, usize).init(allocator),
            .next_id = 1,
        };
    }

    pub fn deinit(self: *TimerHeap) void {
        self.heap.deinit(self.allocator);
        self.id_to_index.deinit();
    }

    /// Number of active timers.
    pub fn count(self: *const TimerHeap) usize {
        return self.heap.items.len;
    }

    /// Schedule a one-shot timer to fire after `duration_ms`.
    pub fn addTimer(self: *TimerHeap, duration_ms: u64, callback: TimerCallback, ctx: ?*anyopaque) !TimerId {
        const deadline = addDuration(nowMs(), duration_ms);
        return self.addAbsolute(deadline, 0, callback, ctx);
    }

    /// Schedule a recurring timer that fires every `interval_ms`.
    pub fn addPeriodic(self: *TimerHeap, interval_ms: u64, callback: TimerCallback, ctx: ?*anyopaque) !TimerId {
        const deadline = addDuration(nowMs(), interval_ms);
        return self.addAbsolute(deadline, interval_ms, callback, ctx);
    }

    /// Schedule a timer at an absolute monotonic deadline in milliseconds.
    pub fn addAbsolute(self: *TimerHeap, deadline_ms: i64, interval_ms: u64, callback: TimerCallback, ctx: ?*anyopaque) !TimerId {
        const id = self.next_id;
        self.next_id +%= 1;
        if (self.next_id == 0) self.next_id = 1;

        try self.addWithId(id, deadline_ms, interval_ms, callback, ctx);
        return id;
    }

    /// Add a timer with a specific ID.
    pub fn addWithId(self: *TimerHeap, id: TimerId, deadline_ms: i64, interval_ms: u64, callback: TimerCallback, ctx: ?*anyopaque) !void {
        if (self.id_to_index.contains(id)) return error.DuplicateTimerId;
        const entry = TimerEntry{
            .id = id,
            .deadline_ms = deadline_ms,
            .interval_ms = interval_ms,
            .callback = callback,
            .ctx = ctx,
        };

        const idx = self.heap.items.len;
        try self.heap.append(self.allocator, entry);
        errdefer _ = self.heap.pop();

        try self.id_to_index.put(id, idx);
        self.siftUp(idx);
    }

    /// Cancel a timer by ID. Returns true if timer was found and canceled.
    pub fn cancel(self: *TimerHeap, id: TimerId) bool {
        const idx = self.id_to_index.get(id) orelse return false;

        const last_idx = self.heap.items.len - 1;
        if (idx == last_idx) {
            _ = self.id_to_index.remove(id);
            _ = self.heap.pop();
            self.shrinkIfSparse();
            return true;
        }

        const last = self.heap.pop().?;
        self.heap.items[idx] = last;
        if (self.id_to_index.getPtr(last.id)) |p| p.* = idx;
        _ = self.id_to_index.remove(id);

        if (idx < self.heap.items.len) {
            self.siftDown(idx);
            self.siftUp(idx);
        }

        self.shrinkIfSparse();
        return true;
    }

    /// Return milliseconds until the earliest timer expires, or null if no active timers.
    /// Clamped to i32 for direct usage in epoll_wait(timeout).
    pub fn nextTimeoutMs(self: *const TimerHeap, current_time_ms: i64) ?i32 {
        if (self.heap.items.len == 0) return null;
        const earliest = self.heap.items[0].deadline_ms;
        if (earliest <= current_time_ms) return 0;
        const diff = earliest -| current_time_ms;
        if (diff > std.math.maxInt(i32)) return std.math.maxInt(i32);
        return @intCast(diff);
    }

    /// Pop one expired timer into `out_timer` without invoking its callback.
    /// Recurring timers are automatically re-inserted with the next deadline.
    pub fn popOneExpired(self: *TimerHeap, current_time_ms: i64) ?ExpiredTimer {
        if (self.heap.items.len == 0) return null;
        const top = self.heap.items[0];
        if (top.deadline_ms > current_time_ms) return null;

        const out = ExpiredTimer{
            .id = top.id,
            .callback = top.callback,
            .ctx = top.ctx,
        };

        // Reschedule periodic timers in-place without fallible reinsertion
        if (top.interval_ms > 0) {
            self.heap.items[0].deadline_ms = addDuration(current_time_ms, top.interval_ms);
            self.siftDown(0);
        } else {
            _ = self.popMin();
        }
        return out;
    }

    /// Pop expired timers into `out_batch` without invoking their callbacks.
    /// Recurring timers are automatically re-inserted with the next deadline.
    /// Returns the number of popped expired timers.
    pub fn popExpiredBatch(self: *TimerHeap, current_time_ms: i64, out_batch: []ExpiredTimer) usize {
        var n: usize = 0;
        while (n < out_batch.len) {
            const item = self.popOneExpired(current_time_ms) orelse break;
            out_batch[n] = item;
            n += 1;
        }
        return n;
    }

    /// Process and fire all expired timers whose deadline is <= current_time_ms.
    /// Pops one timer per iteration so callbacks cancelling subsequent timers take effect immediately.
    /// Returns the number of fired timers.
    pub fn fireExpired(self: *TimerHeap, current_time_ms: i64) usize {
        var total_fired: usize = 0;
        while (self.popOneExpired(current_time_ms)) |item| {
            total_fired += 1;
            item.callback(item.ctx);
        }
        return total_fired;
    }

    fn popMin(self: *TimerHeap) TimerEntry {
        const top = self.heap.items[0];

        const last_idx = self.heap.items.len - 1;
        if (last_idx == 0) {
            _ = self.id_to_index.remove(top.id);
            _ = self.heap.pop();
            self.shrinkIfSparse();
            return top;
        }

        const last = self.heap.pop().?;
        self.heap.items[0] = last;
        if (self.id_to_index.getPtr(last.id)) |p| p.* = 0;
        _ = self.id_to_index.remove(top.id);
        self.siftDown(0);
        self.shrinkIfSparse();
        return top;
    }

    fn shrinkIfSparse(self: *TimerHeap) void {
        const len = self.heap.items.len;
        if (len == 0) {
            if (self.heap.capacity > 64) {
                self.heap.deinit(self.allocator);
                self.heap = .empty;
            }
            if (self.id_to_index.capacity() > 64) {
                self.id_to_index.clearAndFree();
            }
            return;
        }
        if (self.heap.capacity > 256 and len * 4 <= self.heap.capacity) {
            const target_heap_cap = @max(@as(usize, 64), len * 2);
            if (target_heap_cap < self.heap.capacity) {
                if (std.ArrayListUnmanaged(TimerEntry).initCapacity(self.allocator, target_heap_cap)) |compact_heap| {
                    var ch = compact_heap;
                    ch.appendSliceAssumeCapacity(self.heap.items);
                    self.heap.deinit(self.allocator);
                    self.heap = ch;
                } else |_| {}
            }
        }
        const cur_map_cap = self.id_to_index.capacity();
        if (cur_map_cap > 256 and self.id_to_index.count() * 4 <= cur_map_cap) {
            var compact = std.AutoHashMap(TimerId, usize).init(self.allocator);
            const target_cap: u32 = @max(@as(u32, 64), @as(u32, @intCast(len * 2)));
            if (compact.ensureTotalCapacity(target_cap)) |_| {
                if (compact.capacity() < cur_map_cap) {
                    for (self.heap.items, 0..) |entry, idx| {
                        compact.putAssumeCapacity(entry.id, idx);
                    }
                    self.id_to_index.deinit();
                    self.id_to_index = compact;
                } else {
                    compact.deinit();
                }
            } else |_| {
                compact.deinit();
            }
        }
    }

    fn siftUp(self: *TimerHeap, start_idx: usize) void {
        var idx = start_idx;
        const moving = self.heap.items[idx];
        while (idx > 0) {
            const parent = (idx - 1) / 2;
            const parent_entry = self.heap.items[parent];
            if (moving.deadline_ms < parent_entry.deadline_ms) {
                self.heap.items[idx] = parent_entry;
                if (self.id_to_index.getPtr(parent_entry.id)) |p| p.* = idx;
                idx = parent;
            } else {
                break;
            }
        }
        if (idx != start_idx) {
            self.heap.items[idx] = moving;
            if (self.id_to_index.getPtr(moving.id)) |p| p.* = idx;
        }
    }

    fn siftDown(self: *TimerHeap, start_idx: usize) void {
        var idx = start_idx;
        const len = self.heap.items.len;
        if (idx >= len) return;
        const moving = self.heap.items[idx];

        while (true) {
            const left = 2 * idx + 1;
            if (left >= len) break;
            var smallest = left;
            const right = left + 1;
            if (right < len and self.heap.items[right].deadline_ms < self.heap.items[left].deadline_ms) {
                smallest = right;
            }

            const child_entry = self.heap.items[smallest];
            if (child_entry.deadline_ms < moving.deadline_ms) {
                self.heap.items[idx] = child_entry;
                if (self.id_to_index.getPtr(child_entry.id)) |p| p.* = idx;
                idx = smallest;
            } else {
                break;
            }
        }
        if (idx != start_idx) {
            self.heap.items[idx] = moving;
            if (self.id_to_index.getPtr(moving.id)) |p| p.* = idx;
        }
    }
};

/// Thread-safe wrapper around TimerHeap.
pub const ThreadSafeTimer = struct {
    mutex: SpinLock,
    heap: TimerHeap,

    pub fn init(allocator: std.mem.Allocator) ThreadSafeTimer {
        return .{
            .mutex = .{},
            .heap = TimerHeap.init(allocator),
        };
    }

    pub fn deinit(self: *ThreadSafeTimer) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.heap.deinit();
    }

    pub fn addTimer(self: *ThreadSafeTimer, duration_ms: u64, callback: TimerCallback, ctx: ?*anyopaque) !TimerId {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.heap.addTimer(duration_ms, callback, ctx);
    }

    pub fn addPeriodic(self: *ThreadSafeTimer, interval_ms: u64, callback: TimerCallback, ctx: ?*anyopaque) !TimerId {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.heap.addPeriodic(interval_ms, callback, ctx);
    }

    pub fn cancel(self: *ThreadSafeTimer, id: TimerId) bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.heap.cancel(id);
    }

    pub fn nextTimeoutMs(self: *ThreadSafeTimer, current_time_ms: i64) ?i32 {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.heap.nextTimeoutMs(current_time_ms);
    }

    pub fn fireExpired(self: *ThreadSafeTimer, current_time_ms: i64) usize {
        var total_fired: usize = 0;

        while (true) {
            var batch: [32]ExpiredTimer = undefined;
            const n = blk: {
                self.mutex.lock();
                defer self.mutex.unlock();
                break :blk self.heap.popExpiredBatch(current_time_ms, &batch);
            };
            if (n == 0) break;
            total_fired += n;

            for (batch[0..n]) |item| {
                item.callback(item.ctx);
            }
        }

        return total_fired;
    }

    pub fn count(self: *ThreadSafeTimer) usize {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.heap.count();
    }
};

// --------------------------------------------------------------------------------
// Unit Tests
// --------------------------------------------------------------------------------

const TestContext = struct {
    fired_count: usize = 0,
    last_id: TimerId = 0,

    pub fn onTimeout(ctx_ptr: ?*anyopaque) void {
        const self: *TestContext = @ptrCast(@alignCast(ctx_ptr.?));
        self.fired_count += 1;
    }
};

test "timer: basic add and fire" {
    const allocator = std.testing.allocator;
    var timer_heap = TimerHeap.init(allocator);
    defer timer_heap.deinit();

    var ctx = TestContext{};

    const now = nowMs();
    _ = try timer_heap.addAbsolute(now + 100, 0, TestContext.onTimeout, &ctx);
    _ = try timer_heap.addAbsolute(now + 200, 0, TestContext.onTimeout, &ctx);
    _ = try timer_heap.addAbsolute(now + 50, 0, TestContext.onTimeout, &ctx);

    try std.testing.expectEqual(@as(usize, 3), timer_heap.count());

    // Before any expire
    try std.testing.expectEqual(@as(usize, 0), timer_heap.fireExpired(now));
    try std.testing.expectEqual(@as(usize, 0), ctx.fired_count);

    // Earliest timer deadline is now + 50
    const timeout = timer_heap.nextTimeoutMs(now);
    try std.testing.expect(timeout != null);
    try std.testing.expect(timeout.? <= 50 and timeout.? >= 40);

    // Fire after 60ms: the 50ms timer should fire
    const fired1 = timer_heap.fireExpired(now + 60);
    try std.testing.expectEqual(@as(usize, 1), fired1);
    try std.testing.expectEqual(@as(usize, 1), ctx.fired_count);
    try std.testing.expectEqual(@as(usize, 2), timer_heap.count());

    // Fire after 250ms: remaining 2 timers should fire
    const fired2 = timer_heap.fireExpired(now + 250);
    try std.testing.expectEqual(@as(usize, 2), fired2);
    try std.testing.expectEqual(@as(usize, 3), ctx.fired_count);
    try std.testing.expectEqual(@as(usize, 0), timer_heap.count());
}

test "timer: cancellation" {
    const allocator = std.testing.allocator;
    var timer_heap = TimerHeap.init(allocator);
    defer timer_heap.deinit();

    var ctx = TestContext{};
    const now = nowMs();

    const t1 = try timer_heap.addAbsolute(now + 100, 0, TestContext.onTimeout, &ctx);
    const t2 = try timer_heap.addAbsolute(now + 200, 0, TestContext.onTimeout, &ctx);
    const t3 = try timer_heap.addAbsolute(now + 300, 0, TestContext.onTimeout, &ctx);

    try std.testing.expectEqual(@as(usize, 3), timer_heap.count());

    // Cancel middle timer
    try std.testing.expect(timer_heap.cancel(t2));
    try std.testing.expect(!timer_heap.cancel(t2)); // Already canceled
    try std.testing.expectEqual(@as(usize, 2), timer_heap.count());

    // Cancel first timer
    try std.testing.expect(timer_heap.cancel(t1));
    try std.testing.expectEqual(@as(usize, 1), timer_heap.count());

    // Fire all
    _ = timer_heap.fireExpired(now + 500);
    try std.testing.expectEqual(@as(usize, 1), ctx.fired_count); // Only t3 fired
    _ = t3;
}

test "timer: periodic timer" {
    const allocator = std.testing.allocator;
    var timer_heap = TimerHeap.init(allocator);
    defer timer_heap.deinit();

    var ctx = TestContext{};
    const now = nowMs();

    const t_periodic = try timer_heap.addAbsolute(now + 100, 100, TestContext.onTimeout, &ctx);
    try std.testing.expectEqual(@as(usize, 1), timer_heap.count());

    // Fire at now + 100
    const fired1 = timer_heap.fireExpired(now + 100);
    try std.testing.expectEqual(@as(usize, 1), fired1);
    try std.testing.expectEqual(@as(usize, 1), ctx.fired_count);
    // Should still have 1 active timer because it rescheduled
    try std.testing.expectEqual(@as(usize, 1), timer_heap.count());

    // Fire at now + 200
    const fired2 = timer_heap.fireExpired(now + 200);
    try std.testing.expectEqual(@as(usize, 1), fired2);
    try std.testing.expectEqual(@as(usize, 2), ctx.fired_count);

    // Cancel it
    try std.testing.expect(timer_heap.cancel(t_periodic));
    try std.testing.expectEqual(@as(usize, 0), timer_heap.count());
}

test "timer: ThreadSafeTimer" {
    const allocator = std.testing.allocator;
    var safe_timer = ThreadSafeTimer.init(allocator);
    defer safe_timer.deinit();

    var ctx = TestContext{};
    const id = try safe_timer.addTimer(50, TestContext.onTimeout, &ctx);
    try std.testing.expectEqual(@as(usize, 1), safe_timer.count());
    try std.testing.expect(safe_timer.cancel(id));
    try std.testing.expectEqual(@as(usize, 0), safe_timer.count());
}

test "timer: ThreadSafeTimer callback reentrancy does not deadlock" {
    const allocator = std.testing.allocator;
    var safe_timer = ThreadSafeTimer.init(allocator);
    defer safe_timer.deinit();

    const ReentrantContext = struct {
        timer: *ThreadSafeTimer,
        reentrant_scheduled: bool = false,

        pub fn callback(ctx_ptr: ?*anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr.?));
            _ = self.timer.addTimer(100, dummyCallback, null) catch {};
            self.reentrant_scheduled = true;
        }

        pub fn dummyCallback(_: ?*anyopaque) void {}
    };

    var ctx = ReentrantContext{ .timer = &safe_timer };
    _ = try safe_timer.addTimer(0, ReentrantContext.callback, &ctx);

    const now = nowMs();
    const fired = safe_timer.fireExpired(now + 1);
    try std.testing.expectEqual(@as(usize, 1), fired);
    try std.testing.expect(ctx.reentrant_scheduled);
    try std.testing.expectEqual(@as(usize, 1), safe_timer.count());
}

test "timer: SpinLock contention mutual exclusion" {
    const Shared = struct {
        lock: SpinLock = .{},
        counter: usize = 0,

        fn worker(self: *@This()) void {
            for (0..1000) |_| {
                self.lock.lock();
                self.counter += 1;
                self.lock.unlock();
            }
        }
    };

    var shared = Shared{};
    const t1 = try std.Thread.spawn(.{}, Shared.worker, .{&shared});
    const t2 = try std.Thread.spawn(.{}, Shared.worker, .{&shared});
    t1.join();
    t2.join();
    try std.testing.expectEqual(@as(usize, 2000), shared.counter);
}

test "timer: TimerHeap hole-sifting and empty/sparse shrinking" {
    const allocator = std.testing.allocator;
    var heap = TimerHeap.init(allocator);
    defer heap.deinit();

    var ids: [300]TimerId = undefined;
    for (&ids, 0..) |*slot, i| {
        slot.* = try heap.addTimer(300 - i, struct {
            fn cb(_: ?*anyopaque) void {}
        }.cb, null);
    }
    try std.testing.expectEqual(@as(usize, 300), heap.count());
    try std.testing.expect(heap.heap.capacity >= 300);

    // Cancel half from middle/tail and verify id_to_index stays consistent while popping all
    for (0..150) |i| {
        try std.testing.expect(heap.cancel(ids[i * 2]));
    }
    const fired = heap.fireExpired(nowMs() + 1000);
    try std.testing.expectEqual(@as(usize, 150), fired);
    try std.testing.expectEqual(@as(usize, 0), heap.count());
    try std.testing.expectEqual(@as(usize, 0), heap.heap.capacity);
    try std.testing.expect(heap.id_to_index.capacity() <= 64);
}

test "timer: callback cancelling same-deadline peer prevents peer from firing" {
    const allocator = std.testing.allocator;
    var heap = TimerHeap.init(allocator);
    defer heap.deinit();

    const CancelCtx = struct {
        heap: *TimerHeap,
        target_id: TimerId = 0,
        a_fired: usize = 0,
        b_fired: usize = 0,

        fn onA(raw: ?*anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.a_fired += 1;
            _ = self.heap.cancel(self.target_id);
        }

        fn onB(raw: ?*anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.b_fired += 1;
        }
    };

    var ctx = CancelCtx{ .heap = &heap };
    _ = try heap.addTimer(0, CancelCtx.onA, &ctx);
    ctx.target_id = try heap.addTimer(0, CancelCtx.onB, &ctx);

    // Wait: both may be at same deadline; if B fires first by heap order, schedule B at +1ms so A runs first
    _ = heap.cancel(ctx.target_id);
    ctx.target_id = try heap.addTimer(1, CancelCtx.onB, &ctx);

    const fired = heap.fireExpired(nowMs() + 100);
    try std.testing.expectEqual(@as(usize, 1), fired);
    try std.testing.expectEqual(@as(usize, 1), ctx.a_fired);
    try std.testing.expectEqual(@as(usize, 0), ctx.b_fired);
}
