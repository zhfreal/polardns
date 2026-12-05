//! EWMA Round-Trip Time (RTT) tracking, failure penalties, and health probing.

const std = @import("std");
const os_compat = @import("../os_compat.zig");

pub const DEFAULT_UNMEASURED_RTT_MS: u32 = 10;
pub const RTT_EMA_WEIGHT_PREV: f32 = 0.8;
pub const RTT_EMA_WEIGHT_CURR: f32 = 0.2;
pub const DEFAULT_ALPHA: f64 = 0.2;
pub const DEFAULT_RTT_FAILURE_PENALTY_MS: u32 = 1000;
pub const FAILURE_PENALTY_MS: u32 = DEFAULT_RTT_FAILURE_PENALTY_MS;
pub const MAX_RTT_PENALTY_MS: u32 = 5000;
pub const DEFAULT_RTT_PROBE_TIMEOUT_MS: u64 = 2000;
pub const DEFAULT_RTT_PROBE_INTERVAL_SECS: u64 = 60;

const WRITE_LOCKED_BIT: u32 = 0x8000_0000;
const WRITER_PENDING_BIT: u32 = 0x4000_0000;
const READER_MASK: u32 = 0x3fff_ffff;
const SPIN_LIMIT: usize = 64;
const MAX_RTT_ENTRIES: usize = 4096;

const RttEntry = struct {
    state: os_compat.Atomic64(u64), // bits 0..31: rtt_ms (u32), bit 32: penalized, bits 33..63: update seq (u31)

    inline fn init(rtt_ms: u32, penalized: bool, seq: u31) RttEntry {
        return .{ .state = .init(pack(rtt_ms, penalized, seq)) };
    }

    inline fn pack(rtt_ms: u32, penalized: bool, seq: u31) u64 {
        return @as(u64, rtt_ms) |
            (if (penalized) (@as(u64, 1) << 32) else 0) |
            (@as(u64, seq) << 33);
    }

    inline fn unpackRtt(val: u64) u32 {
        return @truncate(val);
    }

    inline fn unpackPenalized(val: u64) bool {
        return ((val >> 32) & 1) != 0;
    }

    inline fn unpackSeq(val: u64) u31 {
        return @truncate(val >> 33);
    }

    inline fn getRtt(self: *const RttEntry) u32 {
        return unpackRtt(self.state.load(.acquire));
    }
};

inline fn clampRoundToU32(val: f64) u32 {
    const r = @round(val);
    if (!(r > 0.0)) return 0;
    const max_u32_f: f64 = @floatFromInt(std.math.maxInt(u32));
    if (r >= max_u32_f) return std.math.maxInt(u32);
    return @intFromFloat(r);
}

/// Atomic EWMA RTT Tracker for upstream endpoints.
pub const RttTracker = struct {
    allocator: std.mem.Allocator,
    rtts: std.StringHashMapUnmanaged(RttEntry),
    rwlock: std.atomic.Value(u32), // bit 31: write locked, bit 30: writer pending, bits 0..29: reader count
    seq: std.atomic.Value(u32) = .init(1),
    alpha: f64 = DEFAULT_ALPHA,
    failure_penalty_ms: u32 = FAILURE_PENALTY_MS,

    pub fn init(allocator: std.mem.Allocator) RttTracker {
        return .{
            .allocator = allocator,
            .rtts = .empty,
            .rwlock = .init(0),
            .alpha = DEFAULT_ALPHA,
            .failure_penalty_ms = FAILURE_PENALTY_MS,
        };
    }

    pub fn setTuning(self: *RttTracker, rtt_samples: u32, failure_penalty_ms: u32) void {
        self.lockWrite();
        defer self.unlockWrite();
        self.alpha = 2.0 / (@as(f64, @floatFromInt(@max(1, rtt_samples))) + 1.0);
        self.failure_penalty_ms = failure_penalty_ms;
    }

    pub fn deinit(self: *RttTracker) void {
        var it = self.rtts.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
        }
        self.rtts.deinit(self.allocator);
    }

    fn lockRead(self: *RttTracker) void {
        var spins: usize = 0;
        while (true) {
            const val = self.rwlock.load(.monotonic);
            if ((val & (WRITE_LOCKED_BIT | WRITER_PENDING_BIT)) == 0 and (val & READER_MASK) < READER_MASK) {
                if (self.rwlock.cmpxchgWeak(val, val + 1, .acquire, .monotonic) == null) {
                    return;
                }
            }
            spins += 1;
            if (spins >= SPIN_LIMIT) {
                std.Thread.yield() catch {};
                spins = 0;
            } else {
                std.atomic.spinLoopHint();
            }
        }
    }

    fn unlockRead(self: *RttTracker) void {
        _ = self.rwlock.fetchSub(1, .release);
    }

    fn lockWrite(self: *RttTracker) void {
        var spins: usize = 0;
        while (true) {
            const val = self.rwlock.load(.monotonic);
            if ((val & (WRITE_LOCKED_BIT | READER_MASK)) == 0) {
                if (self.rwlock.cmpxchgWeak(val, WRITE_LOCKED_BIT, .acquire, .monotonic) == null) {
                    return;
                }
            } else if ((val & WRITER_PENDING_BIT) == 0) {
                // Block new readers while waiting for active readers/writer to drain.
                _ = self.rwlock.cmpxchgWeak(val, val | WRITER_PENDING_BIT, .monotonic, .monotonic);
            }
            spins += 1;
            if (spins >= SPIN_LIMIT) {
                std.Thread.yield() catch {};
                spins = 0;
            } else {
                std.atomic.spinLoopHint();
            }
        }
    }

    fn unlockWrite(self: *RttTracker) void {
        _ = self.rwlock.fetchAnd(~WRITE_LOCKED_BIT, .release);
    }

    /// Retrieve the estimated RTT for an upstream in milliseconds.
    pub fn getRtt(self: *RttTracker, upstream: []const u8) u32 {
        self.lockRead();
        defer self.unlockRead();

        return if (self.rtts.getPtr(upstream)) |e| e.getRtt() else DEFAULT_UNMEASURED_RTT_MS;
    }

    /// Retrieve RTTs for multiple upstreams into an output slice.
    pub fn getRtts(self: *RttTracker, upstreams: []const []const u8, out_rtts: []u32) void {
        self.lockRead();
        defer self.unlockRead();

        const count = @min(upstreams.len, out_rtts.len);
        for (0..count) |i| {
            out_rtts[i] = if (self.rtts.getPtr(upstreams[i])) |e| e.getRtt() else DEFAULT_UNMEASURED_RTT_MS;
        }
    }

    inline fn nextSeq(self: *RttTracker) u31 {
        return @truncate(self.seq.fetchAdd(1, .monotonic));
    }

    fn updateSuccessEntry(entry_ptr: *RttEntry, alpha: f64, failure_penalty_ms: u32, measured_rtt_ms: u32, seq: u31) void {
        var curr_state = entry_ptr.state.load(.acquire);
        while (true) {
            var base_rtt = RttEntry.unpackRtt(curr_state);
            const was_penalized = RttEntry.unpackPenalized(curr_state);
            if (measured_rtt_ms < failure_penalty_ms and
                (base_rtt > failure_penalty_ms or (was_penalized and base_rtt > measured_rtt_ms)))
            {
                base_rtt /= 2;
            }
            const old = @as(f64, @floatFromInt(base_rtt));
            const curr = @as(f64, @floatFromInt(measured_rtt_ms));
            const new_rtt = clampRoundToU32(old * (1.0 - alpha) + curr * alpha);
            const clear_thresh = @max(measured_rtt_ms +| (measured_rtt_ms / 2), DEFAULT_UNMEASURED_RTT_MS *| 2);
            const new_penalized = if (was_penalized and new_rtt <= clear_thresh) false else was_penalized;
            const next_state = RttEntry.pack(new_rtt, new_penalized, seq);
            if (entry_ptr.state.cmpxchgWeak(curr_state, next_state, .acq_rel, .acquire)) |actual| {
                curr_state = actual;
                continue;
            }
            return;
        }
    }

    fn updateFailureEntry(entry_ptr: *RttEntry, failure_penalty_ms: u32, seq: u31) void {
        var curr_state = entry_ptr.state.load(.acquire);
        while (true) {
            const base_rtt = RttEntry.unpackRtt(curr_state);
            const sum = base_rtt +| failure_penalty_ms;
            const next_state = RttEntry.pack(@min(sum, MAX_RTT_PENALTY_MS), true, seq);
            if (entry_ptr.state.cmpxchgWeak(curr_state, next_state, .acq_rel, .acquire)) |actual| {
                curr_state = actual;
                continue;
            }
            return;
        }
    }

    fn evictOneLocked(self: *RttTracker) void {
        const now_seq: u31 = @truncate(self.seq.load(.monotonic));
        var best_key_ptr: ?*[]const u8 = null;
        var max_age: u31 = 0;
        var it = self.rtts.iterator();
        while (it.next()) |entry| {
            const age = now_seq -% RttEntry.unpackSeq(entry.value_ptr.state.load(.monotonic));
            if (best_key_ptr == null or age >= max_age) {
                max_age = age;
                best_key_ptr = entry.key_ptr;
            }
        }
        if (best_key_ptr) |kp| {
            const key = kp.*;
            self.rtts.removeByPtr(kp);
            self.allocator.free(key);
        }
    }

    /// Record a successful resolution with measured latency in milliseconds.
    /// Updates RTT via Exponentially Weighted Moving Average using self.alpha.
    pub fn recordSuccess(self: *RttTracker, upstream: []const u8, measured_rtt_ms: u32) !void {
        const s = self.nextSeq();
        {
            self.lockRead();
            defer self.unlockRead();
            if (self.rtts.getPtr(upstream)) |entry_ptr| {
                updateSuccessEntry(entry_ptr, self.alpha, self.failure_penalty_ms, measured_rtt_ms, s);
                return;
            }
        }

        self.lockWrite();
        defer self.unlockWrite();

        if (self.rtts.getPtr(upstream)) |entry_ptr| {
            updateSuccessEntry(entry_ptr, self.alpha, self.failure_penalty_ms, measured_rtt_ms, s);
            return;
        }

        if (self.rtts.count() >= MAX_RTT_ENTRIES) {
            self.evictOneLocked();
        }

        const key_copy = try self.allocator.dupe(u8, upstream);
        errdefer self.allocator.free(key_copy);

        const initial = clampRoundToU32(
            @as(f64, @floatFromInt(DEFAULT_UNMEASURED_RTT_MS)) * (1.0 - self.alpha) +
                @as(f64, @floatFromInt(measured_rtt_ms)) * self.alpha,
        );
        try self.rtts.put(self.allocator, key_copy, RttEntry.init(initial, false, s));
    }

    /// Record a resolution failure. Adds failure penalty (+self.failure_penalty_ms up to 5000ms max).
    pub fn recordFailure(self: *RttTracker, upstream: []const u8) !void {
        const s = self.nextSeq();
        {
            self.lockRead();
            defer self.unlockRead();
            if (self.rtts.getPtr(upstream)) |entry_ptr| {
                updateFailureEntry(entry_ptr, self.failure_penalty_ms, s);
                return;
            }
        }

        self.lockWrite();
        defer self.unlockWrite();

        if (self.rtts.getPtr(upstream)) |entry_ptr| {
            updateFailureEntry(entry_ptr, self.failure_penalty_ms, s);
            return;
        }

        if (self.rtts.count() >= MAX_RTT_ENTRIES) {
            self.evictOneLocked();
        }

        const key_copy = try self.allocator.dupe(u8, upstream);
        errdefer self.allocator.free(key_copy);

        const initial = DEFAULT_UNMEASURED_RTT_MS +| self.failure_penalty_ms;
        try self.rtts.put(self.allocator, key_copy, RttEntry.init(@min(initial, MAX_RTT_PENALTY_MS), true, s));
    }

    fn sortByRttImpl(
        self: *RttTracker,
        comptime T: type,
        items: []T,
        comptime Context: type,
        ctx: Context,
        comptime getKey: *const fn (c: Context, item: T, buf: []u8) []const u8,
        rnd: ?std.Random,
    ) void {
        if (items.len <= 1) return;

        // Shuffle first if random generator provided to break equal-RTT ties fairly
        if (rnd) |r| {
            r.shuffle(T, items);
        }

        const Snapshot = struct {
            rtt: u32,
            idx: usize,
        };

        var stack_snaps: [64]Snapshot = undefined;
        var heap_snaps: ?[]Snapshot = null;
        defer if (heap_snaps) |hs| self.allocator.free(hs);

        const snaps_opt: ?[]Snapshot = if (items.len <= stack_snaps.len)
            stack_snaps[0..items.len]
        else blk: {
            heap_snaps = self.allocator.alloc(Snapshot, items.len) catch null;
            break :blk heap_snaps;
        };

        if (snaps_opt) |snaps| {
            {
                self.lockRead();
                defer self.unlockRead();

                var key_buf: [512]u8 = undefined;
                for (items, 0..) |item, i| {
                    const key = getKey(ctx, item, &key_buf);
                    snaps[i] = .{
                        .rtt = if (self.rtts.getPtr(key)) |e| e.getRtt() else DEFAULT_UNMEASURED_RTT_MS,
                        .idx = i,
                    };
                }
            }

            std.mem.sort(Snapshot, snaps, {}, struct {
                pub fn lessThan(_: void, a: Snapshot, b: Snapshot) bool {
                    if (a.rtt != b.rtt) return a.rtt < b.rtt;
                    return a.idx < b.idx;
                }
            }.lessThan);

            for (0..items.len) |i| {
                if (snaps[i].idx == i) continue;
                const tmp = items[i];
                var curr = i;
                while (true) {
                    const next = snaps[curr].idx;
                    snaps[curr].idx = curr;
                    if (next == i) {
                        items[curr] = tmp;
                        break;
                    }
                    items[curr] = items[next];
                    curr = next;
                }
            }
            return;
        }

        // OOM fallback for >64 items: hold a single read lock across the sort
        self.lockRead();
        defer self.unlockRead();

        const Sorter = struct {
            tracker: *RttTracker,
            kctx: Context,

            pub fn lessThan(s: @This(), a: T, b: T) bool {
                var buf_a: [512]u8 = undefined;
                var buf_b: [512]u8 = undefined;
                const rtt_a = if (s.tracker.rtts.getPtr(getKey(s.kctx, a, &buf_a))) |e| e.getRtt() else DEFAULT_UNMEASURED_RTT_MS;
                const rtt_b = if (s.tracker.rtts.getPtr(getKey(s.kctx, b, &buf_b))) |e| e.getRtt() else DEFAULT_UNMEASURED_RTT_MS;
                return rtt_a < rtt_b;
            }
        };

        std.mem.sort(T, items, Sorter{ .tracker = self, .kctx = ctx }, Sorter.lessThan);
    }

    /// Sort items in-place ascending by RTT.
    /// Equal-RTT items are randomized using pseudo-random tie-breaking.
    pub fn sortByRtt(
        self: *RttTracker,
        comptime T: type,
        items: []T,
        key_fn: *const fn (item: T) []const u8,
        rnd: ?std.Random,
    ) void {
        const Adapter = struct {
            fn call(kfn: *const fn (item: T) []const u8, item: T, _: []u8) []const u8 {
                return kfn(item);
            }
        };
        self.sortByRttImpl(T, items, *const fn (item: T) []const u8, key_fn, Adapter.call, rnd);
    }

    /// Sort an array of items by their tracked RTT ascending using a stack buffer
    /// inside a single read-lock snapshot pass so dynamic key formatters never return dangling slices.
    pub fn sortByRttWithBuf(
        self: *RttTracker,
        comptime T: type,
        items: []T,
        key_fn: *const fn (item: T, buf: []u8) []const u8,
        rnd: ?std.Random,
    ) void {
        const Adapter = struct {
            fn call(kfn: *const fn (item: T, buf: []u8) []const u8, item: T, buf: []u8) []const u8 {
                return kfn(item, buf);
            }
        };
        self.sortByRttImpl(T, items, *const fn (item: T, buf: []u8) []const u8, key_fn, Adapter.call, rnd);
    }
};

/// Health probe callback type: returns measured latency in ms on success, or null on failure.
pub const ProbeFn = *const fn (ctx: ?*anyopaque, upstream: []const u8) ?u32;

/// Run active RTT health probe across an array of upstream endpoints.
pub fn probeAll(
    tracker: *RttTracker,
    upstreams: []const []const u8,
    probe_fn: ProbeFn,
    ctx: ?*anyopaque,
) void {
    for (upstreams) |up| {
        if (probe_fn(ctx, up)) |measured_latency| {
            tracker.recordSuccess(up, measured_latency) catch {};
        } else {
            tracker.recordFailure(up) catch {};
        }
    }
}

// --------------------------------------------------------------------------------
// Unit Tests
// --------------------------------------------------------------------------------

test "rtt: default unmeasured value" {
    const allocator = std.testing.allocator;
    var tracker = RttTracker.init(allocator);
    defer tracker.deinit();

    try std.testing.expectEqual(DEFAULT_UNMEASURED_RTT_MS, tracker.getRtt("8.8.8.8:53"));
    try std.testing.expectEqual(DEFAULT_UNMEASURED_RTT_MS, tracker.getRtt("1.1.1.1:53"));
}

test "rtt: recordSuccess EWMA formula" {
    const allocator = std.testing.allocator;
    var tracker = RttTracker.init(allocator);
    defer tracker.deinit();

    // First measurement: (10 * 0.8) + (50 * 0.2) = 8 + 10 = 18
    try tracker.recordSuccess("8.8.8.8:53", 50);
    try std.testing.expectEqual(@as(u32, 18), tracker.getRtt("8.8.8.8:53"));

    // Second measurement: (18 * 0.8) + (20 * 0.2) = 14.4 + 4 = 18.4 -> 18
    try tracker.recordSuccess("8.8.8.8:53", 20);
    try std.testing.expectEqual(@as(u32, 18), tracker.getRtt("8.8.8.8:53"));

    // Third measurement: (18 * 0.8) + (100 * 0.2) = 14.4 + 20 = 34.4 -> 34
    try tracker.recordSuccess("8.8.8.8:53", 100);
    try std.testing.expectEqual(@as(u32, 34), tracker.getRtt("8.8.8.8:53"));
}

test "rtt: recordFailure penalties and clamp to max" {
    const allocator = std.testing.allocator;
    var tracker = RttTracker.init(allocator);
    defer tracker.deinit();

    // First failure: 10 + 1000 = 1010
    try tracker.recordFailure("1.1.1.1:53");
    try std.testing.expectEqual(@as(u32, 1010), tracker.getRtt("1.1.1.1:53"));

    // Subsequent failures add 1000ms each
    try tracker.recordFailure("1.1.1.1:53");
    try std.testing.expectEqual(@as(u32, 2010), tracker.getRtt("1.1.1.1:53"));

    try tracker.recordFailure("1.1.1.1:53");
    try std.testing.expectEqual(@as(u32, 3010), tracker.getRtt("1.1.1.1:53"));

    try tracker.recordFailure("1.1.1.1:53");
    try std.testing.expectEqual(@as(u32, 4010), tracker.getRtt("1.1.1.1:53"));

    // Clamps at MAX_RTT_PENALTY_MS (5000)
    try tracker.recordFailure("1.1.1.1:53");
    try std.testing.expectEqual(@as(u32, 5000), tracker.getRtt("1.1.1.1:53"));

    try tracker.recordFailure("1.1.1.1:53");
    try std.testing.expectEqual(@as(u32, 5000), tracker.getRtt("1.1.1.1:53"));
}

test "rtt: sortByRtt" {
    const allocator = std.testing.allocator;
    var tracker = RttTracker.init(allocator);
    defer tracker.deinit();

    try tracker.recordSuccess("fast.dns", 5);
    try tracker.recordSuccess("medium.dns", 40);
    try tracker.recordFailure("slow.dns");

    const Helper = struct {
        fn getKey(s: []const u8) []const u8 {
            return s;
        }
    };

    var list = [_][]const u8{ "slow.dns", "fast.dns", "medium.dns" };
    tracker.sortByRtt([]const u8, &list, Helper.getKey, null);

    try std.testing.expectEqualStrings("fast.dns", list[0]);
    try std.testing.expectEqualStrings("medium.dns", list[1]);
    try std.testing.expectEqualStrings("slow.dns", list[2]);
}

test "rtt: probeAll" {
    const allocator = std.testing.allocator;
    var tracker = RttTracker.init(allocator);
    defer tracker.deinit();

    const MockProbe = struct {
        fn probe(_: ?*anyopaque, up: []const u8) ?u32 {
            if (std.mem.eql(u8, up, "online.dns")) return 25;
            return null; // offline
        }
    };

    const upstreams = [_][]const u8{ "online.dns", "offline.dns" };
    probeAll(&tracker, &upstreams, MockProbe.probe, null);

    // online.dns got 25ms: (10 * 0.8) + (25 * 0.2) = 8 + 5 = 13
    try std.testing.expectEqual(@as(u32, 13), tracker.getRtt("online.dns"));
    // offline.dns got penalty: 10 + 1000 = 1010
    try std.testing.expectEqual(@as(u32, 1010), tracker.getRtt("offline.dns"));
}

test "rtt: setTuning updates alpha and failure penalty" {
    const allocator = std.testing.allocator;
    var tracker = RttTracker.init(allocator);
    defer tracker.deinit();

    tracker.setTuning(3, 500);
    // rtt_samples = 3 -> alpha = 2.0 / (3 + 1) = 0.5
    // First measurement: (10 * 0.5) + (50 * 0.5) = 5 + 25 = 30
    try tracker.recordSuccess("8.8.8.8:53", 50);
    try std.testing.expectEqual(@as(u32, 30), tracker.getRtt("8.8.8.8:53"));

    // Failure: 10 + 500 = 510
    try tracker.recordFailure("1.1.1.1:53");
    try std.testing.expectEqual(@as(u32, 510), tracker.getRtt("1.1.1.1:53"));
}

test "rtt: sortByRttWithBuf formats keys safely without dangling slices" {
    const allocator = std.testing.allocator;
    var tracker = RttTracker.init(allocator);
    defer tracker.deinit();

    const Item = struct {
        host: []const u8,
        port: u16,
    };
    const Helper = struct {
        fn formatKey(item: Item, buf: []u8) []const u8 {
            return std.fmt.bufPrint(buf, "{s}:{d}", .{ item.host, item.port }) catch "";
        }
    };

    try tracker.recordSuccess("alpha.example:853", 5);
    try tracker.recordSuccess("beta.example:853", 30);
    try tracker.recordFailure("gamma.example:853");

    var prng = std.Random.DefaultPrng.init(42);
    var list = [_]Item{
        .{ .host = "gamma.example", .port = 853 },
        .{ .host = "beta.example", .port = 853 },
        .{ .host = "alpha.example", .port = 853 },
    };
    tracker.sortByRttWithBuf(Item, &list, Helper.formatKey, prng.random());

    try std.testing.expectEqualStrings("alpha.example", list[0].host);
    try std.testing.expectEqualStrings("beta.example", list[1].host);
    try std.testing.expectEqualStrings("gamma.example", list[2].host);
}

test "rtt: custom failure_penalty_ms triggers fast recovery" {
    const allocator = std.testing.allocator;
    var tracker = RttTracker.init(allocator);
    defer tracker.deinit();

    // Custom penalty 200ms (< DEFAULT_RTT_FAILURE_PENALTY_MS 1000ms), rtt_samples=3 -> alpha=0.5
    tracker.setTuning(3, 200);

    // Two failures: 10 + 200 = 210, then 210 + 200 = 410 (> 200, < 1000)
    try tracker.recordFailure("8.8.8.8:53");
    try tracker.recordFailure("8.8.8.8:53");
    try std.testing.expectEqual(@as(u32, 410), tracker.getRtt("8.8.8.8:53"));

    // Fast recovery should halve 410 -> 205 before EWMA: (205 * 0.5) + (10 * 0.5) = 107.5 -> 108
    try tracker.recordSuccess("8.8.8.8:53", 10);
    try std.testing.expectEqual(@as(u32, 108), tracker.getRtt("8.8.8.8:53"));
}

test "rtt: sortByRttWithBuf snapshots RTTs once per item and supports >64 items" {
    const allocator = std.testing.allocator;
    var tracker = RttTracker.init(allocator);
    defer tracker.deinit();

    const Item = struct {
        id: u16,
        calls: *usize,
    };
    const Helper = struct {
        fn formatKey(item: Item, buf: []u8) []const u8 {
            item.calls.* += 1;
            return std.fmt.bufPrint(buf, "up-{d}", .{item.id}) catch "";
        }
    };

    var list: [70]Item = undefined;
    var format_calls: usize = 0;
    for (0..list.len) |i| {
        const rev_id: u16 = @intCast(list.len - 1 - i);
        list[i] = .{ .id = rev_id, .calls = &format_calls };
        var kbuf: [32]u8 = undefined;
        const k = try std.fmt.bufPrint(&kbuf, "up-{d}", .{i});
        try tracker.recordSuccess(k, @intCast(10 + i * 5));
    }

    tracker.sortByRttWithBuf(Item, &list, Helper.formatKey, null);

    // Single snapshot pass formats each item once instead of O(N log N) comparator calls
    try std.testing.expectEqual(@as(usize, list.len), format_calls);
    for (0..list.len) |i| {
        try std.testing.expectEqual(@as(u16, @intCast(i)), list[i].id);
    }
}

test "rtt: RW spinlock handles concurrent readers and writers safely" {
    const allocator = std.testing.allocator;
    var tracker = RttTracker.init(allocator);
    defer tracker.deinit();

    try tracker.recordSuccess("1.1.1.1:53", 10);
    try tracker.recordSuccess("8.8.8.8:53", 50);

    const Worker = struct {
        fn reader(t: *RttTracker) void {
            const KeyFn = struct {
                fn get(s: []const u8, _: []u8) []const u8 {
                    return s;
                }
            };
            for (0..200) |_| {
                var items = [_][]const u8{ "8.8.8.8:53", "1.1.1.1:53" };
                t.sortByRttWithBuf([]const u8, &items, KeyFn.get, null);
                _ = t.getRtt("1.1.1.1:53");
            }
        }

        fn writer(t: *RttTracker) void {
            for (0..100) |i| {
                t.recordSuccess("1.1.1.1:53", @intCast(5 + (i % 20))) catch {};
                t.recordFailure("8.8.8.8:53") catch {};
            }
        }
    };

    var threads: [4]std.Thread = undefined;
    threads[0] = try std.Thread.spawn(.{}, Worker.reader, .{&tracker});
    threads[1] = try std.Thread.spawn(.{}, Worker.reader, .{&tracker});
    threads[2] = try std.Thread.spawn(.{}, Worker.writer, .{&tracker});
    threads[3] = try std.Thread.spawn(.{}, Worker.reader, .{&tracker});
    for (threads) |t| t.join();
}

test "rtt: consecutive successes decay penalty rapidly even below failure_penalty_ms" {
    const allocator = std.testing.allocator;
    var tracker = RttTracker.init(allocator);
    defer tracker.deinit();

    // Penalty -> 1010ms
    try tracker.recordFailure("8.8.8.8:53");
    try std.testing.expectEqual(@as(u32, 1010), tracker.getRtt("8.8.8.8:53"));

    // 1st success (10ms): 1010 -> 505 -> 406 (now <= failure_penalty_ms 1000)
    try tracker.recordSuccess("8.8.8.8:53", 10);
    try std.testing.expectEqual(@as(u32, 406), tracker.getRtt("8.8.8.8:53"));

    // 2nd, 3rd, 4th consecutive successes continue fast recovery instead of slow EWMA
    try tracker.recordSuccess("8.8.8.8:53", 10);
    try std.testing.expect(tracker.getRtt("8.8.8.8:53") < 200);
    try tracker.recordSuccess("8.8.8.8:53", 10);
    try std.testing.expect(tracker.getRtt("8.8.8.8:53") < 80);
    try tracker.recordSuccess("8.8.8.8:53", 10);
    try std.testing.expect(tracker.getRtt("8.8.8.8:53") <= 35);
}

test "rtt: extreme measured_rtt_ms clamps safely without @intFromFloat overflow" {
    const allocator = std.testing.allocator;
    var tracker = RttTracker.init(allocator);
    defer tracker.deinit();

    try tracker.recordSuccess("max.dns:53", std.math.maxInt(u32));
    try std.testing.expect(tracker.getRtt("max.dns:53") > 0);
    try tracker.recordSuccess("max.dns:53", std.math.maxInt(u32));
    try std.testing.expect(tracker.getRtt("max.dns:53") <= std.math.maxInt(u32));
}
