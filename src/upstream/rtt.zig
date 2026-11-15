//! EWMA Round-Trip Time (RTT) tracking, failure penalties, and health probing.

const std = @import("std");

pub const DEFAULT_UNMEASURED_RTT_MS: u32 = 10;
pub const RTT_EMA_WEIGHT_PREV: f32 = 0.8;
pub const RTT_EMA_WEIGHT_CURR: f32 = 0.2;
pub const DEFAULT_RTT_FAILURE_PENALTY_MS: u32 = 1000;
pub const MAX_RTT_PENALTY_MS: u32 = 5000;
pub const DEFAULT_RTT_PROBE_TIMEOUT_MS: u64 = 2000;
pub const DEFAULT_RTT_PROBE_INTERVAL_SECS: u64 = 60;

/// Atomic EWMA RTT Tracker for upstream endpoints.
pub const RttTracker = struct {
    allocator: std.mem.Allocator,
    rtts: std.StringHashMapUnmanaged(u32),
    rwlock: std.atomic.Value(u32), // 0: unlocked, bit 31: writer, lower 31 bits: readers count

    pub fn init(allocator: std.mem.Allocator) RttTracker {
        return .{
            .allocator = allocator,
            .rtts = .empty,
            .rwlock = .init(0),
        };
    }

    pub fn deinit(self: *RttTracker) void {
        var it = self.rtts.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
        }
        self.rtts.deinit(self.allocator);
    }

    fn lockRead(self: *RttTracker) void {
        while (true) {
            const val = self.rwlock.load(.monotonic);
            if (val & (1 << 31) != 0) {
                std.atomic.spinLoopHint();
                continue;
            }
            if (self.rwlock.cmpxchgWeak(val, val + 1, .acquire, .monotonic) == null) {
                return;
            }
        }
    }

    fn unlockRead(self: *RttTracker) void {
        _ = self.rwlock.fetchSub(1, .release);
    }

    fn lockWrite(self: *RttTracker) void {
        while (true) {
            if (self.rwlock.cmpxchgWeak(0, 1 << 31, .acquire, .monotonic) == null) {
                return;
            }
            std.atomic.spinLoopHint();
        }
    }

    fn unlockWrite(self: *RttTracker) void {
        self.rwlock.store(0, .release);
    }

    /// Retrieve the estimated RTT for an upstream in milliseconds.
    pub fn getRtt(self: *RttTracker, upstream: []const u8) u32 {
        self.lockRead();
        defer self.unlockRead();

        return self.rtts.get(upstream) orelse DEFAULT_UNMEASURED_RTT_MS;
    }

    /// Retrieve RTTs for multiple upstreams into an output slice.
    pub fn getRtts(self: *RttTracker, upstreams: []const []const u8, out_rtts: []u32) void {
        self.lockRead();
        defer self.unlockRead();

        const count = @min(upstreams.len, out_rtts.len);
        for (0..count) |i| {
            out_rtts[i] = self.rtts.get(upstreams[i]) orelse DEFAULT_UNMEASURED_RTT_MS;
        }
    }

    /// Record a successful resolution with measured latency in milliseconds.
    /// Updates RTT via Exponentially Weighted Moving Average (0.8 prev + 0.2 curr).
    pub fn recordSuccess(self: *RttTracker, upstream: []const u8, measured_rtt_ms: u32) !void {
        self.lockWrite();
        defer self.unlockWrite();

        if (self.rtts.getPtr(upstream)) |val_ptr| {
            const old = @as(f32, @floatFromInt(val_ptr.*));
            const curr = @as(f32, @floatFromInt(measured_rtt_ms));
            const new_rtt: u32 = @intFromFloat(old * RTT_EMA_WEIGHT_PREV + curr * RTT_EMA_WEIGHT_CURR);
            val_ptr.* = new_rtt;
        } else {
            const key_copy = try self.allocator.dupe(u8, upstream);
            errdefer self.allocator.free(key_copy);

            const initial: u32 = @intFromFloat(
                @as(f32, @floatFromInt(DEFAULT_UNMEASURED_RTT_MS)) * RTT_EMA_WEIGHT_PREV +
                    @as(f32, @floatFromInt(measured_rtt_ms)) * RTT_EMA_WEIGHT_CURR,
            );
            try self.rtts.put(self.allocator, key_copy, initial);
        }
    }

    /// Record a resolution failure. Adds failure penalty (+1000ms up to 5000ms max).
    pub fn recordFailure(self: *RttTracker, upstream: []const u8) !void {
        self.lockWrite();
        defer self.unlockWrite();

        if (self.rtts.getPtr(upstream)) |val_ptr| {
            const sum = val_ptr.* +| DEFAULT_RTT_FAILURE_PENALTY_MS;
            val_ptr.* = @min(sum, MAX_RTT_PENALTY_MS);
        } else {
            const key_copy = try self.allocator.dupe(u8, upstream);
            errdefer self.allocator.free(key_copy);

            const initial = DEFAULT_UNMEASURED_RTT_MS + DEFAULT_RTT_FAILURE_PENALTY_MS;
            try self.rtts.put(self.allocator, key_copy, initial);
        }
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
        if (items.len <= 1) return;

        // Shuffle first if random generator provided to break equal-RTT ties fairly
        if (rnd) |r| {
            r.shuffle(T, items);
        }

        const Sorter = struct {
            tracker: *RttTracker,
            kfn: *const fn (item: T) []const u8,

            pub fn lessThan(ctx: @This(), a: T, b: T) bool {
                const rtt_a = ctx.tracker.getRtt(ctx.kfn(a));
                const rtt_b = ctx.tracker.getRtt(ctx.kfn(b));
                return rtt_a < rtt_b;
            }
        };

        std.mem.sort(T, items, Sorter{ .tracker = self, .kfn = key_fn }, Sorter.lessThan);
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
