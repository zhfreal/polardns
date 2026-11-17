//! EWMA Round-Trip Time (RTT) tracking, failure penalties, and health probing.

const std = @import("std");

pub const DEFAULT_UNMEASURED_RTT_MS: u32 = 10;
pub const RTT_EMA_WEIGHT_PREV: f32 = 0.8;
pub const RTT_EMA_WEIGHT_CURR: f32 = 0.2;
pub const DEFAULT_ALPHA: f64 = 0.2;
pub const DEFAULT_RTT_FAILURE_PENALTY_MS: u32 = 1000;
pub const FAILURE_PENALTY_MS: u32 = DEFAULT_RTT_FAILURE_PENALTY_MS;
pub const MAX_RTT_PENALTY_MS: u32 = 5000;
pub const DEFAULT_RTT_PROBE_TIMEOUT_MS: u64 = 2000;
pub const DEFAULT_RTT_PROBE_INTERVAL_SECS: u64 = 60;

/// Atomic EWMA RTT Tracker for upstream endpoints.
pub const RttTracker = struct {
    allocator: std.mem.Allocator,
    rtts: std.StringHashMapUnmanaged(u32),
    rwlock: std.atomic.Value(u32), // 0: unlocked, bit 31: writer, lower 31 bits: readers count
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
    /// Updates RTT via Exponentially Weighted Moving Average using self.alpha.
    pub fn recordSuccess(self: *RttTracker, upstream: []const u8, measured_rtt_ms: u32) !void {
        self.lockWrite();
        defer self.unlockWrite();

        if (self.rtts.getPtr(upstream)) |val_ptr| {
            const old = @as(f64, @floatFromInt(val_ptr.*));
            const curr = @as(f64, @floatFromInt(measured_rtt_ms));
            const new_rtt: u32 = @intFromFloat(old * (1.0 - self.alpha) + curr * self.alpha);
            val_ptr.* = new_rtt;
        } else {
            const key_copy = try self.allocator.dupe(u8, upstream);
            errdefer self.allocator.free(key_copy);

            const initial: u32 = @intFromFloat(
                @as(f64, @floatFromInt(DEFAULT_UNMEASURED_RTT_MS)) * (1.0 - self.alpha) +
                    @as(f64, @floatFromInt(measured_rtt_ms)) * self.alpha,
            );
            try self.rtts.put(self.allocator, key_copy, initial);
        }
    }

    /// Record a resolution failure. Adds failure penalty (+self.failure_penalty_ms up to 5000ms max).
    pub fn recordFailure(self: *RttTracker, upstream: []const u8) !void {
        self.lockWrite();
        defer self.unlockWrite();

        if (self.rtts.getPtr(upstream)) |val_ptr| {
            const sum = val_ptr.* +| self.failure_penalty_ms;
            val_ptr.* = @min(sum, MAX_RTT_PENALTY_MS);
        } else {
            const key_copy = try self.allocator.dupe(u8, upstream);
            errdefer self.allocator.free(key_copy);

            const initial = DEFAULT_UNMEASURED_RTT_MS +| self.failure_penalty_ms;
            try self.rtts.put(self.allocator, key_copy, @min(initial, MAX_RTT_PENALTY_MS));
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

    /// Sort an array of items by their tracked RTT ascending using a stack buffer
    /// inside the comparator so dynamic key formatters never return dangling stack slices.
    pub fn sortByRttWithBuf(
        self: *RttTracker,
        comptime T: type,
        items: []T,
        key_fn: *const fn (item: T, buf: []u8) []const u8,
        rnd: ?std.Random,
    ) void {
        if (items.len <= 1) return;

        if (rnd) |r| {
            r.shuffle(T, items);
        }

        const Sorter = struct {
            tracker: *RttTracker,
            kfn: *const fn (item: T, buf: []u8) []const u8,

            pub fn lessThan(ctx: @This(), a: T, b: T) bool {
                var buf_a: [512]u8 = undefined;
                var buf_b: [512]u8 = undefined;
                const rtt_a = ctx.tracker.getRtt(ctx.kfn(a, &buf_a));
                const rtt_b = ctx.tracker.getRtt(ctx.kfn(b, &buf_b));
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
