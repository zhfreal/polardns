const std = @import("std");
const os_compat = @import("os_compat.zig");

const CHARSET = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

threadlocal var ts_cache_sec: u64 = std.math.maxInt(u64);
threadlocal var ts_cache_buf: [14]u8 = @splat(0);
threadlocal var prng_opt: ?std.Random.DefaultPrng = null;

pub const DateTime = struct {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    min: u8,
    sec: u8,
};

/// Pure math conversion from Unix epoch seconds to UTC date/time (Howard Hinnant's civil calendar algorithm).
pub fn secsToDateTime(secs: u64) DateTime {
    const sec: u8 = @intCast(secs % 60);
    const mins = secs / 60;
    const min: u8 = @intCast(mins % 60);
    const hours = mins / 60;
    const hour: u8 = @intCast(hours % 24);
    const days = hours / 24;

    const z = days + 719468;
    const era = z / 146097;
    const doe = z - era * 146097;
    const yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    var y = yoe + era * 400;
    const doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const mp = (5 * doy + 2) / 153;
    const d = doy - (153 * mp + 2) / 5 + 1;
    const m = if (mp < 10) mp + 3 else mp - 9;
    y = if (m <= 2) y + 1 else y;

    const year_clamped: u16 = @intCast(@min(y, @as(u64, std.math.maxInt(u16))));
    return .{
        .year = year_clamped,
        .month = @intCast(m),
        .day = @intCast(d),
        .hour = hour,
        .min = min,
        .sec = sec,
    };
}

fn getNowSecs() u64 {
    var ts: os_compat.posix.timespec = .{ .sec = 0, .nsec = 0 };
    const rc = os_compat.posix.system.clock_gettime(.REALTIME, &ts);
    if (os_compat.posix.errno(rc) != .SUCCESS or ts.sec < 0) return 0;
    return @intCast(ts.sec);
}

fn getRandomU64() u64 {
    if (prng_opt == null) {
        var seed: u64 = 0;
        const seed_bytes = std.mem.asBytes(&seed);
        var filled: usize = 0;
        var tries: usize = 0;
        while (filled < seed_bytes.len and tries < 8) : (tries += 1) {
            const rc = os_compat.posix.system.getrandom(seed_bytes.ptr + filled, seed_bytes.len - filled, 0);
            const err = os_compat.posix.errno(rc);
            if (err == .SUCCESS and rc > 0) {
                filled += @intCast(rc);
            } else if (err != .INTR) {
                break;
            }
        }
        if (filled < seed_bytes.len) {
            var ts: os_compat.posix.timespec = .{ .sec = 0, .nsec = 0 };
            _ = os_compat.posix.system.clock_gettime(.REALTIME, &ts);
            seed ^= @as(u64, @bitCast(@as(i64, ts.sec))) ^ (@as(u64, @bitCast(@as(i64, ts.nsec))) << 32) ^
                @as(u64, @intFromPtr(&prng_opt)) ^ 0x9e3779b97f4a7c15;
        }
        prng_opt = std.Random.DefaultPrng.init(seed);
    }
    return prng_opt.?.random().int(u64);
}

/// Zero-allocation 20-character stack-allocated request ID: `YYYYMMDDHHMMSS<6 random chars>`
pub const RequestId = struct {
    bytes: [20]u8,

    /// Generate a new `RequestId` with a 14-char UTC timestamp (`YYYYMMDDHHMMSS`)
    /// and a 6-char random alphanumeric suffix (`[0-9a-zA-Z]`).
    pub fn new() RequestId {
        var req: RequestId = undefined;
        const now_secs = getNowSecs();

        // 1. Thread-local timestamp cache (UTC via pure math secsToDateTime)
        if (ts_cache_sec == now_secs) {
            @memcpy(req.bytes[0..14], &ts_cache_buf);
        } else {
            var new_buf: [14]u8 = undefined;
            const dt = secsToDateTime(now_secs);
            const year: usize = dt.year;
            const month: usize = dt.month;
            const day: usize = dt.day;
            const hour: usize = dt.hour;
            const min: usize = dt.min;
            const sec: usize = dt.sec;

            new_buf[0] = '0' + @as(u8, @intCast(@divTrunc(year, 1000) % 10));
            new_buf[1] = '0' + @as(u8, @intCast(@divTrunc(year, 100) % 10));
            new_buf[2] = '0' + @as(u8, @intCast(@divTrunc(year, 10) % 10));
            new_buf[3] = '0' + @as(u8, @intCast(year % 10));
            new_buf[4] = '0' + @as(u8, @intCast(@divTrunc(month, 10) % 10));
            new_buf[5] = '0' + @as(u8, @intCast(month % 10));
            new_buf[6] = '0' + @as(u8, @intCast(@divTrunc(day, 10) % 10));
            new_buf[7] = '0' + @as(u8, @intCast(day % 10));
            new_buf[8] = '0' + @as(u8, @intCast(@divTrunc(hour, 10) % 10));
            new_buf[9] = '0' + @as(u8, @intCast(hour % 10));
            new_buf[10] = '0' + @as(u8, @intCast(@divTrunc(min, 10) % 10));
            new_buf[11] = '0' + @as(u8, @intCast(min % 10));
            new_buf[12] = '0' + @as(u8, @intCast(@divTrunc(sec, 10) % 10));
            new_buf[13] = '0' + @as(u8, @intCast(sec % 10));

            ts_cache_sec = now_secs;
            ts_cache_buf = new_buf;
            @memcpy(req.bytes[0..14], &new_buf);
        }

        // 2. Fast 6-char random alphanumeric suffix (Single u64 sampling)
        var val = getRandomU64();
        for (req.bytes[14..20]) |*slot| {
            slot.* = CHARSET[@intCast(val % 62)];
            val /= 62;
        }

        return req;
    }

    /// Create a dummy/zero RequestId (`00000000000000000000`) for system probes.
    pub fn zero() RequestId {
        return RequestId{ .bytes = @splat('0') };
    }

    /// Create a RequestId from a 20-character static string pointer.
    pub fn fromStatic(s: *const [20]u8) RequestId {
        return RequestId{ .bytes = s.* };
    }

    /// Create a RequestId from a 20-character slice, returning null if invalid length.
    pub fn fromSlice(s: []const u8) ?RequestId {
        if (s.len != 20) return null;
        var req: RequestId = undefined;
        @memcpy(&req.bytes, s);
        return req;
    }

    /// Return the RequestId as a string slice.
    pub fn asStr(self: *const RequestId) []const u8 {
        return &self.bytes;
    }

    /// Return the RequestId as a byte slice.
    pub fn asSlice(self: *const RequestId) []const u8 {
        return &self.bytes;
    }

    pub fn eql(self: RequestId, other: RequestId) bool {
        return std.mem.eql(u8, &self.bytes, &other.bytes);
    }

    pub fn format(self: RequestId, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll(&self.bytes);
    }
};

test "request_id format" {
    const id = RequestId.new();
    const s = id.asStr();
    try std.testing.expectEqual(@as(usize, 20), s.len);

    // First 14 characters must be digits (YYYYMMDDHHMMSS)
    for (s[0..14]) |b| {
        try std.testing.expect(std.ascii.isDigit(b));
    }

    // Next 6 characters must be alphanumeric ([0-9a-zA-Z])
    for (s[14..20]) |b| {
        try std.testing.expect(std.ascii.isAlphanumeric(b));
    }
}

test "request_id zero" {
    const zero_id = RequestId.zero();
    try std.testing.expectEqualStrings("00000000000000000000", zero_id.asStr());
}

test "request_id fromStatic and fromSlice" {
    const static_str: *const [20]u8 = "20260727142048x7K9aZ";
    const id = RequestId.fromStatic(static_str);
    try std.testing.expectEqualStrings("20260727142048x7K9aZ", id.asStr());

    const slice_id = RequestId.fromSlice("20260727142048x7K9aZ").?;
    try std.testing.expect(id.eql(slice_id));

    try std.testing.expect(RequestId.fromSlice("short") == null);
}

test "secsToDateTime known values" {
    // 0: 1970-01-01 00:00:00
    const dt0 = secsToDateTime(0);
    try std.testing.expectEqual(@as(u16, 1970), dt0.year);
    try std.testing.expectEqual(@as(u8, 1), dt0.month);
    try std.testing.expectEqual(@as(u8, 1), dt0.day);
    try std.testing.expectEqual(@as(u8, 0), dt0.hour);
    try std.testing.expectEqual(@as(u8, 0), dt0.min);
    try std.testing.expectEqual(@as(u8, 0), dt0.sec);

    // 1700000000: 2023-11-14 22:13:20
    const dt1 = secsToDateTime(1700000000);
    try std.testing.expectEqual(@as(u16, 2023), dt1.year);
    try std.testing.expectEqual(@as(u8, 11), dt1.month);
    try std.testing.expectEqual(@as(u8, 14), dt1.day);
    try std.testing.expectEqual(@as(u8, 22), dt1.hour);
    try std.testing.expectEqual(@as(u8, 13), dt1.min);
    try std.testing.expectEqual(@as(u8, 20), dt1.sec);
}

test "request_id uniqueness" {
    var set = std.AutoHashMap([20]u8, void).init(std.testing.allocator);
    defer set.deinit();

    const count: usize = 5000;
    var i: usize = 0;
    while (i < count) : (i += 1) {
        const id = RequestId.new();
        const res = try set.getOrPut(id.bytes);
        try std.testing.expect(!res.found_existing);
    }
}

test "secsToDateTime clamps extreme timestamps without overflow" {
    const dt = secsToDateTime(std.math.maxInt(u64) / 2);
    try std.testing.expect(dt.year <= std.math.maxInt(u16));
    try std.testing.expect(dt.month >= 1 and dt.month <= 12);
    try std.testing.expect(dt.day >= 1 and dt.day <= 31);
}
