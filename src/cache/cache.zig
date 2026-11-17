const std = @import("std");

pub const SHARD_CLEANUP_WARN_THRESHOLD_MS: u64 = 5;
pub const CACHE_SHRINK_MIN_CAPACITY: usize = 64;
pub const CACHE_SHRINK_TRIGGER_CAPACITY: usize = 32;

pub const CacheStatus = union(enum) {
    hit: struct {
        data: []const u8,
        elapsed: u32,
    },
    stale: struct {
        data: []const u8,
        original_ttl: u32,
    },
    refresh: struct {
        data: []const u8,
        elapsed: u32,
    },
    miss,
};

pub const CacheKey = []const u8;

pub const CacheResult = union(enum) {
    hit: struct {
        data: []u8,
        elapsed: u32,
    },
    stale: struct {
        data: []u8,
        original_ttl: u32,
    },
    refresh: struct {
        data: []u8,
        elapsed: u32,
    },

    pub fn deinit(self: CacheResult, allocator: std.mem.Allocator) void {
        switch (self) {
            .hit => |h| allocator.free(h.data),
            .stale => |s| allocator.free(s.data),
            .refresh => |r| allocator.free(r.data),
        }
    }

    pub fn dataSlice(self: CacheResult) []const u8 {
        return switch (self) {
            .hit => |h| h.data,
            .stale => |s| s.data,
            .refresh => |r| r.data,
        };
    }
};

pub const CacheGetResult = union(enum) {
    hit: struct {
        len: usize,
        elapsed: u32,
    },
    stale: struct {
        len: usize,
        original_ttl: u32,
    },
    refresh: struct {
        len: usize,
        elapsed: u32,
    },

    pub fn dataSlice(self: CacheGetResult, out_buf: []const u8) []const u8 {
        return switch (self) {
            .hit => |h| out_buf[0..h.len],
            .stale => |s| out_buf[0..s.len],
            .refresh => |r| out_buf[0..r.len],
        };
    }

    pub fn len(self: CacheGetResult) usize {
        return switch (self) {
            .hit => |h| h.len,
            .stale => |s| s.len,
            .refresh => |r| r.len,
        };
    }
};

pub const CleanupStats = struct {
    total_removed: usize,
    total_active: usize,
    duration_us: u64,
};

pub const CacheStats = struct {
    size: usize,
    capacity: usize,
    hits: usize,
    misses: usize,
    hit_rate: f64,
};

pub const RwLock = struct {
    state: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

    const WRITER_BIT: u32 = 1 << 31;

    pub fn lockShared(self: *RwLock) void {
        var spins: usize = 0;
        while (true) {
            const s = self.state.load(.monotonic);
            if (s & WRITER_BIT == 0) {
                if (self.state.cmpxchgWeak(s, s + 1, .acquire, .monotonic) == null) {
                    return;
                }
            }
            spins += 1;
            if (spins > 1000) {
                std.Thread.yield() catch {};
                spins = 0;
            } else {
                std.atomic.spinLoopHint();
            }
        }
    }

    pub fn unlockShared(self: *RwLock) void {
        _ = self.state.fetchSub(1, .release);
    }

    pub fn lock(self: *RwLock) void {
        var spins: usize = 0;
        while (true) {
            if (self.state.cmpxchgWeak(0, WRITER_BIT, .acquire, .monotonic) == null) {
                return;
            }
            spins += 1;
            if (spins > 1000) {
                std.Thread.yield() catch {};
                spins = 0;
            } else {
                std.atomic.spinLoopHint();
            }
        }
    }

    pub fn unlock(self: *RwLock) void {
        self.state.store(0, .release);
    }
};

pub fn nowSeconds() i64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return ts.sec;
}

pub fn nowMicros() i64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * 1_000_000 + @divFloor(ts.nsec, 1000);
}

pub const CacheEntry = struct {
    data: []u8,
    key: []u8,
    expires_at: i64,
    original_ttl: u32,
    last_accessed: std.atomic.Value(i64),
};

pub const CacheShard = struct {
    lock: RwLock,
    entries: std.StringHashMap(CacheEntry),
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator, reserve_cap: usize) CacheShard {
        var map = std.StringHashMap(CacheEntry).init(allocator);
        if (reserve_cap > 0) {
            map.ensureTotalCapacity(@intCast(reserve_cap)) catch {};
        }
        return .{
            .lock = .{},
            .entries = map,
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *CacheShard) void {
        self.lock.lock();
        defer self.lock.unlock();

        var it = self.entries.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.value_ptr.key);
            self.allocator.free(entry.value_ptr.data);
        }
        self.entries.deinit();
    }
};

pub const DnsCache = struct {
    allocator: std.mem.Allocator,
    shards: []CacheShard,
    shard_mask: usize,
    max_size: usize,
    shard_max_size: usize,
    stale_sec: i32,
    refresh_pct: ?u8,
    nodata_ttl: u32,
    min_ttl: ?u32 = null,
    max_ttl: ?u32 = null,
    hits: std.atomic.Value(usize),
    misses: std.atomic.Value(usize),

    pub fn new(allocator: std.mem.Allocator, max_size: usize, stale_sec: i32, refresh_pct: ?u8) !*DnsCache {
        return init(allocator, max_size, stale_sec, refresh_pct, 60);
    }

    pub fn init(allocator: std.mem.Allocator, max_size: usize, stale_sec: i32, refresh_pct: ?u8, nodata_ttl: u32) !*DnsCache {
        return initWithClamps(allocator, max_size, stale_sec, refresh_pct, nodata_ttl, null, null);
    }

    pub fn initWithClamps(
        allocator: std.mem.Allocator,
        max_size: usize,
        stale_sec: i32,
        refresh_pct: ?u8,
        nodata_ttl: u32,
        min_ttl: ?u32,
        max_ttl: ?u32,
    ) !*DnsCache {
        const num_shards: usize = if (max_size > 0 and max_size < 64)
            std.math.clamp(std.math.ceilPowerOfTwo(usize, max_size) catch 64, 1, 64)
        else
            64;

        const shard_mask = num_shards - 1;
        const shard_max_size: usize = if (max_size > 0)
            (max_size + num_shards - 1) / num_shards
        else
            0;

        const shards = try allocator.alloc(CacheShard, num_shards);
        errdefer allocator.free(shards);

        for (shards, 0..) |*shard, i| {
            const reserve = if (shard_max_size > 0) @min(shard_max_size, 256) else 0;
            shard.* = CacheShard.init(allocator, reserve);
            _ = i;
        }

        const self = try allocator.create(DnsCache);
        self.* = .{
            .allocator = allocator,
            .shards = shards,
            .shard_mask = shard_mask,
            .max_size = max_size,
            .shard_max_size = shard_max_size,
            .stale_sec = stale_sec,
            .refresh_pct = refresh_pct,
            .nodata_ttl = nodata_ttl,
            .min_ttl = min_ttl,
            .max_ttl = max_ttl,
            .hits = std.atomic.Value(usize).init(0),
            .misses = std.atomic.Value(usize).init(0),
        };
        return self;
    }

    pub fn setMinTtl(self: *DnsCache, min_ttl: ?u32) void {
        self.min_ttl = min_ttl;
    }

    pub fn setMaxTtl(self: *DnsCache, max_ttl: ?u32) void {
        self.max_ttl = max_ttl;
    }

    pub fn deinit(self: *DnsCache) void {
        for (self.shards) |*shard| {
            shard.deinit();
        }
        self.allocator.free(self.shards);
        self.allocator.destroy(self);
    }

    pub fn getShardIndex(self: *const DnsCache, key: CacheKey) usize {
        const h = std.hash.Wyhash.hash(0, key);
        return @as(usize, @truncate(h)) & self.shard_mask;
    }

    /// Look up an entry returning a bare slice directly referencing internal shard memory.
    /// CAUTION: The shard shared lock is released upon return via defer. Concurrent eviction
    /// or entry replacement while caller uses the slice can result in a Use-After-Free race.
    /// Prefer `getCloned` or `getCopy` for concurrency-safe retrieval.
    pub fn get(self: *DnsCache, key: CacheKey) CacheStatus {
        if (self.max_size == 0) {
            _ = self.misses.fetchAdd(1, .monotonic);
            return .miss;
        }

        const now = nowSeconds();
        const idx = self.getShardIndex(key);
        const shard = &self.shards[idx];

        shard.lock.lockShared();
        defer shard.lock.unlockShared();

        if (shard.entries.getPtr(key)) |entry| {
            const inserted_at = entry.expires_at - @as(i64, @intCast(entry.original_ttl));
            const elapsed: u32 = if (now > inserted_at) @intCast(@min(now - inserted_at, std.math.maxInt(u32))) else 0;

            if (entry.expires_at > now) {
                entry.last_accessed.store(now, .monotonic);
                _ = self.hits.fetchAdd(1, .monotonic);

                if (elapsed > 0 and self.refresh_pct != null) {
                    const pct: u64 = self.refresh_pct.?;
                    if (@as(u64, elapsed) * 100 > @as(u64, entry.original_ttl) * pct) {
                        return .{ .refresh = .{ .data = entry.data, .elapsed = elapsed } };
                    }
                }
                return .{ .hit = .{ .data = entry.data, .elapsed = elapsed } };
            } else if (self.stale_sec > 0) {
                const stale_until = entry.expires_at + self.stale_sec;
                if (stale_until > now) {
                    entry.last_accessed.store(now, .monotonic);
                    _ = self.hits.fetchAdd(1, .monotonic);
                    return .{ .stale = .{ .data = entry.data, .original_ttl = entry.original_ttl } };
                }
            }
        }

        _ = self.misses.fetchAdd(1, .monotonic);
        return .miss;
    }

    /// Safely look up an entry by duplicating its data while holding the shard's shared lock.
    /// This eliminates Use-After-Free concurrency races with eviction or replacement.
    /// Caller owns the returned buffer and must free it (e.g. by calling `res.deinit(allocator)`).
    /// Returns null if the key is not in cache or has expired past the stale window.
    pub fn getCloned(self: *DnsCache, allocator: std.mem.Allocator, key: CacheKey) !?CacheResult {
        if (self.max_size == 0) {
            _ = self.misses.fetchAdd(1, .monotonic);
            return null;
        }

        const now = nowSeconds();
        const idx = self.getShardIndex(key);
        const shard = &self.shards[idx];

        shard.lock.lockShared();
        defer shard.lock.unlockShared();

        if (shard.entries.getPtr(key)) |entry| {
            const inserted_at = entry.expires_at - @as(i64, @intCast(entry.original_ttl));
            const elapsed: u32 = if (now > inserted_at) @intCast(@min(now - inserted_at, std.math.maxInt(u32))) else 0;

            if (entry.expires_at > now) {
                const cloned_data = try allocator.dupe(u8, entry.data);
                entry.last_accessed.store(now, .monotonic);
                _ = self.hits.fetchAdd(1, .monotonic);

                if (elapsed > 0 and self.refresh_pct != null) {
                    const pct: u64 = self.refresh_pct.?;
                    if (@as(u64, elapsed) * 100 > @as(u64, entry.original_ttl) * pct) {
                        return CacheResult{ .refresh = .{ .data = cloned_data, .elapsed = elapsed } };
                    }
                }
                return CacheResult{ .hit = .{ .data = cloned_data, .elapsed = elapsed } };
            } else if (self.stale_sec > 0) {
                const stale_until = entry.expires_at + self.stale_sec;
                if (stale_until > now) {
                    const cloned_data = try allocator.dupe(u8, entry.data);
                    entry.last_accessed.store(now, .monotonic);
                    _ = self.hits.fetchAdd(1, .monotonic);
                    return CacheResult{ .stale = .{ .data = cloned_data, .original_ttl = entry.original_ttl } };
                }
            }
        }

        _ = self.misses.fetchAdd(1, .monotonic);
        return null;
    }

    /// Safely copy an entry's data into caller-supplied buffer `out_buf` while holding the shard's shared lock.
    /// Eliminates Use-After-Free concurrency races with zero dynamic heap allocation on reads.
    /// Returns null if the key is not found, expired past stale window, or if `out_buf.len < entry.data.len`.
    pub fn getCopy(self: *DnsCache, key: CacheKey, out_buf: []u8) ?CacheGetResult {
        if (self.max_size == 0) {
            _ = self.misses.fetchAdd(1, .monotonic);
            return null;
        }

        const now = nowSeconds();
        const idx = self.getShardIndex(key);
        const shard = &self.shards[idx];

        shard.lock.lockShared();
        defer shard.lock.unlockShared();

        if (shard.entries.getPtr(key)) |entry| {
            if (out_buf.len < entry.data.len) return null;

            const inserted_at = entry.expires_at - @as(i64, @intCast(entry.original_ttl));
            const elapsed: u32 = if (now > inserted_at) @intCast(@min(now - inserted_at, std.math.maxInt(u32))) else 0;

            if (entry.expires_at > now) {
                @memcpy(out_buf[0..entry.data.len], entry.data);
                entry.last_accessed.store(now, .monotonic);
                _ = self.hits.fetchAdd(1, .monotonic);

                if (elapsed > 0 and self.refresh_pct != null) {
                    const pct: u64 = self.refresh_pct.?;
                    if (@as(u64, elapsed) * 100 > @as(u64, entry.original_ttl) * pct) {
                        return CacheGetResult{ .refresh = .{ .len = entry.data.len, .elapsed = elapsed } };
                    }
                }
                return CacheGetResult{ .hit = .{ .len = entry.data.len, .elapsed = elapsed } };
            } else if (self.stale_sec > 0) {
                const stale_until = entry.expires_at + self.stale_sec;
                if (stale_until > now) {
                    @memcpy(out_buf[0..entry.data.len], entry.data);
                    entry.last_accessed.store(now, .monotonic);
                    _ = self.hits.fetchAdd(1, .monotonic);
                    return CacheGetResult{ .stale = .{ .len = entry.data.len, .original_ttl = entry.original_ttl } };
                }
            }
        }

        _ = self.misses.fetchAdd(1, .monotonic);
        return null;
    }

    pub fn insert(self: *DnsCache, key: CacheKey, data: []const u8, ttl_param: u32) !void {
        if (self.max_size == 0) return;

        var ttl = ttl_param;
        if (ttl == 0) {
            ttl = self.nodata_ttl;
        }
        if (self.min_ttl) |min_t| {
            if (ttl < min_t) ttl = min_t;
        }
        if (self.max_ttl) |max_t| {
            if (ttl > max_t) ttl = max_t;
        }
        if (ttl == 0) return;

        const now = nowSeconds();
        const expires_at = now + @as(i64, @intCast(ttl));

        const idx = self.getShardIndex(key);
        const shard = &self.shards[idx];

        shard.lock.lock();
        defer shard.lock.unlock();

        if (shard.entries.getPtr(key)) |entry| {
            if (entry.data.len != data.len) {
                shard.allocator.free(entry.data);
                entry.data = try shard.allocator.dupe(u8, data);
            } else {
                @memcpy(entry.data, data);
            }
            entry.expires_at = expires_at;
            entry.original_ttl = ttl;
            entry.last_accessed.store(now, .monotonic);
            return;
        }

        if (shard.entries.count() >= self.shard_max_size) {
            evictShard(shard, self.shard_max_size, now, self.stale_sec);
        }

        const owned_key = try shard.allocator.dupe(u8, key);
        errdefer shard.allocator.free(owned_key);

        const owned_data = try shard.allocator.dupe(u8, data);
        errdefer shard.allocator.free(owned_data);

        try shard.entries.put(owned_key, .{
            .data = owned_data,
            .key = owned_key,
            .expires_at = expires_at,
            .original_ttl = ttl,
            .last_accessed = std.atomic.Value(i64).init(now),
        });
    }

    pub fn insertNegative(self: *DnsCache, key: CacheKey, data: []const u8) !void {
        try self.insert(key, data, self.nodata_ttl);
    }

    pub fn insertRestored(self: *DnsCache, key: CacheKey, data: []const u8, rem_ttl: i64, original_ttl: u32) !void {
        if (self.max_size == 0) return;

        const now = nowSeconds();
        const expires_at = now + rem_ttl;

        const idx = self.getShardIndex(key);
        const shard = &self.shards[idx];

        shard.lock.lock();
        defer shard.lock.unlock();

        if (shard.entries.getPtr(key)) |entry| {
            if (entry.data.len != data.len) {
                shard.allocator.free(entry.data);
                entry.data = try shard.allocator.dupe(u8, data);
            } else {
                @memcpy(entry.data, data);
            }
            entry.expires_at = expires_at;
            entry.original_ttl = original_ttl;
            entry.last_accessed.store(now, .monotonic);
            return;
        }

        if (shard.entries.count() >= self.shard_max_size) {
            evictShard(shard, self.shard_max_size, now, self.stale_sec);
        }

        const owned_key = try shard.allocator.dupe(u8, key);
        errdefer shard.allocator.free(owned_key);

        const owned_data = try shard.allocator.dupe(u8, data);
        errdefer shard.allocator.free(owned_data);

        try shard.entries.put(owned_key, .{
            .data = owned_data,
            .key = owned_key,
            .expires_at = expires_at,
            .original_ttl = original_ttl,
            .last_accessed = std.atomic.Value(i64).init(now),
        });
    }

    fn evictShard(shard: *CacheShard, max_size: usize, now: i64, stale_sec: i32) void {
        // Pass 1: Remove all expired entries (batch loop avoids fixed cap & OOM failure)
        var keys_to_remove: [256][]const u8 = undefined;
        while (true) {
            var remove_count: usize = 0;
            var it = shard.entries.iterator();
            while (it.next()) |entry| {
                const stale_until = if (stale_sec > 0)
                    entry.value_ptr.expires_at + stale_sec
                else
                    entry.value_ptr.expires_at;

                if (stale_until <= now) {
                    keys_to_remove[remove_count] = entry.key_ptr.*;
                    remove_count += 1;
                    if (remove_count == keys_to_remove.len) break;
                }
            }

            if (remove_count == 0) break;
            for (keys_to_remove[0..remove_count]) |k| {
                if (shard.entries.fetchRemove(k)) |kv| {
                    shard.allocator.free(kv.value.key);
                    shard.allocator.free(kv.value.data);
                }
            }
            if (remove_count < keys_to_remove.len) break;
        }

        // Pass 2: Capacity eviction by earliest stale_until if still full
        if (shard.entries.count() >= max_size and max_size > 0) {
            const target = max_size * 3 / 4;
            const to_remove = shard.entries.count() - target;

            const Item = struct {
                key: []const u8,
                stale_until: i64,
            };

            const count = shard.entries.count();
            var stack_buf: [256]Item = undefined;
            var allocated_items: ?[]Item = null;
            defer if (allocated_items) |s| shard.allocator.free(s);

            const items: []Item = if (count > stack_buf.len) blk: {
                if (shard.allocator.alloc(Item, count)) |s| {
                    allocated_items = s;
                    break :blk s;
                } else |_| {
                    break :blk &stack_buf;
                }
            } else
                &stack_buf;

            var item_count: usize = 0;
            var it2 = shard.entries.iterator();
            while (it2.next()) |entry| {
                if (item_count < items.len) {
                    const stale_until = if (stale_sec > 0)
                        entry.value_ptr.expires_at + stale_sec
                    else
                        entry.value_ptr.expires_at;
                    items[item_count] = .{
                        .key = entry.key_ptr.*,
                        .stale_until = stale_until,
                    };
                    item_count += 1;
                }
            }

            // Sort items ascending by stale_until (earliest expiration first)
            const slice = items[0..item_count];
            std.mem.sort(Item, slice, {}, struct {
                fn lessThan(_: void, a: Item, b: Item) bool {
                    return a.stale_until < b.stale_until;
                }
            }.lessThan);

            const remove_n = @min(to_remove, item_count);
            for (slice[0..remove_n]) |item| {
                if (shard.entries.fetchRemove(item.key)) |kv| {
                    shard.allocator.free(kv.value.key);
                    shard.allocator.free(kv.value.data);
                }
            }
        }

        // Shrink shard map capacity when utilization drops below 25% above CACHE_SHRINK_MIN_CAPACITY
        const current_len = shard.entries.count();
        const current_cap = shard.entries.capacity();
        if (current_len == 0 and current_cap > 0) {
            shard.entries.clearAndFree();
        } else if (current_cap > CACHE_SHRINK_MIN_CAPACITY and current_len * 4 < current_cap) {
            const target_capacity = @max(current_len + current_len / 4, CACHE_SHRINK_TRIGGER_CAPACITY);
            var new_map = std.StringHashMap(CacheEntry).init(shard.allocator);
            if (new_map.ensureTotalCapacity(@intCast(target_capacity))) |_| {
                var shrink_it = shard.entries.iterator();
                while (shrink_it.next()) |entry| {
                    new_map.putAssumeCapacity(entry.key_ptr.*, entry.value_ptr.*);
                }
                shard.entries.deinit();
                shard.entries = new_map;
            } else |_| {}
        }
    }

    pub fn cleanup(self: *DnsCache) CleanupStats {
        const start_us = nowMicros();
        const now = nowSeconds();
        var total_removed: usize = 0;
        var total_active: usize = 0;

        for (self.shards) |*shard| {
            var has_expired = false;
            var active_count: usize = 0;

            shard.lock.lockShared();
            var it = shard.entries.iterator();
            while (it.next()) |entry| {
                const stale_until = if (self.stale_sec > 0)
                    entry.value_ptr.expires_at + self.stale_sec
                else
                    entry.value_ptr.expires_at;

                if (stale_until <= now) {
                    has_expired = true;
                } else {
                    active_count += 1;
                }
            }
            shard.lock.unlockShared();

            if (has_expired) {
                shard.lock.lock();
                const before = shard.entries.count();
                evictShard(shard, std.math.maxInt(usize), now, self.stale_sec);
                const removed = before - shard.entries.count();
                total_removed += removed;
                total_active += shard.entries.count();
                shard.lock.unlock();
            } else {
                total_active += active_count;
            }
        }

        const duration_us: u64 = @intCast(@max(nowMicros() - start_us, 0));
        return .{
            .total_removed = total_removed,
            .total_active = total_active,
            .duration_us = duration_us,
        };
    }

    pub fn stats(self: *const DnsCache) CacheStats {
        var size: usize = 0;
        var capacity: usize = 0;
        for (self.shards) |*shard| {
            var non_const_shard = @constCast(shard);
            non_const_shard.lock.lockShared();
            size += non_const_shard.entries.count();
            capacity += non_const_shard.entries.capacity();
            non_const_shard.lock.unlockShared();
        }

        const hits = self.hits.load(.monotonic);
        const misses = self.misses.load(.monotonic);
        const total = hits + misses;
        const hit_rate: f64 = if (total > 0)
            @as(f64, @floatFromInt(hits)) / @as(f64, @floatFromInt(total))
        else
            0.0;

        return .{
            .size = size,
            .capacity = capacity,
            .hits = hits,
            .misses = misses,
            .hit_rate = hit_rate,
        };
    }

    pub fn saveToDb(self: *DnsCache, path: []const u8) !void {
        try makePath(path);

        const tmp_path = try std.fmt.allocPrint(self.allocator, "{s}.tmp", .{path});
        defer self.allocator.free(tmp_path);

        const fd = try fileCreate(tmp_path);
        var open_fd: ?i32 = fd;
        defer if (open_fd) |f| fileClose(f);

        // Header: Magic "CDNSCACH", Version 1 (be), Count 0 (placeholder)
        var hdr: [16]u8 = undefined;
        @memcpy(hdr[0..8], "CDNSCACH");
        std.mem.writeInt(u32, hdr[8..12], 1, .big);
        std.mem.writeInt(u32, hdr[12..16], 0, .big);
        try fileWriteAll(fd, &hdr);

        const now = nowSeconds();
        var count: u32 = 0;

        for (self.shards) |*shard| {
            shard.lock.lockShared();
            defer shard.lock.unlockShared();

            var it = shard.entries.iterator();
            while (it.next()) |entry| {
                const stale_until = if (self.stale_sec > 0)
                    entry.value_ptr.expires_at + self.stale_sec
                else
                    entry.value_ptr.expires_at;

                if (stale_until > now) {
                    const rem_ttl: i64 = if (entry.value_ptr.expires_at > now)
                        entry.value_ptr.expires_at - now
                    else
                        -(now - entry.value_ptr.expires_at);

                    const rem_stale: i64 = stale_until - now;

                    const klen: u32 = @intCast(entry.key_ptr.len);
                    var klen_buf: [4]u8 = undefined;
                    std.mem.writeInt(u32, &klen_buf, klen, .big);
                    try fileWriteAll(fd, &klen_buf);
                    try fileWriteAll(fd, entry.key_ptr.*);

                    const dlen: u32 = @intCast(entry.value_ptr.data.len);
                    var dlen_buf: [4]u8 = undefined;
                    std.mem.writeInt(u32, &dlen_buf, dlen, .big);
                    try fileWriteAll(fd, &dlen_buf);
                    try fileWriteAll(fd, entry.value_ptr.data);

                    var ttl_buf: [4]u8 = undefined;
                    std.mem.writeInt(u32, &ttl_buf, entry.value_ptr.original_ttl, .big);
                    try fileWriteAll(fd, &ttl_buf);

                    var rem_ttl_buf: [8]u8 = undefined;
                    std.mem.writeInt(i64, &rem_ttl_buf, rem_ttl, .big);
                    try fileWriteAll(fd, &rem_ttl_buf);

                    var rem_stale_buf: [8]u8 = undefined;
                    std.mem.writeInt(i64, &rem_stale_buf, rem_stale, .big);
                    try fileWriteAll(fd, &rem_stale_buf);

                    count += 1;
                }
            }
        }

        // Seek back to offset 12 and update count
        var count_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &count_buf, count, .big);
        _ = std.os.linux.lseek(fd, 12, 0); // SEEK_SET = 0
        try fileWriteAll(fd, &count_buf);

        fileClose(fd);
        open_fd = null;

        try fileRename(tmp_path, path);
    }

    pub fn loadFromDb(self: *DnsCache, path: []const u8) !void {
        if (self.max_size == 0) return;

        const fd = fileOpen(path) catch return;
        defer fileClose(fd);

        var magic: [8]u8 = undefined;
        fileReadExact(fd, &magic) catch return;
        if (!std.mem.eql(u8, &magic, "CDNSCACH")) return;

        var ver_buf: [4]u8 = undefined;
        fileReadExact(fd, &ver_buf) catch return;
        const version = std.mem.readInt(u32, &ver_buf, .big);
        if (version != 1) return;

        var count_buf: [4]u8 = undefined;
        fileReadExact(fd, &count_buf) catch return;
        const count = std.mem.readInt(u32, &count_buf, .big);

        var key_buf: [1024]u8 = undefined;
        const data_buf = try self.allocator.alloc(u8, 65535);
        defer self.allocator.free(data_buf);

        var i: u32 = 0;
        while (i < count) : (i += 1) {
            var klen_buf: [4]u8 = undefined;
            fileReadExact(fd, &klen_buf) catch break;
            const klen = std.mem.readInt(u32, &klen_buf, .big);
            if (klen > key_buf.len) break;

            const key = key_buf[0..klen];
            fileReadExact(fd, key) catch break;

            var dlen_buf: [4]u8 = undefined;
            fileReadExact(fd, &dlen_buf) catch break;
            const dlen = std.mem.readInt(u32, &dlen_buf, .big);
            if (dlen > data_buf.len) break;

            const data = data_buf[0..dlen];
            fileReadExact(fd, data) catch break;

            var orig_ttl_buf: [4]u8 = undefined;
            fileReadExact(fd, &orig_ttl_buf) catch break;
            const original_ttl = std.mem.readInt(u32, &orig_ttl_buf, .big);

            var rem_ttl_buf: [8]u8 = undefined;
            fileReadExact(fd, &rem_ttl_buf) catch break;
            const rem_ttl = std.mem.readInt(i64, &rem_ttl_buf, .big);

            var rem_stale_buf: [8]u8 = undefined;
            fileReadExact(fd, &rem_stale_buf) catch break;
            const rem_stale = std.mem.readInt(i64, &rem_stale_buf, .big);

            if (rem_stale <= 0) continue;

            self.insertRestored(key, data, rem_ttl, original_ttl) catch continue;
        }
    }
};

pub fn makePath(path: []const u8) !void {
    if (path.len == 0) return;
    const dir_path = if (std.mem.lastIndexOfScalar(u8, path, '/')) |idx|
        path[0..idx]
    else
        return;

    if (dir_path.len == 0) return;

    var buf: [512:0]u8 = undefined;
    if (dir_path.len >= buf.len) return error.NameTooLong;

    var i: usize = 0;
    while (i < dir_path.len) {
        while (i < dir_path.len and dir_path[i] == '/') : (i += 1) {}
        while (i < dir_path.len and dir_path[i] != '/') : (i += 1) {}
        if (i == 0) continue;

        const sub = dir_path[0..i];
        @memcpy(buf[0..sub.len], sub);
        buf[sub.len] = 0;

        const rc = std.os.linux.mkdir(&buf, 0o755);
        const err = std.os.linux.errno(rc);
        if (err != .SUCCESS and err != .EXIST) {
            return error.SystemResources;
        }
    }
}

fn fileCreate(path: []const u8) !i32 {
    var path_z: [512:0]u8 = undefined;
    if (path.len >= path_z.len) return error.NameTooLong;
    @memcpy(path_z[0..path.len], path);
    path_z[path.len] = 0;

    const res = std.os.linux.open(&path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    const signed_res: isize = @bitCast(res);
    if (signed_res < 0) return error.SystemResources;
    return @intCast(signed_res);
}

fn fileOpen(path: []const u8) !i32 {
    var path_z: [512:0]u8 = undefined;
    if (path.len >= path_z.len) return error.NameTooLong;
    @memcpy(path_z[0..path.len], path);
    path_z[path.len] = 0;

    const res = std.os.linux.open(&path_z, .{ .ACCMODE = .RDONLY }, 0);
    const signed_res: isize = @bitCast(res);
    if (signed_res < 0) return error.FileNotFound;
    return @intCast(signed_res);
}

fn fileClose(fd: i32) void {
    _ = std.os.linux.close(fd);
}

fn fileWriteAll(fd: i32, data: []const u8) !void {
    var written: usize = 0;
    while (written < data.len) {
        const rc = std.os.linux.write(fd, data[written..].ptr, data.len - written);
        const signed: isize = @bitCast(rc);
        if (signed <= 0) return error.WriteFailed;
        written += @intCast(signed);
    }
}

fn fileReadExact(fd: i32, buf: []u8) !void {
    var read_bytes: usize = 0;
    while (read_bytes < buf.len) {
        const rc = std.os.linux.read(fd, buf[read_bytes..].ptr, buf.len - read_bytes);
        const signed: isize = @bitCast(rc);
        if (signed <= 0) return error.UnexpectedEndOfFile;
        read_bytes += @intCast(signed);
    }
}

fn fileRename(old_path: []const u8, new_path: []const u8) !void {
    var old_z: [512:0]u8 = undefined;
    var new_z: [512:0]u8 = undefined;
    if (old_path.len >= old_z.len or new_path.len >= new_z.len) return error.NameTooLong;
    @memcpy(old_z[0..old_path.len], old_path);
    old_z[old_path.len] = 0;
    @memcpy(new_z[0..new_path.len], new_path);
    new_z[new_path.len] = 0;

    const rc = std.os.linux.rename(&old_z, &new_z);
    if (rc != 0) return error.RenameFailed;
}

pub fn fileDelete(path: []const u8) void {
    var path_z: [512:0]u8 = undefined;
    if (path.len >= path_z.len) return;
    @memcpy(path_z[0..path.len], path);
    path_z[path.len] = 0;
    _ = std.os.linux.unlink(&path_z);
}

test "cache basic hit and miss" {
    const allocator = std.testing.allocator;
    const cache = try DnsCache.init(allocator, 100, 60, 50, 60);
    defer cache.deinit();

    try std.testing.expectEqual(CacheStatus.miss, cache.get("example.com:1"));

    const payload = [_]u8{ 1, 2, 3, 4 };
    try cache.insert("example.com:1", &payload, 100);

    const status = cache.get("example.com:1");
    switch (status) {
        .hit => |h| {
            try std.testing.expectEqualSlices(u8, &payload, h.data);
        },
        else => return error.TestExpectedHit,
    }

    const st = cache.stats();
    try std.testing.expectEqual(@as(usize, 1), st.hits);
    try std.testing.expectEqual(@as(usize, 1), st.misses);
}

test "cache scaled shards" {
    const allocator = std.testing.allocator;

    const cache_small = try DnsCache.init(allocator, 10, 60, 50, 60);
    defer cache_small.deinit();
    try std.testing.expectEqual(@as(usize, 16), cache_small.shards.len);
    try std.testing.expectEqual(@as(usize, 1), cache_small.shard_max_size);

    const cache_one = try DnsCache.init(allocator, 1, 60, 50, 60);
    defer cache_one.deinit();
    try std.testing.expectEqual(@as(usize, 1), cache_one.shards.len);
    try std.testing.expectEqual(@as(usize, 1), cache_one.shard_max_size);

    const cache_normal = try DnsCache.init(allocator, 100, 60, 50, 60);
    defer cache_normal.deinit();
    try std.testing.expectEqual(@as(usize, 64), cache_normal.shards.len);
    try std.testing.expectEqual(@as(usize, 2), cache_normal.shard_max_size);
}

test "cache negative caching nodata_ttl" {
    const allocator = std.testing.allocator;
    const cache = try DnsCache.init(allocator, 100, 60, 50, 30);
    defer cache.deinit();

    const empty_reply = [_]u8{ 0x12, 0x34, 0x81, 0x80 };
    try cache.insert("nodata.com:1", &empty_reply, 0); // TTL 0 triggers nodata_ttl (30s)

    const status = cache.get("nodata.com:1");
    switch (status) {
        .hit => |h| {
            try std.testing.expectEqualSlices(u8, &empty_reply, h.data);
        },
        else => return error.TestExpectedHit,
    }
}

test "cache persistence save and load" {
    const allocator = std.testing.allocator;
    const db_path = "/tmp/test_polardns_cache.db";
    defer fileDelete(db_path);

    const cache1 = try DnsCache.init(allocator, 100, 60, 50, 60);
    defer cache1.deinit();

    const data1 = [_]u8{ 10, 20, 30 };
    const data2 = [_]u8{ 40, 50, 60 };
    try cache1.insert("baidu.com:1", &data1, 100);
    try cache1.insert("google.com:28", &data2, 200);

    try cache1.saveToDb(db_path);

    const cache2 = try DnsCache.init(allocator, 100, 60, 50, 60);
    defer cache2.deinit();

    try cache2.loadFromDb(db_path);

    const st1 = cache2.get("baidu.com:1");
    switch (st1) {
        .hit => |h| try std.testing.expectEqualSlices(u8, &data1, h.data),
        else => return error.TestExpectedHit,
    }

    const st2 = cache2.get("google.com:28");
    switch (st2) {
        .hit => |h| try std.testing.expectEqualSlices(u8, &data2, h.data),
        else => return error.TestExpectedHit,
    }
}

test "cache stale and refresh" {
    const allocator = std.testing.allocator;
    const cache = try DnsCache.init(allocator, 10, 5, 50, 60);
    defer cache.deinit();

    const payload = [_]u8{ 9, 8, 7 };
    try cache.insert("refresh.com:1", &payload, 10);

    // Manually adjust entry times to simulate passage of time
    const idx = cache.getShardIndex("refresh.com:1");
    const shard = &cache.shards[idx];
    {
        shard.lock.lock();
        defer shard.lock.unlock();
        const entry = shard.entries.getPtr("refresh.com:1").?;
        const now = nowSeconds();
        // 6 seconds elapsed out of 10s TTL -> 60% elapsed > 50% refresh_pct
        entry.expires_at = now + 4;
        entry.original_ttl = 10;
    }

    const st = cache.get("refresh.com:1");
    switch (st) {
        .refresh => |r| {
            try std.testing.expectEqualSlices(u8, &payload, r.data);
            try std.testing.expect(r.elapsed >= 6);
        },
        else => return error.TestExpectedRefresh,
    }

    // Now simulate expiration into stale window (expired 2 seconds ago, stale_sec is 5)
    {
        shard.lock.lock();
        defer shard.lock.unlock();
        const entry = shard.entries.getPtr("refresh.com:1").?;
        const now = nowSeconds();
        entry.expires_at = now - 2;
    }

    const st2 = cache.get("refresh.com:1");
    switch (st2) {
        .stale => |s| {
            try std.testing.expectEqualSlices(u8, &payload, s.data);
            try std.testing.expectEqual(@as(u32, 10), s.original_ttl);
        },
        else => return error.TestExpectedStale,
    }

    // Now simulate expiration past stale window (expired 10 seconds ago, stale_sec is 5)
    {
        shard.lock.lock();
        defer shard.lock.unlock();
        const entry = shard.entries.getPtr("refresh.com:1").?;
        const now = nowSeconds();
        entry.expires_at = now - 10;
    }

    try std.testing.expectEqual(CacheStatus.miss, cache.get("refresh.com:1"));

    // Cleanup should now remove it
    const clean = cache.cleanup();
    try std.testing.expectEqual(@as(usize, 1), clean.total_removed);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().size);
}

test "cache LRU eviction" {
    const allocator = std.testing.allocator;
    // max_size = 1, num_shards = 1, shard_max_size = 1
    const cache = try DnsCache.init(allocator, 1, 60, 50, 60);
    defer cache.deinit();

    const d1 = [_]u8{ 1, 1 };
    const d2 = [_]u8{ 2, 2 };

    try cache.insert("first:1", &d1, 100);
    try std.testing.expectEqual(@as(usize, 1), cache.stats().size);

    // Inserting a second key will evict the first
    try cache.insert("second:1", &d2, 100);
    try std.testing.expectEqual(@as(usize, 1), cache.stats().size);
    try std.testing.expectEqual(CacheStatus.miss, cache.get("first:1"));

    switch (cache.get("second:1")) {
        .hit => |h| try std.testing.expectEqualSlices(u8, &d2, h.data),
        else => return error.TestExpectedHit,
    }
}

test "cache getCloned lifecycle" {
    const allocator = std.testing.allocator;
    const cache = try DnsCache.init(allocator, 10, 5, 50, 60);
    defer cache.deinit();

    const payload = [_]u8{ 42, 43, 44, 45 };
    try cache.insert("cloned.test:1", &payload, 100);

    // 1. Hit test
    if (try cache.getCloned(allocator, "cloned.test:1")) |res| {
        defer res.deinit(allocator);
        switch (res) {
            .hit => |h| {
                try std.testing.expectEqualSlices(u8, &payload, h.data);
                try std.testing.expectEqualSlices(u8, &payload, res.dataSlice());
            },
            else => return error.TestExpectedHit,
        }
    } else {
        return error.TestExpectedHit;
    }

    // 2. Miss test
    const miss_res = try cache.getCloned(allocator, "nonexistent:1");
    try std.testing.expect(miss_res == null);

    // 3. Refresh test
    const idx = cache.getShardIndex("cloned.test:1");
    const shard = &cache.shards[idx];
    {
        shard.lock.lock();
        defer shard.lock.unlock();
        const entry = shard.entries.getPtr("cloned.test:1").?;
        const now = nowSeconds();
        entry.expires_at = now + 40; // 60s elapsed out of 100s TTL -> 60% > 50%
        entry.original_ttl = 100;
    }

    if (try cache.getCloned(allocator, "cloned.test:1")) |res| {
        defer res.deinit(allocator);
        switch (res) {
            .refresh => |r| {
                try std.testing.expectEqualSlices(u8, &payload, r.data);
                try std.testing.expect(r.elapsed >= 60);
            },
            else => return error.TestExpectedRefresh,
        }
    } else {
        return error.TestExpectedRefresh;
    }

    // 4. Stale test
    {
        shard.lock.lock();
        defer shard.lock.unlock();
        const entry = shard.entries.getPtr("cloned.test:1").?;
        const now = nowSeconds();
        entry.expires_at = now - 2; // expired 2 seconds ago, stale_sec is 5
    }

    if (try cache.getCloned(allocator, "cloned.test:1")) |res| {
        defer res.deinit(allocator);
        switch (res) {
            .stale => |s| {
                try std.testing.expectEqualSlices(u8, &payload, s.data);
                try std.testing.expectEqual(@as(u32, 100), s.original_ttl);
            },
            else => return error.TestExpectedStale,
        }
    } else {
        return error.TestExpectedStale;
    }

    // 5. Expired past stale window
    {
        shard.lock.lock();
        defer shard.lock.unlock();
        const entry = shard.entries.getPtr("cloned.test:1").?;
        const now = nowSeconds();
        entry.expires_at = now - 10;
    }

    const expired_res = try cache.getCloned(allocator, "cloned.test:1");
    try std.testing.expect(expired_res == null);
}

test "cache getCopy lifecycle" {
    const allocator = std.testing.allocator;
    const cache = try DnsCache.init(allocator, 10, 5, 50, 60);
    defer cache.deinit();

    const payload = [_]u8{ 70, 71, 72, 73, 74 };
    try cache.insert("copy.test:1", &payload, 100);

    var buf: [64]u8 = undefined;

    // 1. Hit test
    if (cache.getCopy("copy.test:1", &buf)) |res| {
        switch (res) {
            .hit => |h| {
                try std.testing.expectEqual(@as(usize, 5), h.len);
                try std.testing.expectEqualSlices(u8, &payload, buf[0..h.len]);
                try std.testing.expectEqualSlices(u8, &payload, res.dataSlice(&buf));
                try std.testing.expectEqual(@as(usize, 5), res.len());
            },
            else => return error.TestExpectedHit,
        }
    } else {
        return error.TestExpectedHit;
    }

    // 2. Buffer too small
    var tiny_buf: [3]u8 = undefined;
    const small_res = cache.getCopy("copy.test:1", &tiny_buf);
    try std.testing.expect(small_res == null);

    // 3. Stale test
    const idx = cache.getShardIndex("copy.test:1");
    const shard = &cache.shards[idx];
    {
        shard.lock.lock();
        defer shard.lock.unlock();
        const entry = shard.entries.getPtr("copy.test:1").?;
        const now = nowSeconds();
        entry.expires_at = now - 2;
    }

    if (cache.getCopy("copy.test:1", &buf)) |res| {
        switch (res) {
            .stale => |s| {
                try std.testing.expectEqual(@as(usize, 5), s.len);
                try std.testing.expectEqual(@as(u32, 100), s.original_ttl);
                try std.testing.expectEqualSlices(u8, &payload, buf[0..s.len]);
            },
            else => return error.TestExpectedStale,
        }
    } else {
        return error.TestExpectedStale;
    }

    // 4. Miss test
    const miss_res = cache.getCopy("notfound:1", &buf);
    try std.testing.expect(miss_res == null);
}

test "cache monotonic clock safety" {
    const t1 = nowSeconds();
    try std.testing.expect(t1 > 0);

    const m1 = nowMicros();
    try std.testing.expect(m1 > 0);

    std.Thread.yield() catch {};

    const t2 = nowSeconds();
    try std.testing.expect(t2 >= t1);

    const m2 = nowMicros();
    try std.testing.expect(m2 >= m1);
}

test "cache TTL clamps and nodata_ttl" {
    const allocator = std.testing.allocator;

    // cache with min_ttl=10, max_ttl=100, nodata_ttl=30
    const cache = try DnsCache.initWithClamps(allocator, 100, 60, null, 30, 10, 100);
    defer cache.deinit();

    const data = [_]u8{ 1, 2, 3 };

    // 1. Lower than min_ttl (5 -> 10)
    try cache.insert("under:1", &data, 5);
    {
        const idx = cache.getShardIndex("under:1");
        const shard = &cache.shards[idx];
        shard.lock.lockShared();
        defer shard.lock.unlockShared();
        const entry = shard.entries.getPtr("under:1").?;
        try std.testing.expectEqual(@as(u32, 10), entry.original_ttl);
    }

    // 2. Higher than max_ttl (500 -> 100)
    try cache.insert("over:1", &data, 500);
    {
        const idx = cache.getShardIndex("over:1");
        const shard = &cache.shards[idx];
        shard.lock.lockShared();
        defer shard.lock.unlockShared();
        const entry = shard.entries.getPtr("over:1").?;
        try std.testing.expectEqual(@as(u32, 100), entry.original_ttl);
    }

    // 3. Within range (50 -> 50)
    try cache.insert("within:1", &data, 50);
    {
        const idx = cache.getShardIndex("within:1");
        const shard = &cache.shards[idx];
        shard.lock.lockShared();
        defer shard.lock.unlockShared();
        const entry = shard.entries.getPtr("within:1").?;
        try std.testing.expectEqual(@as(u32, 50), entry.original_ttl);
    }

    // 4. TTL 0 uses nodata_ttl (30)
    try cache.insert("zero:1", &data, 0);
    {
        const idx = cache.getShardIndex("zero:1");
        const shard = &cache.shards[idx];
        shard.lock.lockShared();
        defer shard.lock.unlockShared();
        const entry = shard.entries.getPtr("zero:1").?;
        try std.testing.expectEqual(@as(u32, 30), entry.original_ttl);
    }

    // 5. Dynamic setMinTtl and setMaxTtl
    cache.setMinTtl(25);
    cache.setMaxTtl(40);
    try cache.insert("dyn_under:1", &data, 15);
    {
        const idx = cache.getShardIndex("dyn_under:1");
        const shard = &cache.shards[idx];
        shard.lock.lockShared();
        defer shard.lock.unlockShared();
        const entry = shard.entries.getPtr("dyn_under:1").?;
        try std.testing.expectEqual(@as(u32, 25), entry.original_ttl);
    }
    try cache.insert("dyn_over:1", &data, 60);
    {
        const idx = cache.getShardIndex("dyn_over:1");
        const shard = &cache.shards[idx];
        shard.lock.lockShared();
        defer shard.lock.unlockShared();
        const entry = shard.entries.getPtr("dyn_over:1").?;
        try std.testing.expectEqual(@as(u32, 40), entry.original_ttl);
    }

    // 6. insertNegative uses nodata_ttl clamped by max_ttl (30 <= 40 -> 30)
    try cache.insertNegative("neg:1", &data);
    {
        const idx = cache.getShardIndex("neg:1");
        const shard = &cache.shards[idx];
        shard.lock.lockShared();
        defer shard.lock.unlockShared();
        const entry = shard.entries.getPtr("neg:1").?;
        try std.testing.expectEqual(@as(u32, 30), entry.original_ttl);
    }
}

test "cache concurrent read and write safety" {
    const allocator = std.testing.allocator;
    const cache = try DnsCache.init(allocator, 32, 5, null, 10);
    defer cache.deinit();

    const Context = struct {
        cache: *DnsCache,
        stop: std.atomic.Value(bool),
        read_success: std.atomic.Value(usize),
        write_success: std.atomic.Value(usize),
    };

    var ctx = Context{
        .cache = cache,
        .stop = std.atomic.Value(bool).init(false),
        .read_success = std.atomic.Value(usize).init(0),
        .write_success = std.atomic.Value(usize).init(0),
    };

    const writerFn = struct {
        fn run(c: *Context) void {
            var i: usize = 0;
            var buf: [256]u8 = undefined;
            while (!c.stop.load(.monotonic) and i < 300) : (i += 1) {
                const len = 16 + (i % 80);
                const val: u8 = @intCast((i + 1) % 255);
                @memset(buf[0..len], val);
                const key = if (i % 2 == 0) "shared_key_a:1" else "shared_key_b:1";
                c.cache.insert(key, buf[0..len], 60) catch {};
                _ = c.write_success.fetchAdd(1, .monotonic);
                std.Thread.yield() catch {};
            }
        }
    }.run;

    const readerFn = struct {
        fn run(c: *Context, th_alloc: std.mem.Allocator) void {
            var buf: [512]u8 = undefined;
            while (!c.stop.load(.monotonic)) {
                // Test getCopy
                if (c.cache.getCopy("shared_key_a:1", &buf)) |res| {
                    const data = buf[0..res.len()];
                    if (data.len > 0) {
                        const expected = data[0];
                        for (data) |b| {
                            std.debug.assert(b == expected);
                        }
                        _ = c.read_success.fetchAdd(1, .monotonic);
                    }
                }

                // Test getCloned
                if (c.cache.getCloned(th_alloc, "shared_key_b:1") catch null) |res| {
                    defer res.deinit(th_alloc);
                    const slice = res.dataSlice();
                    if (slice.len > 0) {
                        const expected = slice[0];
                        for (slice) |b| {
                            std.debug.assert(b == expected);
                        }
                        _ = c.read_success.fetchAdd(1, .monotonic);
                    }
                }

                if (c.read_success.load(.monotonic) > 600) break;
                std.Thread.yield() catch {};
            }
        }
    }.run;

    var writers: [2]std.Thread = undefined;
    var readers: [2]std.Thread = undefined;

    for (&writers) |*t| {
        t.* = try std.Thread.spawn(.{}, writerFn, .{&ctx});
    }
    for (&readers) |*t| {
        t.* = try std.Thread.spawn(.{}, readerFn, .{ &ctx, allocator });
    }

    for (writers) |t| {
        t.join();
    }
    ctx.stop.store(true, .monotonic);
    for (readers) |t| {
        t.join();
    }

    try std.testing.expect(ctx.write_success.load(.monotonic) > 0);
    try std.testing.expect(ctx.read_success.load(.monotonic) > 0);
}

test "cache persistence rem_ttl preservation across save and load" {
    const allocator = std.testing.allocator;
    const db_path = "/tmp/test_polardns_rem_ttl.db";
    defer fileDelete(db_path);

    const cache1 = try DnsCache.init(allocator, 100, 60, null, 60);
    defer cache1.deinit();

    const data = [_]u8{ 1, 2, 3, 4 };
    try cache1.insert("remttl.test:1", &data, 200);

    // Fast-forward / adjust entry times:
    // original_ttl was 200, simulate remaining TTL = 45s
    const now1 = nowSeconds();
    {
        const idx = cache1.getShardIndex("remttl.test:1");
        const shard = &cache1.shards[idx];
        shard.lock.lock();
        defer shard.lock.unlock();
        const entry = shard.entries.getPtr("remttl.test:1").?;
        entry.expires_at = now1 + 45;
        entry.original_ttl = 200;
    }

    try cache1.saveToDb(db_path);

    const cache2 = try DnsCache.init(allocator, 100, 60, null, 60);
    defer cache2.deinit();

    try cache2.loadFromDb(db_path);

    const idx2 = cache2.getShardIndex("remttl.test:1");
    const shard2 = &cache2.shards[idx2];
    shard2.lock.lockShared();
    defer shard2.lock.unlockShared();

    const entry2 = shard2.entries.getPtr("remttl.test:1");
    try std.testing.expect(entry2 != null);
    const e = entry2.?;

    // Original TTL must be preserved as 200
    try std.testing.expectEqual(@as(u32, 200), e.original_ttl);

    // Remaining TTL must be preserved (45s +/- 2s for runtime)
    const now2 = nowSeconds();
    const rem = e.expires_at - now2;
    try std.testing.expect(rem >= 43 and rem <= 47);
}

test "cache saveToDb creates missing parent directories with makePath" {
    const allocator = std.testing.allocator;
    const deep_dir = "/tmp/polardns_deep_test_dir/nested/sub";
    const deep_db = "/tmp/polardns_deep_test_dir/nested/sub/cache.db";
    defer {
        fileDelete(deep_db);
        var p1: [512:0]u8 = undefined;
        @memcpy(p1[0..deep_dir.len], deep_dir);
        p1[deep_dir.len] = 0;
        _ = std.os.linux.rmdir(&p1);

        const p2_str = "/tmp/polardns_deep_test_dir/nested";
        var p2: [512:0]u8 = undefined;
        @memcpy(p2[0..p2_str.len], p2_str);
        p2[p2_str.len] = 0;
        _ = std.os.linux.rmdir(&p2);

        const p3_str = "/tmp/polardns_deep_test_dir";
        var p3: [512:0]u8 = undefined;
        @memcpy(p3[0..p3_str.len], p3_str);
        p3[p3_str.len] = 0;
        _ = std.os.linux.rmdir(&p3);
    }

    const cache = try DnsCache.init(allocator, 10, 60, null, 60);
    defer cache.deinit();

    const data = [_]u8{ 99, 88 };
    try cache.insert("parentdir.test:1", &data, 60);

    // Should create missing parent directories and save successfully
    try cache.saveToDb(deep_db);

    const cache2 = try DnsCache.init(allocator, 10, 60, null, 60);
    defer cache2.deinit();
    try cache2.loadFromDb(deep_db);

    switch (cache2.get("parentdir.test:1")) {
        .hit => |h| try std.testing.expectEqualSlices(u8, &data, h.data),
        else => return error.TestExpectedHit,
    }
}

test "cache evictShard removes >128 expired entries and capacity evicts earliest stale_until" {
    const allocator = std.testing.allocator;
    // 1 shard (max_size = 1 -> shard_max_size = 1, wait: use max_size = 64 -> 64 shards, or test 1 shard directly? Wait: DnsCache.init has num_shards = next_power_of_two(max_size) clamped 1..64! If max_size = 1, shard_max_size = 1, so can't put 300 in 1 shard via insert, OR we use a normal cache and put 300 in shard 0 or test cleanup on 400 keys.)
    // Wait: if max_size = 64, 64 shards each have shard_max_size = 1! Only if max_size >= 64 * 500 does shard 0 hold 500!
    // Let's use max_size = 32768 (64 shards, shard_max_size = 512) and insert 300 keys that hash to shard 0 (or call cleanup after expiring all 300).
    const cache = try DnsCache.init(allocator, 32768, 0, null, 60);
    defer cache.deinit();

    const payload = [_]u8{ 1, 2, 3 };
    var key_buf: [32]u8 = undefined;
    var inserted_shard0: usize = 0;
    var n: usize = 0;
    while (inserted_shard0 < 300) : (n += 1) {
        const k = try std.fmt.bufPrint(&key_buf, "exp{d}.test:1", .{n});
        if (cache.getShardIndex(k) == 0) {
            try cache.insert(k, &payload, 10);
            inserted_shard0 += 1;
        }
    }

    // Expire all entries in shard 0
    {
        const shard = &cache.shards[0];
        shard.lock.lock();
        defer shard.lock.unlock();
        var it = shard.entries.iterator();
        const past = nowSeconds() - 10;
        while (it.next()) |e| {
            e.value_ptr.expires_at = past;
        }
    }

    const stats_clean = cache.cleanup();
    try std.testing.expectEqual(@as(usize, 300), stats_clean.total_removed);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().size);

    // Test capacity eviction picks earliest stale_until, even if accessed more recently
    // max_size = 256 -> 64 shards, shard_max_size = 4
    const cache2 = try DnsCache.init(allocator, 256, 10, null, 60);
    defer cache2.deinit();

    var keys: [5][32]u8 = undefined;
    var key_slices: [5][]const u8 = undefined;
    var found: usize = 0;
    var idx_gen: usize = 0;
    while (found < 5) : (idx_gen += 1) {
        const len = (try std.fmt.bufPrint(&keys[found], "cap{d}.t:1", .{idx_gen})).len;
        if (cache2.getShardIndex(keys[found][0..len]) == 0) {
            key_slices[found] = keys[found][0..len];
            found += 1;
        }
    }

    // Insert 4 keys into shard 0 with increasing TTLs: 10, 200, 300, 400
    try cache2.insert(key_slices[0], &payload, 10);
    try cache2.insert(key_slices[1], &payload, 200);
    try cache2.insert(key_slices[2], &payload, 300);
    try cache2.insert(key_slices[3], &payload, 400);

    // Touch key 0 so it has latest last_accessed; earliest stale_until must still evict key 0!
    {
        const shard = &cache2.shards[0];
        shard.lock.lockShared();
        defer shard.lock.unlockShared();
        shard.entries.getPtr(key_slices[0]).?.last_accessed.store(nowSeconds() + 9999, .monotonic);
    }

    // Inserting 5th triggers evictShard (target = 4*3/4 = 3, removes 1 with earliest stale_until = key 0)
    try cache2.insert(key_slices[4], &payload, 500);
    try std.testing.expectEqual(CacheStatus.miss, cache2.get(key_slices[0]));
    try std.testing.expect(cache2.get(key_slices[3]) == .hit);
}

test "cache persistence supports entries > 4096 bytes" {
    const allocator = std.testing.allocator;
    const db_path = "/tmp/test_polardns_large_entry.db";
    defer fileDelete(db_path);

    const cache1 = try DnsCache.init(allocator, 64, 60, null, 60);
    defer cache1.deinit();

    const big_data = try allocator.alloc(u8, 16384);
    defer allocator.free(big_data);
    @memset(big_data, 0xAB);

    try cache1.insert("big.entry:16", big_data, 120);
    try cache1.saveToDb(db_path);

    const cache2 = try DnsCache.init(allocator, 64, 60, null, 60);
    defer cache2.deinit();
    try cache2.loadFromDb(db_path);

    const res = (try cache2.getCloned(allocator, "big.entry:16")).?;
    defer res.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 16384), res.dataSlice().len);
    try std.testing.expectEqualSlices(u8, big_data, res.dataSlice());
}
