const std = @import("std");
const builtin = @import("builtin");
const os_compat = @import("../os_compat.zig");

pub const SHARD_CLEANUP_WARN_THRESHOLD_MS: u64 = 5;
pub const CACHE_SHRINK_MIN_CAPACITY: usize = 64;
pub const CACHE_SHRINK_TRIGGER_CAPACITY: usize = 32;
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 64 * 1024 * 1024;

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

pub const CacheCopyTooSmallKind = enum {
    hit,
    refresh,
    stale,
};

pub const CacheCopyStatus = union(enum) {
    hit: CacheGetResult,
    too_small: CacheCopyTooSmallKind,
    miss,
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
    memory_bytes: usize = 0,
    max_memory_bytes: usize = 0,
};

pub const RwLock = struct {
    state: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

    const WRITER_BIT: u32 = 1 << 31;
    const WRITER_PENDING_BIT: u32 = 1 << 30;
    const READER_MASK: u32 = ~(WRITER_BIT | WRITER_PENDING_BIT);
    const SPIN_LIMIT: usize = 64;

    pub fn lockShared(self: *RwLock) void {
        var spins: usize = 0;
        while (true) {
            const s = self.state.load(.monotonic);
            if ((s & (WRITER_BIT | WRITER_PENDING_BIT)) == 0 and s < READER_MASK) {
                if (self.state.cmpxchgWeak(s, s + 1, .acquire, .monotonic) == null) {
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

    pub fn unlockShared(self: *RwLock) void {
        _ = self.state.fetchSub(1, .release);
    }

    pub fn lock(self: *RwLock) void {
        var spins: usize = 0;
        while (true) {
            const s = self.state.load(.monotonic);
            if ((s & (WRITER_BIT | READER_MASK)) == 0) {
                if (self.state.cmpxchgWeak(s, WRITER_BIT, .acquire, .monotonic) == null) {
                    return;
                }
            } else if ((s & WRITER_PENDING_BIT) == 0) {
                _ = self.state.fetchOr(WRITER_PENDING_BIT, .monotonic);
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

    pub fn unlock(self: *RwLock) void {
        _ = self.state.fetchAnd(~WRITER_BIT, .release);
    }
};

pub fn nowSeconds() i64 {
    var ts: os_compat.linux.timespec = undefined;
    _ = os_compat.linux.clock_gettime(.MONOTONIC, &ts);
    return ts.sec;
}

pub fn nowMicros() i64 {
    var ts: os_compat.linux.timespec = undefined;
    _ = os_compat.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * 1_000_000 + @divFloor(ts.nsec, 1000);
}

pub const CacheEntry = struct {
    data: []u8,
    expires_at: i64,
    original_ttl: u32,
    last_accessed: std.atomic.Value(isize),
};

inline fn clampToIsize(v: i64) isize {
    return @intCast(std.math.clamp(v, std.math.minInt(isize), std.math.maxInt(isize)));
}

pub inline fn entryByteSize(key_len: usize, data_len: usize) usize {
    return key_len +| data_len +| @sizeOf(CacheEntry);
}

pub const CacheShard = struct {
    lock: RwLock,
    entries: std.StringHashMap(CacheEntry),
    allocator: std.mem.Allocator,
    max_size: usize = 0,
    bytes_used: usize = 0,

    pub fn init(allocator: std.mem.Allocator, reserve_cap: usize, max_size: usize) CacheShard {
        var map = std.StringHashMap(CacheEntry).init(allocator);
        if (reserve_cap > 0) {
            map.ensureTotalCapacity(@intCast(reserve_cap)) catch {};
        }
        return .{
            .lock = .{},
            .entries = map,
            .allocator = allocator,
            .max_size = max_size,
            .bytes_used = 0,
        };
    }

    pub fn deinit(self: *CacheShard) void {
        self.lock.lock();
        defer self.lock.unlock();

        var it = self.entries.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.allocator.free(entry.value_ptr.data);
        }
        self.entries.deinit();
        self.bytes_used = 0;
    }
};

pub const DnsCache = struct {
    allocator: std.mem.Allocator,
    shards: []CacheShard,
    shard_mask: usize,
    max_size: usize,
    shard_max_size: usize,
    max_memory_bytes: std.atomic.Value(usize),
    memory_bytes: std.atomic.Value(usize),
    generation: std.atomic.Value(usize),
    stale_sec: i32,
    refresh_pct: ?u8,
    nodata_ttl: u32,
    min_ttl: ?u32 = null,
    max_ttl: ?u32 = null,
    hits: std.atomic.Value(usize),
    misses: std.atomic.Value(usize),
    save_lock: RwLock = .{},
    save_seq: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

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
        return initWithLimits(
            allocator,
            max_size,
            DEFAULT_MAX_MEMORY_BYTES,
            stale_sec,
            refresh_pct,
            nodata_ttl,
            min_ttl,
            max_ttl,
        );
    }

    pub fn initWithLimits(
        allocator: std.mem.Allocator,
        max_size: usize,
        max_memory_bytes: usize,
        stale_sec: i32,
        refresh_pct: ?u8,
        nodata_ttl: u32,
        min_ttl: ?u32,
        max_ttl: ?u32,
    ) !*DnsCache {
        const num_shards: usize = if (max_size == 0)
            1
        else if (max_size < 64)
            @as(usize, 1) << @intCast(std.math.log2_int(usize, max_size))
        else
            64;

        const shard_mask = num_shards - 1;
        const base_shard_size: usize = max_size / num_shards;
        const rem_shard_size: usize = max_size % num_shards;
        const shard_max_size: usize = if (max_size > 0)
            base_shard_size + @as(usize, if (rem_shard_size > 0) 1 else 0)
        else
            0;

        const shards = try allocator.alloc(CacheShard, num_shards);
        errdefer allocator.free(shards);

        for (shards, 0..) |*shard, i| {
            const cap = if (max_size > 0)
                base_shard_size + @as(usize, if (i < rem_shard_size) 1 else 0)
            else
                0;
            const reserve = if (cap > 0) @min(cap, 16) else 0;
            shard.* = CacheShard.init(allocator, reserve, cap);
        }
        errdefer for (shards) |*s| s.deinit();

        const self = try allocator.create(DnsCache);
        self.* = .{
            .allocator = allocator,
            .shards = shards,
            .shard_mask = shard_mask,
            .max_size = max_size,
            .shard_max_size = shard_max_size,
            .max_memory_bytes = std.atomic.Value(usize).init(max_memory_bytes),
            .memory_bytes = std.atomic.Value(usize).init(0),
            .generation = std.atomic.Value(usize).init(0),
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

    pub fn setMaxMemoryBytes(self: *DnsCache, max_bytes: usize) void {
        self.max_memory_bytes.store(max_bytes, .monotonic);
        if (max_bytes > 0 and self.memory_bytes.load(.monotonic) > max_bytes) {
            self.evictGlobalMemory(max_bytes, nowSeconds(), null);
        }
    }

    pub fn getMaxMemoryBytes(self: *const DnsCache) usize {
        return self.max_memory_bytes.load(.monotonic);
    }

    pub fn getMemoryBytes(self: *const DnsCache) usize {
        return self.memory_bytes.load(.monotonic);
    }

    pub fn getGeneration(self: *const DnsCache) u64 {
        return @as(u64, self.generation.load(.acquire));
    }

    pub fn bumpGeneration(self: *DnsCache) u64 {
        return @as(u64, self.generation.fetchAdd(1, .acq_rel) +% 1);
    }

    pub fn clear(self: *DnsCache) void {
        _ = self.generation.fetchAdd(1, .acq_rel);
        for (self.shards) |*shard| {
            shard.lock.lock();
            var it = shard.entries.iterator();
            while (it.next()) |entry| {
                shard.allocator.free(entry.key_ptr.*);
                shard.allocator.free(entry.value_ptr.data);
            }
            shard.entries.clearAndFree();
            const freed = shard.bytes_used;
            shard.bytes_used = 0;
            shard.lock.unlock();
            if (freed > 0) {
                _ = self.memory_bytes.fetchSub(freed, .monotonic);
            }
        }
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

    const LookupState = union(enum) {
        hit: u32,
        refresh: u32,
        stale: u32,
        miss,
    };

    fn classifyEntry(self: *const DnsCache, entry: *const CacheEntry, now: i64) LookupState {
        const inserted_at = entry.expires_at -| @as(i64, @intCast(entry.original_ttl));
        const elapsed: u32 = if (now > inserted_at) @intCast(@min(now -| inserted_at, std.math.maxInt(u32))) else 0;

        if (entry.expires_at > now) {
            if (elapsed > 0) {
                if (self.refresh_pct) |pct_val| {
                    if (pct_val > 0) {
                        const pct: u64 = pct_val;
                        if (@as(u64, elapsed) * 100 > @as(u64, entry.original_ttl) * pct) {
                            return .{ .refresh = elapsed };
                        }
                    }
                }
            }
            return .{ .hit = elapsed };
        } else if (self.stale_sec > 0) {
            const stale_until = entry.expires_at +| self.stale_sec;
            if (stale_until > now) {
                return .{ .stale = entry.original_ttl };
            }
        }
        return .miss;
    }

    inline fn touchLastAccessed(entry: *CacheEntry, now: i64) void {
        const now_isize = clampToIsize(now);
        if (entry.last_accessed.load(.monotonic) != now_isize) {
            entry.last_accessed.store(now_isize, .monotonic);
        }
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
            switch (self.classifyEntry(entry, now)) {
                .hit => |elapsed| {
                    const cloned_data = try allocator.dupe(u8, entry.data);
                    touchLastAccessed(entry, now);
                    _ = self.hits.fetchAdd(1, .monotonic);
                    return CacheResult{ .hit = .{ .data = cloned_data, .elapsed = elapsed } };
                },
                .refresh => |elapsed| {
                    const cloned_data = try allocator.dupe(u8, entry.data);
                    touchLastAccessed(entry, now);
                    _ = self.hits.fetchAdd(1, .monotonic);
                    return CacheResult{ .refresh = .{ .data = cloned_data, .elapsed = elapsed } };
                },
                .stale => |original_ttl| {
                    const cloned_data = try allocator.dupe(u8, entry.data);
                    touchLastAccessed(entry, now);
                    _ = self.hits.fetchAdd(1, .monotonic);
                    return CacheResult{ .stale = .{ .data = cloned_data, .original_ttl = original_ttl } };
                },
                .miss => {},
            }
        }

        _ = self.misses.fetchAdd(1, .monotonic);
        return null;
    }

    /// Safely copy an entry's data into caller-supplied buffer `out_buf` while holding the shard's shared lock.
    /// Eliminates Use-After-Free concurrency races with zero dynamic heap allocation on reads.
    /// Distinguishes expired/missing entries (`.miss`) from valid entries exceeding `out_buf.len` (`.too_small`).
    pub fn getCopyStatus(self: *DnsCache, key: CacheKey, out_buf: []u8) CacheCopyStatus {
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
            switch (self.classifyEntry(entry, now)) {
                .hit => |elapsed| {
                    touchLastAccessed(entry, now);
                    _ = self.hits.fetchAdd(1, .monotonic);
                    if (out_buf.len < entry.data.len) {
                        return .{ .too_small = .hit };
                    }
                    @memcpy(out_buf[0..entry.data.len], entry.data);
                    return .{ .hit = .{ .hit = .{ .len = entry.data.len, .elapsed = elapsed } } };
                },
                .refresh => |elapsed| {
                    touchLastAccessed(entry, now);
                    _ = self.hits.fetchAdd(1, .monotonic);
                    if (out_buf.len < entry.data.len) {
                        return .{ .too_small = .refresh };
                    }
                    @memcpy(out_buf[0..entry.data.len], entry.data);
                    return .{ .hit = .{ .refresh = .{ .len = entry.data.len, .elapsed = elapsed } } };
                },
                .stale => |original_ttl| {
                    touchLastAccessed(entry, now);
                    _ = self.hits.fetchAdd(1, .monotonic);
                    if (out_buf.len < entry.data.len) {
                        return .{ .too_small = .stale };
                    }
                    @memcpy(out_buf[0..entry.data.len], entry.data);
                    return .{ .hit = .{ .stale = .{ .len = entry.data.len, .original_ttl = original_ttl } } };
                },
                .miss => {},
            }
        }

        _ = self.misses.fetchAdd(1, .monotonic);
        return .miss;
    }

    /// Safely copy an entry's data into caller-supplied buffer `out_buf` while holding the shard's shared lock.
    /// Eliminates Use-After-Free concurrency races with zero dynamic heap allocation on reads.
    /// Returns null if the key is not found, expired past stale window, or if `out_buf.len < entry.data.len`.
    pub fn getCopy(self: *DnsCache, key: CacheKey, out_buf: []u8) ?CacheGetResult {
        return switch (self.getCopyStatus(key, out_buf)) {
            .hit => |res| res,
            .too_small, .miss => null,
        };
    }

    fn shardMaxBytes(self: *const DnsCache, max_mem: usize, idx: usize) usize {
        if (max_mem == 0) return 0;
        const n = self.shards.len;
        return (max_mem / n) + @as(usize, if (idx < (max_mem % n)) 1 else 0);
    }

    fn evictGlobalMemory(
        self: *DnsCache,
        target_bytes: usize,
        now: i64,
        protected_key: ?[]const u8,
    ) void {
        // Pass 1: sweep expired entries across all shards
        for (self.shards) |*shard| {
            if (self.memory_bytes.load(.monotonic) <= target_bytes) return;
            shard.lock.lock();
            const freed = evictExpiredOnly(shard, now, self.stale_sec, protected_key);
            shard.lock.unlock();
            if (freed > 0) {
                _ = self.memory_bytes.fetchSub(freed, .monotonic);
            }
        }

        // Pass 2: evict globally earliest (stale_until, last_accessed) across shards until memory_bytes <= target_bytes
        while (self.memory_bytes.load(.monotonic) > target_bytes) {
            var best_shard_idx: ?usize = null;
            var best_stale_until: i64 = 0;
            var best_last_accessed: i64 = 0;

            for (self.shards, 0..) |*shard, s_idx| {
                shard.lock.lockShared();
                defer shard.lock.unlockShared();

                var it = shard.entries.iterator();
                while (it.next()) |entry| {
                    if (protected_key) |pk| {
                        if (std.mem.eql(u8, entry.key_ptr.*, pk)) continue;
                    }
                    const stale_until = if (self.stale_sec > 0)
                        entry.value_ptr.expires_at +| self.stale_sec
                    else
                        entry.value_ptr.expires_at;
                    const la = entry.value_ptr.last_accessed.load(.monotonic);
                    if (best_shard_idx == null or
                        stale_until < best_stale_until or
                        (stale_until == best_stale_until and la < best_last_accessed))
                    {
                        best_shard_idx = s_idx;
                        best_stale_until = stale_until;
                        best_last_accessed = la;
                    }
                }
            }

            const target_idx = best_shard_idx orelse break;
            const shard = &self.shards[target_idx];
            var freed: usize = 0;
            shard.lock.lock();
            if (shard.entries.count() > 0) {
                var victim: ?EvictItem = null;
                var it = shard.entries.iterator();
                while (it.next()) |entry| {
                    if (protected_key) |pk| {
                        if (std.mem.eql(u8, entry.key_ptr.*, pk)) continue;
                    }
                    const stale_until = if (self.stale_sec > 0)
                        entry.value_ptr.expires_at +| self.stale_sec
                    else
                        entry.value_ptr.expires_at;
                    const item = EvictItem{
                        .key = entry.key_ptr.*,
                        .stale_until = stale_until,
                        .last_accessed = entry.value_ptr.last_accessed.load(.monotonic),
                    };
                    if (victim == null or EvictItem.evictBefore(item, victim.?)) {
                        victim = item;
                    }
                }
                if (victim) |v| {
                    if (shard.entries.fetchRemove(v.key)) |kv| {
                        freed = entryByteSize(kv.key.len, kv.value.data.len);
                        shard.bytes_used -|= freed;
                        shard.allocator.free(kv.key);
                        shard.allocator.free(kv.value.data);
                    }
                }
            }
            shard.lock.unlock();
            if (freed > 0) {
                _ = self.memory_bytes.fetchSub(freed, .monotonic);
            } else {
                break;
            }
        }
    }

    fn upsertEntry(
        self: *DnsCache,
        key: CacheKey,
        data: []const u8,
        expires_at: i64,
        original_ttl: u32,
        now: i64,
    ) !void {
        const new_bytes = entryByteSize(key.len, data.len);
        const max_mem = self.max_memory_bytes.load(.monotonic);
        const idx = self.getShardIndex(key);
        const shard = &self.shards[idx];

        if (max_mem > 0 and new_bytes > max_mem) {
            var freed: usize = 0;
            shard.lock.lock();
            if (shard.entries.fetchRemove(key)) |kv| {
                freed = entryByteSize(kv.key.len, kv.value.data.len);
                shard.bytes_used -|= freed;
                shard.allocator.free(kv.key);
                shard.allocator.free(kv.value.data);
            }
            shard.lock.unlock();
            if (freed > 0) {
                _ = self.memory_bytes.fetchSub(freed, .monotonic);
            }
            return;
        }

        if (max_mem > 0 and self.memory_bytes.load(.monotonic) +| new_bytes > max_mem) {
            self.evictGlobalMemory(max_mem -| new_bytes, now, key);
        }

        var needs_global_evict = false;
        {
            shard.lock.lock();
            defer shard.lock.unlock();

            if (shard.entries.getPtr(key)) |entry| {
                const old_bytes = entryByteSize(key.len, entry.data.len);
                if (entry.data.len != data.len) {
                    const new_data = try shard.allocator.dupe(u8, data);
                    shard.allocator.free(entry.data);
                    entry.data = new_data;
                } else {
                    @memcpy(entry.data, data);
                }
                entry.expires_at = expires_at;
                entry.original_ttl = original_ttl;
                touchLastAccessed(entry, now);

                if (new_bytes > old_bytes) {
                    const delta = new_bytes - old_bytes;
                    shard.bytes_used += delta;
                    const after = self.memory_bytes.fetchAdd(delta, .monotonic) + delta;
                    if (max_mem > 0 and after > max_mem) {
                        needs_global_evict = true;
                    }
                } else if (old_bytes > new_bytes) {
                    const delta = old_bytes - new_bytes;
                    shard.bytes_used -|= delta;
                    _ = self.memory_bytes.fetchSub(delta, .monotonic);
                }

                const smb = self.shardMaxBytes(max_mem, idx);
                if (smb > 0 and shard.bytes_used > smb and smb >= new_bytes and shard.entries.count() > 1) {
                    const freed = evictShardWithBytes(shard, shard.max_size, smb, 0, now, self.stale_sec, key);
                    if (freed > 0) {
                        _ = self.memory_bytes.fetchSub(freed, .monotonic);
                    }
                }
            } else {
                if (shard.max_size == 0) return;

                const smb = self.shardMaxBytes(max_mem, idx);
                const effective_smb = if (smb >= new_bytes) smb else 0;
                const need_count_evict = shard.entries.count() >= shard.max_size;
                const need_byte_evict = effective_smb > 0 and shard.bytes_used +| new_bytes > effective_smb;
                if (need_count_evict or need_byte_evict) {
                    const freed = evictShardWithBytes(shard, shard.max_size, effective_smb, new_bytes, now, self.stale_sec, null);
                    if (freed > 0) {
                        _ = self.memory_bytes.fetchSub(freed, .monotonic);
                    }
                }

                const owned_key = try shard.allocator.dupe(u8, key);
                errdefer shard.allocator.free(owned_key);

                const owned_data = try shard.allocator.dupe(u8, data);
                errdefer shard.allocator.free(owned_data);

                try shard.entries.put(owned_key, .{
                    .data = owned_data,
                    .expires_at = expires_at,
                    .original_ttl = original_ttl,
                    .last_accessed = std.atomic.Value(isize).init(clampToIsize(now)),
                });
                shard.bytes_used += new_bytes;
                const after = self.memory_bytes.fetchAdd(new_bytes, .monotonic) + new_bytes;
                if (max_mem > 0 and after > max_mem) {
                    needs_global_evict = true;
                }
            }
        }

        if (needs_global_evict) {
            self.evictGlobalMemory(max_mem, now, key);
        }
    }

    /// Insert a DNS response into the cache.
    /// Positive entries with `ttl_param == 0` are NOT cached unless `is_negative` is true
    /// (in which case `nodata_ttl` is used before applying `min_ttl`/`max_ttl` clamps).
    pub fn insertWithNeg(self: *DnsCache, key: CacheKey, data: []const u8, ttl_param: u32, is_negative: bool) !void {
        if (self.max_size == 0) return;

        var ttl = ttl_param;
        if (ttl == 0) {
            if (is_negative) {
                ttl = self.nodata_ttl;
            } else {
                return;
            }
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
        try self.upsertEntry(key, data, expires_at, ttl, now);
    }

    /// Insert only if cache generation still matches `expected_gen`.
    /// Returns false without inserting if the cache was cleared/invalidated since `expected_gen`.
    pub fn insertWithNegIfGen(
        self: *DnsCache,
        key: CacheKey,
        data: []const u8,
        ttl_param: u32,
        is_negative: bool,
        expected_gen: u64,
    ) !bool {
        if (@as(u64, self.generation.load(.acquire)) != expected_gen) return false;
        try self.insertWithNeg(key, data, ttl_param, is_negative);
        return true;
    }

    pub fn insert(self: *DnsCache, key: CacheKey, data: []const u8, ttl_param: u32) !void {
        try self.insertWithNeg(key, data, ttl_param, false);
    }

    pub fn insertNegative(self: *DnsCache, key: CacheKey, data: []const u8) !void {
        try self.insertWithNeg(key, data, 0, true);
    }

    pub fn insertRestored(self: *DnsCache, key: CacheKey, data: []const u8, rem_ttl: i64, original_ttl: u32) !void {
        if (self.max_size == 0) return;

        const now = nowSeconds();
        const min_restored_ttl: i64 = -315_360_000;
        const max_restored_ttl: i64 = 315_360_000;
        const clamped_rem_ttl = std.math.clamp(rem_ttl, min_restored_ttl, max_restored_ttl);
        const expires_at = now +| clamped_rem_ttl;
        try self.upsertEntry(key, data, expires_at, original_ttl, now);
    }

    const EvictItem = struct {
        key: []const u8,
        stale_until: i64,
        last_accessed: i64,

        /// Returns true if `a` should be evicted before `b` (earliest stale_until, then oldest last_accessed).
        fn evictBefore(a: @This(), b: @This()) bool {
            if (a.stale_until != b.stale_until) return a.stale_until < b.stale_until;
            return a.last_accessed < b.last_accessed;
        }
    };

    fn siftDownMaxHeap(slice: []EvictItem, start: usize) void {
        var idx = start;
        while (true) {
            const left = idx * 2 + 1;
            if (left >= slice.len) break;
            var worst = idx;
            if (EvictItem.evictBefore(slice[worst], slice[left])) {
                worst = left;
            }
            const right = left + 1;
            if (right < slice.len and EvictItem.evictBefore(slice[worst], slice[right])) {
                worst = right;
            }
            if (worst == idx) break;
            const tmp = slice[idx];
            slice[idx] = slice[worst];
            slice[worst] = tmp;
            idx = worst;
        }
    }

    fn buildMaxHeap(slice: []EvictItem) void {
        var i: usize = slice.len / 2;
        while (i > 0) {
            i -= 1;
            siftDownMaxHeap(slice, i);
        }
    }

    fn evictExpiredOnly(shard: *CacheShard, now: i64, stale_sec: i32, protected_key: ?[]const u8) usize {
        var freed_bytes: usize = 0;
        var keys_to_remove: [256][]const u8 = undefined;
        while (true) {
            var remove_count: usize = 0;
            var it = shard.entries.iterator();
            while (it.next()) |entry| {
                if (protected_key) |pk| {
                    if (std.mem.eql(u8, entry.key_ptr.*, pk)) continue;
                }
                const stale_until = if (stale_sec > 0)
                    entry.value_ptr.expires_at +| stale_sec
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
                    const b = entryByteSize(kv.key.len, kv.value.data.len);
                    shard.bytes_used -|= b;
                    freed_bytes += b;
                    shard.allocator.free(kv.key);
                    shard.allocator.free(kv.value.data);
                }
            }
            if (remove_count < keys_to_remove.len) break;
        }
        return freed_bytes;
    }

    fn evictShard(shard: *CacheShard, max_size: usize, now: i64, stale_sec: i32) void {
        _ = evictShardWithBytes(shard, max_size, 0, 0, now, stale_sec, null);
    }

    fn evictShardWithBytes(
        shard: *CacheShard,
        max_size: usize,
        max_bytes: usize,
        incoming_bytes: usize,
        now: i64,
        stale_sec: i32,
        protected_key: ?[]const u8,
    ) usize {
        // Pass 1: Remove all expired entries (batch loop avoids fixed cap & OOM failure)
        var freed_bytes: usize = evictExpiredOnly(shard, now, stale_sec, protected_key);

        // Pass 2a: Capacity eviction by earliest stale_until (tie-break by oldest last_accessed)
        if (shard.entries.count() >= max_size and max_size > 0) {
            const target = max_size * 3 / 4;
            var remaining = shard.entries.count() - target;

            var stack_buf: [256]EvictItem = undefined;
            var heap_buf: []EvictItem = &stack_buf;
            var allocated_items: ?[]EvictItem = null;
            defer if (allocated_items) |s| shard.allocator.free(s);

            if (remaining > stack_buf.len) {
                if (shard.allocator.alloc(EvictItem, remaining)) |s| {
                    allocated_items = s;
                    heap_buf = s;
                } else |_| {}
            }

            // Use a bounded max-heap of size k so only the k earliest items are retained:
            // avoids heap allocations when to_remove <= 256 regardless of shard count,
            // and degrades to exact multi-pass 256-item batches on OOM without missing entries.
            while (remaining > 0) {
                const k = @min(remaining, heap_buf.len);
                var heap_len: usize = 0;

                var it2 = shard.entries.iterator();
                while (it2.next()) |entry| {
                    if (protected_key) |pk| {
                        if (std.mem.eql(u8, entry.key_ptr.*, pk)) continue;
                    }
                    const stale_until = if (stale_sec > 0)
                        entry.value_ptr.expires_at +| stale_sec
                    else
                        entry.value_ptr.expires_at;
                    const item = EvictItem{
                        .key = entry.key_ptr.*,
                        .stale_until = stale_until,
                        .last_accessed = entry.value_ptr.last_accessed.load(.monotonic),
                    };

                    if (heap_len < k) {
                        heap_buf[heap_len] = item;
                        heap_len += 1;
                        if (heap_len == k) {
                            buildMaxHeap(heap_buf[0..heap_len]);
                        }
                    } else if (EvictItem.evictBefore(item, heap_buf[0])) {
                        heap_buf[0] = item;
                        siftDownMaxHeap(heap_buf[0..heap_len], 0);
                    }
                }

                if (heap_len == 0) break;
                for (heap_buf[0..heap_len]) |item| {
                    if (shard.entries.fetchRemove(item.key)) |kv| {
                        const b = entryByteSize(kv.key.len, kv.value.data.len);
                        shard.bytes_used -|= b;
                        freed_bytes += b;
                        shard.allocator.free(kv.key);
                        shard.allocator.free(kv.value.data);
                    }
                }
                remaining -= heap_len;
            }
        }

        // Pass 2b: Byte-memory bound eviction
        if (max_bytes > 0) {
            const target_bytes = max_bytes -| incoming_bytes;
            while (shard.bytes_used > target_bytes and shard.entries.count() > 0) {
                var stack_buf: [256]EvictItem = undefined;
                const k = @min(shard.entries.count(), stack_buf.len);
                var heap_len: usize = 0;

                var it3 = shard.entries.iterator();
                while (it3.next()) |entry| {
                    if (protected_key) |pk| {
                        if (std.mem.eql(u8, entry.key_ptr.*, pk)) continue;
                    }
                    const stale_until = if (stale_sec > 0)
                        entry.value_ptr.expires_at +| stale_sec
                    else
                        entry.value_ptr.expires_at;
                    const item = EvictItem{
                        .key = entry.key_ptr.*,
                        .stale_until = stale_until,
                        .last_accessed = entry.value_ptr.last_accessed.load(.monotonic),
                    };

                    if (heap_len < k) {
                        stack_buf[heap_len] = item;
                        heap_len += 1;
                        if (heap_len == k) {
                            buildMaxHeap(stack_buf[0..heap_len]);
                        }
                    } else if (EvictItem.evictBefore(item, stack_buf[0])) {
                        stack_buf[0] = item;
                        siftDownMaxHeap(stack_buf[0..heap_len], 0);
                    }
                }

                if (heap_len == 0) break;
                std.mem.sort(EvictItem, stack_buf[0..heap_len], {}, struct {
                    fn lessThan(_: void, a: EvictItem, b: EvictItem) bool {
                        return EvictItem.evictBefore(a, b);
                    }
                }.lessThan);

                for (stack_buf[0..heap_len]) |item| {
                    if (shard.bytes_used <= target_bytes) break;
                    if (shard.entries.fetchRemove(item.key)) |kv| {
                        const b = entryByteSize(kv.key.len, kv.value.data.len);
                        shard.bytes_used -|= b;
                        freed_bytes += b;
                        shard.allocator.free(kv.key);
                        shard.allocator.free(kv.value.data);
                    }
                }
            }
        }

        // Shrink shard map capacity when utilization drops below 25% above CACHE_SHRINK_MIN_CAPACITY
        const current_len = shard.entries.count();
        const current_cap = shard.entries.capacity();
        if (current_len == 0 and current_cap > 0) {
            shard.entries.clearAndFree();
        } else if (current_cap > CACHE_SHRINK_MIN_CAPACITY and current_len * 4 < current_cap) {
            const target_capacity = @min(@max(current_len + current_len / 4, CACHE_SHRINK_TRIGGER_CAPACITY), std.math.maxInt(u32));
            var new_map = std.StringHashMap(CacheEntry).init(shard.allocator);
            if (new_map.ensureTotalCapacity(@intCast(target_capacity))) |_| {
                if (new_map.capacity() < current_cap) {
                    var shrink_it = shard.entries.iterator();
                    while (shrink_it.next()) |entry| {
                        new_map.putAssumeCapacity(entry.key_ptr.*, entry.value_ptr.*);
                    }
                    shard.entries.deinit();
                    shard.entries = new_map;
                } else {
                    new_map.deinit();
                }
            } else |_| {}
        }

        return freed_bytes;
    }

    pub fn cleanup(self: *DnsCache) CleanupStats {
        const start_us = nowMicros();
        const now = nowSeconds();
        var total_removed: usize = 0;
        var total_active: usize = 0;

        for (self.shards) |*shard| {
            var freed: usize = 0;
            shard.lock.lock();
            const before = shard.entries.count();
            if (before > 0) {
                freed = evictShardWithBytes(shard, std.math.maxInt(usize), 0, 0, now, self.stale_sec, null);
                const after = shard.entries.count();
                total_removed += before - after;
                total_active += after;
            }
            shard.lock.unlock();
            if (freed > 0) {
                _ = self.memory_bytes.fetchSub(freed, .monotonic);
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
            .memory_bytes = self.memory_bytes.load(.monotonic),
            .max_memory_bytes = self.max_memory_bytes.load(.monotonic),
        };
    }

    pub fn saveToDb(self: *DnsCache, path: []const u8) !void {
        self.save_lock.lock();
        defer self.save_lock.unlock();

        try makePath(path);

        const seq = self.save_seq.fetchAdd(1, .monotonic);
        var tmp_buf: [std.fs.max_path_bytes]u8 = undefined;
        const tmp_path = std.fmt.bufPrint(&tmp_buf, "{s}.tmp.{d}", .{ path, seq }) catch return error.NameTooLong;

        const fd = try fileCreate(tmp_path);
        // Declare errdefer before defer so LIFO closes fd before unlinking tmp_path on error.
        errdefer fileDelete(tmp_path);
        var open_fd: ?i32 = fd;
        defer if (open_fd) |f| fileClose(f);

        const BufWriter = struct {
            fd: i32,
            buf: [16384]u8 = undefined,
            len: usize = 0,

            fn writeSlice(bw: *@This(), data: []const u8) !void {
                if (data.len >= bw.buf.len) {
                    try bw.flush();
                    try fileWriteAll(bw.fd, data);
                    return;
                }
                if (bw.len + data.len > bw.buf.len) {
                    try bw.flush();
                }
                @memcpy(bw.buf[bw.len .. bw.len + data.len], data);
                bw.len += data.len;
            }

            fn flush(bw: *@This()) !void {
                if (bw.len > 0) {
                    try fileWriteAll(bw.fd, bw.buf[0..bw.len]);
                    bw.len = 0;
                }
            }
        };

        var bw = BufWriter{ .fd = fd };

        // Header: Magic "CDNSCACH", Version 1 (be), Count 0 (placeholder)
        var hdr: [16]u8 = undefined;
        @memcpy(hdr[0..8], "CDNSCACH");
        std.mem.writeInt(u32, hdr[8..12], 1, .big);
        std.mem.writeInt(u32, hdr[12..16], 0, .big);
        try bw.writeSlice(&hdr);

        const now = nowSeconds();
        var count: u32 = 0;

        // Serialize each shard into memory under lockShared() so blocking disk I/O runs outside shard locks.
        var shard_buf: std.ArrayList(u8) = .empty;
        defer shard_buf.deinit(self.allocator);

        for (self.shards) |*shard| {
            shard_buf.clearRetainingCapacity();
            var shard_count: u32 = 0;

            {
                shard.lock.lockShared();
                defer shard.lock.unlockShared();

                var it = shard.entries.iterator();
                while (it.next()) |entry| {
                    const stale_until = if (self.stale_sec > 0)
                        entry.value_ptr.expires_at +| self.stale_sec
                    else
                        entry.value_ptr.expires_at;

                    if (stale_until > now) {
                        const rem_ttl: i64 = if (entry.value_ptr.expires_at > now)
                            entry.value_ptr.expires_at - now
                        else
                            -(now - entry.value_ptr.expires_at);

                        const rem_stale: i64 = stale_until - now;

                        var klen_buf: [4]u8 = undefined;
                        std.mem.writeInt(u32, &klen_buf, @intCast(entry.key_ptr.len), .big);
                        try shard_buf.appendSlice(self.allocator, &klen_buf);
                        try shard_buf.appendSlice(self.allocator, entry.key_ptr.*);

                        var dlen_buf: [4]u8 = undefined;
                        std.mem.writeInt(u32, &dlen_buf, @intCast(entry.value_ptr.data.len), .big);
                        try shard_buf.appendSlice(self.allocator, &dlen_buf);
                        try shard_buf.appendSlice(self.allocator, entry.value_ptr.data);

                        var rec_meta: [20]u8 = undefined;
                        std.mem.writeInt(u32, rec_meta[0..4], entry.value_ptr.original_ttl, .big);
                        std.mem.writeInt(i64, rec_meta[4..12], rem_ttl, .big);
                        std.mem.writeInt(i64, rec_meta[12..20], rem_stale, .big);
                        try shard_buf.appendSlice(self.allocator, &rec_meta);

                        shard_count += 1;
                    }
                }
            }

            if (shard_buf.items.len > 0) {
                try bw.writeSlice(shard_buf.items);
                count += shard_count;
            }
        }

        try bw.flush();

        // Seek back to offset 12 and update count
        var count_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &count_buf, count, .big);
        try fileSeekSet(fd, 12);
        try fileWriteAll(fd, &count_buf);

        while (true) {
            const sync_rc = os_compat.linux.fsync(fd);
            const sync_signed: isize = @bitCast(sync_rc);
            if (sync_signed < 0 and os_compat.linux.errno(sync_rc) == .INTR) continue;
            break;
        }

        fileClose(fd);
        open_fd = null;

        try fileRename(tmp_path, path);
    }

    pub fn loadFromDb(self: *DnsCache, path: []const u8) !void {
        if (self.max_size == 0) return;

        const fd = fileOpen(path) catch return;
        defer fileClose(fd);

        const BufReader = struct {
            fd: i32,
            buf: [8192]u8 = undefined,
            pos: usize = 0,
            end: usize = 0,

            fn readExact(br: *@This(), dest: []u8) !void {
                var filled: usize = 0;
                while (filled < dest.len) {
                    if (br.pos < br.end) {
                        const avail = br.end - br.pos;
                        const take = @min(avail, dest.len - filled);
                        @memcpy(dest[filled .. filled + take], br.buf[br.pos .. br.pos + take]);
                        br.pos += take;
                        filled += take;
                        continue;
                    }
                    if (dest.len - filled >= br.buf.len) {
                        try fileReadExact(br.fd, dest[filled..]);
                        return;
                    }
                    const rc = os_compat.linux.read(br.fd, br.buf[0..].ptr, br.buf.len);
                    const signed: isize = @bitCast(rc);
                    if (signed < 0) {
                        if (os_compat.linux.errno(rc) == .INTR) continue;
                        return error.UnexpectedEndOfFile;
                    }
                    if (signed == 0) return error.UnexpectedEndOfFile;
                    br.pos = 0;
                    br.end = @intCast(signed);
                }
            }

            fn skipExact(br: *@This(), n: usize) !void {
                var discard: [4096]u8 = undefined;
                var rem = n;
                while (rem > 0) {
                    const chunk = @min(rem, discard.len);
                    try br.readExact(discard[0..chunk]);
                    rem -= chunk;
                }
            }
        };

        var br = BufReader{ .fd = fd };

        var hdr: [16]u8 = undefined;
        br.readExact(&hdr) catch return;
        if (!std.mem.eql(u8, hdr[0..8], "CDNSCACH")) return;
        const version = std.mem.readInt(u32, hdr[8..12], .big);
        if (version != 1) return;
        const count = std.mem.readInt(u32, hdr[12..16], .big);

        const max_skip_len: u32 = 16 * 1024 * 1024;
        var key_buf: [1024]u8 = undefined;
        var stack_data_buf: [4096]u8 = undefined;
        var heap_data_buf: ?[]u8 = null;
        defer if (heap_data_buf) |hb| self.allocator.free(hb);

        var i: u32 = 0;
        while (i < count) : (i += 1) {
            var klen_buf: [4]u8 = undefined;
            br.readExact(&klen_buf) catch break;
            const klen = std.mem.readInt(u32, &klen_buf, .big);
            if (klen == 0 or klen > key_buf.len) {
                if (klen > max_skip_len) break;
                br.skipExact(klen) catch break;
                var skip_dlen_buf: [4]u8 = undefined;
                br.readExact(&skip_dlen_buf) catch break;
                const skip_dlen = std.mem.readInt(u32, &skip_dlen_buf, .big);
                if (skip_dlen > max_skip_len) break;
                br.skipExact(@as(usize, skip_dlen) + 20) catch break;
                continue;
            }

            const key = key_buf[0..klen];
            br.readExact(key) catch break;

            var dlen_buf: [4]u8 = undefined;
            br.readExact(&dlen_buf) catch break;
            const dlen = std.mem.readInt(u32, &dlen_buf, .big);
            if (dlen > 65535) {
                if (dlen > max_skip_len) break;
                br.skipExact(@as(usize, dlen) + 20) catch break;
                continue;
            }

            const data: []u8 = if (dlen <= stack_data_buf.len)
                stack_data_buf[0..dlen]
            else blk: {
                if (heap_data_buf == null) {
                    heap_data_buf = try self.allocator.alloc(u8, 65535);
                }
                break :blk heap_data_buf.?[0..dlen];
            };
            br.readExact(data) catch break;

            var rec_meta: [20]u8 = undefined;
            br.readExact(&rec_meta) catch break;
            const original_ttl = std.mem.readInt(u32, rec_meta[0..4], .big);
            const rem_ttl = std.mem.readInt(i64, rec_meta[4..12], .big);
            const rem_stale = std.mem.readInt(i64, rec_meta[12..20], .big);

            if (rem_stale <= 0) continue;
            const stale_window: i64 = @max(@as(i64, self.stale_sec), 0);
            if (rem_ttl +| stale_window <= 0) continue;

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

    var buf: [std.fs.max_path_bytes:0]u8 = undefined;
    if (dir_path.len >= buf.len) return error.NameTooLong;

    var i: usize = 0;
    while (i < dir_path.len) {
        while (i < dir_path.len and dir_path[i] == '/') : (i += 1) {}
        const seg_start = i;
        while (i < dir_path.len and dir_path[i] != '/') : (i += 1) {}
        if (i == seg_start) continue;

        const sub = dir_path[0..i];
        @memcpy(buf[0..sub.len], sub);
        buf[sub.len] = 0;

        const rc = os_compat.linux.mkdir(&buf, 0o755);
        const err = os_compat.linux.errno(rc);
        if (err != .SUCCESS and err != .EXIST) {
            return error.SystemResources;
        }
    }
}

fn fileCreate(path: []const u8) !i32 {
    var path_z: [std.fs.max_path_bytes:0]u8 = undefined;
    if (path.len >= path_z.len) return error.NameTooLong;
    @memcpy(path_z[0..path.len], path);
    path_z[path.len] = 0;

    const res = os_compat.linux.open(&path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    const signed_res: isize = @bitCast(res);
    if (signed_res < 0) return error.SystemResources;
    return @intCast(signed_res);
}

fn fileOpen(path: []const u8) !i32 {
    var path_z: [std.fs.max_path_bytes:0]u8 = undefined;
    if (path.len >= path_z.len) return error.NameTooLong;
    @memcpy(path_z[0..path.len], path);
    path_z[path.len] = 0;

    const res = os_compat.linux.open(&path_z, .{ .ACCMODE = .RDONLY }, 0);
    const signed_res: isize = @bitCast(res);
    if (signed_res < 0) return error.FileNotFound;
    return @intCast(signed_res);
}

fn fileClose(fd: i32) void {
    _ = os_compat.linux.close(fd);
}

fn fileSeekSet(fd: i32, offset: i64) !void {
    if (builtin.os.tag == .linux and @sizeOf(usize) == 4) {
        var new_off: os_compat.linux.off_t = 0;
        const rc = os_compat.linux.llseek(fd, @intCast(offset), &new_off, 0); // SEEK_SET = 0
        if (rc != 0 or new_off != offset) return error.WriteFailed;
        return;
    }
    const rc = os_compat.linux.lseek(fd, @intCast(offset), 0); // SEEK_SET = 0
    if (rc != @as(@TypeOf(rc), @intCast(offset))) return error.WriteFailed;
}

fn fileWriteAll(fd: i32, data: []const u8) !void {
    var written: usize = 0;
    while (written < data.len) {
        const rc = os_compat.linux.write(fd, data[written..].ptr, data.len - written);
        const signed: isize = @bitCast(rc);
        if (signed < 0) {
            if (os_compat.linux.errno(rc) == .INTR) continue;
            return error.WriteFailed;
        }
        if (signed == 0) return error.WriteFailed;
        written += @intCast(signed);
    }
}

fn fileReadExact(fd: i32, buf: []u8) !void {
    var read_bytes: usize = 0;
    while (read_bytes < buf.len) {
        const rc = os_compat.linux.read(fd, buf[read_bytes..].ptr, buf.len - read_bytes);
        const signed: isize = @bitCast(rc);
        if (signed < 0) {
            if (os_compat.linux.errno(rc) == .INTR) continue;
            return error.UnexpectedEndOfFile;
        }
        if (signed == 0) return error.UnexpectedEndOfFile;
        read_bytes += @intCast(signed);
    }
}

fn fileRename(old_path: []const u8, new_path: []const u8) !void {
    var old_z: [std.fs.max_path_bytes:0]u8 = undefined;
    var new_z: [std.fs.max_path_bytes:0]u8 = undefined;
    if (old_path.len >= old_z.len or new_path.len >= new_z.len) return error.NameTooLong;
    @memcpy(old_z[0..old_path.len], old_path);
    old_z[old_path.len] = 0;
    @memcpy(new_z[0..new_path.len], new_path);
    new_z[new_path.len] = 0;

    const rc = os_compat.linux.rename(&old_z, &new_z);
    if (rc != 0) return error.RenameFailed;
}

pub fn fileDelete(path: []const u8) void {
    var path_z: [std.fs.max_path_bytes:0]u8 = undefined;
    if (path.len >= path_z.len) return;
    @memcpy(path_z[0..path.len], path);
    path_z[path.len] = 0;
    _ = os_compat.linux.unlink(&path_z);
}

test "cache basic hit and miss" {
    const allocator = std.testing.allocator;
    const cache = try DnsCache.init(allocator, 100, 60, 50, 60);
    defer cache.deinit();

    var buf: [64]u8 = undefined;
    try std.testing.expectEqual(CacheCopyStatus.miss, cache.getCopyStatus("example.com:1", &buf));

    const payload = [_]u8{ 1, 2, 3, 4 };
    try cache.insert("example.com:1", &payload, 100);

    switch (cache.getCopyStatus("example.com:1", &buf)) {
        .hit => |res| switch (res) {
            .hit => |h| try std.testing.expectEqualSlices(u8, &payload, buf[0..h.len]),
            else => return error.TestExpectedHit,
        },
        else => return error.TestExpectedHit,
    }

    const st = cache.stats();
    try std.testing.expectEqual(@as(usize, 1), st.hits);
    try std.testing.expectEqual(@as(usize, 1), st.misses);
    try std.testing.expectEqual(entryByteSize("example.com:1".len, payload.len), st.memory_bytes);
}

test "cache scaled shards and exact max_size distribution" {
    const allocator = std.testing.allocator;

    const cache_small = try DnsCache.init(allocator, 10, 60, 50, 60);
    defer cache_small.deinit();
    try std.testing.expectEqual(@as(usize, 8), cache_small.shards.len);
    var small_sum: usize = 0;
    for (cache_small.shards) |s| small_sum += s.max_size;
    try std.testing.expectEqual(@as(usize, 10), small_sum);

    const cache_one = try DnsCache.init(allocator, 1, 60, 50, 60);
    defer cache_one.deinit();
    try std.testing.expectEqual(@as(usize, 1), cache_one.shards.len);
    try std.testing.expectEqual(@as(usize, 1), cache_one.shards[0].max_size);

    const cache_65 = try DnsCache.init(allocator, 65, 60, 50, 60);
    defer cache_65.deinit();
    try std.testing.expectEqual(@as(usize, 64), cache_65.shards.len);
    try std.testing.expectEqual(@as(usize, 2), cache_65.shards[0].max_size);
    try std.testing.expectEqual(@as(usize, 1), cache_65.shards[1].max_size);
    var sum_65: usize = 0;
    for (cache_65.shards) |s| sum_65 += s.max_size;
    try std.testing.expectEqual(@as(usize, 65), sum_65);

    const cache_normal = try DnsCache.init(allocator, 100, 60, 50, 60);
    defer cache_normal.deinit();
    try std.testing.expectEqual(@as(usize, 64), cache_normal.shards.len);
    var sum_100: usize = 0;
    for (cache_normal.shards) |s| sum_100 += s.max_size;
    try std.testing.expectEqual(@as(usize, 100), sum_100);
}

test "cache negative caching nodata_ttl and positive ttl=0 handling" {
    const allocator = std.testing.allocator;
    const cache = try DnsCache.init(allocator, 100, 60, 50, 30);
    defer cache.deinit();

    var buf: [64]u8 = undefined;
    const empty_reply = [_]u8{ 0x12, 0x34, 0x81, 0x80 };

    // Positive ttl=0 must NOT be promoted to nodata_ttl
    try cache.insert("poszero.com:1", &empty_reply, 0);
    try std.testing.expectEqual(CacheCopyStatus.miss, cache.getCopyStatus("poszero.com:1", &buf));
    try cache.insertWithNeg("poszero2.com:1", &empty_reply, 0, false);
    try std.testing.expectEqual(CacheCopyStatus.miss, cache.getCopyStatus("poszero2.com:1", &buf));

    // Negative ttl=0 uses nodata_ttl (30s)
    try cache.insertWithNeg("nodata.com:1", &empty_reply, 0, true);
    switch (cache.getCopyStatus("nodata.com:1", &buf)) {
        .hit => |res| switch (res) {
            .hit => |h| try std.testing.expectEqualSlices(u8, &empty_reply, buf[0..h.len]),
            else => return error.TestExpectedHit,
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

    var buf: [64]u8 = undefined;
    const res1 = cache2.getCopy("baidu.com:1", &buf).?;
    try std.testing.expect(res1 == .hit);
    try std.testing.expectEqualSlices(u8, &data1, res1.dataSlice(&buf));

    const res2 = cache2.getCopy("google.com:28", &buf).?;
    try std.testing.expect(res2 == .hit);
    try std.testing.expectEqualSlices(u8, &data2, res2.dataSlice(&buf));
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

    var buf: [64]u8 = undefined;
    const st = cache.getCopy("refresh.com:1", &buf).?;
    switch (st) {
        .refresh => |r| {
            try std.testing.expectEqualSlices(u8, &payload, buf[0..r.len]);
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

    const st2 = cache.getCopy("refresh.com:1", &buf).?;
    switch (st2) {
        .stale => |s| {
            try std.testing.expectEqualSlices(u8, &payload, buf[0..s.len]);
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

    try std.testing.expectEqual(CacheCopyStatus.miss, cache.getCopyStatus("refresh.com:1", &buf));

    // Cleanup should now remove it
    const clean = cache.cleanup();
    try std.testing.expectEqual(@as(usize, 1), clean.total_removed);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().size);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().memory_bytes);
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
    var buf: [64]u8 = undefined;
    try std.testing.expectEqual(CacheCopyStatus.miss, cache.getCopyStatus("first:1", &buf));

    const res = cache.getCopy("second:1", &buf).?;
    try std.testing.expect(res == .hit);
    try std.testing.expectEqualSlices(u8, &d2, res.dataSlice(&buf));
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

    // 4. Negative TTL 0 uses nodata_ttl (30); positive TTL 0 is not cached
    var buf: [32]u8 = undefined;
    try cache.insert("zero_pos:1", &data, 0);
    try std.testing.expectEqual(CacheCopyStatus.miss, cache.getCopyStatus("zero_pos:1", &buf));

    try cache.insertWithNeg("zero_neg:1", &data, 0, true);
    {
        const idx = cache.getShardIndex("zero_neg:1");
        const shard = &cache.shards[idx];
        shard.lock.lockShared();
        defer shard.lock.unlockShared();
        const entry = shard.entries.getPtr("zero_neg:1").?;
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
        _ = os_compat.rmdir(&p1);

        const p2_str = "/tmp/polardns_deep_test_dir/nested";
        var p2: [512:0]u8 = undefined;
        @memcpy(p2[0..p2_str.len], p2_str);
        p2[p2_str.len] = 0;
        _ = os_compat.rmdir(&p2);

        const p3_str = "/tmp/polardns_deep_test_dir";
        var p3: [512:0]u8 = undefined;
        @memcpy(p3[0..p3_str.len], p3_str);
        p3[p3_str.len] = 0;
        _ = os_compat.rmdir(&p3);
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

    var buf: [64]u8 = undefined;
    const res = cache2.getCopy("parentdir.test:1", &buf).?;
    try std.testing.expect(res == .hit);
    try std.testing.expectEqualSlices(u8, &data, res.dataSlice(&buf));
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
        shard.entries.getPtr(key_slices[0]).?.last_accessed.store(clampToIsize(nowSeconds() + 9999), .monotonic);
    }

    // Inserting 5th triggers evictShard (target = 4*3/4 = 3, removes 1 with earliest stale_until = key 0)
    try cache2.insert(key_slices[4], &payload, 500);
    var check_buf: [64]u8 = undefined;
    try std.testing.expectEqual(CacheCopyStatus.miss, cache2.getCopyStatus(key_slices[0], &check_buf));
    try std.testing.expect(cache2.getCopy(key_slices[3], &check_buf).? == .hit);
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

test "cache LRU tie-breaker updates last_accessed on getCopy, getCloned, and getCopyStatus" {
    const allocator = std.testing.allocator;
    // max_size = 256 -> 64 shards, shard_max_size = 4
    const cache = try DnsCache.init(allocator, 256, 10, 50, 60);
    defer cache.deinit();

    const payload = [_]u8{ 11, 22, 33, 44 };
    var keys: [5][32]u8 = undefined;
    var key_slices: [5][]const u8 = undefined;
    var found: usize = 0;
    var idx_gen: usize = 0;
    while (found < 5) : (idx_gen += 1) {
        const len = (try std.fmt.bufPrint(&keys[found], "lru{d}.t:1", .{idx_gen})).len;
        if (cache.getShardIndex(keys[found][0..len]) == 0) {
            key_slices[found] = keys[found][0..len];
            found += 1;
        }
    }

    // Insert 4 keys into shard 0 with identical TTL and pin identical expires_at and old last_accessed
    for (key_slices[0..4]) |k| {
        try cache.insert(k, &payload, 100);
    }

    const base_now = clampToIsize(nowSeconds());
    const shard = &cache.shards[0];
    {
        shard.lock.lock();
        defer shard.lock.unlock();
        for (key_slices[0..4]) |k| {
            const entry = shard.entries.getPtr(k).?;
            entry.expires_at = @as(i64, base_now) + 100;
            entry.original_ttl = 100;
            entry.last_accessed.store(base_now - 10, .monotonic);
        }
    }

    // Access keys[0] via getCopyStatus(), keys[1] via getCopy(), keys[2] via getCloned(); leave keys[3] unaccessed
    var copy_buf: [64]u8 = undefined;
    try std.testing.expect(cache.getCopyStatus(key_slices[0], &copy_buf) == .hit);
    try std.testing.expect(cache.getCopy(key_slices[1], &copy_buf) != null);

    if (try cache.getCloned(allocator, key_slices[2])) |cloned_res| {
        defer cloned_res.deinit(allocator);
        try std.testing.expect(cloned_res == .hit);
    } else {
        return error.TestExpectedHit;
    }

    // Verify last_accessed updated for accessed entries and unchanged for keys[3]
    {
        shard.lock.lockShared();
        defer shard.lock.unlockShared();
        for (key_slices[0..3]) |k| {
            const la = shard.entries.getPtr(k).?.last_accessed.load(.monotonic);
            try std.testing.expect(la >= base_now);
        }
        const unaccessed_la = shard.entries.getPtr(key_slices[3]).?.last_accessed.load(.monotonic);
        try std.testing.expectEqual(base_now - 10, unaccessed_la);
    }

    // Insert 5th key into shard 0 -> capacity eviction removes 1 entry; tie-breaker must evict keys[3]
    try cache.insert(key_slices[4], &payload, 100);
    try std.testing.expectEqual(CacheCopyStatus.miss, cache.getCopyStatus(key_slices[3], &copy_buf));
    try std.testing.expect(cache.getCopy(key_slices[0], &copy_buf).? == .hit);
    try std.testing.expect(cache.getCopy(key_slices[1], &copy_buf).? == .hit);
    try std.testing.expect(cache.getCopy(key_slices[2], &copy_buf).? == .hit);

    // Verify refresh, stale, and too_small hit paths update last_accessed (and miss does not)
    var tiny_buf: [2]u8 = undefined;
    {
        shard.lock.lock();
        defer shard.lock.unlock();
        const entry = shard.entries.getPtr(key_slices[0]).?;
        entry.expires_at = @as(i64, base_now) + 40; // 60s elapsed of 100s TTL -> .refresh
        entry.original_ttl = 100;
        entry.last_accessed.store(base_now - 20, .monotonic);
    }
    try std.testing.expectEqual(CacheCopyStatus{ .too_small = .refresh }, cache.getCopyStatus(key_slices[0], &tiny_buf));
    {
        shard.lock.lockShared();
        defer shard.lock.unlockShared();
        try std.testing.expect(shard.entries.getPtr(key_slices[0]).?.last_accessed.load(.monotonic) >= base_now);
    }

    {
        shard.lock.lock();
        defer shard.lock.unlock();
        shard.entries.getPtr(key_slices[0]).?.last_accessed.store(base_now - 20, .monotonic);
    }
    try std.testing.expect(cache.getCopy(key_slices[0], &copy_buf).? == .refresh);
    {
        shard.lock.lockShared();
        defer shard.lock.unlockShared();
        try std.testing.expect(shard.entries.getPtr(key_slices[0]).?.last_accessed.load(.monotonic) >= base_now);
    }

    {
        shard.lock.lock();
        defer shard.lock.unlock();
        shard.entries.getPtr(key_slices[0]).?.last_accessed.store(base_now - 20, .monotonic);
    }
    if (try cache.getCloned(allocator, key_slices[0])) |res| {
        defer res.deinit(allocator);
        try std.testing.expect(res == .refresh);
    } else {
        return error.TestExpectedRefresh;
    }
    {
        shard.lock.lockShared();
        defer shard.lock.unlockShared();
        try std.testing.expect(shard.entries.getPtr(key_slices[0]).?.last_accessed.load(.monotonic) >= base_now);
    }

    // Stale window paths
    {
        shard.lock.lock();
        defer shard.lock.unlock();
        const entry = shard.entries.getPtr(key_slices[0]).?;
        entry.expires_at = @as(i64, base_now) - 2; // within stale_sec=10 -> .stale
        entry.last_accessed.store(base_now - 20, .monotonic);
    }
    try std.testing.expectEqual(CacheCopyStatus{ .too_small = .stale }, cache.getCopyStatus(key_slices[0], &tiny_buf));
    {
        shard.lock.lockShared();
        defer shard.lock.unlockShared();
        try std.testing.expect(shard.entries.getPtr(key_slices[0]).?.last_accessed.load(.monotonic) >= base_now);
    }

    {
        shard.lock.lock();
        defer shard.lock.unlock();
        shard.entries.getPtr(key_slices[0]).?.last_accessed.store(base_now - 20, .monotonic);
    }
    try std.testing.expect(cache.getCopy(key_slices[0], &copy_buf).? == .stale);
    {
        shard.lock.lockShared();
        defer shard.lock.unlockShared();
        try std.testing.expect(shard.entries.getPtr(key_slices[0]).?.last_accessed.load(.monotonic) >= base_now);
    }

    {
        shard.lock.lock();
        defer shard.lock.unlock();
        shard.entries.getPtr(key_slices[0]).?.last_accessed.store(base_now - 20, .monotonic);
    }
    if (try cache.getCloned(allocator, key_slices[0])) |res| {
        defer res.deinit(allocator);
        try std.testing.expect(res == .stale);
    } else {
        return error.TestExpectedStale;
    }
    {
        shard.lock.lockShared();
        defer shard.lock.unlockShared();
        try std.testing.expect(shard.entries.getPtr(key_slices[0]).?.last_accessed.load(.monotonic) >= base_now);
    }

    // Too small on fresh hit path
    {
        shard.lock.lock();
        defer shard.lock.unlock();
        const entry = shard.entries.getPtr(key_slices[1]).?;
        entry.expires_at = @as(i64, base_now) + 100;
        entry.original_ttl = 100;
        entry.last_accessed.store(base_now - 20, .monotonic);
    }
    try std.testing.expectEqual(CacheCopyStatus{ .too_small = .hit }, cache.getCopyStatus(key_slices[1], &tiny_buf));
    {
        shard.lock.lockShared();
        defer shard.lock.unlockShared();
        try std.testing.expect(shard.entries.getPtr(key_slices[1]).?.last_accessed.load(.monotonic) >= base_now);
    }

    // Expired past stale window (.miss) must NOT update last_accessed
    {
        shard.lock.lock();
        defer shard.lock.unlock();
        const entry = shard.entries.getPtr(key_slices[0]).?;
        entry.expires_at = @as(i64, base_now) - 20;
        entry.last_accessed.store(base_now - 30, .monotonic);
    }
    try std.testing.expectEqual(CacheCopyStatus.miss, cache.getCopyStatus(key_slices[0], &copy_buf));
    if (try cache.getCloned(allocator, key_slices[0])) |res| {
        res.deinit(allocator);
        return error.TestExpectedMiss;
    }
    {
        shard.lock.lockShared();
        defer shard.lock.unlockShared();
        try std.testing.expectEqual(base_now - 30, shard.entries.getPtr(key_slices[0]).?.last_accessed.load(.monotonic));
    }
}

test "cache evictShard capacity eviction handles >256 entries and >256 evictions including OOM fallback" {
    const allocator = std.testing.allocator;
    // max_size = 20480 -> 64 shards, shard_max_size = 320 (count > 256, to_remove = 80 <= 256)
    const cache1 = try DnsCache.init(allocator, 20480, 0, null, 60);
    defer cache1.deinit();

    const payload = [_]u8{ 1, 2, 3 };
    var early_key: [32]u8 = undefined;
    var early_len: usize = 0;
    var late_key: [32]u8 = undefined;
    var late_len: usize = 0;

    var key_buf: [32]u8 = undefined;
    var inserted: usize = 0;
    var gen: usize = 0;
    while (inserted < 320) : (gen += 1) {
        const k = try std.fmt.bufPrint(&key_buf, "big1_{d}.t:1", .{gen});
        if (cache1.getShardIndex(k) == 0) {
            const ttl: u32 = if (inserted < 80) 100 else 500;
            try cache1.insert(k, &payload, ttl);
            if (inserted == 0) {
                @memcpy(early_key[0..k.len], k);
                early_len = k.len;
            } else if (inserted == 319) {
                @memcpy(late_key[0..k.len], k);
                late_len = k.len;
            }
            inserted += 1;
        }
    }

    while (true) : (gen += 1) {
        const k = try std.fmt.bufPrint(&key_buf, "big1_{d}.t:1", .{gen});
        if (cache1.getShardIndex(k) == 0) {
            try cache1.insert(k, &payload, 600);
            break;
        }
    }
    var check_buf: [64]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 241), cache1.stats().size);
    try std.testing.expectEqual(CacheCopyStatus.miss, cache1.getCopyStatus(early_key[0..early_len], &check_buf));
    try std.testing.expect(cache1.getCopy(late_key[0..late_len], &check_buf).? == .hit);

    // max_size = 76800 -> 64 shards, shard_max_size = 1200 (to_remove = 300 > 256)
    const cache2 = try DnsCache.init(allocator, 76800, 0, null, 60);
    defer cache2.deinit();

    var early2: [32]u8 = undefined;
    var early2_len: usize = 0;
    var late2: [32]u8 = undefined;
    var late2_len: usize = 0;
    inserted = 0;
    gen = 0;
    while (inserted < 1200) : (gen += 1) {
        const k = try std.fmt.bufPrint(&key_buf, "big2_{d}.t:1", .{gen});
        if (cache2.getShardIndex(k) == 0) {
            const ttl: u32 = if (inserted < 300) 100 else if (inserted == 1199) 700 else 500;
            try cache2.insert(k, &payload, ttl);
            if (inserted == 0) {
                @memcpy(early2[0..k.len], k);
                early2_len = k.len;
            } else if (inserted == 1199) {
                @memcpy(late2[0..k.len], k);
                late2_len = k.len;
            }
            inserted += 1;
        }
    }
    while (true) : (gen += 1) {
        const k = try std.fmt.bufPrint(&key_buf, "big2_{d}.t:1", .{gen});
        if (cache2.getShardIndex(k) == 0) {
            try cache2.insert(k, &payload, 600);
            gen += 1;
            break;
        }
    }
    try std.testing.expectEqual(@as(usize, 901), cache2.stats().size);
    try std.testing.expectEqual(CacheCopyStatus.miss, cache2.getCopyStatus(early2[0..early2_len], &check_buf));
    try std.testing.expect(cache2.getCopy(late2[0..late2_len], &check_buf).? == .hit);

    // OOM fallback for >256 evictions: refill shard 0 of cache2 to 1200 and force alloc failure
    var early3: [32]u8 = undefined;
    var early3_len: usize = 0;
    var fill_count: usize = 0;
    while (fill_count < 299) : (gen += 1) {
        const k = try std.fmt.bufPrint(&key_buf, "big2_{d}.t:1", .{gen});
        if (cache2.getShardIndex(k) == 0) {
            try cache2.insert(k, &payload, 50);
            if (fill_count == 0) {
                @memcpy(early3[0..k.len], k);
                early3_len = k.len;
            }
            fill_count += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 1200), cache2.stats().size);

    {
        const shard = &cache2.shards[0];
        shard.lock.lock();
        defer shard.lock.unlock();
        var fail_alloc = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
        shard.allocator = fail_alloc.allocator();
        DnsCache.evictShard(shard, 1200, nowSeconds(), 0);
        shard.allocator = allocator;
        try std.testing.expect(fail_alloc.has_induced_failure);
        try std.testing.expectEqual(@as(usize, 900), shard.entries.count());
    }
    try std.testing.expectEqual(CacheCopyStatus.miss, cache2.getCopyStatus(early3[0..early3_len], &check_buf));
    try std.testing.expect(cache2.getCopy(late2[0..late2_len], &check_buf).? == .hit);
}

test "cache refresh_pct == 0 disables prefetch refresh" {
    const allocator = std.testing.allocator;
    const cache = try DnsCache.init(allocator, 10, 5, 0, 60);
    defer cache.deinit();

    const payload = [_]u8{ 1, 2, 3, 4 };
    try cache.insert("norefresh.com:1", &payload, 100);

    const idx = cache.getShardIndex("norefresh.com:1");
    const shard = &cache.shards[idx];
    {
        shard.lock.lock();
        defer shard.lock.unlock();
        const entry = shard.entries.getPtr("norefresh.com:1").?;
        const now = nowSeconds();
        entry.expires_at = now + 5; // 95s elapsed of 100s TTL
        entry.original_ttl = 100;
    }

    var buf: [64]u8 = undefined;
    const res = cache.getCopy("norefresh.com:1", &buf).?;
    try std.testing.expect(res == .hit);
}

test "cache max_memory_bytes tracking and eviction" {
    const allocator = std.testing.allocator;
    const one_entry_bytes = entryByteSize("k0.test:1".len, 100);
    // Allow ~2.5 entries globally
    const cache = try DnsCache.initWithLimits(allocator, 1000, one_entry_bytes * 2 + 10, 0, null, 60, null, null);
    defer cache.deinit();

    var data: [100]u8 = @splat(0x55);
    try cache.insert("k0.test:1", &data, 10);
    try cache.insert("k1.test:1", &data, 200);
    try std.testing.expectEqual(@as(usize, 2), cache.stats().size);
    try std.testing.expectEqual(one_entry_bytes * 2, cache.getMemoryBytes());

    // 3rd insert exceeds max_memory_bytes and evicts earliest (k0.test:1)
    try cache.insert("k2.test:1", &data, 300);
    try std.testing.expect(cache.getMemoryBytes() <= cache.getMaxMemoryBytes());
    try std.testing.expectEqual(@as(usize, 2), cache.stats().size);

    var out: [128]u8 = undefined;
    try std.testing.expectEqual(CacheCopyStatus.miss, cache.getCopyStatus("k0.test:1", &out));
    try std.testing.expect(cache.getCopy("k2.test:1", &out) != null);

    // Lowering max_memory_bytes via setter evicts immediately
    cache.setMaxMemoryBytes(one_entry_bytes);
    try std.testing.expect(cache.getMemoryBytes() <= one_entry_bytes);
    try std.testing.expectEqual(@as(usize, 1), cache.stats().size);
}

test "cache clear and generation invalidation" {
    const allocator = std.testing.allocator;
    const cache = try DnsCache.init(allocator, 64, 60, null, 60);
    defer cache.deinit();

    const g0 = cache.getGeneration();
    const data = [_]u8{ 1, 2, 3 };
    try std.testing.expect(try cache.insertWithNegIfGen("gen.test:1", &data, 100, false, g0));
    try std.testing.expectEqual(@as(usize, 1), cache.stats().size);

    cache.clear();
    const g1 = cache.getGeneration();
    try std.testing.expect(g1 > g0);
    try std.testing.expectEqual(@as(usize, 0), cache.stats().size);
    try std.testing.expectEqual(@as(usize, 0), cache.getMemoryBytes());

    // Stale generation insert is rejected
    try std.testing.expect(!try cache.insertWithNegIfGen("stale.test:1", &data, 100, false, g0));
    try std.testing.expectEqual(@as(usize, 0), cache.stats().size);

    // Current generation succeeds
    try std.testing.expect(try cache.insertWithNegIfGen("fresh.test:1", &data, 100, false, g1));
    try std.testing.expectEqual(@as(usize, 1), cache.stats().size);
}

test "cache loadFromDb skips oversized records without aborting rest of DB" {
    const allocator = std.testing.allocator;
    const db_path = "/tmp/test_polardns_skip_oversized.db";
    defer fileDelete(db_path);

    // Manually write a DB with 3 records:
    // 1. oversized key (klen = 2048 > 1024)
    // 2. oversized data (dlen = 70000 > 65535)
    // 3. valid record ("survivor.test:1")
    const fd = try fileCreate(db_path);
    {
        defer fileClose(fd);
        var hdr: [16]u8 = undefined;
        @memcpy(hdr[0..8], "CDNSCACH");
        std.mem.writeInt(u32, hdr[8..12], 1, .big);
        std.mem.writeInt(u32, hdr[12..16], 3, .big);
        try fileWriteAll(fd, &hdr);

        var len_buf: [4]u8 = undefined;
        var meta: [20]u8 = undefined;
        std.mem.writeInt(u32, meta[0..4], 120, .big);
        std.mem.writeInt(i64, meta[4..12], 120, .big);
        std.mem.writeInt(i64, meta[12..20], 180, .big);

        // Record 1: oversized key 2048, data 4
        std.mem.writeInt(u32, &len_buf, 2048, .big);
        try fileWriteAll(fd, &len_buf);
        const big_key = try allocator.alloc(u8, 2048);
        defer allocator.free(big_key);
        @memset(big_key, 'a');
        try fileWriteAll(fd, big_key);
        std.mem.writeInt(u32, &len_buf, 4, .big);
        try fileWriteAll(fd, &len_buf);
        try fileWriteAll(fd, "abcd");
        try fileWriteAll(fd, &meta);

        // Record 2: valid key, oversized data 70000
        const k2 = "oversized_data.test:1";
        std.mem.writeInt(u32, &len_buf, k2.len, .big);
        try fileWriteAll(fd, &len_buf);
        try fileWriteAll(fd, k2);
        std.mem.writeInt(u32, &len_buf, 70000, .big);
        try fileWriteAll(fd, &len_buf);
        const big_val = try allocator.alloc(u8, 70000);
        defer allocator.free(big_val);
        @memset(big_val, 0x77);
        try fileWriteAll(fd, big_val);
        try fileWriteAll(fd, &meta);

        // Record 3: valid record
        const k3 = "survivor.test:1";
        const v3 = [_]u8{ 9, 8, 7, 6 };
        std.mem.writeInt(u32, &len_buf, k3.len, .big);
        try fileWriteAll(fd, &len_buf);
        try fileWriteAll(fd, k3);
        std.mem.writeInt(u32, &len_buf, v3.len, .big);
        try fileWriteAll(fd, &len_buf);
        try fileWriteAll(fd, &v3);
        try fileWriteAll(fd, &meta);
    }

    const cache = try DnsCache.init(allocator, 64, 60, null, 60);
    defer cache.deinit();
    try cache.loadFromDb(db_path);

    var out: [64]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), cache.stats().size);
    const res = cache.getCopy("survivor.test:1", &out).?;
    try std.testing.expectEqualSlices(u8, &[_]u8{ 9, 8, 7, 6 }, res.dataSlice(&out));
}
