pub const cache = @import("cache/cache.zig");
pub const DnsCache = cache.DnsCache;
pub const CacheResult = cache.CacheResult;
pub const CacheGetResult = cache.CacheGetResult;
pub const CacheCopyTooSmallKind = cache.CacheCopyTooSmallKind;
pub const CacheCopyStatus = cache.CacheCopyStatus;
pub const CacheKey = cache.CacheKey;
pub const CacheEntry = cache.CacheEntry;
pub const CacheStats = cache.CacheStats;
pub const CleanupStats = cache.CleanupStats;
pub const DEFAULT_MAX_MEMORY_BYTES = cache.DEFAULT_MAX_MEMORY_BYTES;

test {
    @import("std").testing.refAllDecls(cache);
}
