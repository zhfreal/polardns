pub const cache = @import("cache/cache.zig");
pub const DnsCache = cache.DnsCache;
pub const CacheStatus = cache.CacheStatus;
pub const CacheEntry = cache.CacheEntry;
pub const CacheStats = cache.CacheStats;
pub const CleanupStats = cache.CleanupStats;

test {
    @import("std").testing.refAllDecls(cache);
}
