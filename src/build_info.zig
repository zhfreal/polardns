const std = @import("std");

// Imported from build options configured in build.zig
const build_options = @import("build_options");

pub const VERSION: []const u8 = build_options.VERSION;
pub const GIT_COMMIT: []const u8 = build_options.GIT_COMMIT;
pub const ENABLED_FEATURES: []const u8 = build_options.ENABLED_FEATURES;

pub const enable_tls: bool = build_options.enable_tls;
pub const enable_quic: bool = build_options.enable_quic;
pub const enable_ipset: bool = build_options.enable_ipset;

pub fn main() void {
    std.debug.print("PolarDNS {s}\n", .{VERSION});
}

test "build_info" {
    try std.testing.expect(VERSION.len > 0);
    try std.testing.expect(GIT_COMMIT.len > 0);
    try std.testing.expect(ENABLED_FEATURES.len > 0);
}
