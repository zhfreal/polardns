const std = @import("std");

// Imported from build options configured in build.zig
const build_options = @import("build_options");

pub const VERSION: []const u8 = build_options.VERSION;
pub const GIT_COMMIT: []const u8 = build_options.GIT_COMMIT;
pub const ENABLED_FEATURES: []const u8 = build_options.ENABLED_FEATURES;

pub const enable_tls: bool = build_options.enable_tls;
pub const enable_quic: bool = build_options.enable_quic;
pub const enable_ipset: bool = build_options.enable_ipset;
pub const enable_hot_reload: bool = build_options.enable_hot_reload;
pub const enable_web_rule: bool = build_options.enable_web_rule;
pub const enable_file_log: bool = build_options.enable_file_log;
pub const enable_yaml: bool = build_options.enable_yaml;
pub const lean: bool = build_options.lean;

pub fn main() void {
    std.debug.print("PolarDNS {s}\n", .{VERSION});
}

test "build_info" {
    try std.testing.expect(VERSION.len > 0);
    try std.testing.expect(GIT_COMMIT.len > 0);
    try std.testing.expect(ENABLED_FEATURES.len > 0);
    _ = enable_tls;
    _ = enable_quic;
    _ = enable_ipset;
    _ = enable_hot_reload;
    _ = enable_web_rule;
    _ = enable_file_log;
    _ = enable_yaml;
    _ = lean;
}
