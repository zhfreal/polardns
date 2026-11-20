const std = @import("std");

// Imported from build options configured in build.zig
const build_options = @import("build_options");

pub const VERSION: []const u8 = build_options.VERSION;
pub const GIT_COMMIT: []const u8 = build_options.GIT_COMMIT;
pub const ENABLED_FEATURES: []const u8 = build_options.ENABLED_FEATURES;

pub const enable_tls: bool = build_options.enable_tls;
pub const enable_tls12: bool = if (@hasDecl(build_options, "enable_tls12")) build_options.enable_tls12 else enable_tls;
pub const enable_quic: bool = build_options.enable_quic;
pub const enable_server_dot: bool = if (@hasDecl(build_options, "enable_server_dot")) build_options.enable_server_dot else enable_tls;
pub const enable_server_doh: bool = if (@hasDecl(build_options, "enable_server_doh")) build_options.enable_server_doh else enable_tls;
pub const enable_server_tls: bool = if (@hasDecl(build_options, "enable_server_tls")) build_options.enable_server_tls else (enable_server_dot or enable_server_doh);
pub const enable_server_h3: bool = if (@hasDecl(build_options, "enable_server_h3")) build_options.enable_server_h3 else enable_quic;
pub const enable_upstream_h3: bool = if (@hasDecl(build_options, "enable_upstream_h3")) build_options.enable_upstream_h3 else enable_quic;
pub const enable_ipset: bool = build_options.enable_ipset;
pub const enable_hot_reload: bool = build_options.enable_hot_reload;
pub const enable_web_rule: bool = build_options.enable_web_rule;
pub const enable_file_log: bool = build_options.enable_file_log;
pub const enable_toml: bool = if (@hasDecl(build_options, "enable_toml")) build_options.enable_toml else true;
pub const enable_yaml: bool = build_options.enable_yaml;
pub const enable_regex: bool = if (@hasDecl(build_options, "enable_regex")) build_options.enable_regex else true;
pub const enable_aho_corasick: bool = if (@hasDecl(build_options, "enable_aho_corasick")) build_options.enable_aho_corasick else true;
pub const lean: bool = build_options.lean;
pub const is_wolfssl: bool = if (@hasDecl(build_options, "is_wolfssl")) build_options.is_wolfssl else true;

pub fn main() void {
    std.debug.print("PolarDNS {s}\n", .{VERSION});
}

test "build_info" {
    try std.testing.expect(VERSION.len > 0);
    try std.testing.expect(GIT_COMMIT.len > 0);
    try std.testing.expect(ENABLED_FEATURES.len > 0);
    _ = enable_tls;
    _ = enable_tls12;
    _ = enable_quic;
    _ = enable_server_tls;
    _ = enable_server_dot;
    _ = enable_server_doh;
    _ = enable_server_h3;
    _ = enable_upstream_h3;
    _ = enable_ipset;
    _ = enable_hot_reload;
    _ = enable_web_rule;
    _ = enable_file_log;
    _ = enable_toml;
    _ = enable_yaml;
    _ = enable_regex;
    _ = enable_aho_corasick;
    _ = lean;
    _ = is_wolfssl;
}
