const std = @import("std");

// Imported from build options configured in build.zig
const build_options = @import("build_options");

pub const VERSION: []const u8 = build_options.VERSION;
pub const GIT_COMMIT: []const u8 = build_options.GIT_COMMIT;
pub const ENABLED_FEATURES: []const u8 = build_options.ENABLED_FEATURES;

pub const tls: bool = build_options.enable_tls;
pub const quic: bool = build_options.enable_quic;
pub const toml: bool = if (@hasDecl(build_options, "enable_toml")) build_options.enable_toml else true;
pub const yaml: bool = build_options.enable_yaml;
pub const ipset: bool = build_options.enable_ipset;
pub const hot_reload: bool = build_options.enable_hot_reload;
pub const web_rules: bool = build_options.enable_web_rule;
pub const file_log: bool = build_options.enable_file_log;
pub const regex: bool = if (@hasDecl(build_options, "enable_regex")) build_options.enable_regex else true;
pub const keyword_match: bool = if (@hasDecl(build_options, "enable_aho_corasick")) build_options.enable_aho_corasick else true;
pub const lean: bool = build_options.lean;
pub const is_wolfssl: bool = if (@hasDecl(build_options, "is_wolfssl")) build_options.is_wolfssl else true;

// Backward-compatible aliases for internal codebase
pub const enable_tls: bool = tls;
pub const enable_tls12: bool = tls;
pub const enable_quic: bool = quic;
pub const enable_server_dot: bool = tls;
pub const enable_server_doh: bool = tls;
pub const enable_server_tls: bool = tls;
pub const enable_server_h3: bool = quic;
pub const enable_upstream_h3: bool = quic;
pub const enable_ipset: bool = ipset;
pub const enable_hot_reload: bool = hot_reload;
pub const enable_web_rule: bool = web_rules;
pub const enable_file_log: bool = file_log;
pub const enable_toml: bool = toml;
pub const enable_yaml: bool = yaml;
pub const enable_regex: bool = regex;
pub const enable_aho_corasick: bool = keyword_match;

pub fn main() void {
    std.debug.print("PolarDNS {s}\n", .{VERSION});
}

test "build_info" {
    try std.testing.expect(VERSION.len > 0);
    try std.testing.expect(GIT_COMMIT.len > 0);
    try std.testing.expect(ENABLED_FEATURES.len > 0);
    _ = tls;
    _ = quic;
    _ = toml;
    _ = yaml;
    _ = ipset;
    _ = hot_reload;
    _ = web_rules;
    _ = file_log;
    _ = regex;
    _ = keyword_match;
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
