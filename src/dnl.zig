const std = @import("std");

pub const matcher = @import("dnl/matcher.zig");
pub const rule_engine = @import("dnl/rule_engine.zig");
pub const hot_reload = @import("dnl/hot_reload.zig");

pub const DnlMatcher = matcher.DnlMatcher;
pub const MatchResult = matcher.MatchResult;
pub const RuleEngine = rule_engine.RuleEngine;
pub const MatchLogger = rule_engine.MatchLogger;
pub const buildNxdomain = rule_engine.buildNxdomain;

pub const HotReloadWatcher = hot_reload.HotReloadWatcher;
pub const startHotReloadWatcher = hot_reload.startHotReloadWatcher;
pub const RoutingRuleFile = hot_reload.RoutingRuleFile;

pub const enable_yaml = rule_engine.enable_yaml;
pub const enable_hot_reload = hot_reload.enable_hot_reload;

pub const getGlobalEngine = rule_engine.getGlobalEngine;
pub const deinitGlobalEngine = rule_engine.deinitGlobalEngine;

test {
    std.testing.refAllDecls(matcher);
    std.testing.refAllDecls(rule_engine);
    std.testing.refAllDecls(hot_reload);
}
