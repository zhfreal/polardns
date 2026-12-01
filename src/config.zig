//! Configuration file loader for PolarDNS (.toml and .yaml).
//!
//! Parses PolarDNS structured TOML and YAML configurations:
//! - [listeners], [listeners.tls] (ports, DoT/DoH/DoH3/DoQ, cert_pairs)
//! - [upstreams.direct], [upstreams.proxy], [upstreams.groups.<name>], [upstreams.fallback]
//! - [[rules]] (type = "upstream", tag = "...", domains = [...], path = "...")
//! - [[rules]] (type = "default", tag = "...")
//! - [hosts], [cache], [ipset], [limits], [logging]
//! - Relative path resolution relative to workspace / config dir

const std = @import("std");
const os_compat = @import("os_compat.zig");
const build_info = @import("build_info");
const tomlc = if (build_info.enable_toml) struct {
    pub const toml_table_t = opaque {};
    pub const toml_array_t = opaque {};
    pub const toml_timestamp_t = opaque {};

    pub const toml_datum_t = extern struct {
        ok: c_int,
        u: extern union {
            ts: ?*toml_timestamp_t,
            s: ?[*:0]u8,
            b: c_int,
            i: i64,
            d: f64,
        },
    };

    pub extern "c" fn toml_parse(conf: [*:0]u8, errbuf: [*]u8, errbufsz: c_int) ?*toml_table_t;
    pub extern "c" fn toml_free(tab: ?*toml_table_t) void;
    pub extern "c" fn toml_array_nelem(arr: ?*const toml_array_t) c_int;
    pub extern "c" fn toml_string_at(arr: ?*const toml_array_t, idx: c_int) toml_datum_t;
    pub extern "c" fn toml_int_at(arr: ?*const toml_array_t, idx: c_int) toml_datum_t;
    pub extern "c" fn toml_table_at(arr: ?*const toml_array_t, idx: c_int) ?*toml_table_t;
    pub extern "c" fn toml_key_in(tab: ?*const toml_table_t, keyidx: c_int) ?[*:0]const u8;
    pub extern "c" fn toml_string_in(tab: ?*const toml_table_t, key: [*:0]const u8) toml_datum_t;
    pub extern "c" fn toml_bool_in(tab: ?*const toml_table_t, key: [*:0]const u8) toml_datum_t;
    pub extern "c" fn toml_int_in(tab: ?*const toml_table_t, key: [*:0]const u8) toml_datum_t;
    pub extern "c" fn toml_array_in(tab: ?*const toml_table_t, key: [*:0]const u8) ?*toml_array_t;
    pub extern "c" fn toml_table_in(tab: ?*const toml_table_t, key: [*:0]const u8) ?*toml_table_t;
} else struct {
    pub const toml_table_t = opaque {};
    pub const toml_array_t = opaque {};
    pub const toml_timestamp_t = opaque {};
    pub const toml_datum_t = extern struct {
        ok: c_int,
        u: extern union {
            ts: ?*anyopaque,
            s: ?[*:0]u8,
            b: c_int,
            i: i64,
            d: f64,
        },
    };
};

// --------------------------------------------------------------------------------
// tomlc99 Helper Functions
// --------------------------------------------------------------------------------

fn appendDupedStr(allocator: std.mem.Allocator, list: *std.ArrayListUnmanaged([]const u8), s: []const u8) !void {
    const duped = try allocator.dupe(u8, s);
    errdefer allocator.free(duped);
    try list.append(allocator, duped);
}

fn appendOwnedStr(allocator: std.mem.Allocator, list: *std.ArrayListUnmanaged([]const u8), s: []const u8) !void {
    errdefer allocator.free(s);
    try list.append(allocator, s);
}

fn replaceOptStr(allocator: std.mem.Allocator, target: *?[]const u8, val: []const u8) !void {
    const duped = try allocator.dupe(u8, val);
    if (target.*) |old| allocator.free(old);
    target.* = duped;
}

fn replaceOwnedStr(allocator: std.mem.Allocator, target: *[]const u8, owned: *bool, val: []const u8) !void {
    const duped = try allocator.dupe(u8, val);
    if (owned.*) allocator.free(target.*);
    target.* = duped;
    owned.* = true;
}

fn replaceStrSlice(allocator: std.mem.Allocator, target: *[][]const u8, new_slice: [][]const u8) void {
    if (target.*.len > 0) {
        for (target.*) |s| allocator.free(s);
        allocator.free(target.*);
    }
    target.* = new_slice;
}

pub fn endsWithIgnoreCase(haystack: []const u8, suffix: []const u8) bool {
    if (haystack.len < suffix.len) return false;
    return std.ascii.eqlIgnoreCase(haystack[haystack.len - suffix.len ..], suffix);
}

pub fn stripLeadingDotSlash(path: []const u8) []const u8 {
    var clean = path;
    while (std.mem.startsWith(u8, clean, "./") or std.mem.startsWith(u8, clean, ".\\")) {
        clean = clean[2..];
    }
    return clean;
}

pub fn joinBasePath(allocator: std.mem.Allocator, base_dir: []const u8, rel: []const u8) ![]u8 {
    const clean_rel = stripLeadingDotSlash(rel);
    if (std.mem.eql(u8, base_dir, "/") or std.mem.eql(u8, base_dir, "\\")) {
        return std.fmt.allocPrint(allocator, "/{s}", .{clean_rel});
    }
    if (base_dir.len == 3 and std.ascii.isAlphabetic(base_dir[0]) and base_dir[1] == ':' and (base_dir[2] == '/' or base_dir[2] == '\\')) {
        return std.fmt.allocPrint(allocator, "{s}{s}", .{ base_dir, clean_rel });
    }
    const trimmed_base = std.mem.trimEnd(u8, base_dir, "/\\");
    if (trimmed_base.len == 0) {
        return std.fmt.allocPrint(allocator, "/{s}", .{clean_rel});
    }
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ trimmed_base, clean_rel });
}

pub fn isAbsolutePath(path: []const u8) bool {
    if (path.len == 0) return false;
    if (path[0] == '/' or path[0] == '\\') return true;
    if (path.len >= 3 and std.ascii.isAlphabetic(path[0]) and path[1] == ':' and (path[2] == '\\' or path[2] == '/')) {
        return true;
    }
    return false;
}

fn getTomlString(allocator: std.mem.Allocator, tab: ?*tomlc.toml_table_t, key: [:0]const u8) !?[]const u8 {
    if (tab == null) return null;
    const s_dat = tomlc.toml_string_in(tab, key.ptr);
    if (s_dat.ok != 0) {
        if (s_dat.u.s) |s_ptr| {
            defer std.c.free(s_ptr);
            return try allocator.dupe(u8, std.mem.span(s_ptr));
        }
    }
    return null;
}

fn getTomlBool(tab: ?*tomlc.toml_table_t, key: [:0]const u8) ?bool {
    if (tab == null) return null;
    const b_dat = tomlc.toml_bool_in(tab, key.ptr);
    if (b_dat.ok != 0) {
        return b_dat.u.b != 0;
    }
    const s_dat = tomlc.toml_string_in(tab, key.ptr);
    if (s_dat.ok != 0) {
        if (s_dat.u.s) |s_ptr| {
            defer std.c.free(s_ptr);
            const slice = std.mem.span(s_ptr);
            if (parseYamlBool(slice)) return true;
            if (isExplicitFalse(slice)) return false;
        }
    }
    return null;
}

fn getTomlInt(comptime T: type, tab: ?*tomlc.toml_table_t, key: [:0]const u8) ?T {
    if (tab == null) return null;
    const i_dat = tomlc.toml_int_in(tab, key.ptr);
    if (i_dat.ok != 0) {
        return std.math.cast(T, i_dat.u.i);
    }
    const s_dat = tomlc.toml_string_in(tab, key.ptr);
    if (s_dat.ok != 0) {
        if (s_dat.u.s) |s_ptr| {
            defer std.c.free(s_ptr);
            return std.fmt.parseInt(T, std.mem.span(s_ptr), 10) catch null;
        }
    }
    return null;
}

fn getTomlSize(tab: ?*tomlc.toml_table_t, key: [:0]const u8) ?u64 {
    if (tab == null) return null;
    const i_dat = tomlc.toml_int_in(tab, key.ptr);
    if (i_dat.ok != 0) {
        return std.math.cast(u64, i_dat.u.i);
    }
    const s_dat = tomlc.toml_string_in(tab, key.ptr);
    if (s_dat.ok != 0) {
        if (s_dat.u.s) |s_ptr| {
            defer std.c.free(s_ptr);
            return parseSize(std.mem.span(s_ptr));
        }
    }
    return null;
}

fn getTomlStringOrArray(allocator: std.mem.Allocator, tab: ?*tomlc.toml_table_t, key: [:0]const u8) !?[][]const u8 {
    if (tab == null) return null;
    if (tomlc.toml_array_in(tab, key.ptr)) |arr| {
        const n = tomlc.toml_array_nelem(arr);
        var list = std.ArrayListUnmanaged([]const u8).empty;
        errdefer {
            for (list.items) |item| allocator.free(item);
            list.deinit(allocator);
        }
        var i: c_int = 0;
        while (i < n) : (i += 1) {
            const s_dat = tomlc.toml_string_at(arr, i);
            if (s_dat.ok != 0) {
                if (s_dat.u.s) |s_ptr| {
                    defer std.c.free(s_ptr);
                    try appendDupedStr(allocator, &list, std.mem.span(s_ptr));
                }
            }
        }
        return try list.toOwnedSlice(allocator);
    }
    const s_dat = tomlc.toml_string_in(tab, key.ptr);
    if (s_dat.ok != 0) {
        if (s_dat.u.s) |s_ptr| {
            defer std.c.free(s_ptr);
            var list = std.ArrayListUnmanaged([]const u8).empty;
            errdefer {
                for (list.items) |item| allocator.free(item);
                list.deinit(allocator);
            }
            try appendDupedStr(allocator, &list, std.mem.span(s_ptr));
            return try list.toOwnedSlice(allocator);
        }
    }
    return null;
}

fn getTomlU16OrArray(allocator: std.mem.Allocator, tab: ?*tomlc.toml_table_t, key: [:0]const u8) !?[]u16 {
    if (tab == null) return null;
    if (tomlc.toml_array_in(tab, key.ptr)) |arr| {
        const n = tomlc.toml_array_nelem(arr);
        var list = std.ArrayListUnmanaged(u16).empty;
        errdefer list.deinit(allocator);
        var i: c_int = 0;
        while (i < n) : (i += 1) {
            const i_dat = tomlc.toml_int_at(arr, i);
            if (i_dat.ok != 0) {
                if (std.math.cast(u16, i_dat.u.i)) |val| {
                    try list.append(allocator, val);
                }
            } else {
                const s_dat = tomlc.toml_string_at(arr, i);
                if (s_dat.ok != 0) {
                    if (s_dat.u.s) |s_ptr| {
                        defer std.c.free(s_ptr);
                        try parseU16Array(allocator, std.mem.span(s_ptr), &list);
                    }
                }
            }
        }
        return try list.toOwnedSlice(allocator);
    }
    const i_dat = tomlc.toml_int_in(tab, key.ptr);
    if (i_dat.ok != 0) {
        if (std.math.cast(u16, i_dat.u.i)) |v| {
            var list = std.ArrayListUnmanaged(u16).empty;
            errdefer list.deinit(allocator);
            try list.append(allocator, v);
            return try list.toOwnedSlice(allocator);
        }
    }
    const s_dat = tomlc.toml_string_in(tab, key.ptr);
    if (s_dat.ok != 0) {
        if (s_dat.u.s) |s_ptr| {
            defer std.c.free(s_ptr);
            var list = std.ArrayListUnmanaged(u16).empty;
            errdefer list.deinit(allocator);
            try parseU16Array(allocator, std.mem.span(s_ptr), &list);
            return try list.toOwnedSlice(allocator);
        }
    }
    return null;
}

fn appendTomlStringArray(allocator: std.mem.Allocator, list: *std.ArrayListUnmanaged([]const u8), tab: ?*tomlc.toml_table_t, key: [:0]const u8) !void {
    if (tab == null) return;
    if (tomlc.toml_array_in(tab, key.ptr)) |arr| {
        const n = tomlc.toml_array_nelem(arr);
        var i: c_int = 0;
        while (i < n) : (i += 1) {
            const s_dat = tomlc.toml_string_at(arr, i);
            if (s_dat.ok != 0) {
                if (s_dat.u.s) |s_ptr| {
                    defer std.c.free(s_ptr);
                    try appendDupedStr(allocator, list, std.mem.span(s_ptr));
                }
            }
        }
    } else {
        const s_dat = tomlc.toml_string_in(tab, key.ptr);
        if (s_dat.ok != 0) {
            if (s_dat.u.s) |s_ptr| {
                defer std.c.free(s_ptr);
                try appendDupedStr(allocator, list, std.mem.span(s_ptr));
            }
        }
    }
}

fn getTomlStringMulti(allocator: std.mem.Allocator, tab: ?*tomlc.toml_table_t, keys: []const [:0]const u8) !?[]const u8 {
    for (keys) |k| {
        if (try getTomlString(allocator, tab, k)) |v| return v;
    }
    return null;
}

fn getTomlBoolMulti(tab: ?*tomlc.toml_table_t, keys: []const [:0]const u8) ?bool {
    for (keys) |k| {
        if (getTomlBool(tab, k)) |v| return v;
    }
    return null;
}

fn getTomlIntMulti(comptime T: type, tab: ?*tomlc.toml_table_t, keys: []const [:0]const u8) ?T {
    for (keys) |k| {
        if (getTomlInt(T, tab, k)) |v| return v;
    }
    return null;
}

fn getTomlSizeMulti(tab: ?*tomlc.toml_table_t, keys: []const [:0]const u8) ?u64 {
    for (keys) |k| {
        if (getTomlSize(tab, k)) |v| return v;
    }
    return null;
}

fn getTomlStringOrArrayMulti(allocator: std.mem.Allocator, tab: ?*tomlc.toml_table_t, keys: []const [:0]const u8) !?[][]const u8 {
    for (keys) |k| {
        if (try getTomlStringOrArray(allocator, tab, k)) |v| return v;
    }
    return null;
}

fn getTomlU16OrArrayMulti(allocator: std.mem.Allocator, tab: ?*tomlc.toml_table_t, keys: []const [:0]const u8) !?[]u16 {
    for (keys) |k| {
        if (try getTomlU16OrArray(allocator, tab, k)) |v| return v;
    }
    return null;
}

fn appendTomlStringArrayMulti(allocator: std.mem.Allocator, list: *std.ArrayListUnmanaged([]const u8), tab: ?*tomlc.toml_table_t, keys: []const [:0]const u8) !void {
    for (keys) |k| {
        try appendTomlStringArray(allocator, list, tab, k);
    }
}

fn eqlAny(needle: []const u8, candidates: []const []const u8) bool {
    for (candidates) |c| {
        if (std.mem.eql(u8, needle, c)) return true;
    }
    return false;
}

pub const CertPair = struct {
    cert: []const u8,
    key: ?[]const u8 = null,
};

pub const RuleType = enum {
    Upstream,
    Default,
};

pub const RuleConfig = struct {
    rule_type: RuleType,
    tag: []const u8,
    domains: [][]const u8 = &.{},
    path: ?[]const u8 = null,
    url: ?[]const u8 = null,
    refresh: ?u64 = null,
};

pub const UpstreamGroupConfig = struct {
    name: []const u8,
    servers: [][]const u8 = &.{},
    sets: [][]const u8 = &.{},
    no_ipv6: bool = false,
    filter_qtype: []u16 = &.{},
    all: bool = false,
    all_explicit: bool = false,
};

pub const WebRule = struct {
    tag: []const u8,
    url: []const u8,
    path: []const u8,
    refresh: u64 = 86400,
    domains: [][]const u8 = &.{},
};

pub const ConfigFile = struct {
    workspace: ?[]const u8 = null,
    user_agent: ?[]const u8 = null,

    // Global settings
    no_ipv6: ?[]const u8 = null,
    filter_qtype: []u16 = &.{},

    // Listeners
    bind_addr: [][]const u8 = &.{},
    bind_port: []u16 = &.{},
    udp_only: bool = false,
    listen: [][]const u8 = &.{},
    interface: [][]const u8 = &.{},
    except_interface: [][]const u8 = &.{},
    bind_interfaces: bool = false,
    bind_dynamic: bool = false,
    no_ipv6_link_local: bool = false,

    // TLS Listeners
    tls_interface: [][]const u8 = &.{},
    tls_except_interface: [][]const u8 = &.{},
    tls_bind_interfaces: bool = false,
    tls_bind_dynamic: bool = false,
    tls_bind_addr: [][]const u8 = &.{},
    no_tls_ipv6_link_local: bool = false,
    enable_tls12: bool = false,
    enable_dot: bool = false,
    dot_port: []u16 = &.{},
    enable_doh: bool = false,
    doh_port: []u16 = &.{},
    enable_doh3: bool = false,
    doh3_port: []u16 = &.{},
    enable_doq: bool = false,
    doq_port: []u16 = &.{},
    doh_path: []const u8 = "/dns-query",
    doh_path_owned: bool = false,
    cert_file: ?[]const u8 = null,
    key_file: ?[]const u8 = null,
    cert_pairs: []CertPair = &.{},
    strict_sni: bool = false,

    // Upstreams
    direct_servers: [][]const u8 = &.{},
    direct_no_ipv6: bool = false,
    direct_filter_qtype: []u16 = &.{},
    direct_all: bool = false,
    proxy_servers: [][]const u8 = &.{},
    proxy_no_ipv6: bool = false,
    proxy_filter_qtype: []u16 = &.{},
    proxy_all: bool = false,
    fallback_servers: [][]const u8 = &.{},
    fallback_all: bool = false,
    custom_groups: []UpstreamGroupConfig = &.{},
    out_mark: ?u32 = null,
    repeat_times: u8 = 1,
    group_upstream_all: bool = false,
    rtt_samples: u32 = 9,
    rtt_failure_penalty: u32 = 1000,
    rtt_probe_interval: u64 = 15,
    rtt_probe_interval_explicit: bool = false,
    rtt_probe_timeout_ms: u64 = 2000,
    rtt_probe_timeout_ms_explicit: bool = false,

    // Rules
    rules: []RuleConfig = &.{},
    default_tag: []const u8 = "direct",
    default_tag_owned: bool = false,
    adblock: [][]const u8 = &.{},
    adblock_domains: [][]const u8 = &.{},
    adblock_url_missing_path: bool = false,

    // Hosts
    hosts_file: ?[]const u8 = null,
    dns_rr_ip: [][]const u8 = &.{},

    // Cache
    cache_size: usize = 0,
    cache_stale: i32 = 0,
    cache_refresh: ?u8 = null,
    cache_nodata_ttl: u32 = 60,
    cache_min_ttl: ?u32 = null,
    cache_max_ttl: ?u32 = null,
    cache_db: ?[]const u8 = null,
    cache_ignore: [][]const u8 = &.{},
    cleanup_interval: u32 = 600,

    // IPSet
    direct_sets: [][]const u8 = &.{},
    proxy_sets: [][]const u8 = &.{},
    no_ipset_blacklist: bool = false,

    // Limits
    timeout_ms: u32 = 1000,
    tcp_idle_timeout_ms: u32 = 10000,
    quic_idle_timeout_ms: u32 = 30000,
    queue_timeout_ms: u32 = 2000,
    queue_timeout_ms_explicit: bool = false,
    max_concurrent_queries: usize = 1000,
    max_client_connections: usize = 1024,
    max_client_connections_explicit: bool = false,
    worker_threads: ?usize = null,
    thread_stack_size: usize = 512 * 1024,
    reuse_port: bool = false,
    max_upstream_conns: usize = 16,
    max_background_refreshes: usize = 256,
    socket_buffer_size: usize = 1048576,
    h3_profile: ?[]const u8 = null,
    h3_low_memory: bool = false,

    // SSL
    cert_verify: bool = false,
    ca_certs: ?[]const u8 = null,

    // Logging
    verbose: bool = false,
    log_file: ?[]const u8 = null,
    log_dir: ?[]const u8 = null,
    log_level: ?[]const u8 = null,
    log_rotation_period: ?[]const u8 = null,
    log_rotation_size: u64 = 10 * 1024 * 1024,
    log_max_files: usize = 10,
    log_dns_match: ?[]const u8 = null,
    log_dns_result: ?[]const u8 = null,

    // Web rules to sync
    web_rules: []WebRule = &.{},

    allocator: std.mem.Allocator,

    pub fn parse(allocator: std.mem.Allocator, content: []const u8, config_path: ?[]const u8) !ConfigFile {
        return parseWithWorkspace(allocator, content, config_path, null);
    }

    pub fn parseWithWorkspace(allocator: std.mem.Allocator, content: []const u8, config_path: ?[]const u8, workspace_override: ?[]const u8) !ConfigFile {
        var cfg = ConfigFile{ .allocator = allocator };
        errdefer cfg.deinit();

        const is_yaml = if (config_path) |p|
            endsWithIgnoreCase(p, ".yaml") or endsWithIgnoreCase(p, ".yml")
        else
            false;
        const is_toml = if (config_path) |p|
            endsWithIgnoreCase(p, ".toml")
        else
            !is_yaml;

        if (is_yaml) {
            if (comptime !build_info.enable_yaml) {
                return error.YamlSupportDisabled;
            }
            try cfg.parseYaml(content);
        } else if (is_toml) {
            if (comptime !build_info.enable_toml) {
                return error.TomlSupportDisabled;
            }
            try cfg.parseToml(content);
        } else {
            return error.UnsupportedConfigFormat;
        }

        if (cfg.cache_refresh) |r| {
            if (r > 100) return error.InvalidCacheConfig;
        }
        if (cfg.cache_min_ttl != null and cfg.cache_max_ttl != null and cfg.cache_min_ttl.? > cfg.cache_max_ttl.?) {
            return error.InvalidCacheConfig;
        }

        const config_dir = if (config_path) |p|
            if (std.mem.lastIndexOfAny(u8, p, "/\\")) |idx|
                (if (idx == 0) p[0..1] else p[0..idx])
            else
                "."
        else
            ".";

        const has_override = if (workspace_override) |ws| ws.len > 0 else false;
        if (has_override) {
            try replaceOptStr(cfg.allocator, &cfg.workspace, workspace_override.?);
        } else if (cfg.workspace) |ws| {
            if (ws.len == 0) {
                cfg.allocator.free(ws);
                cfg.workspace = null;
            } else if (!isAbsolutePath(ws)) {
                // Relative workspace defined inside the config file is relative to config_dir.
                const resolved_ws = try resolveWorkspaceRelativeToDir(cfg.allocator, ws, config_dir);
                cfg.allocator.free(ws);
                cfg.workspace = resolved_ws;
            }
        }

        cfg.resolveAllPaths(config_dir);
        return cfg;
    }

    pub fn deinit(self: *ConfigFile) void {
        if (self.workspace) |ws| self.allocator.free(ws);
        if (self.user_agent) |ua| self.allocator.free(ua);
        if (self.no_ipv6) |n6| self.allocator.free(n6);

        for (self.bind_addr) |s| self.allocator.free(s);
        if (self.bind_addr.len > 0) self.allocator.free(self.bind_addr);
        if (self.bind_port.len > 0) self.allocator.free(self.bind_port);

        for (self.listen) |s| self.allocator.free(s);
        if (self.listen.len > 0) self.allocator.free(self.listen);

        for (self.interface) |s| self.allocator.free(s);
        if (self.interface.len > 0) self.allocator.free(self.interface);

        for (self.except_interface) |s| self.allocator.free(s);
        if (self.except_interface.len > 0) self.allocator.free(self.except_interface);

        for (self.tls_interface) |s| self.allocator.free(s);
        if (self.tls_interface.len > 0) self.allocator.free(self.tls_interface);

        for (self.tls_except_interface) |s| self.allocator.free(s);
        if (self.tls_except_interface.len > 0) self.allocator.free(self.tls_except_interface);

        for (self.tls_bind_addr) |s| self.allocator.free(s);
        if (self.tls_bind_addr.len > 0) self.allocator.free(self.tls_bind_addr);

        if (self.dot_port.len > 0) self.allocator.free(self.dot_port);
        if (self.doh_port.len > 0) self.allocator.free(self.doh_port);
        if (self.doh3_port.len > 0) self.allocator.free(self.doh3_port);
        if (self.doq_port.len > 0) self.allocator.free(self.doq_port);

        if (self.doh_path_owned) self.allocator.free(self.doh_path);
        if (self.cert_file) |cf| self.allocator.free(cf);
        if (self.key_file) |kf| self.allocator.free(kf);

        for (self.cert_pairs) |cp| {
            self.allocator.free(cp.cert);
            if (cp.key) |k| self.allocator.free(k);
        }
        if (self.cert_pairs.len > 0) self.allocator.free(self.cert_pairs);

        for (self.direct_servers) |s| self.allocator.free(s);
        if (self.direct_servers.len > 0) self.allocator.free(self.direct_servers);

        for (self.proxy_servers) |s| self.allocator.free(s);
        if (self.proxy_servers.len > 0) self.allocator.free(self.proxy_servers);

        for (self.fallback_servers) |s| self.allocator.free(s);
        if (self.fallback_servers.len > 0) self.allocator.free(self.fallback_servers);

        for (self.custom_groups) |g| {
            self.allocator.free(g.name);
            for (g.servers) |s| self.allocator.free(s);
            if (g.servers.len > 0) self.allocator.free(g.servers);
            for (g.sets) |s| self.allocator.free(s);
            if (g.sets.len > 0) self.allocator.free(g.sets);
            if (g.filter_qtype.len > 0) self.allocator.free(g.filter_qtype);
        }
        if (self.custom_groups.len > 0) self.allocator.free(self.custom_groups);

        if (self.direct_filter_qtype.len > 0) self.allocator.free(self.direct_filter_qtype);
        if (self.proxy_filter_qtype.len > 0) self.allocator.free(self.proxy_filter_qtype);
        if (self.ca_certs) |cc| self.allocator.free(cc);

        if (self.default_tag_owned) self.allocator.free(self.default_tag);
        for (self.rules) |r| {
            self.allocator.free(r.tag);
            for (r.domains) |d| self.allocator.free(d);
            if (r.domains.len > 0) self.allocator.free(r.domains);
            if (r.path) |p| self.allocator.free(p);
            if (r.url) |u| self.allocator.free(u);
        }
        if (self.rules.len > 0) self.allocator.free(self.rules);
        for (self.adblock) |s| self.allocator.free(s);
        if (self.adblock.len > 0) self.allocator.free(self.adblock);
        for (self.adblock_domains) |s| self.allocator.free(s);
        if (self.adblock_domains.len > 0) self.allocator.free(self.adblock_domains);

        if (self.hosts_file) |hf| self.allocator.free(hf);
        for (self.dns_rr_ip) |s| self.allocator.free(s);
        if (self.dns_rr_ip.len > 0) self.allocator.free(self.dns_rr_ip);

        if (self.cache_db) |cd| self.allocator.free(cd);
        for (self.cache_ignore) |s| self.allocator.free(s);
        if (self.cache_ignore.len > 0) self.allocator.free(self.cache_ignore);

        for (self.direct_sets) |s| self.allocator.free(s);
        if (self.direct_sets.len > 0) self.allocator.free(self.direct_sets);

        for (self.proxy_sets) |s| self.allocator.free(s);
        if (self.proxy_sets.len > 0) self.allocator.free(self.proxy_sets);

        if (self.h3_profile) |hp| self.allocator.free(hp);
        if (self.log_file) |lf| self.allocator.free(lf);
        if (self.log_dir) |ld| self.allocator.free(ld);
        if (self.log_level) |ll| self.allocator.free(ll);
        if (self.log_rotation_period) |lrp| self.allocator.free(lrp);
        if (self.log_dns_match) |ldm| self.allocator.free(ldm);
        if (self.log_dns_result) |ldr| self.allocator.free(ldr);

        if (self.filter_qtype.len > 0) self.allocator.free(self.filter_qtype);

        for (self.web_rules) |w| {
            self.allocator.free(w.tag);
            self.allocator.free(w.url);
            self.allocator.free(w.path);
            for (w.domains) |d| self.allocator.free(d);
            if (w.domains.len > 0) self.allocator.free(w.domains);
        }
        if (self.web_rules.len > 0) self.allocator.free(self.web_rules);
    }

    pub fn resolveAllPaths(self: *ConfigFile, base_dir: []const u8) void {
        const root = if (self.workspace) |ws| (if (ws.len > 0) ws else base_dir) else base_dir;

        if (self.cert_file) |cf| self.cert_file = resolveSinglePath(self.allocator, cf, root);
        if (self.key_file) |kf| self.key_file = resolveSinglePath(self.allocator, kf, root);
        if (self.hosts_file) |hf| self.hosts_file = resolveSinglePath(self.allocator, hf, root);
        if (self.cache_db) |cd| self.cache_db = resolveSinglePath(self.allocator, cd, root);
        if (self.log_file) |lf| self.log_file = resolveSinglePath(self.allocator, lf, root);
        if (self.log_dir) |ld| self.log_dir = resolveSinglePath(self.allocator, ld, root);
        if (self.log_dns_match) |ldm| self.log_dns_match = resolveSinglePath(self.allocator, ldm, root);
        if (self.log_dns_result) |ldr| self.log_dns_result = resolveSinglePath(self.allocator, ldr, root);

        if (self.ca_certs) |cc| self.ca_certs = resolveSinglePath(self.allocator, cc, root);

        for (self.rules) |*r| {
            if (r.path) |p| r.path = resolveSinglePath(self.allocator, p, root);
        }
        for (self.adblock) |*ab| {
            ab.* = resolveSinglePath(self.allocator, ab.*, root);
        }
        for (self.cert_pairs) |*cp| {
            cp.cert = resolveSinglePath(self.allocator, cp.cert, root);
            if (cp.key) |k| cp.key = resolveSinglePath(self.allocator, k, root);
        }
        for (self.web_rules) |*w| {
            w.path = resolveSinglePath(self.allocator, w.path, root);
        }
        for (self.bind_addr) |*addr| {
            addr.* = resolveUnixEndpointPath(self.allocator, addr.*, root);
        }
        for (self.listen) |*ep| {
            ep.* = resolveUnixEndpointPath(self.allocator, ep.*, root);
        }
        for (self.direct_servers) |*srv| {
            srv.* = resolveServerCaPath(self.allocator, srv.*, root);
        }
        for (self.proxy_servers) |*srv| {
            srv.* = resolveServerCaPath(self.allocator, srv.*, root);
        }
        for (self.fallback_servers) |*srv| {
            srv.* = resolveServerCaPath(self.allocator, srv.*, root);
        }
        for (self.custom_groups) |*grp| {
            for (grp.servers) |*srv| {
                srv.* = resolveServerCaPath(self.allocator, srv.*, root);
            }
        }
    }

    fn parseLimitsTable(self: *ConfigFile, tab: *tomlc.toml_table_t) !void {
        if (getTomlIntMulti(u32, tab, &.{ "timeout_ms", "timeout-ms" })) |v| self.timeout_ms = v;
        if (getTomlIntMulti(u32, tab, &.{ "tcp_idle_timeout_ms", "tcp-idle-timeout-ms" })) |v| self.tcp_idle_timeout_ms = v;
        if (getTomlIntMulti(u32, tab, &.{ "quic_idle_timeout_ms", "quic-idle-timeout-ms" })) |v| self.quic_idle_timeout_ms = v;
        if (getTomlIntMulti(u32, tab, &.{ "queue_timeout_ms", "queue-timeout-ms", "queue_timeout", "queue-timeout" })) |v| {
            self.queue_timeout_ms = v;
            self.queue_timeout_ms_explicit = true;
        }
        if (getTomlIntMulti(usize, tab, &.{ "max_concurrent_queries", "max-concurrent-queries" })) |v| self.max_concurrent_queries = v;
        if (getTomlIntMulti(usize, tab, &.{ "max_client_connections", "max-client-connections", "max_client_conns", "max-client-conns" })) |v| {
            self.max_client_connections = v;
            self.max_client_connections_explicit = true;
        }
        if (getTomlIntMulti(usize, tab, &.{ "worker_threads", "worker-threads", "threads" })) |v| {
            self.worker_threads = @min(@max(v, 1), 256);
        }
        if (getTomlBoolMulti(tab, &.{ "reuse_port", "reuse-port" })) |v| self.reuse_port = v;
        if (getTomlIntMulti(usize, tab, &.{ "max_upstream_conns", "max-upstream-conns" })) |v| self.max_upstream_conns = v;
        if (getTomlIntMulti(usize, tab, &.{ "max_background_refreshes", "max-background-refreshes" })) |v| self.max_background_refreshes = v;
        if (getTomlSizeMulti(tab, &.{ "socket_buffer_size", "socket-buffer-size" })) |v| {
            if (std.math.cast(usize, v)) |sz| self.socket_buffer_size = sz;
        }
        if (getTomlIntMulti(u64, tab, &.{ "rtt_probe_interval", "rtt-probe-interval" })) |v| {
            self.rtt_probe_interval = v;
            self.rtt_probe_interval_explicit = true;
        }
        if (getTomlIntMulti(u64, tab, &.{ "rtt_probe_timeout_ms", "rtt-probe-timeout-ms", "rtt_probe_timeout", "rtt-probe-timeout" })) |v| {
            self.rtt_probe_timeout_ms = v;
            self.rtt_probe_timeout_ms_explicit = true;
        }
        if (getTomlIntMulti(u32, tab, &.{ "rtt_samples", "rtt-samples" })) |v| self.rtt_samples = v;
        if (getTomlIntMulti(u32, tab, &.{ "rtt_failure_penalty", "rtt-failure-penalty" })) |v| self.rtt_failure_penalty = v;
        if (getTomlSizeMulti(tab, &.{ "thread_stack_size", "thread-stack-size" })) |v| {
            if (std.math.cast(usize, v)) |sz| {
                self.thread_stack_size = std.math.clamp(sz, 64 * 1024, 16 * 1024 * 1024);
            }
        }
        if (try getTomlStringMulti(self.allocator, tab, &.{ "h3_profile", "h3-profile" })) |v| {
            if (self.h3_profile) |old| self.allocator.free(old);
            self.h3_profile = v;
        }
        if (getTomlBoolMulti(tab, &.{ "h3_low_memory", "h3-low-memory" })) |v| self.h3_low_memory = v;
    }

    fn parseLoggingTable(self: *ConfigFile, tab: *tomlc.toml_table_t) !void {
        if (getTomlBool(tab, "verbose")) |v| self.verbose = v;
        if (try getTomlStringMulti(self.allocator, tab, &.{ "log_level", "log-level" })) |v| {
            if (self.log_level) |old| self.allocator.free(old);
            self.log_level = v;
        }
        if (try getTomlStringMulti(self.allocator, tab, &.{ "log_file", "log-file" })) |v| {
            if (self.log_file) |old| self.allocator.free(old);
            self.log_file = v;
        }
        if (try getTomlStringMulti(self.allocator, tab, &.{ "log_dir", "log-dir" })) |v| {
            if (self.log_dir) |old| self.allocator.free(old);
            self.log_dir = v;
        }
        if (try getTomlStringMulti(self.allocator, tab, &.{ "log_rotation_period", "log-rotation-period" })) |v| {
            if (self.log_rotation_period) |old| self.allocator.free(old);
            self.log_rotation_period = v;
        }
        if (getTomlSizeMulti(tab, &.{ "log_rotation_size", "log-rotation-size" })) |v| self.log_rotation_size = v;
        if (getTomlIntMulti(usize, tab, &.{ "log_max_files", "log-max-files" })) |v| self.log_max_files = v;
        if (try getTomlStringMulti(self.allocator, tab, &.{ "log_dns_match", "log-dns-match" })) |v| {
            if (self.log_dns_match) |old| self.allocator.free(old);
            self.log_dns_match = v;
        }
        if (try getTomlStringMulti(self.allocator, tab, &.{ "log_dns_result", "log-dns-result" })) |v| {
            if (self.log_dns_result) |old| self.allocator.free(old);
            self.log_dns_result = v;
        }
    }

    pub fn parseTomlWithC(self: *ConfigFile, content: []const u8) !void {
        if (comptime !build_info.enable_toml) return error.TomlSupportDisabled;
        if (std.mem.indexOfScalar(u8, content, 0) != null) return error.InvalidTomlSyntax;
        const buf = try self.allocator.allocSentinel(u8, content.len, 0);
        defer self.allocator.free(buf);
        @memcpy(buf, content);

        var errbuf: [256]u8 = undefined;
        const root = tomlc.toml_parse(buf.ptr, &errbuf, @intCast(errbuf.len)) orelse {
            return error.InvalidTomlSyntax;
        };
        defer tomlc.toml_free(root);

        // Parse root-level scalar keys
        if (try getTomlString(self.allocator, root, "workspace")) |ws| {
            if (self.workspace) |old| self.allocator.free(old);
            self.workspace = ws;
        }
        if (try getTomlString(self.allocator, root, "user_agent")) |ua| {
            if (self.user_agent) |old| self.allocator.free(old);
            self.user_agent = ua;
        } else if (try getTomlString(self.allocator, root, "user-agent")) |ua| {
            if (self.user_agent) |old| self.allocator.free(old);
            self.user_agent = ua;
        }

        // Global no_ipv6 (bool or string, snake_case or kebab-case)
        if (getTomlBoolMulti(root, &.{ "no_ipv6", "no-ipv6" })) |b| {
            if (b) {
                try replaceOptStr(self.allocator, &self.no_ipv6, "all");
            } else {
                if (self.no_ipv6) |old| self.allocator.free(old);
                self.no_ipv6 = null;
            }
        } else if (try getTomlStringMulti(self.allocator, root, &.{ "no_ipv6", "no-ipv6" })) |s| {
            defer self.allocator.free(s);
            if (parseYamlBool(s)) {
                try replaceOptStr(self.allocator, &self.no_ipv6, "all");
            } else if (isExplicitFalse(s) or s.len == 0) {
                if (self.no_ipv6) |old| self.allocator.free(old);
                self.no_ipv6 = null;
            } else {
                try replaceOptStr(self.allocator, &self.no_ipv6, s);
            }
        }

        // Global filter_qtype
        if (try getTomlU16OrArrayMulti(self.allocator, root, &.{ "filter_qtype", "filter-qtype" })) |qtypes| {
            if (self.filter_qtype.len > 0) self.allocator.free(self.filter_qtype);
            self.filter_qtype = qtypes;
        }

        // Global verbose if defined at root
        if (getTomlBool(root, "verbose")) |v| self.verbose = v;

        // Lists that accumulate
        var web_rules_list = std.ArrayListUnmanaged(WebRule).empty;
        errdefer {
            for (web_rules_list.items) |w| {
                self.allocator.free(w.tag);
                self.allocator.free(w.url);
                self.allocator.free(w.path);
                for (w.domains) |d| self.allocator.free(d);
                if (w.domains.len > 0) self.allocator.free(w.domains);
            }
            web_rules_list.deinit(self.allocator);
        }

        var adblock_domains_list = std.ArrayListUnmanaged([]const u8).empty;
        errdefer {
            for (adblock_domains_list.items) |s| self.allocator.free(s);
            adblock_domains_list.deinit(self.allocator);
        }

        var direct_sets_list = std.ArrayListUnmanaged([]const u8).empty;
        errdefer {
            for (direct_sets_list.items) |s| self.allocator.free(s);
            direct_sets_list.deinit(self.allocator);
        }

        var proxy_sets_list = std.ArrayListUnmanaged([]const u8).empty;
        errdefer {
            for (proxy_sets_list.items) |s| self.allocator.free(s);
            proxy_sets_list.deinit(self.allocator);
        }

        // Global adblock array
        if (tomlc.toml_array_in(root, "adblock")) |ab_arr| {
            var adblock_list = std.ArrayListUnmanaged([]const u8).empty;
            errdefer {
                for (adblock_list.items) |s| self.allocator.free(s);
            }
            defer adblock_list.deinit(self.allocator);
            const n = tomlc.toml_array_nelem(ab_arr);
            var i: c_int = 0;
            while (i < n) : (i += 1) {
                if (tomlc.toml_table_at(ab_arr, i)) |tab| {
                    const doms = try getTomlStringOrArray(self.allocator, tab, "domains");
                    defer if (doms) |d_slice| {
                        for (d_slice) |d| self.allocator.free(d);
                        self.allocator.free(d_slice);
                    };
                    if (doms) |d_slice| {
                        for (d_slice) |d| {
                            try appendDupedStr(self.allocator, &adblock_domains_list, d);
                        }
                    }

                    const p_dat = tomlc.toml_string_in(tab, "path");
                    const u_dat = tomlc.toml_string_in(tab, "url");
                    defer if (u_dat.ok != 0) if (u_dat.u.s) |u_ptr| std.c.free(u_ptr);
                    if (u_dat.ok != 0 and p_dat.ok == 0) {
                        self.adblock_url_missing_path = true;
                        continue;
                    }

                    if (p_dat.ok != 0) {
                        if (p_dat.u.s) |p_ptr| {
                            defer std.c.free(p_ptr);
                            const path_str = std.mem.span(p_ptr);
                            try appendDupedStr(self.allocator, &adblock_list, path_str);

                            if (u_dat.ok != 0) {
                                if (u_dat.u.s) |u_ptr| {
                                    const url_str = std.mem.span(u_ptr);
                                    const refresh_val = getTomlInt(u64, tab, "refresh") orelse 86400;
                                    const wr_tag = try self.allocator.dupe(u8, "adblock");
                                    errdefer self.allocator.free(wr_tag);
                                    const wr_url = try self.allocator.dupe(u8, url_str);
                                    errdefer self.allocator.free(wr_url);
                                    const wr_path = try self.allocator.dupe(u8, path_str);
                                    errdefer self.allocator.free(wr_path);
                                    try web_rules_list.append(self.allocator, .{
                                        .tag = wr_tag,
                                        .url = wr_url,
                                        .path = wr_path,
                                        .refresh = refresh_val,
                                        .domains = &.{},
                                    });
                                }
                            }
                        }
                    }
                } else {
                    const s_dat = tomlc.toml_string_at(ab_arr, i);
                    if (s_dat.ok != 0) {
                        if (s_dat.u.s) |s_ptr| {
                            defer std.c.free(s_ptr);
                            try appendDupedStr(self.allocator, &adblock_list, std.mem.span(s_ptr));
                        }
                    }
                }
            }
            if (adblock_list.items.len > 0) {
                const new_adblock = try adblock_list.toOwnedSlice(self.allocator);
                replaceStrSlice(self.allocator, &self.adblock, new_adblock);
            }
        } else if (try getTomlString(self.allocator, root, "adblock")) |ab_str| {
            errdefer self.allocator.free(ab_str);
            if (ab_str.len > 0) {
                const slice = try self.allocator.alloc([]const u8, 1);
                slice[0] = ab_str;
                replaceStrSlice(self.allocator, &self.adblock, slice);
            } else {
                self.allocator.free(ab_str);
            }
        }
        if (adblock_domains_list.items.len > 0) {
            const new_domains = try adblock_domains_list.toOwnedSlice(self.allocator);
            replaceStrSlice(self.allocator, &self.adblock_domains, new_domains);
        }

        // [listeners]
        const listeners_tab = tomlc.toml_table_in(root, "listeners");
        if (listeners_tab) |tab| {
            if (try getTomlStringOrArrayMulti(self.allocator, tab, &.{ "bind_addr", "bind-addr", "bind_address", "bind-address", "listen_address", "listen-address" })) |v| {
                if (self.bind_addr.len > 0) {
                    for (self.bind_addr) |s| self.allocator.free(s);
                    self.allocator.free(self.bind_addr);
                }
                self.bind_addr = v;
            }
            if (try getTomlU16OrArrayMulti(self.allocator, tab, &.{ "bind_port", "bind-port", "port" })) |v| {
                if (self.bind_port.len > 0) self.allocator.free(self.bind_port);
                self.bind_port = v;
            }
            if (getTomlBoolMulti(tab, &.{ "udp_only", "udp-only" })) |v| self.udp_only = v;
            if (try getTomlStringOrArray(self.allocator, tab, "listen")) |v| {
                if (self.listen.len > 0) {
                    for (self.listen) |s| self.allocator.free(s);
                    self.allocator.free(self.listen);
                }
                self.listen = v;
            }
            if (try getTomlStringOrArray(self.allocator, tab, "interface")) |v| {
                if (self.interface.len > 0) {
                    for (self.interface) |s| self.allocator.free(s);
                    self.allocator.free(self.interface);
                }
                self.interface = v;
            }
            if (try getTomlStringOrArrayMulti(self.allocator, tab, &.{ "except_interface", "except-interface" })) |v| {
                if (self.except_interface.len > 0) {
                    for (self.except_interface) |s| self.allocator.free(s);
                    self.allocator.free(self.except_interface);
                }
                self.except_interface = v;
            }
            if (getTomlBoolMulti(tab, &.{ "bind_interfaces", "bind-interfaces" })) |v| self.bind_interfaces = v;
            if (getTomlBoolMulti(tab, &.{ "bind_dynamic", "bind-dynamic", "bind" })) |v| self.bind_dynamic = v;
            if (getTomlBoolMulti(tab, &.{ "no_ipv6_link_local", "no-ipv6-link-local" })) |v| self.no_ipv6_link_local = v;
        }

        // [listeners.tls]
        const tls_tab = (if (listeners_tab) |l| tomlc.toml_table_in(l, "tls") else null) orelse tomlc.toml_table_in(root, "listeners.tls");
        if (tls_tab) |tab| {
            if (getTomlBoolMulti(tab, &.{ "enable_dot", "enable-dot" })) |v| self.enable_dot = v;
            if (try getTomlU16OrArrayMulti(self.allocator, tab, &.{ "dot_port", "dot-port", "tls_port", "tls-port", "port" })) |v| {
                if (self.dot_port.len > 0) self.allocator.free(self.dot_port);
                self.dot_port = v;
            }
            if (getTomlBoolMulti(tab, &.{ "enable_doh", "enable-doh" })) |v| self.enable_doh = v;
            if (try getTomlU16OrArrayMulti(self.allocator, tab, &.{ "doh_port", "doh-port" })) |v| {
                if (self.doh_port.len > 0) self.allocator.free(self.doh_port);
                self.doh_port = v;
            }
            if (getTomlBoolMulti(tab, &.{ "enable_doh3", "enable-doh3" })) |v| self.enable_doh3 = v;
            if (try getTomlU16OrArrayMulti(self.allocator, tab, &.{ "doh3_port", "doh3-port" })) |v| {
                if (self.doh3_port.len > 0) self.allocator.free(self.doh3_port);
                self.doh3_port = v;
            }
            if (getTomlBoolMulti(tab, &.{ "enable_doq", "enable-doq" })) |v| self.enable_doq = v;
            if (try getTomlU16OrArrayMulti(self.allocator, tab, &.{ "doq_port", "doq-port" })) |v| {
                if (self.doq_port.len > 0) self.allocator.free(self.doq_port);
                self.doq_port = v;
            }
            if (try getTomlStringMulti(self.allocator, tab, &.{ "doh_path", "doh-path" })) |v| {
                if (self.doh_path_owned) self.allocator.free(self.doh_path);
                self.doh_path = v;
                self.doh_path_owned = true;
            }
            if (try getTomlStringMulti(self.allocator, tab, &.{ "cert_file", "cert-file" })) |v| {
                if (self.cert_file) |old| self.allocator.free(old);
                self.cert_file = v;
            }
            if (try getTomlStringMulti(self.allocator, tab, &.{ "key_file", "key-file" })) |v| {
                if (self.key_file) |old| self.allocator.free(old);
                self.key_file = v;
            }
            if (getTomlBoolMulti(tab, &.{ "strict_sni", "strict-sni" })) |v| self.strict_sni = v;
            if (getTomlIntMulti(u32, tab, &.{ "quic_idle_timeout_ms", "quic-idle-timeout-ms" })) |v| self.quic_idle_timeout_ms = v;

            if (tomlc.toml_array_in(tab, "cert_pairs") orelse tomlc.toml_array_in(tab, "cert-pairs")) |cp_arr| {
                const n = tomlc.toml_array_nelem(cp_arr);
                var cp_list = std.ArrayListUnmanaged(CertPair).empty;
                errdefer {
                    for (cp_list.items) |cp| {
                        self.allocator.free(cp.cert);
                        if (cp.key) |k| self.allocator.free(k);
                    }
                    cp_list.deinit(self.allocator);
                }
                var i: c_int = 0;
                while (i < n) : (i += 1) {
                    if (tomlc.toml_table_at(cp_arr, i)) |cp_tab| {
                        if (try getTomlString(self.allocator, cp_tab, "cert")) |c_str| {
                            errdefer self.allocator.free(c_str);
                            const k_str = try getTomlString(self.allocator, cp_tab, "key");
                            errdefer if (k_str) |k| self.allocator.free(k);
                            try cp_list.append(self.allocator, .{
                                .cert = c_str,
                                .key = k_str,
                            });
                        }
                    }
                }
                if (cp_list.items.len > 0) {
                    const new_cp = try cp_list.toOwnedSlice(self.allocator);
                    if (self.cert_pairs.len > 0) {
                        for (self.cert_pairs) |cp| {
                            self.allocator.free(cp.cert);
                            if (cp.key) |k| self.allocator.free(k);
                        }
                        self.allocator.free(self.cert_pairs);
                    }
                    self.cert_pairs = new_cp;
                }
            }

            if (try getTomlStringOrArrayMulti(self.allocator, tab, &.{ "interface", "tls_interface", "tls-interface" })) |v| {
                if (self.tls_interface.len > 0) {
                    for (self.tls_interface) |s| self.allocator.free(s);
                    self.allocator.free(self.tls_interface);
                }
                self.tls_interface = v;
            }

            if (try getTomlStringOrArrayMulti(self.allocator, tab, &.{ "except_interface", "except-interface", "tls_except_interface", "tls-except-interface" })) |v| {
                if (self.tls_except_interface.len > 0) {
                    for (self.tls_except_interface) |s| self.allocator.free(s);
                    self.allocator.free(self.tls_except_interface);
                }
                self.tls_except_interface = v;
            }

            if (getTomlBoolMulti(tab, &.{ "bind_interfaces", "bind-interfaces", "tls_bind_interfaces", "tls-bind-interfaces" })) |v| self.tls_bind_interfaces = v;
            if (getTomlBoolMulti(tab, &.{ "bind_dynamic", "bind-dynamic", "bind", "tls_bind_dynamic", "tls-bind-dynamic", "tls-bind" })) |v| self.tls_bind_dynamic = v;

            if (try getTomlStringOrArrayMulti(self.allocator, tab, &.{ "bind_addr", "bind-addr", "bind_address", "bind-address", "listen_address", "listen-address", "tls_bind_addr", "tls-bind-addr" })) |v| {
                if (self.tls_bind_addr.len > 0) {
                    for (self.tls_bind_addr) |s| self.allocator.free(s);
                    self.allocator.free(self.tls_bind_addr);
                }
                self.tls_bind_addr = v;
            }

            if (getTomlBoolMulti(tab, &.{ "no_ipv6_link_local", "no-ipv6-link-local", "no_tls_ipv6_link_local", "no-tls-ipv6-link-local" })) |v| self.no_tls_ipv6_link_local = v;
            if (getTomlBoolMulti(tab, &.{ "enable_tls12", "enable-tls12" })) |v| self.enable_tls12 = v;
        }

        // [upstreams]
        const upstreams_tab = tomlc.toml_table_in(root, "upstreams");

        // [upstreams.direct]
        const direct_tab = (if (upstreams_tab) |u| tomlc.toml_table_in(u, "direct") else null) orelse tomlc.toml_table_in(root, "upstreams.direct");
        if (direct_tab) |tab| {
            if (try getTomlStringOrArray(self.allocator, tab, "servers")) |v| {
                if (self.direct_servers.len > 0) {
                    for (self.direct_servers) |s| self.allocator.free(s);
                    self.allocator.free(self.direct_servers);
                }
                self.direct_servers = v;
            }
            try appendTomlStringArray(self.allocator, &direct_sets_list, tab, "sets");
            if (try getTomlU16OrArrayMulti(self.allocator, tab, &.{ "filter_qtype", "filter-qtype" })) |v| {
                if (self.direct_filter_qtype.len > 0) self.allocator.free(self.direct_filter_qtype);
                self.direct_filter_qtype = v;
            }
            if (getTomlBoolMulti(tab, &.{ "no_ipv6", "no-ipv6" })) |v| self.direct_no_ipv6 = v;
            if (getTomlBool(tab, "all")) |v| self.direct_all = v;
        }

        // [upstreams.proxy]
        const proxy_tab = (if (upstreams_tab) |u| tomlc.toml_table_in(u, "proxy") else null) orelse tomlc.toml_table_in(root, "upstreams.proxy");
        if (proxy_tab) |tab| {
            if (try getTomlStringOrArray(self.allocator, tab, "servers")) |v| {
                if (self.proxy_servers.len > 0) {
                    for (self.proxy_servers) |s| self.allocator.free(s);
                    self.allocator.free(self.proxy_servers);
                }
                self.proxy_servers = v;
            }
            try appendTomlStringArray(self.allocator, &proxy_sets_list, tab, "sets");
            if (try getTomlU16OrArrayMulti(self.allocator, tab, &.{ "filter_qtype", "filter-qtype" })) |v| {
                if (self.proxy_filter_qtype.len > 0) self.allocator.free(self.proxy_filter_qtype);
                self.proxy_filter_qtype = v;
            }
            if (getTomlBoolMulti(tab, &.{ "no_ipv6", "no-ipv6" })) |v| self.proxy_no_ipv6 = v;
            if (getTomlBool(tab, "all")) |v| self.proxy_all = v;
        }

        // [upstreams.fallback]
        const fallback_tab = (if (upstreams_tab) |u| tomlc.toml_table_in(u, "fallback") else null) orelse tomlc.toml_table_in(root, "upstreams.fallback");
        if (fallback_tab) |tab| {
            if (try getTomlStringOrArray(self.allocator, tab, "servers")) |v| {
                if (self.fallback_servers.len > 0) {
                    for (self.fallback_servers) |s| self.allocator.free(s);
                    self.allocator.free(self.fallback_servers);
                }
                self.fallback_servers = v;
            }
            if (getTomlBool(tab, "all")) |v| self.fallback_all = v;
        }

        // [upstreams.tuning]
        const tuning_tab = (if (upstreams_tab) |u| tomlc.toml_table_in(u, "tuning") else null) orelse tomlc.toml_table_in(root, "upstreams.tuning") orelse tomlc.toml_table_in(root, "tuning");
        if (tuning_tab) |tab| {
            if (getTomlIntMulti(u8, tab, &.{ "repeat_times", "repeat-times" })) |v| self.repeat_times = @min(@max(v, 1), 16);
            if (getTomlIntMulti(u32, tab, &.{ "out_mark", "out-mark" })) |v| self.out_mark = v;
            if (getTomlBoolMulti(tab, &.{ "group_upstream_all", "group-upstream-all" })) |v| self.group_upstream_all = v;
            if (getTomlIntMulti(u64, tab, &.{ "rtt_probe_interval", "rtt-probe-interval" })) |v| {
                self.rtt_probe_interval = v;
                self.rtt_probe_interval_explicit = true;
            }
            if (getTomlIntMulti(u64, tab, &.{ "rtt_probe_timeout_ms", "rtt-probe-timeout-ms", "rtt_probe_timeout", "rtt-probe-timeout" })) |v| {
                self.rtt_probe_timeout_ms = v;
                self.rtt_probe_timeout_ms_explicit = true;
            }
            if (getTomlIntMulti(u32, tab, &.{ "rtt_samples", "rtt-samples" })) |v| self.rtt_samples = v;
            if (getTomlIntMulti(u32, tab, &.{ "rtt_failure_penalty", "rtt-failure-penalty" })) |v| self.rtt_failure_penalty = v;
        }

        // [upstreams.groups.<name>]
        var groups_list = std.ArrayListUnmanaged(UpstreamGroupConfig).empty;
        errdefer {
            for (groups_list.items) |g| {
                self.allocator.free(g.name);
                for (g.servers) |s| self.allocator.free(s);
                if (g.servers.len > 0) self.allocator.free(g.servers);
                for (g.sets) |s| self.allocator.free(s);
                if (g.sets.len > 0) self.allocator.free(g.sets);
                if (g.filter_qtype.len > 0) self.allocator.free(g.filter_qtype);
            }
            groups_list.deinit(self.allocator);
        }

        const groups_tab = (if (upstreams_tab) |u| tomlc.toml_table_in(u, "groups") else null) orelse tomlc.toml_table_in(root, "upstreams.groups");
        if (groups_tab) |g_tab| {
            var g_idx: c_int = 0;
            while (tomlc.toml_key_in(g_tab, g_idx)) |k_ptr| : (g_idx += 1) {
                const group_tab = tomlc.toml_table_in(g_tab, k_ptr) orelse continue;
                const group_name = std.mem.span(k_ptr);
                var g = UpstreamGroupConfig{
                    .name = try self.allocator.dupe(u8, group_name),
                };
                errdefer {
                    self.allocator.free(g.name);
                    for (g.servers) |s| self.allocator.free(s);
                    if (g.servers.len > 0) self.allocator.free(g.servers);
                    for (g.sets) |s| self.allocator.free(s);
                    if (g.sets.len > 0) self.allocator.free(g.sets);
                    if (g.filter_qtype.len > 0) self.allocator.free(g.filter_qtype);
                }
                if (try getTomlStringOrArray(self.allocator, group_tab, "servers")) |s| g.servers = s;
                if (try getTomlStringOrArray(self.allocator, group_tab, "sets")) |s| g.sets = s;
                if (try getTomlU16OrArrayMulti(self.allocator, group_tab, &.{ "filter_qtype", "filter-qtype" })) |q| g.filter_qtype = q;
                if (getTomlBoolMulti(group_tab, &.{ "no_ipv6", "no-ipv6" })) |v| g.no_ipv6 = v;
                if (getTomlBool(group_tab, "all")) |v| {
                    g.all = v;
                    g.all_explicit = true;
                }
                try groups_list.append(self.allocator, g);
            }
        }

        // Check root for flat dotted upstreams.groups.<name>
        var r_idx: c_int = 0;
        while (tomlc.toml_key_in(root, r_idx)) |k_ptr| : (r_idx += 1) {
            const k_span = std.mem.span(k_ptr);
            if (std.mem.startsWith(u8, k_span, "upstreams.groups.")) {
                const group_name = k_span["upstreams.groups.".len..];
                var found = false;
                for (groups_list.items) |existing| {
                    if (std.mem.eql(u8, existing.name, group_name)) {
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    if (tomlc.toml_table_in(root, k_ptr)) |group_tab| {
                        var g = UpstreamGroupConfig{
                            .name = try self.allocator.dupe(u8, group_name),
                        };
                        errdefer {
                            self.allocator.free(g.name);
                            for (g.servers) |s| self.allocator.free(s);
                            if (g.servers.len > 0) self.allocator.free(g.servers);
                            for (g.sets) |s| self.allocator.free(s);
                            if (g.sets.len > 0) self.allocator.free(g.sets);
                            if (g.filter_qtype.len > 0) self.allocator.free(g.filter_qtype);
                        }
                        if (try getTomlStringOrArray(self.allocator, group_tab, "servers")) |s| g.servers = s;
                        if (try getTomlStringOrArray(self.allocator, group_tab, "sets")) |s| g.sets = s;
                        if (try getTomlU16OrArrayMulti(self.allocator, group_tab, &.{ "filter_qtype", "filter-qtype" })) |q| g.filter_qtype = q;
                        if (getTomlBoolMulti(group_tab, &.{ "no_ipv6", "no-ipv6" })) |v| g.no_ipv6 = v;
                        if (getTomlBool(group_tab, "all")) |v| {
                            g.all = v;
                            g.all_explicit = true;
                        }
                        try groups_list.append(self.allocator, g);
                    }
                }
            }
        }

        if (groups_list.items.len > 0) {
            const new_groups = try groups_list.toOwnedSlice(self.allocator);
            if (self.custom_groups.len > 0) {
                for (self.custom_groups) |g| {
                    self.allocator.free(g.name);
                    for (g.servers) |s| self.allocator.free(s);
                    if (g.servers.len > 0) self.allocator.free(g.servers);
                    for (g.sets) |s| self.allocator.free(s);
                    if (g.sets.len > 0) self.allocator.free(g.sets);
                    if (g.filter_qtype.len > 0) self.allocator.free(g.filter_qtype);
                }
                self.allocator.free(self.custom_groups);
            }
            self.custom_groups = new_groups;
        }

        // [hosts] & [hosts.rr_records]
        const hosts_tab = tomlc.toml_table_in(root, "hosts") orelse tomlc.toml_table_in(root, "host");
        if (hosts_tab) |h_tab| {
            if (try getTomlStringMulti(self.allocator, h_tab, &.{ "hosts_file", "hosts-file" })) |hf| {
                if (self.hosts_file) |old| self.allocator.free(old);
                self.hosts_file = hf;
            }
        }

        const rr_tab = (if (hosts_tab) |h| tomlc.toml_table_in(h, "rr_records") orelse tomlc.toml_table_in(h, "rr-records") else null) orelse
            tomlc.toml_table_in(root, "hosts.rr_records") orelse
            tomlc.toml_table_in(root, "hosts.rr-records");
        if (rr_tab) |r_tab| {
            var dns_rr_ip_list = std.ArrayListUnmanaged([]const u8).empty;
            errdefer {
                for (dns_rr_ip_list.items) |s| self.allocator.free(s);
                dns_rr_ip_list.deinit(self.allocator);
            }
            var k_idx: c_int = 0;
            while (tomlc.toml_key_in(r_tab, k_idx)) |k_ptr| : (k_idx += 1) {
                const domain = std.mem.span(k_ptr);
                if (domain.len == 0) continue;
                if (tomlc.toml_array_in(r_tab, k_ptr)) |ip_arr| {
                    const nelem = tomlc.toml_array_nelem(ip_arr);
                    var j: c_int = 0;
                    while (j < nelem) : (j += 1) {
                        const s_dat = tomlc.toml_string_at(ip_arr, j);
                        if (s_dat.ok != 0) {
                            if (s_dat.u.s) |s_ptr| {
                                defer std.c.free(s_ptr);
                                const ip = std.mem.span(s_ptr);
                                if (ip.len > 0) {
                                    const entry = try std.fmt.allocPrint(self.allocator, "{s}={s}", .{ domain, ip });
                                    try appendOwnedStr(self.allocator, &dns_rr_ip_list, entry);
                                }
                            }
                        }
                    }
                } else {
                    const s_dat = tomlc.toml_string_in(r_tab, k_ptr);
                    if (s_dat.ok != 0) {
                        if (s_dat.u.s) |s_ptr| {
                            defer std.c.free(s_ptr);
                            const ip = std.mem.span(s_ptr);
                            if (ip.len > 0) {
                                const entry = try std.fmt.allocPrint(self.allocator, "{s}={s}", .{ domain, ip });
                                try appendOwnedStr(self.allocator, &dns_rr_ip_list, entry);
                            }
                        }
                    }
                }
            }
            if (dns_rr_ip_list.items.len > 0) {
                const new_rr = try dns_rr_ip_list.toOwnedSlice(self.allocator);
                replaceStrSlice(self.allocator, &self.dns_rr_ip, new_rr);
            }
        }

        // [cache]
        if (tomlc.toml_table_in(root, "cache")) |tab| {
            if (getTomlInt(usize, tab, "size")) |v| self.cache_size = v;
            if (getTomlInt(i32, tab, "stale")) |v| self.cache_stale = v;
            if (getTomlInt(u32, tab, "refresh")) |v| {
                if (v > 100) return error.InvalidCacheConfig;
                self.cache_refresh = @intCast(v);
            }
            if (getTomlIntMulti(u32, tab, &.{ "cleanup_interval", "cleanup-interval" })) |v| self.cleanup_interval = v;
            if (try getTomlStringMulti(self.allocator, tab, &.{ "db", "db_path", "db-path" })) |v| {
                if (self.cache_db) |old| self.allocator.free(old);
                self.cache_db = v;
            }
            if (getTomlIntMulti(u32, tab, &.{ "nodata_ttl", "nodata-ttl" })) |v| self.cache_nodata_ttl = v;
            if (getTomlIntMulti(u32, tab, &.{ "min_ttl", "min-ttl" })) |v| self.cache_min_ttl = v;
            if (getTomlIntMulti(u32, tab, &.{ "max_ttl", "max-ttl" })) |v| self.cache_max_ttl = v;
            if (try getTomlStringOrArrayMulti(self.allocator, tab, &.{ "cache_ignore", "cache-ignore" })) |v| {
                if (self.cache_ignore.len > 0) {
                    for (self.cache_ignore) |s| self.allocator.free(s);
                    self.allocator.free(self.cache_ignore);
                }
                self.cache_ignore = v;
            }
        }

        // [ipset]
        if (tomlc.toml_table_in(root, "ipset")) |tab| {
            try appendTomlStringArrayMulti(self.allocator, &direct_sets_list, tab, &.{ "direct_sets", "direct-sets", "polar_sets", "polar-sets" });
            try appendTomlStringArrayMulti(self.allocator, &proxy_sets_list, tab, &.{ "proxy_sets", "proxy-sets", "gfw_sets", "gfw-sets" });
            if (getTomlBoolMulti(tab, &.{ "no_ipset_blacklist", "no-ipset-blacklist" })) |v| self.no_ipset_blacklist = v;
        }

        if (direct_sets_list.items.len > 0) {
            const new_sets = try direct_sets_list.toOwnedSlice(self.allocator);
            replaceStrSlice(self.allocator, &self.direct_sets, new_sets);
        }
        if (proxy_sets_list.items.len > 0) {
            const new_sets = try proxy_sets_list.toOwnedSlice(self.allocator);
            replaceStrSlice(self.allocator, &self.proxy_sets, new_sets);
        }

        // [limits] / [limit]
        if (tomlc.toml_table_in(root, "limit")) |tab| try self.parseLimitsTable(tab);
        if (tomlc.toml_table_in(root, "limits")) |tab| try self.parseLimitsTable(tab);

        // [ssl]
        const ssl_tab = tomlc.toml_table_in(root, "ssl") orelse tomlc.toml_table_in(root, "tls");
        if (ssl_tab) |tab| {
            if (getTomlBoolMulti(tab, &.{ "cert_verify", "cert-verify" })) |v| self.cert_verify = v;
            if (try getTomlStringMulti(self.allocator, tab, &.{ "ca_certs", "ca-certs" })) |v| {
                if (self.ca_certs) |old| self.allocator.free(old);
                self.ca_certs = v;
            }
        }

        // [logging] / [log]
        if (tomlc.toml_table_in(root, "log")) |tab| try self.parseLoggingTable(tab);
        if (tomlc.toml_table_in(root, "logging")) |tab| try self.parseLoggingTable(tab);

        // [[rules]]
        if (tomlc.toml_array_in(root, "rules")) |rules_arr| {
            var rules_list = std.ArrayListUnmanaged(RuleConfig).empty;
            errdefer {
                for (rules_list.items) |r| {
                    self.allocator.free(r.tag);
                    for (r.domains) |d| self.allocator.free(d);
                    if (r.domains.len > 0) self.allocator.free(r.domains);
                    if (r.path) |p| self.allocator.free(p);
                    if (r.url) |u| self.allocator.free(u);
                }
                rules_list.deinit(self.allocator);
            }
            const n = tomlc.toml_array_nelem(rules_arr);
            var i: c_int = 0;
            while (i < n) : (i += 1) {
                const rule_tab = tomlc.toml_table_at(rules_arr, i) orelse continue;

                var rule_type: RuleType = .Upstream;
                if (try getTomlString(self.allocator, rule_tab, "type")) |t_str| {
                    defer self.allocator.free(t_str);
                    if (std.mem.eql(u8, t_str, "default")) {
                        rule_type = .Default;
                    }
                }

                const tag_str = (try getTomlString(self.allocator, rule_tab, "tag")) orelse try self.allocator.dupe(u8, "direct");
                errdefer self.allocator.free(tag_str);
                const path_str = try getTomlString(self.allocator, rule_tab, "path");
                errdefer if (path_str) |p| self.allocator.free(p);
                const url_str = try getTomlString(self.allocator, rule_tab, "url");
                errdefer if (url_str) |u| self.allocator.free(u);
                const refresh_val = getTomlInt(u64, rule_tab, "refresh");

                var domains_slice: [][]const u8 = &.{};
                if (try getTomlStringOrArray(self.allocator, rule_tab, "domains")) |doms| {
                    domains_slice = doms;
                }
                errdefer {
                    for (domains_slice) |d| self.allocator.free(d);
                    if (domains_slice.len > 0) self.allocator.free(domains_slice);
                }

                try rules_list.append(self.allocator, .{
                    .rule_type = rule_type,
                    .tag = tag_str,
                    .domains = domains_slice,
                    .path = path_str,
                    .url = url_str,
                    .refresh = refresh_val,
                });
            }

            if (rules_list.items.len > 0) {
                const new_rules = try rules_list.toOwnedSlice(self.allocator);
                if (self.rules.len > 0) {
                    for (self.rules) |r| {
                        self.allocator.free(r.tag);
                        for (r.domains) |d| self.allocator.free(d);
                        if (r.domains.len > 0) self.allocator.free(r.domains);
                        if (r.path) |p| self.allocator.free(p);
                        if (r.url) |u| self.allocator.free(u);
                    }
                    self.allocator.free(self.rules);
                }
                self.rules = new_rules;
            }
        }

        // Find default rule tag if specified
        try self.assignDefaultTagFromRules();

        // Populate web_rules from rules
        try self.appendRuleWebRules(&web_rules_list);
        if (web_rules_list.items.len > 0) {
            const new_web_rules = try web_rules_list.toOwnedSlice(self.allocator);
            if (self.web_rules.len > 0) {
                for (self.web_rules) |w| {
                    self.allocator.free(w.tag);
                    self.allocator.free(w.url);
                    self.allocator.free(w.path);
                    for (w.domains) |d| self.allocator.free(d);
                    if (w.domains.len > 0) self.allocator.free(w.domains);
                }
                self.allocator.free(self.web_rules);
            }
            self.web_rules = new_web_rules;
        }
    }

    fn assignDefaultTagFromRules(self: *ConfigFile) !void {
        for (self.rules) |r| {
            if (r.rule_type == .Default) {
                const duped = try self.allocator.dupe(u8, r.tag);
                if (self.default_tag_owned) self.allocator.free(self.default_tag);
                self.default_tag = duped;
                self.default_tag_owned = true;
                break;
            }
        }
    }

    fn appendRuleWebRules(self: *ConfigFile, list: *std.ArrayListUnmanaged(WebRule)) !void {
        for (self.rules) |r| {
            if (r.url != null and r.path != null) {
                const wr_tag = try self.allocator.dupe(u8, r.tag);
                errdefer self.allocator.free(wr_tag);
                const wr_url = try self.allocator.dupe(u8, r.url.?);
                errdefer self.allocator.free(wr_url);
                const wr_path = try self.allocator.dupe(u8, r.path.?);
                errdefer self.allocator.free(wr_path);
                try list.append(self.allocator, .{
                    .tag = wr_tag,
                    .url = wr_url,
                    .path = wr_path,
                    .refresh = r.refresh orelse 86400,
                });
            }
        }
    }

    fn parseToml(self: *ConfigFile, content: []const u8) !void {
        return self.parseTomlWithC(content);
    }

    fn parseYaml(self: *ConfigFile, content: []const u8) !void {
        if (comptime !build_info.enable_yaml) return error.YamlSupportDisabled;

        var bind_addrs = std.ArrayListUnmanaged([]const u8).empty;
        var bind_ports = std.ArrayListUnmanaged(u16).empty;
        var listen_list = std.ArrayListUnmanaged([]const u8).empty;
        var iface_list = std.ArrayListUnmanaged([]const u8).empty;
        var except_iface_list = std.ArrayListUnmanaged([]const u8).empty;
        var dot_ports = std.ArrayListUnmanaged(u16).empty;
        var doh_ports = std.ArrayListUnmanaged(u16).empty;
        var doh3_ports = std.ArrayListUnmanaged(u16).empty;
        var doq_ports = std.ArrayListUnmanaged(u16).empty;
        var cert_pairs_list = std.ArrayListUnmanaged(CertPair).empty;
        var tls_iface_list = std.ArrayListUnmanaged([]const u8).empty;
        var tls_except_iface_list = std.ArrayListUnmanaged([]const u8).empty;
        var tls_bind_addr_list = std.ArrayListUnmanaged([]const u8).empty;
        var web_rules_list = std.ArrayListUnmanaged(WebRule).empty;

        var direct_srv = std.ArrayListUnmanaged([]const u8).empty;
        var proxy_srv = std.ArrayListUnmanaged([]const u8).empty;
        var fallback_srv = std.ArrayListUnmanaged([]const u8).empty;
        var groups_list = std.ArrayListUnmanaged(UpstreamGroupConfig).empty;
        var rules_list = std.ArrayListUnmanaged(RuleConfig).empty;
        var direct_sets_list = std.ArrayListUnmanaged([]const u8).empty;
        var proxy_sets_list = std.ArrayListUnmanaged([]const u8).empty;
        var adblock_list = std.ArrayListUnmanaged([]const u8).empty;
        defer adblock_list.deinit(self.allocator);
        var filter_qtype_list = std.ArrayListUnmanaged(u16).empty;
        defer filter_qtype_list.deinit(self.allocator);
        var direct_filter_qtype_list = std.ArrayListUnmanaged(u16).empty;
        defer direct_filter_qtype_list.deinit(self.allocator);
        var proxy_filter_qtype_list = std.ArrayListUnmanaged(u16).empty;
        defer proxy_filter_qtype_list.deinit(self.allocator);
        var cache_ignore_list = std.ArrayListUnmanaged([]const u8).empty;
        defer cache_ignore_list.deinit(self.allocator);
        var dns_rr_ip_list = std.ArrayListUnmanaged([]const u8).empty;
        defer dns_rr_ip_list.deinit(self.allocator);
        var adblock_domains_list = std.ArrayListUnmanaged([]const u8).empty;
        defer adblock_domains_list.deinit(self.allocator);

        // Pending rule tracking
        var in_rule = false;
        var rule_indent: usize = 0;
        var current_rule_type: RuleType = .Upstream;
        var current_rule_tag: ?[]const u8 = null;
        var current_rule_path: ?[]const u8 = null;
        var current_rule_url: ?[]const u8 = null;
        var current_rule_refresh: ?u64 = null;
        var current_rule_domains = std.ArrayListUnmanaged([]const u8).empty;
        var rule_active_list: ?[]const u8 = null;

        // Pending block cert_pair tracking
        var pending_cert: ?[]const u8 = null;
        var pending_key: ?[]const u8 = null;

        // Pending block adblock tracking
        var in_adblock = false;
        var adblock_item_indent: usize = 0;
        var pending_adblock_path: ?[]const u8 = null;
        var pending_adblock_url: ?[]const u8 = null;
        var pending_adblock_refresh: ?u64 = null;
        var pending_adblock_domains = std.ArrayListUnmanaged([]const u8).empty;
        var adblock_active_list: ?[]const u8 = null;

        errdefer {
            for (bind_addrs.items) |s| self.allocator.free(s);
            bind_addrs.deinit(self.allocator);
            bind_ports.deinit(self.allocator);
            for (listen_list.items) |s| self.allocator.free(s);
            listen_list.deinit(self.allocator);
            for (iface_list.items) |s| self.allocator.free(s);
            iface_list.deinit(self.allocator);
            for (except_iface_list.items) |s| self.allocator.free(s);
            except_iface_list.deinit(self.allocator);
            dot_ports.deinit(self.allocator);
            doh_ports.deinit(self.allocator);
            doh3_ports.deinit(self.allocator);
            doq_ports.deinit(self.allocator);
            for (cert_pairs_list.items) |cp| {
                self.allocator.free(cp.cert);
                if (cp.key) |k| self.allocator.free(k);
            }
            cert_pairs_list.deinit(self.allocator);
            for (tls_iface_list.items) |s| self.allocator.free(s);
            tls_iface_list.deinit(self.allocator);
            for (tls_except_iface_list.items) |s| self.allocator.free(s);
            tls_except_iface_list.deinit(self.allocator);
            for (tls_bind_addr_list.items) |s| self.allocator.free(s);
            tls_bind_addr_list.deinit(self.allocator);
            for (web_rules_list.items) |w| {
                self.allocator.free(w.tag);
                self.allocator.free(w.url);
                self.allocator.free(w.path);
                for (w.domains) |d| self.allocator.free(d);
                if (w.domains.len > 0) self.allocator.free(w.domains);
            }
            web_rules_list.deinit(self.allocator);
            for (direct_srv.items) |s| self.allocator.free(s);
            direct_srv.deinit(self.allocator);
            for (proxy_srv.items) |s| self.allocator.free(s);
            proxy_srv.deinit(self.allocator);
            for (fallback_srv.items) |s| self.allocator.free(s);
            fallback_srv.deinit(self.allocator);
            for (groups_list.items) |g| {
                self.allocator.free(g.name);
                for (g.servers) |s| self.allocator.free(s);
                self.allocator.free(g.servers);
                for (g.sets) |s| self.allocator.free(s);
                self.allocator.free(g.sets);
                if (g.filter_qtype.len > 0) self.allocator.free(g.filter_qtype);
            }
            groups_list.deinit(self.allocator);
            for (rules_list.items) |r| {
                self.allocator.free(r.tag);
                if (r.path) |p| self.allocator.free(p);
                if (r.url) |u| self.allocator.free(u);
                for (r.domains) |d| self.allocator.free(d);
                self.allocator.free(r.domains);
            }
            rules_list.deinit(self.allocator);
            for (direct_sets_list.items) |s| self.allocator.free(s);
            direct_sets_list.deinit(self.allocator);
            for (proxy_sets_list.items) |s| self.allocator.free(s);
            proxy_sets_list.deinit(self.allocator);
            for (adblock_list.items) |s| self.allocator.free(s);
            for (cache_ignore_list.items) |s| self.allocator.free(s);
            for (dns_rr_ip_list.items) |s| self.allocator.free(s);
            for (adblock_domains_list.items) |s| self.allocator.free(s);
            if (current_rule_tag) |t| self.allocator.free(t);
            if (current_rule_path) |p| self.allocator.free(p);
            if (current_rule_url) |u| self.allocator.free(u);
            for (current_rule_domains.items) |d| self.allocator.free(d);
            current_rule_domains.deinit(self.allocator);
            if (pending_cert) |c| self.allocator.free(c);
            if (pending_key) |k| self.allocator.free(k);
            if (pending_adblock_path) |p| self.allocator.free(p);
            if (pending_adblock_url) |u| self.allocator.free(u);
            for (pending_adblock_domains.items) |d| self.allocator.free(d);
            pending_adblock_domains.deinit(self.allocator);
        }

        // Stack frame for section hierarchy (dynamically owned section strings avoid truncation)
        const Frame = struct {
            indent: usize,
            section: []const u8,
            owned: bool = false,
        };

        var stack: [16]Frame = undefined;
        var stack_len: usize = 0;
        defer {
            while (stack_len > 0) {
                stack_len -= 1;
                if (stack[stack_len].owned) self.allocator.free(stack[stack_len].section);
            }
        }

        var active_list_key: ?[]const u8 = null;
        defer if (active_list_key) |k| self.allocator.free(k);
        var active_list_indent: usize = 0;

        const MAX_YAML_FLOW_BYTES: usize = 256 * 1024;
        var flow_buf = std.ArrayListUnmanaged(u8).empty;
        defer flow_buf.deinit(self.allocator);

        var line_it = std.mem.splitScalar(u8, content, '\n');
        while (line_it.next()) |raw_line| {
            if (raw_line.len > MAX_YAML_FLOW_BYTES) return error.InvalidYamlSyntax;
            const stripped0 = stripYamlComment(raw_line);
            var line_indent: usize = 0;
            while (line_indent < stripped0.len and stripped0[line_indent] == ' ') line_indent += 1;
            const trimmed0 = std.mem.trim(u8, stripped0[line_indent..], " \t\r");
            if (trimmed0.len == 0) continue;

            // Accumulate multiline flow arrays/objects (`[...]` / `{...}`) onto one logical line.
            var line: []const u8 = trimmed0;
            var flow_depth = yamlFlowDelta(trimmed0);
            if (flow_depth > 0) {
                flow_buf.clearRetainingCapacity();
                try flow_buf.appendSlice(self.allocator, trimmed0);
                while (flow_depth > 0) {
                    const next_raw = line_it.next() orelse return error.InvalidYamlSyntax;
                    const next_stripped = std.mem.trim(u8, stripYamlComment(next_raw), " \t\r");
                    if (next_stripped.len == 0) continue;
                    if (flow_buf.items.len + 1 + next_stripped.len > MAX_YAML_FLOW_BYTES) {
                        return error.InvalidYamlSyntax;
                    }
                    try flow_buf.append(self.allocator, ' ');
                    try flow_buf.appendSlice(self.allocator, next_stripped);
                    flow_depth += yamlFlowDelta(next_stripped);
                }
                line = flow_buf.items;
            }

            const is_list_item = line[0] == '-' and (line.len == 1 or line[1] == ' ' or line[1] == '\t');

            // Pop frames based on indent
            if (!is_list_item) {
                while (stack_len > 0 and stack[stack_len - 1].indent >= line_indent) {
                    if (std.mem.eql(u8, stack[stack_len - 1].section, "rules")) {
                        try commitPendingRule(self.allocator, &rules_list, &current_rule_type, &current_rule_tag, &current_rule_path, &current_rule_url, &current_rule_refresh, &current_rule_domains, &in_rule);
                    }
                    try commitPendingCertPair(self.allocator, &cert_pairs_list, &pending_cert, &pending_key);
                    popYamlSection(self.allocator, &stack, &stack_len);
                }
                if (line_indent <= active_list_indent) {
                    try commitPendingAdblock(self.allocator, &adblock_list, &web_rules_list, &adblock_domains_list, &pending_adblock_path, &pending_adblock_url, &pending_adblock_refresh, &pending_adblock_domains, &in_adblock, &self.adblock_url_missing_path);
                    adblock_active_list = null;
                    setActiveListKey(self.allocator, &active_list_key, null) catch {};
                }
            } else {
                while (stack_len > 0 and stack[stack_len - 1].indent > line_indent) {
                    if (std.mem.eql(u8, stack[stack_len - 1].section, "rules")) {
                        try commitPendingRule(self.allocator, &rules_list, &current_rule_type, &current_rule_tag, &current_rule_path, &current_rule_url, &current_rule_refresh, &current_rule_domains, &in_rule);
                    }
                    try commitPendingCertPair(self.allocator, &cert_pairs_list, &pending_cert, &pending_key);
                    popYamlSection(self.allocator, &stack, &stack_len);
                }
            }

            const current_section = if (stack_len > 0) stack[stack_len - 1].section else "";

            if (is_list_item) {
                const item_raw = if (line.len > 1) std.mem.trim(u8, line[1..], " \t") else "";

                if (std.mem.eql(u8, current_section, "rules")) {
                    if (in_rule and rule_active_list != null and std.mem.eql(u8, rule_active_list.?, "domains") and line_indent > rule_indent) {
                        const domain = parseYamlString(item_raw);
                        if (domain.len > 0) {
                            try appendDupedStr(self.allocator, &current_rule_domains, domain);
                        }
                        continue;
                    }

                    try commitPendingRule(self.allocator, &rules_list, &current_rule_type, &current_rule_tag, &current_rule_path, &current_rule_url, &current_rule_refresh, &current_rule_domains, &in_rule);
                    in_rule = true;
                    rule_indent = line_indent;
                    rule_active_list = null;

                    if (item_raw.len > 0) {
                        if (std.mem.startsWith(u8, item_raw, "{")) {
                            var inner = std.mem.trim(u8, item_raw, " \t\r");
                            if (inner.len >= 2 and inner[0] == '{' and inner[inner.len - 1] == '}') {
                                inner = inner[1 .. inner.len - 1];
                            } else if (inner.len >= 1 and inner[0] == '{') {
                                inner = inner[1..];
                            }
                            var p_idx: usize = 0;
                            while (p_idx < inner.len) {
                                const p_start = p_idx;
                                var b_depth: usize = 0;
                                var p_sq = false;
                                var p_dq = false;
                                while (p_idx < inner.len) : (p_idx += 1) {
                                    const ch = inner[p_idx];
                                    if (ch == '\'' and !p_dq) {
                                        p_sq = !p_sq;
                                    } else if (ch == '"' and !p_sq) {
                                        p_dq = !p_dq;
                                    } else if (!p_sq and !p_dq) {
                                        if (ch == '[') {
                                            b_depth += 1;
                                        } else if (ch == ']' and b_depth > 0) {
                                            b_depth -= 1;
                                        } else if (ch == ',' and b_depth == 0) {
                                            break;
                                        }
                                    }
                                }
                                const entry = std.mem.trim(u8, inner[p_start..p_idx], " \t\r");
                                if (p_idx < inner.len and inner[p_idx] == ',') p_idx += 1;
                                if (entry.len > 0) {
                                    if (splitYamlKeyValue(entry)) |kv| {
                                        try applyRuleKey(self.allocator, kv.key, kv.val, &current_rule_type, &current_rule_tag, &current_rule_path, &current_rule_url, &current_rule_refresh, &current_rule_domains, &rule_active_list);
                                    }
                                }
                            }
                        } else if (splitYamlKeyValue(item_raw)) |kv| {
                            try applyRuleKey(self.allocator, kv.key, kv.val, &current_rule_type, &current_rule_tag, &current_rule_path, &current_rule_url, &current_rule_refresh, &current_rule_domains, &rule_active_list);
                        }
                    }
                    continue;
                }

                if (std.mem.eql(u8, current_section, "listeners.tls") and active_list_key != null and eqlAny(active_list_key.?, &.{ "cert_pairs", "cert-pairs" })) {
                    try commitPendingCertPair(self.allocator, &cert_pairs_list, &pending_cert, &pending_key);
                    if (item_raw.len > 0) {
                        if (std.mem.startsWith(u8, item_raw, "{")) {
                            try parseCertPairs(self.allocator, item_raw, &cert_pairs_list);
                        } else if (splitYamlKeyValue(item_raw)) |kv| {
                            if (std.mem.eql(u8, kv.key, "cert")) {
                                try replaceOptStr(self.allocator, &pending_cert, parseYamlString(kv.val));
                            } else if (std.mem.eql(u8, kv.key, "key")) {
                                try replaceOptStr(self.allocator, &pending_key, parseYamlString(kv.val));
                            }
                        }
                    }
                    continue;
                }

                if (std.mem.eql(u8, current_section, "") and active_list_key != null and std.mem.eql(u8, active_list_key.?, "adblock")) {
                    if (in_adblock and adblock_active_list != null and std.mem.eql(u8, adblock_active_list.?, "domains") and line_indent > adblock_item_indent) {
                        const d = parseYamlString(item_raw);
                        if (d.len > 0) {
                            try appendDupedStr(self.allocator, &pending_adblock_domains, d);
                        }
                        continue;
                    }

                    try commitPendingAdblock(self.allocator, &adblock_list, &web_rules_list, &adblock_domains_list, &pending_adblock_path, &pending_adblock_url, &pending_adblock_refresh, &pending_adblock_domains, &in_adblock, &self.adblock_url_missing_path);
                    adblock_item_indent = line_indent;
                    adblock_active_list = null;

                    if (item_raw.len == 0) {
                        in_adblock = true;
                    } else if (std.mem.startsWith(u8, item_raw, "{")) {
                        try parseAdblockToml(self.allocator, item_raw, &adblock_list, &web_rules_list, &adblock_domains_list, &self.adblock_url_missing_path);
                    } else if (splitYamlKeyValue(item_raw)) |kv| {
                        in_adblock = true;
                        if (std.mem.eql(u8, kv.key, "path")) {
                            const p_dup = try self.allocator.dupe(u8, parseYamlString(kv.val));
                            if (pending_adblock_path) |old| self.allocator.free(old);
                            pending_adblock_path = p_dup;
                        } else if (std.mem.eql(u8, kv.key, "url")) {
                            const u_dup = try self.allocator.dupe(u8, parseYamlString(kv.val));
                            if (pending_adblock_url) |old| self.allocator.free(old);
                            pending_adblock_url = u_dup;
                        } else if (std.mem.eql(u8, kv.key, "refresh")) {
                            pending_adblock_refresh = std.fmt.parseInt(u64, parseYamlString(kv.val), 10) catch null;
                        } else if (std.mem.eql(u8, kv.key, "domains")) {
                            if (kv.val.len > 0) {
                                try parseStringArray(self.allocator, kv.val, &pending_adblock_domains);
                            } else {
                                adblock_active_list = "domains";
                            }
                        }
                    } else {
                        const val_ab = parseYamlString(item_raw);
                        if (val_ab.len > 0) {
                            try appendDupedStr(self.allocator, &adblock_list, val_ab);
                        }
                    }
                    continue;
                }

                const val_item = parseYamlString(item_raw);
                if (val_item.len == 0) continue;

                if (std.mem.eql(u8, current_section, "") and active_list_key != null) {
                    if (eqlAny(active_list_key.?, &.{ "filter_qtype", "filter-qtype" })) {
                        try parseU16Array(self.allocator, val_item, &filter_qtype_list);
                    }
                } else if (std.mem.eql(u8, current_section, "listeners")) {
                    if (active_list_key) |k| {
                        if (eqlAny(k, &.{ "bind_addr", "bind-addr", "bind_address", "bind-address", "listen_address", "listen-address" })) {
                            try appendDupedStr(self.allocator, &bind_addrs, val_item);
                        } else if (eqlAny(k, &.{ "bind_port", "bind-port", "port" })) {
                            try parseU16Array(self.allocator, val_item, &bind_ports);
                        } else if (std.mem.eql(u8, k, "listen")) {
                            try appendDupedStr(self.allocator, &listen_list, val_item);
                        } else if (std.mem.eql(u8, k, "interface")) {
                            try appendDupedStr(self.allocator, &iface_list, val_item);
                        } else if (eqlAny(k, &.{ "except_interface", "except-interface" })) {
                            try appendDupedStr(self.allocator, &except_iface_list, val_item);
                        }
                    }
                } else if (std.mem.eql(u8, current_section, "listeners.tls")) {
                    if (active_list_key) |k| {
                        if (eqlAny(k, &.{ "dot_port", "dot-port", "tls_port", "tls-port", "port" })) {
                            try parseU16Array(self.allocator, val_item, &dot_ports);
                        } else if (eqlAny(k, &.{ "doh_port", "doh-port" })) {
                            try parseU16Array(self.allocator, val_item, &doh_ports);
                        } else if (eqlAny(k, &.{ "doh3_port", "doh3-port" })) {
                            try parseU16Array(self.allocator, val_item, &doh3_ports);
                        } else if (eqlAny(k, &.{ "doq_port", "doq-port" })) {
                            try parseU16Array(self.allocator, val_item, &doq_ports);
                        } else if (eqlAny(k, &.{ "interface", "tls_interface", "tls-interface" })) {
                            try appendDupedStr(self.allocator, &tls_iface_list, val_item);
                        } else if (eqlAny(k, &.{ "except_interface", "except-interface", "tls_except_interface", "tls-except-interface" })) {
                            try appendDupedStr(self.allocator, &tls_except_iface_list, val_item);
                        } else if (eqlAny(k, &.{ "bind_addr", "bind-addr", "bind_address", "bind-address", "listen_address", "listen-address", "tls_bind_addr", "tls-bind-addr" })) {
                            try appendDupedStr(self.allocator, &tls_bind_addr_list, val_item);
                        }
                    }
                } else if (std.mem.eql(u8, current_section, "upstreams.direct")) {
                    if (active_list_key) |k| {
                        if (std.mem.eql(u8, k, "servers")) {
                            try appendDupedStr(self.allocator, &direct_srv, val_item);
                        } else if (std.mem.eql(u8, k, "sets")) {
                            try appendDupedStr(self.allocator, &direct_sets_list, val_item);
                        } else if (eqlAny(k, &.{ "filter_qtype", "filter-qtype" })) {
                            try parseU16Array(self.allocator, val_item, &direct_filter_qtype_list);
                        }
                    }
                } else if (std.mem.eql(u8, current_section, "upstreams.proxy")) {
                    if (active_list_key) |k| {
                        if (std.mem.eql(u8, k, "servers")) {
                            try appendDupedStr(self.allocator, &proxy_srv, val_item);
                        } else if (std.mem.eql(u8, k, "sets")) {
                            try appendDupedStr(self.allocator, &proxy_sets_list, val_item);
                        } else if (eqlAny(k, &.{ "filter_qtype", "filter-qtype" })) {
                            try parseU16Array(self.allocator, val_item, &proxy_filter_qtype_list);
                        }
                    }
                } else if (std.mem.eql(u8, current_section, "upstreams.fallback")) {
                    if (active_list_key) |k| {
                        if (std.mem.eql(u8, k, "servers")) {
                            try appendDupedStr(self.allocator, &fallback_srv, val_item);
                        }
                    }
                } else if (std.mem.startsWith(u8, current_section, "upstreams.groups.")) {
                    const group_name = current_section["upstreams.groups.".len..];
                    const g = try getOrCreateGroup(self.allocator, &groups_list, group_name);
                    if (active_list_key) |k| {
                        if (std.mem.eql(u8, k, "servers")) {
                            try appendStringToGroupServers(self.allocator, g, val_item);
                        } else if (std.mem.eql(u8, k, "sets")) {
                            try appendStringToGroupSets(self.allocator, g, val_item);
                        } else if (eqlAny(k, &.{ "filter_qtype", "filter-qtype" })) {
                            try appendU16ToGroupFilterQtype(self.allocator, g, val_item);
                        }
                    }
                } else if (std.mem.eql(u8, current_section, "hosts.rr_records") or std.mem.eql(u8, current_section, "hosts")) {
                    if (active_list_key) |domain| {
                        if (!eqlAny(domain, &.{ "hosts_file", "hosts-file", "rr_records", "rr-records" })) {
                            const entry = try std.fmt.allocPrint(self.allocator, "{s}={s}", .{ domain, val_item });
                            try appendOwnedStr(self.allocator, &dns_rr_ip_list, entry);
                        }
                    }
                } else if (std.mem.eql(u8, current_section, "ipset")) {
                    if (active_list_key) |k| {
                        if (eqlAny(k, &.{ "direct_sets", "direct-sets", "polar_sets", "polar-sets" })) {
                            try appendDupedStr(self.allocator, &direct_sets_list, val_item);
                        } else if (eqlAny(k, &.{ "proxy_sets", "proxy-sets", "gfw_sets", "gfw-sets" })) {
                            try appendDupedStr(self.allocator, &proxy_sets_list, val_item);
                        }
                    }
                } else if (std.mem.eql(u8, current_section, "cache")) {
                    if (active_list_key) |k| {
                        if (eqlAny(k, &.{ "cache_ignore", "cache-ignore" })) {
                            try appendDupedStr(self.allocator, &cache_ignore_list, val_item);
                        }
                    }
                }
                continue;
            }

            const kv = splitYamlKeyValue(line) orelse continue;
            const key = kv.key;
            const val = kv.val;

            if (std.mem.eql(u8, current_section, "rules") and in_rule and line_indent > rule_indent) {
                if (val.len == 0) {
                    rule_active_list = if (std.mem.eql(u8, key, "domains")) "domains" else null;
                } else {
                    rule_active_list = null;
                    try applyRuleKey(self.allocator, key, val, &current_rule_type, &current_rule_tag, &current_rule_path, &current_rule_url, &current_rule_refresh, &current_rule_domains, &rule_active_list);
                }
                continue;
            }

            if (std.mem.eql(u8, current_section, "listeners.tls") and active_list_key != null and eqlAny(active_list_key.?, &.{ "cert_pairs", "cert-pairs" })) {
                if (std.mem.eql(u8, key, "cert")) {
                    try replaceOptStr(self.allocator, &pending_cert, parseYamlString(val));
                } else if (std.mem.eql(u8, key, "key")) {
                    try replaceOptStr(self.allocator, &pending_key, parseYamlString(val));
                }
                continue;
            }

            if (std.mem.eql(u8, current_section, "") and active_list_key != null and std.mem.eql(u8, active_list_key.?, "adblock")) {
                if (std.mem.eql(u8, key, "path")) {
                    try replaceOptStr(self.allocator, &pending_adblock_path, parseYamlString(val));
                    in_adblock = true;
                    adblock_active_list = null;
                    continue;
                } else if (std.mem.eql(u8, key, "url")) {
                    try replaceOptStr(self.allocator, &pending_adblock_url, parseYamlString(val));
                    in_adblock = true;
                    adblock_active_list = null;
                    continue;
                } else if (std.mem.eql(u8, key, "refresh")) {
                    pending_adblock_refresh = std.fmt.parseInt(u64, parseYamlString(val), 10) catch null;
                    in_adblock = true;
                    adblock_active_list = null;
                    continue;
                } else if (std.mem.eql(u8, key, "domains")) {
                    in_adblock = true;
                    if (val.len > 0) {
                        adblock_active_list = null;
                        try parseStringArray(self.allocator, val, &pending_adblock_domains);
                    } else {
                        adblock_active_list = "domains";
                    }
                    continue;
                }
            }

            if (val.len == 0) {
                const parent = current_section;
                if (parent.len == 0) {
                    if (std.mem.eql(u8, key, "listeners")) {
                        try pushSection(self.allocator, &stack, &stack_len, line_indent, "listeners", false);
                    } else if (std.mem.eql(u8, key, "upstreams")) {
                        try pushSection(self.allocator, &stack, &stack_len, line_indent, "upstreams", false);
                    } else if (std.mem.eql(u8, key, "rules")) {
                        try pushSection(self.allocator, &stack, &stack_len, line_indent, "rules", false);
                    } else if (std.mem.eql(u8, key, "hosts") or std.mem.eql(u8, key, "host")) {
                        try pushSection(self.allocator, &stack, &stack_len, line_indent, "hosts", false);
                    } else if (std.mem.eql(u8, key, "cache")) {
                        try pushSection(self.allocator, &stack, &stack_len, line_indent, "cache", false);
                    } else if (std.mem.eql(u8, key, "ssl") or std.mem.eql(u8, key, "tls")) {
                        try pushSection(self.allocator, &stack, &stack_len, line_indent, "ssl", false);
                    } else if (std.mem.eql(u8, key, "ipset")) {
                        try pushSection(self.allocator, &stack, &stack_len, line_indent, "ipset", false);
                    } else if (std.mem.eql(u8, key, "limits") or std.mem.eql(u8, key, "limit")) {
                        try pushSection(self.allocator, &stack, &stack_len, line_indent, "limits", false);
                    } else if (std.mem.eql(u8, key, "logging") or std.mem.eql(u8, key, "log")) {
                        try pushSection(self.allocator, &stack, &stack_len, line_indent, "logging", false);
                    } else if (std.mem.eql(u8, key, "tuning")) {
                        try pushSection(self.allocator, &stack, &stack_len, line_indent, "upstreams.tuning", false);
                    } else {
                        try setActiveListKey(self.allocator, &active_list_key, key);
                        active_list_indent = line_indent;
                    }
                } else if (std.mem.eql(u8, parent, "listeners")) {
                    if (std.mem.eql(u8, key, "tls")) {
                        try pushSection(self.allocator, &stack, &stack_len, line_indent, "listeners.tls", false);
                    } else {
                        try setActiveListKey(self.allocator, &active_list_key, key);
                        active_list_indent = line_indent;
                    }
                } else if (std.mem.eql(u8, parent, "upstreams")) {
                    if (std.mem.eql(u8, key, "direct")) {
                        try pushSection(self.allocator, &stack, &stack_len, line_indent, "upstreams.direct", false);
                    } else if (std.mem.eql(u8, key, "proxy")) {
                        try pushSection(self.allocator, &stack, &stack_len, line_indent, "upstreams.proxy", false);
                    } else if (std.mem.eql(u8, key, "fallback")) {
                        try pushSection(self.allocator, &stack, &stack_len, line_indent, "upstreams.fallback", false);
                    } else if (std.mem.eql(u8, key, "groups")) {
                        try pushSection(self.allocator, &stack, &stack_len, line_indent, "upstreams.groups", false);
                    } else if (std.mem.eql(u8, key, "tuning")) {
                        try pushSection(self.allocator, &stack, &stack_len, line_indent, "upstreams.tuning", false);
                    } else {
                        try setActiveListKey(self.allocator, &active_list_key, key);
                        active_list_indent = line_indent;
                    }
                } else if (std.mem.eql(u8, parent, "upstreams.groups")) {
                    const sec_owned = try std.fmt.allocPrint(self.allocator, "upstreams.groups.{s}", .{key});
                    try pushSection(self.allocator, &stack, &stack_len, line_indent, sec_owned, true);
                    _ = try getOrCreateGroup(self.allocator, &groups_list, key);
                } else if (std.mem.eql(u8, parent, "hosts")) {
                    if (eqlAny(key, &.{ "rr_records", "rr-records" })) {
                        try pushSection(self.allocator, &stack, &stack_len, line_indent, "hosts.rr_records", false);
                    } else {
                        try setActiveListKey(self.allocator, &active_list_key, parseYamlString(key));
                        active_list_indent = line_indent;
                    }
                } else if (std.mem.eql(u8, parent, "hosts.rr_records")) {
                    try setActiveListKey(self.allocator, &active_list_key, parseYamlString(key));
                    active_list_indent = line_indent;
                } else {
                    try setActiveListKey(self.allocator, &active_list_key, key);
                    active_list_indent = line_indent;
                }
            } else {
                if (std.mem.eql(u8, current_section, "")) {
                    if (std.mem.eql(u8, key, "workspace")) {
                        try replaceOptStr(self.allocator, &self.workspace, parseYamlString(val));
                    } else if (eqlAny(key, &.{ "user_agent", "user-agent" })) {
                        try replaceOptStr(self.allocator, &self.user_agent, parseYamlString(val));
                    } else if (std.mem.eql(u8, key, "adblock")) {
                        try parseAdblockToml(self.allocator, val, &adblock_list, &web_rules_list, &adblock_domains_list, &self.adblock_url_missing_path);
                    } else if (eqlAny(key, &.{ "no_ipv6", "no-ipv6" })) {
                        if (parseYamlBool(val)) {
                            try replaceOptStr(self.allocator, &self.no_ipv6, "all");
                        } else if (isExplicitFalse(val)) {
                            if (self.no_ipv6) |n6| self.allocator.free(n6);
                            self.no_ipv6 = null;
                        } else {
                            const s = parseYamlString(val);
                            if (s.len > 0) {
                                try replaceOptStr(self.allocator, &self.no_ipv6, s);
                            } else {
                                if (self.no_ipv6) |n6| self.allocator.free(n6);
                                self.no_ipv6 = null;
                            }
                        }
                    } else if (eqlAny(key, &.{ "filter_qtype", "filter-qtype" })) {
                        try parseU16Array(self.allocator, val, &filter_qtype_list);
                    } else if (std.mem.eql(u8, key, "verbose")) {
                        self.verbose = parseYamlBool(val);
                    }
                } else if (std.mem.eql(u8, current_section, "listeners")) {
                    if (eqlAny(key, &.{ "bind_addr", "bind-addr", "bind_address", "bind-address", "listen_address", "listen-address" })) {
                        try parseStringArray(self.allocator, val, &bind_addrs);
                    } else if (eqlAny(key, &.{ "bind_port", "bind-port", "port" })) {
                        try parseU16Array(self.allocator, val, &bind_ports);
                    } else if (eqlAny(key, &.{ "udp_only", "udp-only" })) {
                        self.udp_only = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "listen")) {
                        try parseStringArray(self.allocator, val, &listen_list);
                    } else if (std.mem.eql(u8, key, "interface")) {
                        try parseStringArray(self.allocator, val, &iface_list);
                    } else if (eqlAny(key, &.{ "except_interface", "except-interface" })) {
                        try parseStringArray(self.allocator, val, &except_iface_list);
                    } else if (eqlAny(key, &.{ "bind_interfaces", "bind-interfaces" })) {
                        self.bind_interfaces = parseYamlBool(val);
                    } else if (eqlAny(key, &.{ "bind_dynamic", "bind-dynamic", "bind" })) {
                        self.bind_dynamic = parseYamlBool(val);
                    } else if (eqlAny(key, &.{ "no_ipv6_link_local", "no-ipv6-link-local" })) {
                        self.no_ipv6_link_local = parseYamlBool(val);
                    }
                } else if (std.mem.eql(u8, current_section, "listeners.tls")) {
                    if (eqlAny(key, &.{ "enable_dot", "enable-dot" })) {
                        self.enable_dot = parseYamlBool(val);
                    } else if (eqlAny(key, &.{ "dot_port", "dot-port", "tls_port", "tls-port", "port" })) {
                        try parseU16Array(self.allocator, val, &dot_ports);
                    } else if (eqlAny(key, &.{ "enable_doh", "enable-doh" })) {
                        self.enable_doh = parseYamlBool(val);
                    } else if (eqlAny(key, &.{ "doh_port", "doh-port" })) {
                        try parseU16Array(self.allocator, val, &doh_ports);
                    } else if (eqlAny(key, &.{ "enable_doh3", "enable-doh3" })) {
                        self.enable_doh3 = parseYamlBool(val);
                    } else if (eqlAny(key, &.{ "doh3_port", "doh3-port" })) {
                        try parseU16Array(self.allocator, val, &doh3_ports);
                    } else if (eqlAny(key, &.{ "enable_doq", "enable-doq" })) {
                        self.enable_doq = parseYamlBool(val);
                    } else if (eqlAny(key, &.{ "doq_port", "doq-port" })) {
                        try parseU16Array(self.allocator, val, &doq_ports);
                    } else if (eqlAny(key, &.{ "doh_path", "doh-path" })) {
                        try replaceOwnedStr(self.allocator, &self.doh_path, &self.doh_path_owned, parseYamlString(val));
                    } else if (eqlAny(key, &.{ "cert_file", "cert-file" })) {
                        try replaceOptStr(self.allocator, &self.cert_file, parseYamlString(val));
                    } else if (eqlAny(key, &.{ "key_file", "key-file" })) {
                        try replaceOptStr(self.allocator, &self.key_file, parseYamlString(val));
                    } else if (eqlAny(key, &.{ "strict_sni", "strict-sni" })) {
                        self.strict_sni = parseYamlBool(val);
                    } else if (eqlAny(key, &.{ "quic_idle_timeout_ms", "quic-idle-timeout-ms" })) {
                        self.quic_idle_timeout_ms = std.fmt.parseInt(u32, parseYamlString(val), 10) catch 30000;
                    } else if (eqlAny(key, &.{ "cert_pairs", "cert-pairs" })) {
                        try parseCertPairs(self.allocator, val, &cert_pairs_list);
                    } else if (eqlAny(key, &.{ "interface", "tls_interface", "tls-interface" })) {
                        try parseStringArray(self.allocator, val, &tls_iface_list);
                    } else if (eqlAny(key, &.{ "except_interface", "except-interface", "tls_except_interface", "tls-except-interface" })) {
                        try parseStringArray(self.allocator, val, &tls_except_iface_list);
                    } else if (eqlAny(key, &.{ "bind_interfaces", "bind-interfaces", "tls_bind_interfaces", "tls-bind-interfaces" })) {
                        self.tls_bind_interfaces = parseYamlBool(val);
                    } else if (eqlAny(key, &.{ "bind_dynamic", "bind-dynamic", "bind", "tls_bind_dynamic", "tls-bind-dynamic", "tls-bind" })) {
                        self.tls_bind_dynamic = parseYamlBool(val);
                    } else if (eqlAny(key, &.{ "bind_addr", "bind-addr", "bind_address", "bind-address", "listen_address", "listen-address", "tls_bind_addr", "tls-bind-addr" })) {
                        try parseStringArray(self.allocator, val, &tls_bind_addr_list);
                    } else if (eqlAny(key, &.{ "no_ipv6_link_local", "no-ipv6-link-local", "no_tls_ipv6_link_local", "no-tls-ipv6-link-local" })) {
                        self.no_tls_ipv6_link_local = parseYamlBool(val);
                    } else if (eqlAny(key, &.{ "enable_tls12", "enable-tls12" })) {
                        self.enable_tls12 = parseYamlBool(val);
                    }
                } else if (std.mem.eql(u8, current_section, "upstreams.direct")) {
                    if (std.mem.eql(u8, key, "servers")) {
                        try parseStringArray(self.allocator, val, &direct_srv);
                    } else if (eqlAny(key, &.{ "no_ipv6", "no-ipv6" })) {
                        self.direct_no_ipv6 = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "all")) {
                        self.direct_all = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "sets")) {
                        try parseStringArray(self.allocator, val, &direct_sets_list);
                    } else if (eqlAny(key, &.{ "filter_qtype", "filter-qtype" })) {
                        try parseU16Array(self.allocator, val, &direct_filter_qtype_list);
                    }
                } else if (std.mem.eql(u8, current_section, "upstreams.proxy")) {
                    if (std.mem.eql(u8, key, "servers")) {
                        try parseStringArray(self.allocator, val, &proxy_srv);
                    } else if (eqlAny(key, &.{ "no_ipv6", "no-ipv6" })) {
                        self.proxy_no_ipv6 = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "all")) {
                        self.proxy_all = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "sets")) {
                        try parseStringArray(self.allocator, val, &proxy_sets_list);
                    } else if (eqlAny(key, &.{ "filter_qtype", "filter-qtype" })) {
                        try parseU16Array(self.allocator, val, &proxy_filter_qtype_list);
                    }
                } else if (std.mem.eql(u8, current_section, "upstreams.fallback")) {
                    if (std.mem.eql(u8, key, "servers")) {
                        try parseStringArray(self.allocator, val, &fallback_srv);
                    } else if (std.mem.eql(u8, key, "all")) {
                        self.fallback_all = parseYamlBool(val);
                    }
                } else if (std.mem.startsWith(u8, current_section, "upstreams.groups.")) {
                    const group_name = current_section["upstreams.groups.".len..];
                    const g = try getOrCreateGroup(self.allocator, &groups_list, group_name);
                    if (std.mem.eql(u8, key, "servers")) {
                        var s_arr = std.ArrayListUnmanaged([]const u8).empty;
                        errdefer {
                            for (s_arr.items) |item| self.allocator.free(item);
                            s_arr.deinit(self.allocator);
                        }
                        try parseStringArray(self.allocator, val, &s_arr);
                        const new_servers = try s_arr.toOwnedSlice(self.allocator);
                        for (g.servers) |old| self.allocator.free(old);
                        if (g.servers.len > 0) self.allocator.free(g.servers);
                        g.servers = new_servers;
                    } else if (std.mem.eql(u8, key, "sets")) {
                        var s_arr = std.ArrayListUnmanaged([]const u8).empty;
                        errdefer {
                            for (s_arr.items) |item| self.allocator.free(item);
                            s_arr.deinit(self.allocator);
                        }
                        try parseStringArray(self.allocator, val, &s_arr);
                        const new_sets = try s_arr.toOwnedSlice(self.allocator);
                        for (g.sets) |old| self.allocator.free(old);
                        if (g.sets.len > 0) self.allocator.free(g.sets);
                        g.sets = new_sets;
                    } else if (eqlAny(key, &.{ "no_ipv6", "no-ipv6" })) {
                        g.no_ipv6 = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "all")) {
                        g.all = parseYamlBool(val);
                        g.all_explicit = true;
                    } else if (eqlAny(key, &.{ "filter_qtype", "filter-qtype" })) {
                        var q_arr = std.ArrayListUnmanaged(u16).empty;
                        errdefer q_arr.deinit(self.allocator);
                        try parseU16Array(self.allocator, val, &q_arr);
                        const new_qtypes = try q_arr.toOwnedSlice(self.allocator);
                        if (g.filter_qtype.len > 0) self.allocator.free(g.filter_qtype);
                        g.filter_qtype = new_qtypes;
                    }
                } else if (std.mem.eql(u8, current_section, "upstreams.tuning")) {
                    if (eqlAny(key, &.{ "repeat_times", "repeat-times" })) {
                        const rv = std.fmt.parseInt(u8, parseYamlString(val), 10) catch 1;
                        self.repeat_times = @min(@max(rv, 1), 16);
                    } else if (eqlAny(key, &.{ "out_mark", "out-mark" })) {
                        self.out_mark = std.fmt.parseInt(u32, parseYamlString(val), 0) catch null;
                    } else if (eqlAny(key, &.{ "group_upstream_all", "group-upstream-all" })) {
                        self.group_upstream_all = parseYamlBool(val);
                    } else if (eqlAny(key, &.{ "rtt_probe_interval", "rtt-probe-interval" })) {
                        self.rtt_probe_interval = std.fmt.parseInt(u64, parseYamlString(val), 10) catch 15;
                        self.rtt_probe_interval_explicit = true;
                    } else if (eqlAny(key, &.{ "rtt_probe_timeout_ms", "rtt-probe-timeout-ms", "rtt_probe_timeout", "rtt-probe-timeout" })) {
                        self.rtt_probe_timeout_ms = std.fmt.parseInt(u64, parseYamlString(val), 10) catch 2000;
                        self.rtt_probe_timeout_ms_explicit = true;
                    } else if (eqlAny(key, &.{ "rtt_samples", "rtt-samples" })) {
                        self.rtt_samples = std.fmt.parseInt(u32, parseYamlString(val), 10) catch 9;
                    } else if (eqlAny(key, &.{ "rtt_failure_penalty", "rtt-failure-penalty" })) {
                        self.rtt_failure_penalty = std.fmt.parseInt(u32, parseYamlString(val), 10) catch 1000;
                    }
                } else if (std.mem.eql(u8, current_section, "hosts") or std.mem.eql(u8, current_section, "hosts.rr_records")) {
                    if (eqlAny(key, &.{ "hosts_file", "hosts-file" })) {
                        try replaceOptStr(self.allocator, &self.hosts_file, parseYamlString(val));
                    } else {
                        const domain = parseYamlString(key);
                        if (domain.len > 0) {
                            var ip_list = std.ArrayListUnmanaged([]const u8).empty;
                            defer {
                                for (ip_list.items) |item| self.allocator.free(item);
                                ip_list.deinit(self.allocator);
                            }
                            try parseStringArray(self.allocator, val, &ip_list);
                            for (ip_list.items) |ip| {
                                if (ip.len > 0) {
                                    const entry = try std.fmt.allocPrint(self.allocator, "{s}={s}", .{ domain, ip });
                                    try appendOwnedStr(self.allocator, &dns_rr_ip_list, entry);
                                }
                            }
                        }
                    }
                } else if (std.mem.eql(u8, current_section, "cache")) {
                    if (std.mem.eql(u8, key, "size")) {
                        self.cache_size = std.fmt.parseInt(usize, parseYamlString(val), 10) catch 0;
                    } else if (std.mem.eql(u8, key, "stale")) {
                        self.cache_stale = std.fmt.parseInt(i32, parseYamlString(val), 10) catch 0;
                    } else if (std.mem.eql(u8, key, "refresh")) {
                        if (std.fmt.parseInt(u32, parseYamlString(val), 10)) |v| {
                            if (v > 100) return error.InvalidCacheConfig;
                            self.cache_refresh = @intCast(v);
                        } else |_| {
                            self.cache_refresh = null;
                        }
                    } else if (eqlAny(key, &.{ "cleanup_interval", "cleanup-interval" })) {
                        self.cleanup_interval = std.fmt.parseInt(u32, parseYamlString(val), 10) catch 600;
                    } else if (eqlAny(key, &.{ "nodata_ttl", "nodata-ttl" })) {
                        self.cache_nodata_ttl = std.fmt.parseInt(u32, parseYamlString(val), 10) catch 60;
                    } else if (eqlAny(key, &.{ "min_ttl", "min-ttl" })) {
                        self.cache_min_ttl = std.fmt.parseInt(u32, parseYamlString(val), 10) catch null;
                    } else if (eqlAny(key, &.{ "max_ttl", "max-ttl" })) {
                        self.cache_max_ttl = std.fmt.parseInt(u32, parseYamlString(val), 10) catch null;
                    } else if (eqlAny(key, &.{ "cache_ignore", "cache-ignore" })) {
                        try parseStringArray(self.allocator, val, &cache_ignore_list);
                    } else if (eqlAny(key, &.{ "db_path", "db-path", "db" })) {
                        try replaceOptStr(self.allocator, &self.cache_db, parseYamlString(val));
                    }
                } else if (std.mem.eql(u8, current_section, "ipset")) {
                    if (eqlAny(key, &.{ "direct_sets", "direct-sets", "polar_sets", "polar-sets" })) {
                        try parseStringArray(self.allocator, val, &direct_sets_list);
                    } else if (eqlAny(key, &.{ "proxy_sets", "proxy-sets", "gfw_sets", "gfw-sets" })) {
                        try parseStringArray(self.allocator, val, &proxy_sets_list);
                    } else if (eqlAny(key, &.{ "no_ipset_blacklist", "no-ipset-blacklist" })) {
                        self.no_ipset_blacklist = parseYamlBool(val);
                    }
                } else if (std.mem.eql(u8, current_section, "limits") or std.mem.eql(u8, current_section, "limit")) {
                    if (eqlAny(key, &.{ "timeout_ms", "timeout-ms" })) {
                        self.timeout_ms = std.fmt.parseInt(u32, parseYamlString(val), 10) catch 1000;
                    } else if (eqlAny(key, &.{ "tcp_idle_timeout_ms", "tcp-idle-timeout-ms" })) {
                        self.tcp_idle_timeout_ms = std.fmt.parseInt(u32, parseYamlString(val), 10) catch 10000;
                    } else if (eqlAny(key, &.{ "quic_idle_timeout_ms", "quic-idle-timeout-ms" })) {
                        self.quic_idle_timeout_ms = std.fmt.parseInt(u32, parseYamlString(val), 10) catch 30000;
                    } else if (eqlAny(key, &.{ "queue_timeout_ms", "queue-timeout-ms", "queue_timeout", "queue-timeout" })) {
                        self.queue_timeout_ms = std.fmt.parseInt(u32, parseYamlString(val), 10) catch 2000;
                        self.queue_timeout_ms_explicit = true;
                    } else if (eqlAny(key, &.{ "max_concurrent_queries", "max-concurrent-queries" })) {
                        self.max_concurrent_queries = std.fmt.parseInt(usize, parseYamlString(val), 10) catch 1000;
                    } else if (eqlAny(key, &.{ "max_client_connections", "max-client-connections", "max_client_conns", "max-client-conns" })) {
                        self.max_client_connections = std.fmt.parseInt(usize, parseYamlString(val), 10) catch 1024;
                        self.max_client_connections_explicit = true;
                    } else if (eqlAny(key, &.{ "worker_threads", "worker-threads", "threads" })) {
                        if (std.fmt.parseInt(usize, parseYamlString(val), 10)) |wt| {
                            self.worker_threads = @min(@max(wt, 1), 256);
                        } else |_| self.worker_threads = null;
                    } else if (eqlAny(key, &.{ "reuse_port", "reuse-port" })) {
                        self.reuse_port = parseYamlBool(val);
                    } else if (eqlAny(key, &.{ "max_upstream_conns", "max-upstream-conns" })) {
                        self.max_upstream_conns = std.fmt.parseInt(usize, parseYamlString(val), 10) catch 16;
                    } else if (eqlAny(key, &.{ "max_background_refreshes", "max-background-refreshes" })) {
                        self.max_background_refreshes = std.fmt.parseInt(usize, parseYamlString(val), 10) catch 256;
                    } else if (eqlAny(key, &.{ "socket_buffer_size", "socket-buffer-size" })) {
                        if (parseSize(val)) |sz| {
                            if (std.math.cast(usize, sz)) |usz| self.socket_buffer_size = usz;
                        }
                    } else if (eqlAny(key, &.{ "rtt_probe_interval", "rtt-probe-interval" })) {
                        self.rtt_probe_interval = std.fmt.parseInt(u64, parseYamlString(val), 10) catch 15;
                        self.rtt_probe_interval_explicit = true;
                    } else if (eqlAny(key, &.{ "rtt_probe_timeout_ms", "rtt-probe-timeout-ms", "rtt_probe_timeout", "rtt-probe-timeout" })) {
                        self.rtt_probe_timeout_ms = std.fmt.parseInt(u64, parseYamlString(val), 10) catch 2000;
                        self.rtt_probe_timeout_ms_explicit = true;
                    } else if (eqlAny(key, &.{ "rtt_samples", "rtt-samples" })) {
                        self.rtt_samples = std.fmt.parseInt(u32, parseYamlString(val), 10) catch 9;
                    } else if (eqlAny(key, &.{ "rtt_failure_penalty", "rtt-failure-penalty" })) {
                        self.rtt_failure_penalty = std.fmt.parseInt(u32, parseYamlString(val), 10) catch 1000;
                    } else if (eqlAny(key, &.{ "thread_stack_size", "thread-stack-size" })) {
                        if (parseSize(val)) |sz| {
                            if (std.math.cast(usize, sz)) |usz| {
                                self.thread_stack_size = std.math.clamp(usz, 64 * 1024, 16 * 1024 * 1024);
                            }
                        }
                    } else if (eqlAny(key, &.{ "h3_profile", "h3-profile" })) {
                        try replaceOptStr(self.allocator, &self.h3_profile, parseYamlString(val));
                    } else if (eqlAny(key, &.{ "h3_low_memory", "h3-low-memory" })) {
                        self.h3_low_memory = parseYamlBool(val);
                    }
                } else if (std.mem.eql(u8, current_section, "ssl")) {
                    if (eqlAny(key, &.{ "cert_verify", "cert-verify" })) {
                        self.cert_verify = parseYamlBool(val);
                    } else if (eqlAny(key, &.{ "ca_certs", "ca-certs" })) {
                        try replaceOptStr(self.allocator, &self.ca_certs, parseYamlString(val));
                    }
                } else if (std.mem.eql(u8, current_section, "logging")) {
                    if (std.mem.eql(u8, key, "verbose")) {
                        self.verbose = parseYamlBool(val);
                    } else if (eqlAny(key, &.{ "log_file", "log-file" })) {
                        try replaceOptStr(self.allocator, &self.log_file, parseYamlString(val));
                    } else if (eqlAny(key, &.{ "log_dir", "log-dir" })) {
                        try replaceOptStr(self.allocator, &self.log_dir, parseYamlString(val));
                    } else if (eqlAny(key, &.{ "log_level", "log-level" })) {
                        try replaceOptStr(self.allocator, &self.log_level, parseYamlString(val));
                    } else if (eqlAny(key, &.{ "log_rotation_period", "log-rotation-period" })) {
                        try replaceOptStr(self.allocator, &self.log_rotation_period, parseYamlString(val));
                    } else if (eqlAny(key, &.{ "log_rotation_size", "log-rotation-size" })) {
                        if (parseSize(val)) |sz| self.log_rotation_size = sz;
                    } else if (eqlAny(key, &.{ "log_max_files", "log-max-files" })) {
                        self.log_max_files = std.fmt.parseInt(usize, parseYamlString(val), 10) catch 10;
                    } else if (eqlAny(key, &.{ "log_dns_match", "log-dns-match" })) {
                        try replaceOptStr(self.allocator, &self.log_dns_match, parseYamlString(val));
                    } else if (eqlAny(key, &.{ "log_dns_result", "log-dns-result" })) {
                        try replaceOptStr(self.allocator, &self.log_dns_result, parseYamlString(val));
                    }
                }
            }
        }

        try commitPendingRule(self.allocator, &rules_list, &current_rule_type, &current_rule_tag, &current_rule_path, &current_rule_url, &current_rule_refresh, &current_rule_domains, &in_rule);
        try commitPendingCertPair(self.allocator, &cert_pairs_list, &pending_cert, &pending_key);
        try commitPendingAdblock(self.allocator, &adblock_list, &web_rules_list, &adblock_domains_list, &pending_adblock_path, &pending_adblock_url, &pending_adblock_refresh, &pending_adblock_domains, &in_adblock, &self.adblock_url_missing_path);

        self.bind_addr = try bind_addrs.toOwnedSlice(self.allocator);
        self.bind_port = try bind_ports.toOwnedSlice(self.allocator);
        self.listen = try listen_list.toOwnedSlice(self.allocator);
        self.interface = try iface_list.toOwnedSlice(self.allocator);
        self.except_interface = try except_iface_list.toOwnedSlice(self.allocator);
        self.tls_interface = try tls_iface_list.toOwnedSlice(self.allocator);
        self.tls_except_interface = try tls_except_iface_list.toOwnedSlice(self.allocator);
        self.tls_bind_addr = try tls_bind_addr_list.toOwnedSlice(self.allocator);
        self.dot_port = try dot_ports.toOwnedSlice(self.allocator);
        self.doh_port = try doh_ports.toOwnedSlice(self.allocator);
        self.doh3_port = try doh3_ports.toOwnedSlice(self.allocator);
        self.doq_port = try doq_ports.toOwnedSlice(self.allocator);
        self.cert_pairs = try cert_pairs_list.toOwnedSlice(self.allocator);

        self.direct_servers = try direct_srv.toOwnedSlice(self.allocator);
        self.proxy_servers = try proxy_srv.toOwnedSlice(self.allocator);
        self.fallback_servers = try fallback_srv.toOwnedSlice(self.allocator);
        self.custom_groups = try groups_list.toOwnedSlice(self.allocator);
        self.rules = try rules_list.toOwnedSlice(self.allocator);
        self.direct_sets = try direct_sets_list.toOwnedSlice(self.allocator);
        self.proxy_sets = try proxy_sets_list.toOwnedSlice(self.allocator);
        if (adblock_list.items.len > 0) self.adblock = try adblock_list.toOwnedSlice(self.allocator);
        if (adblock_domains_list.items.len > 0) self.adblock_domains = try adblock_domains_list.toOwnedSlice(self.allocator);
        if (filter_qtype_list.items.len > 0) self.filter_qtype = try filter_qtype_list.toOwnedSlice(self.allocator);
        if (direct_filter_qtype_list.items.len > 0) self.direct_filter_qtype = try direct_filter_qtype_list.toOwnedSlice(self.allocator);
        if (proxy_filter_qtype_list.items.len > 0) self.proxy_filter_qtype = try proxy_filter_qtype_list.toOwnedSlice(self.allocator);
        if (cache_ignore_list.items.len > 0) self.cache_ignore = try cache_ignore_list.toOwnedSlice(self.allocator);
        if (dns_rr_ip_list.items.len > 0) self.dns_rr_ip = try dns_rr_ip_list.toOwnedSlice(self.allocator);

        try self.assignDefaultTagFromRules();

        // Populate web_rules from rules
        try self.appendRuleWebRules(&web_rules_list);
        if (web_rules_list.items.len > 0) {
            self.web_rules = try web_rules_list.toOwnedSlice(self.allocator);
        }
    }
};

fn commitPendingRule(
    allocator: std.mem.Allocator,
    list: *std.ArrayListUnmanaged(RuleConfig),
    r_type: *RuleType,
    r_tag: *?[]const u8,
    r_path: *?[]const u8,
    r_url: *?[]const u8,
    r_refresh: *?u64,
    r_domains: *std.ArrayListUnmanaged([]const u8),
    in_r: *bool,
) !void {
    if (!in_r.*) return;
    const tag_owned = r_tag.* orelse try allocator.dupe(u8, "direct");
    r_tag.* = tag_owned;
    const domains_owned = try r_domains.toOwnedSlice(allocator);
    errdefer {
        for (domains_owned) |d| allocator.free(d);
        if (domains_owned.len > 0) allocator.free(domains_owned);
    }
    try list.append(allocator, .{
        .rule_type = r_type.*,
        .tag = tag_owned,
        .path = r_path.*,
        .url = r_url.*,
        .refresh = r_refresh.*,
        .domains = domains_owned,
    });
    r_tag.* = null;
    r_path.* = null;
    r_url.* = null;
    r_refresh.* = null;
    r_domains.* = std.ArrayListUnmanaged([]const u8).empty;
    r_type.* = .Upstream;
    in_r.* = false;
}

fn commitPendingCertPair(
    allocator: std.mem.Allocator,
    list: *std.ArrayListUnmanaged(CertPair),
    cert_ref: *?[]const u8,
    key_ref: *?[]const u8,
) !void {
    if (cert_ref.*) |c| {
        try list.append(allocator, .{ .cert = c, .key = key_ref.* });
        cert_ref.* = null;
        key_ref.* = null;
    } else {
        if (key_ref.*) |k| {
            allocator.free(k);
            key_ref.* = null;
        }
    }
}

fn commitPendingAdblock(
    allocator: std.mem.Allocator,
    adblock_list: *std.ArrayListUnmanaged([]const u8),
    web_rules_list: *std.ArrayListUnmanaged(WebRule),
    adblock_domains_list: *std.ArrayListUnmanaged([]const u8),
    path_ref: *?[]const u8,
    url_ref: *?[]const u8,
    refresh_ref: *?u64,
    domains_ref: *std.ArrayListUnmanaged([]const u8),
    in_item: *bool,
    missing_path_flag: *bool,
) !void {
    if (!in_item.*) return;
    for (domains_ref.items) |d| {
        try appendDupedStr(allocator, adblock_domains_list, d);
    }
    if (path_ref.*) |p| {
        try adblock_list.append(allocator, p);
        path_ref.* = null;
        if (url_ref.*) |u| {
            const wr_tag = try allocator.dupe(u8, "adblock");
            errdefer allocator.free(wr_tag);
            const wr_path = try allocator.dupe(u8, p);
            errdefer allocator.free(wr_path);
            try web_rules_list.append(allocator, .{
                .tag = wr_tag,
                .url = u,
                .path = wr_path,
                .refresh = refresh_ref.* orelse 86400,
                .domains = &.{},
            });
            url_ref.* = null;
        }
        for (domains_ref.items) |d| allocator.free(d);
        domains_ref.deinit(allocator);
        domains_ref.* = std.ArrayListUnmanaged([]const u8).empty;
    } else {
        if (url_ref.*) |u| {
            missing_path_flag.* = true;
            allocator.free(u);
        }
        url_ref.* = null;
        for (domains_ref.items) |d| allocator.free(d);
        domains_ref.deinit(allocator);
        domains_ref.* = std.ArrayListUnmanaged([]const u8).empty;
    }
    refresh_ref.* = null;
    in_item.* = false;
}

pub fn parseSize(val: []const u8) ?u64 {
    const s = std.mem.trim(u8, val, " \t\r\n\"'");
    if (s.len == 0) return null;

    var num_len: usize = 0;
    while (num_len < s.len and (s[num_len] >= '0' and s[num_len] <= '9')) {
        num_len += 1;
    }
    if (num_len == 0) return null;

    const num = std.fmt.parseInt(u64, s[0..num_len], 10) catch return null;
    const unit = std.mem.trim(u8, s[num_len..], " \t");

    if (unit.len == 0) return num;
    if (std.ascii.eqlIgnoreCase(unit, "k") or std.ascii.eqlIgnoreCase(unit, "kb") or std.ascii.eqlIgnoreCase(unit, "kib")) {
        return std.math.mul(u64, num, 1024) catch null;
    } else if (std.ascii.eqlIgnoreCase(unit, "m") or std.ascii.eqlIgnoreCase(unit, "mb") or std.ascii.eqlIgnoreCase(unit, "mib")) {
        return std.math.mul(u64, num, 1024 * 1024) catch null;
    } else if (std.ascii.eqlIgnoreCase(unit, "g") or std.ascii.eqlIgnoreCase(unit, "gb") or std.ascii.eqlIgnoreCase(unit, "gib")) {
        return std.math.mul(u64, num, 1024 * 1024 * 1024) catch null;
    } else {
        return null;
    }
}

fn parseAdblockToml(
    allocator: std.mem.Allocator,
    val: []const u8,
    adblock_list: *std.ArrayListUnmanaged([]const u8),
    web_rules_list: *std.ArrayListUnmanaged(WebRule),
    adblock_domains_list: *std.ArrayListUnmanaged([]const u8),
    missing_path_flag: *bool,
) !void {
    var s = std.mem.trim(u8, val, " \t\r\n");
    if (s.len >= 2 and s[0] == '[' and s[s.len - 1] == ']') {
        s = std.mem.trim(u8, s[1 .. s.len - 1], " \t\r\n");
    }

    var idx: usize = 0;
    while (idx < s.len) {
        while (idx < s.len and (s[idx] == ' ' or s[idx] == '\t' or s[idx] == '\r' or s[idx] == '\n' or s[idx] == ',')) idx += 1;
        if (idx >= s.len) break;

        if (s[idx] == '{') {
            const start = idx;
            var brace_count: usize = 0;
            var in_single = false;
            var in_double = false;
            while (idx < s.len) : (idx += 1) {
                const c = s[idx];
                if (c == '\'' and !in_double) {
                    in_single = !in_single;
                } else if (c == '"' and !in_single) {
                    in_double = !in_double;
                } else if (!in_single and !in_double) {
                    if (c == '{') {
                        brace_count += 1;
                    } else if (c == '}') {
                        brace_count -= 1;
                        if (brace_count == 0) {
                            idx += 1;
                            break;
                        }
                    }
                }
            }
            if (brace_count != 0 or idx <= start + 1) break;
            const block = s[start + 1 .. idx - 1];
            var path_opt: ?[]const u8 = null;
            var url_opt: ?[]const u8 = null;
            var refresh_opt: ?u64 = null;
            var obj_domains = std.ArrayListUnmanaged([]const u8).empty;
            defer {
                for (obj_domains.items) |d| allocator.free(d);
                obj_domains.deinit(allocator);
            }

            // Split fields by top-level commas (outside quotes and `[...]`).
            var p_idx: usize = 0;
            while (p_idx < block.len) {
                const p_start = p_idx;
                var b_depth: usize = 0;
                var p_sq = false;
                var p_dq = false;
                while (p_idx < block.len) : (p_idx += 1) {
                    const ch = block[p_idx];
                    if (ch == '\'' and !p_dq) {
                        p_sq = !p_sq;
                    } else if (ch == '"' and !p_sq) {
                        p_dq = !p_dq;
                    } else if (!p_sq and !p_dq) {
                        if (ch == '[' or ch == '{') {
                            b_depth += 1;
                        } else if ((ch == ']' or ch == '}') and b_depth > 0) {
                            b_depth -= 1;
                        } else if (ch == ',' and b_depth == 0) {
                            break;
                        }
                    }
                }
                const part = block[p_start..p_idx];
                if (p_idx < block.len and block[p_idx] == ',') p_idx += 1;

                const sep_pos = std.mem.indexOfAny(u8, part, "=:") orelse continue;
                const k = std.mem.trim(u8, part[0..sep_pos], " \t\r\n");
                const raw_v = std.mem.trim(u8, part[sep_pos + 1 ..], " \t\r\n");
                const v = parseTomlString(raw_v);
                if (std.mem.eql(u8, k, "path")) {
                    path_opt = v;
                } else if (std.mem.eql(u8, k, "url")) {
                    url_opt = v;
                } else if (std.mem.eql(u8, k, "refresh")) {
                    refresh_opt = std.fmt.parseInt(u64, v, 10) catch null;
                } else if (std.mem.eql(u8, k, "domains")) {
                    try parseStringArray(allocator, raw_v, &obj_domains);
                }
            }

            for (obj_domains.items) |d| {
                try appendDupedStr(allocator, adblock_domains_list, d);
            }
            if (path_opt) |p| {
                try appendDupedStr(allocator, adblock_list, p);
                if (url_opt) |u| {
                    const wr_tag = try allocator.dupe(u8, "adblock");
                    errdefer allocator.free(wr_tag);
                    const wr_url = try allocator.dupe(u8, u);
                    errdefer allocator.free(wr_url);
                    const wr_path = try allocator.dupe(u8, p);
                    errdefer allocator.free(wr_path);
                    try web_rules_list.append(allocator, .{
                        .tag = wr_tag,
                        .url = wr_url,
                        .path = wr_path,
                        .refresh = refresh_opt orelse 86400,
                        .domains = &.{},
                    });
                }
            } else if (url_opt != null) {
                missing_path_flag.* = true;
            }
        } else {
            const start = idx;
            var in_single = false;
            var in_double = false;
            while (idx < s.len) : (idx += 1) {
                const c = s[idx];
                if (c == '\'' and !in_double) {
                    in_single = !in_single;
                } else if (c == '"' and !in_single) {
                    in_double = !in_double;
                } else if (c == ',' and !in_single and !in_double) {
                    break;
                }
            }
            const raw_item = s[start..idx];
            const item = parseTomlString(raw_item);
            if (item.len > 0) {
                try appendDupedStr(allocator, adblock_list, item);
            }
        }
        if (idx < s.len and s[idx] == ',') idx += 1;
    }
}

fn pushSection(allocator: std.mem.Allocator, stack: anytype, stack_len: *usize, indent: usize, section_str: []const u8, owned: bool) !void {
    if (stack_len.* >= stack.len) {
        if (owned) allocator.free(section_str);
        return error.SectionNestingTooDeep;
    }
    stack[stack_len.*] = .{
        .indent = indent,
        .section = section_str,
        .owned = owned,
    };
    stack_len.* += 1;
}

fn popYamlSection(allocator: std.mem.Allocator, stack: anytype, stack_len: *usize) void {
    if (stack_len.* > 0) {
        stack_len.* -= 1;
        if (stack[stack_len.*].owned) {
            allocator.free(stack[stack_len.*].section);
        }
    }
}

fn setActiveListKey(allocator: std.mem.Allocator, key_ref: *?[]const u8, new_key: ?[]const u8) !void {
    if (key_ref.*) |old| {
        allocator.free(old);
        key_ref.* = null;
    }
    if (new_key) |k| {
        key_ref.* = try allocator.dupe(u8, k);
    }
}

fn advanceYamlQuoteState(c: u8, in_single: *bool, in_double: *bool, escaped: *bool) bool {
    if (in_double.*) {
        if (escaped.*) {
            escaped.* = false;
            return true;
        }
        if (c == '\\') {
            escaped.* = true;
            return true;
        }
        if (c == '"') {
            in_double.* = false;
            return true;
        }
        return false;
    }
    if (c == '\'' and !in_double.*) {
        in_single.* = !in_single.*;
        return true;
    }
    if (c == '"' and !in_single.*) {
        in_double.* = true;
        return true;
    }
    return false;
}

fn yamlFlowDelta(line: []const u8) isize {
    var delta: isize = 0;
    var in_single = false;
    var in_double = false;
    var escaped = false;
    for (line) |c| {
        if (advanceYamlQuoteState(c, &in_single, &in_double, &escaped)) continue;
        if (!in_single and !in_double) {
            if (c == '[' or c == '{') {
                delta += 1;
            } else if (c == ']' or c == '}') {
                delta -= 1;
            }
        }
    }
    return delta;
}

fn stripYamlComment(line: []const u8) []const u8 {
    var in_single = false;
    var in_double = false;
    var escaped = false;
    for (line, 0..) |c, i| {
        if (advanceYamlQuoteState(c, &in_single, &in_double, &escaped)) continue;
        if (c == '#' and !in_single and !in_double and (i == 0 or line[i - 1] == ' ' or line[i - 1] == '\t')) {
            return line[0..i];
        }
    }
    return line;
}

fn splitYamlKeyValue(line: []const u8) ?struct { key: []const u8, val: []const u8 } {
    var in_single = false;
    var in_double = false;
    var escaped = false;
    for (line, 0..) |c, i| {
        if (advanceYamlQuoteState(c, &in_single, &in_double, &escaped)) continue;
        if (c == ':' and !in_single and !in_double) {
            if (i + 1 == line.len or line[i + 1] == ' ' or line[i + 1] == '\t') {
                const k = std.mem.trim(u8, line[0..i], " \t");
                const v = if (i + 1 < line.len) std.mem.trim(u8, line[i + 1 ..], " \t") else "";
                return .{ .key = k, .val = v };
            }
        }
    }
    return null;
}

fn parseYamlString(val: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, val, " \t\r");
    if (trimmed.len >= 2) {
        if ((trimmed[0] == '"' and trimmed[trimmed.len - 1] == '"') or
            (trimmed[0] == '\'' and trimmed[trimmed.len - 1] == '\''))
        {
            return trimmed[1 .. trimmed.len - 1];
        }
    }
    return trimmed;
}

fn parseYamlBool(val: []const u8) bool {
    const s = std.mem.trim(u8, val, " \t\r\"'");
    return std.ascii.eqlIgnoreCase(s, "true") or
        std.ascii.eqlIgnoreCase(s, "yes") or
        std.ascii.eqlIgnoreCase(s, "on") or
        std.mem.eql(u8, s, "1");
}

fn isExplicitFalse(val: []const u8) bool {
    const s = std.mem.trim(u8, val, " \t\r\"'");
    return std.ascii.eqlIgnoreCase(s, "false") or
        std.ascii.eqlIgnoreCase(s, "no") or
        std.ascii.eqlIgnoreCase(s, "off") or
        std.mem.eql(u8, s, "0");
}

fn applyRuleKey(
    allocator: std.mem.Allocator,
    key: []const u8,
    val: []const u8,
    rule_type: *RuleType,
    rule_tag: *?[]const u8,
    rule_path: *?[]const u8,
    rule_url: *?[]const u8,
    rule_refresh: *?u64,
    rule_domains: *std.ArrayListUnmanaged([]const u8),
    rule_active_list: *?[]const u8,
) !void {
    if (std.mem.eql(u8, key, "type")) {
        const s = parseYamlString(val);
        if (std.mem.eql(u8, s, "default")) {
            rule_type.* = .Default;
        } else {
            rule_type.* = .Upstream;
        }
    } else if (std.mem.eql(u8, key, "tag")) {
        try replaceOptStr(allocator, rule_tag, parseYamlString(val));
    } else if (std.mem.eql(u8, key, "path")) {
        try replaceOptStr(allocator, rule_path, parseYamlString(val));
    } else if (std.mem.eql(u8, key, "url")) {
        try replaceOptStr(allocator, rule_url, parseYamlString(val));
    } else if (std.mem.eql(u8, key, "refresh")) {
        rule_refresh.* = std.fmt.parseInt(u64, parseYamlString(val), 10) catch null;
    } else if (std.mem.eql(u8, key, "domains")) {
        if (val.len > 0) {
            try parseStringArray(allocator, val, rule_domains);
        } else {
            rule_active_list.* = "domains";
        }
    }
}

fn getOrCreateGroup(allocator: std.mem.Allocator, list: *std.ArrayListUnmanaged(UpstreamGroupConfig), name: []const u8) !*UpstreamGroupConfig {
    for (list.items) |*g| {
        if (std.mem.eql(u8, g.name, name)) return g;
    }
    const new_g = UpstreamGroupConfig{
        .name = try allocator.dupe(u8, name),
    };
    errdefer allocator.free(new_g.name);
    try list.append(allocator, new_g);
    return &list.items[list.items.len - 1];
}

fn appendStringToGroupServers(allocator: std.mem.Allocator, group: *UpstreamGroupConfig, server: []const u8) !void {
    const duped = try allocator.dupe(u8, server);
    errdefer allocator.free(duped);
    var s_arr = std.ArrayListUnmanaged([]const u8).empty;
    errdefer s_arr.deinit(allocator);
    try s_arr.ensureTotalCapacity(allocator, group.servers.len + 1);
    for (group.servers) |s| {
        s_arr.appendAssumeCapacity(s);
    }
    s_arr.appendAssumeCapacity(duped);
    const owned = try s_arr.toOwnedSlice(allocator);
    if (group.servers.len > 0) allocator.free(group.servers);
    group.servers = owned;
}

fn appendStringToGroupSets(allocator: std.mem.Allocator, group: *UpstreamGroupConfig, set_name: []const u8) !void {
    const duped = try allocator.dupe(u8, set_name);
    errdefer allocator.free(duped);
    var s_arr = std.ArrayListUnmanaged([]const u8).empty;
    errdefer s_arr.deinit(allocator);
    try s_arr.ensureTotalCapacity(allocator, group.sets.len + 1);
    for (group.sets) |s| {
        s_arr.appendAssumeCapacity(s);
    }
    s_arr.appendAssumeCapacity(duped);
    const owned = try s_arr.toOwnedSlice(allocator);
    if (group.sets.len > 0) allocator.free(group.sets);
    group.sets = owned;
}

fn appendU16ToGroupFilterQtype(allocator: std.mem.Allocator, group: *UpstreamGroupConfig, qtype_str: []const u8) !void {
    const q = std.fmt.parseInt(u16, std.mem.trim(u8, qtype_str, " \t\r\"'"), 10) catch return;
    var q_arr = std.ArrayListUnmanaged(u16).empty;
    errdefer q_arr.deinit(allocator);
    try q_arr.ensureTotalCapacity(allocator, group.filter_qtype.len + 1);
    for (group.filter_qtype) |item| {
        q_arr.appendAssumeCapacity(item);
    }
    q_arr.appendAssumeCapacity(q);
    const owned = try q_arr.toOwnedSlice(allocator);
    if (group.filter_qtype.len > 0) allocator.free(group.filter_qtype);
    group.filter_qtype = owned;
}

const parseTomlString = parseYamlString;

pub fn resolveUnixEndpointPath(allocator: std.mem.Allocator, endpoint: []const u8, base_dir: []const u8) []const u8 {
    const prefix = if (std.mem.startsWith(u8, endpoint, "unix:"))
        "unix:"
    else if (std.mem.startsWith(u8, endpoint, "unixgram:"))
        "unixgram:"
    else
        return endpoint;

    const raw_path = endpoint[prefix.len..];
    if (raw_path.len == 0 or isAbsolutePath(raw_path)) return endpoint;
    const joined = joinBasePath(allocator, base_dir, raw_path) catch return endpoint;
    defer allocator.free(joined);
    const resolved = std.fmt.allocPrint(allocator, "{s}{s}", .{ prefix, joined }) catch return endpoint;
    allocator.free(endpoint);
    return resolved;
}

pub fn resolveServerCaPath(allocator: std.mem.Allocator, server: []const u8, base_dir: []const u8) []const u8 {
    const delim_pos = std.mem.indexOfAny(u8, server, "|#") orelse return server;
    const base_part = server[0..delim_pos];
    const delim_char = server[delim_pos];
    const opts_part = server[delim_pos + 1 ..];

    if (std.mem.indexOf(u8, opts_part, "ca=") == null and std.mem.indexOf(u8, opts_part, "ca_certs=") == null) {
        return server;
    }

    var out = std.ArrayListUnmanaged(u8).empty;
    defer out.deinit(allocator);
    out.appendSlice(allocator, base_part) catch return server;
    out.append(allocator, delim_char) catch return server;

    var changed = false;
    var i: usize = 0;
    while (i < opts_part.len) {
        var next_sep = opts_part.len;
        for (opts_part[i..], i..) |ch, idx| {
            if (ch == ',' or ch == ';' or ch == '|' or ch == '#') {
                next_sep = idx;
                break;
            }
        }
        const token = opts_part[i..next_sep];
        const trimmed = std.mem.trim(u8, token, " \t");
        if (std.mem.startsWith(u8, trimmed, "ca=") or std.mem.startsWith(u8, trimmed, "ca_certs=")) {
            const eq_idx = std.mem.indexOfScalar(u8, trimmed, '=').?;
            const k = trimmed[0 .. eq_idx + 1];
            const v = std.mem.trim(u8, trimmed[eq_idx + 1 ..], " \t");
            if (v.len > 0 and !isAbsolutePath(v)) {
                const joined = joinBasePath(allocator, base_dir, v) catch return server;
                defer allocator.free(joined);
                out.appendSlice(allocator, k) catch return server;
                out.appendSlice(allocator, joined) catch return server;
                changed = true;
            } else {
                out.appendSlice(allocator, token) catch return server;
            }
        } else {
            out.appendSlice(allocator, token) catch return server;
        }
        if (next_sep < opts_part.len) {
            out.append(allocator, opts_part[next_sep]) catch return server;
            i = next_sep + 1;
        } else {
            break;
        }
    }

    if (!changed) return server;
    const new_server = out.toOwnedSlice(allocator) catch return server;
    allocator.free(server);
    return new_server;
}

fn resolveWorkspaceRelativeToDir(allocator: std.mem.Allocator, ws: []const u8, config_dir: []const u8) ![]const u8 {
    if (ws.len == 0 or isAbsolutePath(ws)) return try allocator.dupe(u8, ws);
    const clean_ws = stripLeadingDotSlash(ws);
    if (clean_ws.len == 0 or std.mem.eql(u8, clean_ws, ".")) {
        return try allocator.dupe(u8, config_dir);
    }
    return try joinBasePath(allocator, config_dir, clean_ws);
}

fn resolveSinglePath(allocator: std.mem.Allocator, path: []const u8, base_dir: []const u8) []const u8 {
    if (path.len == 0 or isAbsolutePath(path) or std.mem.eql(u8, path, "-") or std.mem.startsWith(u8, path, "inline:")) return path;
    const resolved = joinBasePath(allocator, base_dir, path) catch return path;
    allocator.free(path);
    return resolved;
}

fn parseStringArray(allocator: std.mem.Allocator, val: []const u8, list: *std.ArrayListUnmanaged([]const u8)) !void {
    var s = std.mem.trim(u8, val, " \t\r");
    if (s.len >= 2 and s[0] == '[' and s[s.len - 1] == ']') {
        s = s[1 .. s.len - 1];
    }

    var idx: usize = 0;
    while (idx < s.len) {
        while (idx < s.len and (s[idx] == ' ' or s[idx] == '\t' or s[idx] == ',')) idx += 1;
        if (idx >= s.len) break;

        const start = idx;
        var in_single = false;
        var in_double = false;
        var escaped = false;
        while (idx < s.len) : (idx += 1) {
            const c = s[idx];
            if (advanceYamlQuoteState(c, &in_single, &in_double, &escaped)) continue;
            if (c == ',' and !in_single and !in_double) {
                break;
            }
        }
        const raw_item = s[start..idx];
        const item = parseYamlString(raw_item);
        if (item.len > 0) {
            try appendDupedStr(allocator, list, item);
        }
        if (idx < s.len and s[idx] == ',') idx += 1;
    }
}

fn parseU16Array(allocator: std.mem.Allocator, val: []const u8, list: *std.ArrayListUnmanaged(u16)) !void {
    var s = std.mem.trim(u8, val, " \t\r");
    if (s.len >= 2 and s[0] == '[' and s[s.len - 1] == ']') {
        s = s[1 .. s.len - 1];
    }

    var it = std.mem.splitScalar(u8, s, ',');
    while (it.next()) |item_raw| {
        const item = std.mem.trim(u8, item_raw, " \t\r\"'");
        if (item.len > 0) {
            if (std.fmt.parseInt(u16, item, 10)) |p| {
                try list.append(allocator, p);
            } else |_| {}
        }
    }
}

fn parseCertPairs(allocator: std.mem.Allocator, val: []const u8, list: *std.ArrayListUnmanaged(CertPair)) !void {
    var idx: usize = 0;
    while (std.mem.indexOfScalarPos(u8, val, idx, '{')) |start_brace| {
        const end_brace = std.mem.indexOfScalarPos(u8, val, start_brace, '}') orelse break;
        const inner = val[start_brace + 1 .. end_brace];
        idx = end_brace + 1;

        var cert_str: ?[]const u8 = null;
        errdefer if (cert_str) |c| allocator.free(c);
        var key_str: ?[]const u8 = null;
        errdefer if (key_str) |k| allocator.free(k);

        var it = std.mem.splitScalar(u8, inner, ',');
        while (it.next()) |part| {
            const sep_pos = std.mem.indexOfAny(u8, part, "=:") orelse continue;
            const k = std.mem.trim(u8, part[0..sep_pos], " \t");
            const v = parseYamlString(std.mem.trim(u8, part[sep_pos + 1 ..], " \t"));
            if (std.mem.eql(u8, k, "cert")) {
                const dup = try allocator.dupe(u8, v);
                if (cert_str) |old| allocator.free(old);
                cert_str = dup;
            } else if (std.mem.eql(u8, k, "key")) {
                const dup = try allocator.dupe(u8, v);
                if (key_str) |old| allocator.free(old);
                key_str = dup;
            }
        }

        if (cert_str != null) {
            try list.append(allocator, .{
                .cert = cert_str.?,
                .key = key_str,
            });
            cert_str = null;
            key_str = null;
        } else {
            if (key_str) |k| allocator.free(k);
        }
    }
}

// --------------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------------

test "config: parse full TOML configuration" {
    if (!build_info.enable_toml) return;
    const toml_content =
        \\workspace = "."
        \\user-agent = "PolarDNS/1.23.0"
        \\
        \\[listeners]
        \\bind_addr = ["127.0.0.1", "::1"]
        \\bind_port = [1053, 5353]
        \\udp_only = false
        \\listen = ["unix:/tmp/dns.sock"]
        \\
        \\[listeners.tls]
        \\enable_dot = true
        \\dot_port = [8530]
        \\enable_doh = true
        \\doh_port = [8443]
        \\cert_pairs = [
        \\    { cert = "test.crt", key = "test.key" }
        \\]
        \\
        \\[upstreams.direct]
        \\servers = ["udp://114.114.114.114:53", "tcp://223.5.5.5:53"]
        \\no_ipv6 = true
        \\
        \\[upstreams.proxy]
        \\servers = ["tls://8.8.8.8:853"]
        \\
        \\[upstreams.groups.streaming]
        \\servers = ["https://dns.google/dns-query"]
        \\all = true
        \\
        \\[[rules]]
        \\type = "upstream"
        \\tag = "proxy"
        \\domains = ["google.com", "+.youtube.com"]
        \\
        \\[[rules]]
        \\type = "default"
        \\tag = "direct"
        \\
        \\[logging]
        \\verbose = true
    ;

    const allocator = std.testing.allocator;
    var cfg = try ConfigFile.parse(allocator, toml_content, "/etc/polardns/config.toml");
    defer cfg.deinit();

    try std.testing.expectEqualStrings("/etc/polardns", cfg.workspace.?);
    try std.testing.expectEqualStrings("PolarDNS/1.23.0", cfg.user_agent.?);
    try std.testing.expectEqual(@as(usize, 2), cfg.bind_addr.len);
    try std.testing.expectEqualStrings("127.0.0.1", cfg.bind_addr[0]);
    try std.testing.expectEqual(@as(u16, 1053), cfg.bind_port[0]);
    try std.testing.expect(cfg.enable_dot);
    try std.testing.expectEqual(@as(u16, 8530), cfg.dot_port[0]);
    try std.testing.expectEqual(@as(usize, 1), cfg.cert_pairs.len);
    try std.testing.expectEqualStrings("/etc/polardns/test.crt", cfg.cert_pairs[0].cert);

    try std.testing.expect(cfg.direct_no_ipv6);
    try std.testing.expectEqual(@as(usize, 2), cfg.direct_servers.len);
    try std.testing.expectEqual(@as(usize, 1), cfg.custom_groups.len);
    try std.testing.expectEqualStrings("streaming", cfg.custom_groups[0].name);
    try std.testing.expect(cfg.custom_groups[0].all);

    try std.testing.expectEqual(@as(usize, 2), cfg.rules.len);
    try std.testing.expectEqual(RuleType.Upstream, cfg.rules[0].rule_type);
    try std.testing.expectEqualStrings("proxy", cfg.rules[0].tag);
    try std.testing.expectEqualStrings("direct", cfg.default_tag);
    try std.testing.expect(cfg.verbose);
}

test "config: parse full YAML configuration" {
    if (!build_info.enable_yaml) return;
    const yaml_content =
        \\workspace: "."
        \\user_agent: "PolarDNS/1.23.0"
        \\
        \\listeners:
        \\  bind_addr:
        \\    - "127.0.0.1"
        \\    - "::1"
        \\  bind_port: [1053, 5353]
        \\  udp_only: false
        \\  listen: ["unix:/tmp/dns.sock"]
        \\
        \\  tls:
        \\    enable_dot: true
        \\    dot_port: [8530]
        \\    enable_doh: true
        \\    doh_port: [8443]
        \\    cert_pairs:
        \\      - cert: "test.crt"
        \\        key: "test.key"
        \\
        \\upstreams:
        \\  direct:
        \\    servers:
        \\      - "udp://114.114.114.114:53"
        \\      - "tcp://223.5.5.5:53"
        \\    no_ipv6: true
        \\
        \\  proxy:
        \\    servers:
        \\      - "tls://8.8.8.8:853"
        \\
        \\  groups:
        \\    streaming:
        \\      servers:
        \\        - "https://dns.google/dns-query"
        \\      all: true
        \\
        \\rules:
        \\  - type: upstream
        \\    tag: proxy
        \\    domains:
        \\      - "google.com"
        \\      - "+.youtube.com"
        \\
        \\  - type: default
        \\    tag: direct
        \\
        \\logging:
        \\  verbose: true
    ;

    const allocator = std.testing.allocator;
    var cfg = try ConfigFile.parse(allocator, yaml_content, "/etc/polardns/config.yaml");
    defer cfg.deinit();

    try std.testing.expectEqualStrings("/etc/polardns", cfg.workspace.?);
    try std.testing.expectEqualStrings("PolarDNS/1.23.0", cfg.user_agent.?);
    try std.testing.expectEqual(@as(usize, 2), cfg.bind_addr.len);
    try std.testing.expectEqualStrings("127.0.0.1", cfg.bind_addr[0]);
    try std.testing.expectEqual(@as(u16, 1053), cfg.bind_port[0]);
    try std.testing.expect(cfg.enable_dot);
    try std.testing.expectEqual(@as(u16, 8530), cfg.dot_port[0]);
    try std.testing.expectEqual(@as(usize, 1), cfg.cert_pairs.len);
    try std.testing.expectEqualStrings("/etc/polardns/test.crt", cfg.cert_pairs[0].cert);

    try std.testing.expect(cfg.direct_no_ipv6);
    try std.testing.expectEqual(@as(usize, 2), cfg.direct_servers.len);
    try std.testing.expectEqual(@as(usize, 1), cfg.custom_groups.len);
    try std.testing.expectEqualStrings("streaming", cfg.custom_groups[0].name);
    try std.testing.expect(cfg.custom_groups[0].all);

    try std.testing.expectEqual(@as(usize, 2), cfg.rules.len);
    try std.testing.expectEqual(RuleType.Upstream, cfg.rules[0].rule_type);
    try std.testing.expectEqualStrings("proxy", cfg.rules[0].tag);
    try std.testing.expectEqualStrings("direct", cfg.default_tag);
    try std.testing.expect(cfg.verbose);
}

pub fn readFileAlloc(allocator: std.mem.Allocator, path: []const u8, max_size: usize) ![]u8 {
    var stack_buf: [1024:0]u8 = undefined;
    var heap_buf: ?[:0]u8 = null;
    defer if (heap_buf) |hb| allocator.free(hb);

    const path_z: [*:0]const u8 = if (path.len < stack_buf.len) blk: {
        @memcpy(stack_buf[0..path.len], path);
        stack_buf[path.len] = 0;
        break :blk &stack_buf;
    } else blk: {
        if (path.len >= std.fs.max_path_bytes) return error.NameTooLong;
        const hb = try allocator.allocSentinel(u8, path.len, 0);
        @memcpy(hb[0..path.len], path);
        heap_buf = hb;
        break :blk hb.ptr;
    };

    const res = os_compat.linux.open(path_z, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    const signed_res: isize = @bitCast(res);
    if (signed_res < 0) return error.FileNotFound;
    const fd: i32 = @intCast(signed_res);
    defer _ = os_compat.linux.close(fd);

    var list = std.ArrayListUnmanaged(u8).empty;
    errdefer list.deinit(allocator);

    var chunk: [4096]u8 = undefined;
    while (true) {
        const rc = os_compat.linux.read(fd, &chunk, chunk.len);
        const err = os_compat.linux.errno(rc);
        if (err == .INTR) continue;
        if (err != .SUCCESS) return error.ReadFailed;
        if (rc == 0) break;
        const n: usize = @intCast(rc);
        if (list.items.len + n > max_size) return error.FileTooLarge;
        try list.appendSlice(allocator, chunk[0..n]);
    }

    return list.toOwnedSlice(allocator);
}

test "config: load examples/config.toml" {
    if (!build_info.enable_toml) return;
    const allocator = std.testing.allocator;
    const content = try readFileAlloc(allocator, "examples/config.toml", 1024 * 1024);
    defer allocator.free(content);
    var cfg = try ConfigFile.parse(allocator, content, "examples/config.toml");
    defer cfg.deinit();

    try std.testing.expectEqualStrings("/etc/polardns", cfg.workspace.?);
    try std.testing.expectEqual(@as(usize, 2), cfg.bind_addr.len);
    try std.testing.expectEqualStrings("127.0.0.1", cfg.bind_addr[0]);
    try std.testing.expectEqualStrings("::1", cfg.bind_addr[1]);
    try std.testing.expectEqual(@as(usize, 1), cfg.bind_port.len);
    try std.testing.expectEqual(@as(u16, 1054), cfg.bind_port[0]);

    // Upstreams
    try std.testing.expectEqual(@as(usize, 2), cfg.direct_servers.len);
    try std.testing.expectEqualStrings("223.5.5.5|mark=50", cfg.direct_servers[0]);
    try std.testing.expectEqualStrings("119.29.29.29", cfg.direct_servers[1]);
    try std.testing.expectEqual(@as(usize, 2), cfg.direct_sets.len);
    try std.testing.expectEqualStrings("direct", cfg.direct_sets[0]);
    try std.testing.expectEqualStrings("directv6", cfg.direct_sets[1]);

    try std.testing.expectEqual(@as(usize, 2), cfg.proxy_servers.len);
    try std.testing.expect(cfg.proxy_no_ipv6);
    try std.testing.expectEqual(@as(usize, 1), cfg.proxy_filter_qtype.len);
    try std.testing.expectEqual(@as(u16, 28), cfg.proxy_filter_qtype[0]);
    try std.testing.expectEqual(@as(usize, 2), cfg.proxy_sets.len);
    try std.testing.expectEqualStrings("proxy", cfg.proxy_sets[0]);
    try std.testing.expectEqualStrings("proxyv6", cfg.proxy_sets[1]);

    try std.testing.expectEqual(@as(usize, 1), cfg.fallback_servers.len);
    try std.testing.expectEqualStrings("223.5.5.5|mark=150", cfg.fallback_servers[0]);

    // Custom Groups
    try std.testing.expectEqual(@as(usize, 2), cfg.custom_groups.len);
    try std.testing.expectEqualStrings("streaming", cfg.custom_groups[0].name);
    try std.testing.expectEqual(@as(usize, 1), cfg.custom_groups[0].servers.len);
    try std.testing.expectEqual(@as(usize, 2), cfg.custom_groups[0].sets.len);
    try std.testing.expectEqualStrings("streaming_set4", cfg.custom_groups[0].sets[0]);
    try std.testing.expectEqualStrings("streaming_set6", cfg.custom_groups[0].sets[1]);
    try std.testing.expect(!cfg.custom_groups[0].all);

    try std.testing.expectEqualStrings("work", cfg.custom_groups[1].name);
    try std.testing.expectEqual(@as(usize, 2), cfg.custom_groups[1].servers.len);
    try std.testing.expectEqual(@as(usize, 1), cfg.custom_groups[1].sets.len);
    try std.testing.expectEqualStrings("work_set", cfg.custom_groups[1].sets[0]);
    try std.testing.expect(cfg.custom_groups[1].all);

    // Hosts
    try std.testing.expect(cfg.hosts_file != null);
    try std.testing.expectEqual(@as(usize, 2), cfg.dns_rr_ip.len);

    // Adblock
    try std.testing.expectEqual(@as(usize, 1), cfg.adblock.len);
    try std.testing.expectEqualStrings("/etc/polardns/adblock-base.list", cfg.adblock[0]);

    // Cache
    try std.testing.expectEqual(@as(usize, 4096), cfg.cache_size);
    try std.testing.expectEqual(@as(i32, 86400), cfg.cache_stale);
    try std.testing.expectEqual(@as(u8, 20), cfg.cache_refresh.?);
    try std.testing.expectEqual(@as(u32, 60), cfg.cache_nodata_ttl);
    try std.testing.expectEqual(@as(usize, 1), cfg.cache_ignore.len);
    try std.testing.expectEqualStrings("apple.com", cfg.cache_ignore[0]);
    try std.testing.expectEqual(@as(u32, 600), cfg.cleanup_interval);
    try std.testing.expect(cfg.cache_db != null);

    // Limits
    try std.testing.expectEqual(@as(u32, 1000), cfg.timeout_ms);
    try std.testing.expectEqual(@as(u32, 10000), cfg.tcp_idle_timeout_ms);
    try std.testing.expectEqual(@as(u32, 30000), cfg.quic_idle_timeout_ms);
    try std.testing.expectEqual(@as(u32, 2000), cfg.queue_timeout_ms);
    try std.testing.expectEqual(@as(usize, 1000), cfg.max_concurrent_queries);
    try std.testing.expectEqual(@as(usize, 1024), cfg.max_client_connections);
    try std.testing.expectEqual(@as(usize, 16), cfg.max_upstream_conns);
    try std.testing.expectEqual(@as(usize, 256), cfg.max_background_refreshes);
    try std.testing.expectEqual(@as(usize, 1048576), cfg.socket_buffer_size);
    try std.testing.expect(!cfg.reuse_port);

    // Tuning
    try std.testing.expectEqual(@as(u8, 1), cfg.repeat_times);
    try std.testing.expectEqual(@as(?u32, 100), cfg.out_mark);
    try std.testing.expect(!cfg.group_upstream_all);

    // SSL
    try std.testing.expect(!cfg.cert_verify);
    try std.testing.expect(cfg.ca_certs != null);

    // Logging
    try std.testing.expectEqualStrings("info", cfg.log_level.?);
    try std.testing.expect(cfg.log_dns_match != null);

    // Rules
    try std.testing.expect(cfg.rules.len >= 5);
    try std.testing.expectEqualStrings("direct", cfg.default_tag);
}

test "config: load examples/config.yaml" {
    if (!build_info.enable_yaml) return;
    const allocator = std.testing.allocator;
    const content = try readFileAlloc(allocator, "examples/config.yaml", 1024 * 1024);
    defer allocator.free(content);
    var cfg = try ConfigFile.parse(allocator, content, "examples/config.yaml");
    defer cfg.deinit();

    try std.testing.expectEqualStrings("/etc/polardns", cfg.workspace.?);
    try std.testing.expectEqual(@as(usize, 2), cfg.bind_addr.len);
    try std.testing.expectEqualStrings("127.0.0.1", cfg.bind_addr[0]);
    try std.testing.expectEqualStrings("::1", cfg.bind_addr[1]);
    try std.testing.expectEqual(@as(usize, 1), cfg.bind_port.len);
    try std.testing.expectEqual(@as(u16, 1054), cfg.bind_port[0]);

    // Upstreams
    try std.testing.expectEqual(@as(usize, 2), cfg.direct_servers.len);
    try std.testing.expectEqualStrings("223.5.5.5|mark=50", cfg.direct_servers[0]);
    try std.testing.expectEqualStrings("119.29.29.29", cfg.direct_servers[1]);
    try std.testing.expectEqual(@as(usize, 2), cfg.direct_sets.len);
    try std.testing.expectEqualStrings("direct", cfg.direct_sets[0]);
    try std.testing.expectEqualStrings("directv6", cfg.direct_sets[1]);

    try std.testing.expectEqual(@as(usize, 2), cfg.proxy_servers.len);
    try std.testing.expect(cfg.proxy_no_ipv6);
    try std.testing.expectEqual(@as(usize, 1), cfg.proxy_filter_qtype.len);
    try std.testing.expectEqual(@as(u16, 28), cfg.proxy_filter_qtype[0]);
    try std.testing.expectEqual(@as(usize, 2), cfg.proxy_sets.len);
    try std.testing.expectEqualStrings("proxy", cfg.proxy_sets[0]);
    try std.testing.expectEqualStrings("proxyv6", cfg.proxy_sets[1]);

    try std.testing.expectEqual(@as(usize, 1), cfg.fallback_servers.len);
    try std.testing.expectEqualStrings("223.5.5.5|mark=150", cfg.fallback_servers[0]);

    // Custom Groups
    try std.testing.expectEqual(@as(usize, 2), cfg.custom_groups.len);
    try std.testing.expectEqualStrings("streaming", cfg.custom_groups[0].name);
    try std.testing.expectEqual(@as(usize, 1), cfg.custom_groups[0].servers.len);
    try std.testing.expectEqual(@as(usize, 2), cfg.custom_groups[0].sets.len);
    try std.testing.expectEqualStrings("streaming_set4", cfg.custom_groups[0].sets[0]);
    try std.testing.expectEqualStrings("streaming_set6", cfg.custom_groups[0].sets[1]);
    try std.testing.expect(!cfg.custom_groups[0].all);

    try std.testing.expectEqualStrings("work", cfg.custom_groups[1].name);
    try std.testing.expectEqual(@as(usize, 2), cfg.custom_groups[1].servers.len);
    try std.testing.expectEqual(@as(usize, 1), cfg.custom_groups[1].sets.len);
    try std.testing.expectEqualStrings("work_set", cfg.custom_groups[1].sets[0]);
    try std.testing.expect(cfg.custom_groups[1].all);

    // Hosts
    try std.testing.expect(cfg.hosts_file != null);
    try std.testing.expectEqual(@as(usize, 2), cfg.dns_rr_ip.len);

    // Adblock
    try std.testing.expectEqual(@as(usize, 1), cfg.adblock.len);
    try std.testing.expectEqualStrings("/etc/polardns/adblock-base.list", cfg.adblock[0]);

    // Cache
    try std.testing.expectEqual(@as(usize, 4096), cfg.cache_size);
    try std.testing.expectEqual(@as(i32, 86400), cfg.cache_stale);
    try std.testing.expectEqual(@as(u8, 20), cfg.cache_refresh.?);
    try std.testing.expectEqual(@as(u32, 60), cfg.cache_nodata_ttl);
    try std.testing.expectEqual(@as(usize, 1), cfg.cache_ignore.len);
    try std.testing.expectEqualStrings("apple.com", cfg.cache_ignore[0]);
    try std.testing.expectEqual(@as(u32, 600), cfg.cleanup_interval);
    try std.testing.expect(cfg.cache_db != null);

    // Limits
    try std.testing.expectEqual(@as(u32, 1000), cfg.timeout_ms);
    try std.testing.expectEqual(@as(u32, 10000), cfg.tcp_idle_timeout_ms);
    try std.testing.expectEqual(@as(u32, 30000), cfg.quic_idle_timeout_ms);
    try std.testing.expectEqual(@as(u32, 2000), cfg.queue_timeout_ms);
    try std.testing.expectEqual(@as(usize, 1000), cfg.max_concurrent_queries);
    try std.testing.expectEqual(@as(usize, 1024), cfg.max_client_connections);
    try std.testing.expectEqual(@as(usize, 16), cfg.max_upstream_conns);
    try std.testing.expectEqual(@as(usize, 256), cfg.max_background_refreshes);
    try std.testing.expectEqual(@as(usize, 1048576), cfg.socket_buffer_size);
    try std.testing.expect(!cfg.reuse_port);

    // Tuning
    try std.testing.expectEqual(@as(u8, 1), cfg.repeat_times);
    try std.testing.expectEqual(@as(?u32, 100), cfg.out_mark);
    try std.testing.expect(!cfg.group_upstream_all);

    // SSL
    try std.testing.expect(!cfg.cert_verify);
    try std.testing.expect(cfg.ca_certs != null);

    // Logging
    try std.testing.expectEqualStrings("info", cfg.log_level.?);
    try std.testing.expect(cfg.log_dns_match != null);

    // Rules
    try std.testing.expect(cfg.rules.len >= 5);
    try std.testing.expectEqualStrings("direct", cfg.default_tag);
}

test "config: reject unsupported .conf format" {
    const conf_content =
        \\bind-addr 127.0.0.1
        \\direct-dns 114.114.114.114
    ;
    const allocator = std.testing.allocator;
    const res = ConfigFile.parse(allocator, conf_content, "/etc/polardns/chinadns-ng.conf");
    try std.testing.expectError(error.UnsupportedConfigFormat, res);
}

test "config: multi-IP array in hosts.rr_records" {
    if (!build_info.enable_toml) return;
    const toml_content =
        \\[hosts.rr_records]
        \\"multi.example.com" = ["1.1.1.1", "2.2.2.2", "3.3.3.3"]
    ;
    const allocator = std.testing.allocator;
    var cfg = try ConfigFile.parse(allocator, toml_content, "test.toml");
    defer cfg.deinit();

    try std.testing.expectEqual(@as(usize, 3), cfg.dns_rr_ip.len);
    try std.testing.expectEqualStrings("multi.example.com=1.1.1.1", cfg.dns_rr_ip[0]);
    try std.testing.expectEqualStrings("multi.example.com=2.2.2.2", cfg.dns_rr_ip[1]);
    try std.testing.expectEqualStrings("multi.example.com=3.3.3.3", cfg.dns_rr_ip[2]);
}

test "config: single cert without key in cert_pairs" {
    if (!build_info.enable_toml) return;
    const toml_content =
        \\[listeners.tls]
        \\cert_pairs = [
        \\    { cert = "combined.pem" }
        \\]
    ;
    const allocator = std.testing.allocator;
    var cfg = try ConfigFile.parse(allocator, toml_content, "test.toml");
    defer cfg.deinit();

    try std.testing.expectEqual(@as(usize, 1), cfg.cert_pairs.len);
    try std.testing.expectEqualStrings("./combined.pem", cfg.cert_pairs[0].cert);
    try std.testing.expect(cfg.cert_pairs[0].key == null);
}

test "config: no_ipv6 tag string" {
    if (!build_info.enable_toml) return;
    const toml_content =
        \\no_ipv6 = "direct,proxy"
    ;
    const allocator = std.testing.allocator;
    var cfg = try ConfigFile.parse(allocator, toml_content, "test.toml");
    defer cfg.deinit();

    try std.testing.expect(cfg.no_ipv6 != null);
    try std.testing.expectEqualStrings("direct,proxy", cfg.no_ipv6.?);
}

test "config: parse limits in TOML (section, dotted, aliases, quoted)" {
    if (!build_info.enable_toml) return;
    const allocator = std.testing.allocator;

    // 1. Standard [limits] section
    const toml_section =
        \\[limits]
        \\max_client_connections = 512
        \\queue_timeout_ms = 1500
        \\rtt_probe_interval = 15
        \\rtt_probe_timeout_ms = 2500
    ;
    var cfg1 = try ConfigFile.parse(allocator, toml_section, "test.toml");
    defer cfg1.deinit();
    try std.testing.expectEqual(@as(usize, 512), cfg1.max_client_connections);
    try std.testing.expectEqual(@as(u32, 1500), cfg1.queue_timeout_ms);
    try std.testing.expectEqual(@as(u64, 15), cfg1.rtt_probe_interval);
    try std.testing.expectEqual(@as(u64, 2500), cfg1.rtt_probe_timeout_ms);
    try std.testing.expect(cfg1.max_client_connections_explicit);
    try std.testing.expect(cfg1.queue_timeout_ms_explicit);
    try std.testing.expect(cfg1.rtt_probe_interval_explicit);
    try std.testing.expect(cfg1.rtt_probe_timeout_ms_explicit);

    // 2. Aliases and quoted values in [limits]
    const toml_aliases =
        \\[limits]
        \\max_client_conns = "256"
        \\queue_timeout = "3500"
        \\rtt_probe_timeout = "1800"
    ;
    var cfg2 = try ConfigFile.parse(allocator, toml_aliases, "test.toml");
    defer cfg2.deinit();
    try std.testing.expectEqual(@as(usize, 256), cfg2.max_client_connections);
    try std.testing.expectEqual(@as(u32, 3500), cfg2.queue_timeout_ms);
    try std.testing.expectEqual(@as(u64, 1800), cfg2.rtt_probe_timeout_ms);
    try std.testing.expect(cfg2.max_client_connections_explicit);
    try std.testing.expect(cfg2.queue_timeout_ms_explicit);
    try std.testing.expect(cfg2.rtt_probe_timeout_ms_explicit);

    // 3. Top-level dotted syntax: limits.xxx = yyy
    const toml_dotted =
        \\limits.max_client_connections = 2048
        \\limits.queue_timeout_ms = 4000
        \\limits.rtt_probe_interval = 30
    ;
    var cfg3 = try ConfigFile.parse(allocator, toml_dotted, "test.toml");
    defer cfg3.deinit();
    try std.testing.expectEqual(@as(usize, 2048), cfg3.max_client_connections);
    try std.testing.expectEqual(@as(u32, 4000), cfg3.queue_timeout_ms);
    try std.testing.expectEqual(@as(u64, 30), cfg3.rtt_probe_interval);
    try std.testing.expect(cfg3.max_client_connections_explicit);
    try std.testing.expect(cfg3.queue_timeout_ms_explicit);
    try std.testing.expect(cfg3.rtt_probe_interval_explicit);
}

test "config: parse limits in YAML (section, aliases, quoted)" {
    if (!build_info.enable_yaml) return;
    const allocator = std.testing.allocator;

    // 1. Standard limits section
    const yaml_std =
        \\limits:
        \\  max_client_connections: 512
        \\  queue_timeout_ms: 1500
        \\  rtt_probe_interval: 15
        \\  rtt_probe_timeout_ms: 2500
    ;
    var cfg1 = try ConfigFile.parse(allocator, yaml_std, "test.yaml");
    defer cfg1.deinit();
    try std.testing.expectEqual(@as(usize, 512), cfg1.max_client_connections);
    try std.testing.expectEqual(@as(u32, 1500), cfg1.queue_timeout_ms);
    try std.testing.expectEqual(@as(u64, 15), cfg1.rtt_probe_interval);
    try std.testing.expectEqual(@as(u64, 2500), cfg1.rtt_probe_timeout_ms);
    try std.testing.expect(cfg1.max_client_connections_explicit);
    try std.testing.expect(cfg1.queue_timeout_ms_explicit);
    try std.testing.expect(cfg1.rtt_probe_interval_explicit);
    try std.testing.expect(cfg1.rtt_probe_timeout_ms_explicit);

    // 2. Aliases and quoted values under limit:
    const yaml_aliases =
        \\limit:
        \\  max_client_conns: "256"
        \\  queue_timeout: "3500"
        \\  rtt_probe_timeout: "1800"
    ;
    var cfg2 = try ConfigFile.parse(allocator, yaml_aliases, "test.yaml");
    defer cfg2.deinit();
    try std.testing.expectEqual(@as(usize, 256), cfg2.max_client_connections);
    try std.testing.expectEqual(@as(u32, 3500), cfg2.queue_timeout_ms);
    try std.testing.expectEqual(@as(u64, 1800), cfg2.rtt_probe_timeout_ms);
    try std.testing.expect(cfg2.max_client_connections_explicit);
    try std.testing.expect(cfg2.queue_timeout_ms_explicit);
    try std.testing.expect(cfg2.rtt_probe_timeout_ms_explicit);
}

test "config: parse new options in TOML" {
    if (!build_info.enable_toml) return;
    const allocator = std.testing.allocator;
    const toml_content =
        \\adblock = [
        \\    "plain.list",
        \\    { path = "auto.list", url = "https://example.com/auto.list", refresh = 43200 }
        \\]
        \\
        \\[listeners]
        \\no_ipv6_link_local = true
        \\
        \\[listeners.tls]
        \\interface = ["eth0"]
        \\except_interface = ["eth1"]
        \\bind_interfaces = true
        \\bind_addr = ["127.0.0.1:8443"]
        \\no_tls_ipv6_link_local = true
        \\enable_tls12 = true
        \\
        \\[upstreams.tuning]
        \\rtt_samples = 8
        \\rtt_failure_penalty = 2000
        \\
        \\[limits]
        \\thread_stack_size = "1M"
        \\h3_profile = "balanced"
        \\h3_low_memory = true
        \\
        \\[logging]
        \\log_dir = "/var/log/polardns"
        \\log_rotation_period = "daily"
        \\log_rotation_size = "20M"
        \\log_max_files = 10
    ;

    var cfg = try ConfigFile.parse(allocator, toml_content, "test.toml");
    defer cfg.deinit();

    try std.testing.expect(cfg.no_ipv6_link_local);
    try std.testing.expectEqual(@as(usize, 1), cfg.tls_interface.len);
    try std.testing.expectEqualStrings("eth0", cfg.tls_interface[0]);
    try std.testing.expectEqual(@as(usize, 1), cfg.tls_except_interface.len);
    try std.testing.expectEqualStrings("eth1", cfg.tls_except_interface[0]);
    try std.testing.expect(cfg.tls_bind_interfaces);
    try std.testing.expectEqual(@as(usize, 1), cfg.tls_bind_addr.len);
    try std.testing.expectEqualStrings("127.0.0.1:8443", cfg.tls_bind_addr[0]);
    try std.testing.expect(cfg.no_tls_ipv6_link_local);
    try std.testing.expect(cfg.enable_tls12);

    try std.testing.expectEqual(@as(u32, 8), cfg.rtt_samples);
    try std.testing.expectEqual(@as(u32, 2000), cfg.rtt_failure_penalty);

    try std.testing.expectEqual(@as(usize, 1024 * 1024), cfg.thread_stack_size);
    try std.testing.expectEqualStrings("balanced", cfg.h3_profile.?);
    try std.testing.expect(cfg.h3_low_memory);

    try std.testing.expectEqualStrings("/var/log/polardns", cfg.log_dir.?);
    try std.testing.expectEqualStrings("daily", cfg.log_rotation_period.?);
    try std.testing.expectEqual(@as(u64, 20 * 1024 * 1024), cfg.log_rotation_size);
    try std.testing.expectEqual(@as(usize, 10), cfg.log_max_files);

    try std.testing.expectEqual(@as(usize, 2), cfg.adblock.len);
    try std.testing.expectEqualStrings("./plain.list", cfg.adblock[0]);
    try std.testing.expectEqualStrings("./auto.list", cfg.adblock[1]);
    try std.testing.expectEqual(@as(usize, 1), cfg.web_rules.len);
    try std.testing.expectEqualStrings("adblock", cfg.web_rules[0].tag);
    try std.testing.expectEqualStrings("https://example.com/auto.list", cfg.web_rules[0].url);
    try std.testing.expectEqualStrings("./auto.list", cfg.web_rules[0].path);
    try std.testing.expectEqual(@as(u64, 43200), cfg.web_rules[0].refresh);
}

test "config: parse new options and structured adblock in YAML" {
    if (!build_info.enable_yaml) return;
    const allocator = std.testing.allocator;
    const yaml_content =
        \\listeners:
        \\  no_ipv6_link_local: true
        \\  tls:
        \\    tls_interface:
        \\      - eth0
        \\    tls_except_interface:
        \\      - eth1
        \\    tls_bind_dynamic: true
        \\    tls_bind_addr:
        \\      - "0.0.0.0:8443"
        \\    no_tls_ipv6_link_local: true
        \\    enable_tls12: true
        \\
        \\upstreams:
        \\  tuning:
        \\    rtt_samples: 12
        \\    rtt_failure_penalty: 3000
        \\
        \\limits:
        \\  thread_stack_size: "256K"
        \\  h3_profile: "high_throughput"
        \\  h3_low_memory: false
        \\
        \\logging:
        \\  log_dir: "logs"
        \\  log_rotation_period: "hourly"
        \\  log_rotation_size: "50M"
        \\  log_max_files: 7
        \\
        \\adblock:
        \\  - "rules1.txt"
        \\  - path: "rules2.txt"
        \\    url: "https://example.com/rules2.txt"
        \\    refresh: 1800
        \\  - { path: "rules3.txt", url: "https://example.com/rules3.txt", refresh: 3600 }
    ;

    var cfg = try ConfigFile.parse(allocator, yaml_content, "test.yaml");
    defer cfg.deinit();

    try std.testing.expect(cfg.no_ipv6_link_local);
    try std.testing.expectEqual(@as(usize, 1), cfg.tls_interface.len);
    try std.testing.expectEqualStrings("eth0", cfg.tls_interface[0]);
    try std.testing.expectEqual(@as(usize, 1), cfg.tls_except_interface.len);
    try std.testing.expectEqualStrings("eth1", cfg.tls_except_interface[0]);
    try std.testing.expect(cfg.tls_bind_dynamic);
    try std.testing.expectEqual(@as(usize, 1), cfg.tls_bind_addr.len);
    try std.testing.expectEqualStrings("0.0.0.0:8443", cfg.tls_bind_addr[0]);
    try std.testing.expect(cfg.no_tls_ipv6_link_local);
    try std.testing.expect(cfg.enable_tls12);

    try std.testing.expectEqual(@as(u32, 12), cfg.rtt_samples);
    try std.testing.expectEqual(@as(u32, 3000), cfg.rtt_failure_penalty);

    try std.testing.expectEqual(@as(usize, 256 * 1024), cfg.thread_stack_size);
    try std.testing.expectEqualStrings("high_throughput", cfg.h3_profile.?);
    try std.testing.expect(!cfg.h3_low_memory);

    try std.testing.expectEqualStrings("./logs", cfg.log_dir.?);
    try std.testing.expectEqualStrings("hourly", cfg.log_rotation_period.?);
    try std.testing.expectEqual(@as(u64, 50 * 1024 * 1024), cfg.log_rotation_size);
    try std.testing.expectEqual(@as(usize, 7), cfg.log_max_files);

    try std.testing.expectEqual(@as(usize, 3), cfg.adblock.len);
    try std.testing.expectEqualStrings("./rules1.txt", cfg.adblock[0]);
    try std.testing.expectEqualStrings("./rules2.txt", cfg.adblock[1]);
    try std.testing.expectEqualStrings("./rules3.txt", cfg.adblock[2]);

    try std.testing.expectEqual(@as(usize, 2), cfg.web_rules.len);
    try std.testing.expectEqualStrings("adblock", cfg.web_rules[0].tag);
    try std.testing.expectEqualStrings("https://example.com/rules2.txt", cfg.web_rules[0].url);
    try std.testing.expectEqualStrings("./rules2.txt", cfg.web_rules[0].path);
    try std.testing.expectEqual(@as(u64, 1800), cfg.web_rules[0].refresh);

    try std.testing.expectEqualStrings("adblock", cfg.web_rules[1].tag);
    try std.testing.expectEqualStrings("https://example.com/rules3.txt", cfg.web_rules[1].url);
    try std.testing.expectEqualStrings("./rules3.txt", cfg.web_rules[1].path);
    try std.testing.expectEqual(@as(u64, 3600), cfg.web_rules[1].refresh);
}

test "config: tomlc99 parses multiline strings, dotted keys, and complex tables" {
    if (!build_info.enable_toml) return;
    const allocator = std.testing.allocator;

    // 1. Multiline strings ("""...""" and '''...'''), dotted keys, inline tables, complex tables
    const complex_toml =
        \\workspace = '''
        \\/var/polardns/test'''
        \\
        \\user_agent = """
        \\PolarDNS/1.24.0
        \\Build 2026"""
        \\
        \\limits.timeout_ms = 1500
        \\limits.max_client_connections = 2048
        \\limits.queue_timeout_ms = 3000
        \\limits.thread_stack_size = "1M"
        \\
        \\listeners.tls.dot_port = [8853]
        \\listeners.tls.enable_dot = true
        \\listeners.tls.cert_pairs = [
        \\    { cert = """test_cert.pem""", key = """test_key.pem""" }
        \\]
        \\
        \\adblock = [
        \\    """inline/adblock.list""",
        \\    { path = "auto.list", url = "https://example.com/auto.list", refresh = 3600 }
        \\]
        \\
        \\[upstreams.direct]
        \\servers = ["""1.1.1.1:53""", """1.0.0.1:53"""]
        \\no_ipv6 = true
        \\
        \\[upstreams.groups.streaming]
        \\servers = ["https://dns.google/dns-query"]
        \\all = true
        \\
        \\[hosts.rr_records]
        \\"""multiline.example.com""" = ["9.9.9.9", "149.112.112.112"]
        \\
        \\[[rules]]
        \\type = "upstream"
        \\tag = "streaming"
        \\domains = ["""multiline.example.com"""]
        \\
        \\[[rules]]
        \\type = "default"
        \\tag = "direct"
    ;

    var cfg1 = ConfigFile{ .allocator = allocator };
    defer cfg1.deinit();
    try cfg1.parseToml(complex_toml);

    try std.testing.expect(cfg1.workspace != null);
    try std.testing.expectEqualStrings("/var/polardns/test", cfg1.workspace.?);

    try std.testing.expect(cfg1.user_agent != null);
    try std.testing.expect(std.mem.indexOf(u8, cfg1.user_agent.?, "PolarDNS/1.24.0") != null);
    try std.testing.expect(std.mem.indexOf(u8, cfg1.user_agent.?, "Build 2026") != null);

    try std.testing.expectEqual(@as(u32, 1500), cfg1.timeout_ms);
    try std.testing.expectEqual(@as(usize, 2048), cfg1.max_client_connections);
    try std.testing.expectEqual(@as(u32, 3000), cfg1.queue_timeout_ms);
    try std.testing.expectEqual(@as(usize, 1024 * 1024), cfg1.thread_stack_size);

    try std.testing.expect(cfg1.enable_dot);
    try std.testing.expectEqual(@as(usize, 1), cfg1.dot_port.len);
    try std.testing.expectEqual(@as(u16, 8853), cfg1.dot_port[0]);
    try std.testing.expectEqual(@as(usize, 1), cfg1.cert_pairs.len);
    try std.testing.expectEqualStrings("test_cert.pem", cfg1.cert_pairs[0].cert);
    try std.testing.expectEqualStrings("test_key.pem", cfg1.cert_pairs[0].key.?);

    try std.testing.expectEqual(@as(usize, 2), cfg1.adblock.len);
    try std.testing.expectEqualStrings("inline/adblock.list", cfg1.adblock[0]);
    try std.testing.expectEqualStrings("auto.list", cfg1.adblock[1]);
    try std.testing.expectEqual(@as(usize, 1), cfg1.web_rules.len);
    try std.testing.expectEqualStrings("https://example.com/auto.list", cfg1.web_rules[0].url);

    try std.testing.expectEqual(@as(usize, 2), cfg1.direct_servers.len);
    try std.testing.expectEqualStrings("1.1.1.1:53", cfg1.direct_servers[0]);
    try std.testing.expectEqualStrings("1.0.0.1:53", cfg1.direct_servers[1]);
    try std.testing.expect(cfg1.direct_no_ipv6);

    try std.testing.expectEqual(@as(usize, 1), cfg1.custom_groups.len);
    try std.testing.expectEqualStrings("streaming", cfg1.custom_groups[0].name);
    try std.testing.expect(cfg1.custom_groups[0].all);

    try std.testing.expectEqual(@as(usize, 2), cfg1.dns_rr_ip.len);
    try std.testing.expectEqualStrings("multiline.example.com=9.9.9.9", cfg1.dns_rr_ip[0]);
    try std.testing.expectEqualStrings("multiline.example.com=149.112.112.112", cfg1.dns_rr_ip[1]);

    try std.testing.expectEqual(@as(usize, 2), cfg1.rules.len);
    try std.testing.expectEqualStrings("streaming", cfg1.rules[0].tag);
    try std.testing.expectEqualStrings("multiline.example.com", cfg1.rules[0].domains[0]);
    try std.testing.expectEqualStrings("direct", cfg1.default_tag);

    // 2. Load examples/config.toml directly through parseToml
    const toml_file_content = try readFileAlloc(allocator, "examples/config.toml", 1024 * 1024);
    defer allocator.free(toml_file_content);

    var cfg2 = ConfigFile{ .allocator = allocator };
    defer cfg2.deinit();
    try cfg2.parseToml(toml_file_content);

    try std.testing.expectEqualStrings("/etc/polardns", cfg2.workspace.?);
    try std.testing.expectEqual(@as(usize, 2), cfg2.bind_addr.len);
    try std.testing.expectEqualStrings("127.0.0.1", cfg2.bind_addr[0]);
    try std.testing.expectEqualStrings("::1", cfg2.bind_addr[1]);
    try std.testing.expectEqual(@as(usize, 1), cfg2.bind_port.len);
    try std.testing.expectEqual(@as(u16, 1054), cfg2.bind_port[0]);
    try std.testing.expectEqual(@as(usize, 2), cfg2.direct_servers.len);
    try std.testing.expectEqual(@as(usize, 2), cfg2.proxy_servers.len);
    try std.testing.expectEqual(@as(usize, 1), cfg2.fallback_servers.len);
    try std.testing.expectEqual(@as(usize, 2), cfg2.custom_groups.len);
    try std.testing.expect(cfg2.rules.len >= 5);

    // 3. Test Invalid TOML returns error.InvalidTomlSyntax
    const invalid_toml = "invalid [[ toml syntax === }}}";
    var cfg3 = ConfigFile{ .allocator = allocator };
    defer cfg3.deinit();
    try std.testing.expectError(error.InvalidTomlSyntax, cfg3.parseToml(invalid_toml));
}

test "config: YAML structural fixes, multiline flow, aliases, and dynamic group names" {
    if (!build_info.enable_yaml) return;
    const allocator = std.testing.allocator;

    const yaml_content =
        \\no-ipv6: "proxy"
        \\adblock:
        \\  -
        \\    url: "https://example.com/ab.txt"
        \\    path: "ab.txt"
        \\    refresh: 3600
        \\    domains:
        \\      - "ads.example"
        \\      - "tracker.example"
        \\
        \\listeners:
        \\  bind-addr: [
        \\    "127.0.0.1",
        \\    "::1"
        \\  ]
        \\  port: [1054]
        \\  except-interface: ["lo"]
        \\  bind: true
        \\  udp-only: true
        \\  tls:
        \\    enable-dot: true
        \\    tls_port: [8853]
        \\    cert_pairs:
        \\      -
        \\        key: "k1.key"
        \\        cert: "c1.crt"
        \\      - {
        \\        cert: "c2.crt",
        \\        key: "k2.key"
        \\      }
        \\
        \\upstreams:
        \\  groups:
        \\    this_is_a_very_long_custom_upstream_group_name_exceeding_48_characters:
        \\      servers: ["1.1.1.1"]
        \\      servers: ["8.8.8.8"]
        \\      all: false
        \\      filter-qtype: [28, 65]
        \\      no-ipv6: true
        \\
        \\hosts:
        \\  rr-records:
        \\    multi.example.com:
        \\      - "10.0.0.1"
        \\      - "fd00::1"
        \\  hosts-file: "myhosts"
        \\
        \\limits:
        \\  socket-buffer-size: "2M"
        \\  timeout-ms: 1500
        \\  reuse-port: true
        \\
        \\tls:
        \\  cert-verify: true
        \\  ca-certs: "ca.pem"
        \\
        \\log:
        \\  log-file: "polardns.log"
        \\  log-level: "debug"
        \\  log-dns-match: "match.log"
        \\  log-dns-result: "result.log"
    ;

    var cfg = try ConfigFile.parse(allocator, yaml_content, "/etc/polardns/config.yaml");
    defer cfg.deinit();

    try std.testing.expectEqual(@as(u32, 9), cfg.rtt_samples);
    try std.testing.expectEqual(@as(u64, 15), cfg.rtt_probe_interval);
    try std.testing.expectEqual(@as(usize, 10), cfg.log_max_files);

    try std.testing.expectEqualStrings("proxy", cfg.no_ipv6.?);
    try std.testing.expectEqual(@as(usize, 1), cfg.adblock.len);
    try std.testing.expectEqualStrings("/etc/polardns/ab.txt", cfg.adblock[0]);
    try std.testing.expectEqual(@as(usize, 1), cfg.web_rules.len);
    try std.testing.expectEqual(@as(usize, 0), cfg.web_rules[0].domains.len);
    try std.testing.expectEqual(@as(usize, 2), cfg.adblock_domains.len);
    try std.testing.expectEqualStrings("ads.example", cfg.adblock_domains[0]);
    try std.testing.expectEqualStrings("tracker.example", cfg.adblock_domains[1]);

    try std.testing.expectEqual(@as(usize, 2), cfg.bind_addr.len);
    try std.testing.expectEqual(@as(u16, 1054), cfg.bind_port[0]);
    try std.testing.expectEqualStrings("lo", cfg.except_interface[0]);
    try std.testing.expect(cfg.bind_dynamic);
    try std.testing.expect(cfg.udp_only);

    try std.testing.expect(cfg.enable_dot);
    try std.testing.expectEqual(@as(u16, 8853), cfg.dot_port[0]);
    try std.testing.expectEqual(@as(usize, 2), cfg.cert_pairs.len);
    try std.testing.expectEqualStrings("/etc/polardns/c1.crt", cfg.cert_pairs[0].cert);
    try std.testing.expectEqualStrings("/etc/polardns/k1.key", cfg.cert_pairs[0].key.?);
    try std.testing.expectEqualStrings("/etc/polardns/c2.crt", cfg.cert_pairs[1].cert);
    try std.testing.expectEqualStrings("/etc/polardns/k2.key", cfg.cert_pairs[1].key.?);

    try std.testing.expectEqual(@as(usize, 1), cfg.custom_groups.len);
    try std.testing.expectEqualStrings("this_is_a_very_long_custom_upstream_group_name_exceeding_48_characters", cfg.custom_groups[0].name);
    try std.testing.expectEqual(@as(usize, 1), cfg.custom_groups[0].servers.len);
    try std.testing.expectEqualStrings("8.8.8.8", cfg.custom_groups[0].servers[0]);
    try std.testing.expect(!cfg.custom_groups[0].all);
    try std.testing.expect(cfg.custom_groups[0].all_explicit);
    try std.testing.expect(cfg.custom_groups[0].no_ipv6);
    try std.testing.expectEqual(@as(usize, 2), cfg.custom_groups[0].filter_qtype.len);

    try std.testing.expectEqualStrings("/etc/polardns/myhosts", cfg.hosts_file.?);
    try std.testing.expectEqual(@as(usize, 2), cfg.dns_rr_ip.len);
    try std.testing.expectEqualStrings("multi.example.com=10.0.0.1", cfg.dns_rr_ip[0]);
    try std.testing.expectEqualStrings("multi.example.com=fd00::1", cfg.dns_rr_ip[1]);

    try std.testing.expectEqual(@as(usize, 2 * 1024 * 1024), cfg.socket_buffer_size);
    try std.testing.expectEqual(@as(u32, 1500), cfg.timeout_ms);
    try std.testing.expect(cfg.reuse_port);

    try std.testing.expect(cfg.cert_verify);
    try std.testing.expectEqualStrings("/etc/polardns/ca.pem", cfg.ca_certs.?);

    try std.testing.expectEqualStrings("/etc/polardns/polardns.log", cfg.log_file.?);
    try std.testing.expectEqualStrings("debug", cfg.log_level.?);
    try std.testing.expectEqualStrings("/etc/polardns/match.log", cfg.log_dns_match.?);
    try std.testing.expectEqualStrings("/etc/polardns/result.log", cfg.log_dns_result.?);
}

test "config: TOML kebab-case aliases, adblock domains, and relative workspace" {
    if (!build_info.enable_toml) return;
    const allocator = std.testing.allocator;
    const toml_content =
        \\workspace = "sub"
        \\no-ipv6 = "direct"
        \\adblock = [
        \\  { url = "https://example.com/ab.txt", path = "ab.txt", domains = ["bad.example"] }
        \\]
        \\
        \\[listeners]
        \\listen-address = ["127.0.0.1"]
        \\port = 1054
        \\except-interface = ["lo"]
        \\bind = true
        \\udp-only = true
        \\
        \\[listeners.tls]
        \\enable-dot = true
        \\tls_port = [8853]
        \\cert-file = "c.pem"
        \\key-file = "k.pem"
        \\strict-sni = true
        \\quic-idle-timeout-ms = 45000
        \\
        \\[upstreams.tuning]
        \\repeat-times = 2
        \\out-mark = 42
        \\group-upstream-all = true
        \\rtt-probe-interval = 25
        \\rtt-probe-timeout = 3000
        \\
        \\[upstreams.groups.media]
        \\servers = ["8.8.8.8"]
        \\all = false
        \\no-ipv6 = true
        \\filter-qtype = [28]
        \\
        \\[hosts]
        \\hosts-file = "hosts"
        \\[hosts.rr-records]
        \\"app.test" = ["1.2.3.4"]
        \\
        \\[cache]
        \\nodata-ttl = 120
        \\min-ttl = 10
        \\max-ttl = 300
        \\cache-ignore = ["local"]
        \\cleanup-interval = 900
        \\db-path = "cache.db"
        \\
        \\[ipset]
        \\no-ipset-blacklist = true
        \\
        \\[limits]
        \\timeout-ms = 2500
        \\tcp-idle-timeout-ms = 12000
        \\queue-timeout = 3000
        \\max-concurrent-queries = 2000
        \\max-client-connections = 512
        \\worker-threads = 4
        \\max-upstream-conns = 8
        \\max-background-refreshes = 64
        \\socket-buffer-size = "4M"
        \\reuse-port = true
        \\
        \\[ssl]
        \\cert-verify = true
        \\ca-certs = "ca.crt"
        \\
        \\[logging]
        \\log-file = "app.log"
        \\log-level = "warn"
        \\log-dns-match = "m.log"
        \\log-dns-result = "r.log"
    ;

    var cfg = try ConfigFile.parse(allocator, toml_content, "/etc/polardns/config.toml");
    defer cfg.deinit();

    try std.testing.expectEqualStrings("/etc/polardns/sub", cfg.workspace.?);
    try std.testing.expectEqualStrings("/etc/polardns/sub/ab.txt", cfg.adblock[0]);
    try std.testing.expectEqual(@as(usize, 0), cfg.web_rules[0].domains.len);
    try std.testing.expectEqual(@as(usize, 1), cfg.adblock_domains.len);
    try std.testing.expectEqualStrings("bad.example", cfg.adblock_domains[0]);
    try std.testing.expectEqualStrings("direct", cfg.no_ipv6.?);

    try std.testing.expectEqualStrings("127.0.0.1", cfg.bind_addr[0]);
    try std.testing.expectEqual(@as(u16, 1054), cfg.bind_port[0]);
    try std.testing.expectEqualStrings("lo", cfg.except_interface[0]);
    try std.testing.expect(cfg.bind_dynamic);
    try std.testing.expect(cfg.udp_only);

    try std.testing.expect(cfg.enable_dot);
    try std.testing.expectEqual(@as(u16, 8853), cfg.dot_port[0]);
    try std.testing.expectEqualStrings("/etc/polardns/sub/c.pem", cfg.cert_file.?);
    try std.testing.expectEqualStrings("/etc/polardns/sub/k.pem", cfg.key_file.?);
    try std.testing.expect(cfg.strict_sni);
    try std.testing.expectEqual(@as(u32, 45000), cfg.quic_idle_timeout_ms);

    try std.testing.expectEqual(@as(u8, 2), cfg.repeat_times);
    try std.testing.expectEqual(@as(?u32, 42), cfg.out_mark);
    try std.testing.expect(cfg.group_upstream_all);
    try std.testing.expectEqual(@as(u64, 25), cfg.rtt_probe_interval);
    try std.testing.expectEqual(@as(u64, 3000), cfg.rtt_probe_timeout_ms);

    try std.testing.expect(!cfg.custom_groups[0].all);
    try std.testing.expect(cfg.custom_groups[0].all_explicit);
    try std.testing.expect(cfg.custom_groups[0].no_ipv6);
    try std.testing.expectEqual(@as(u16, 28), cfg.custom_groups[0].filter_qtype[0]);

    try std.testing.expectEqualStrings("/etc/polardns/sub/hosts", cfg.hosts_file.?);
    try std.testing.expectEqualStrings("app.test=1.2.3.4", cfg.dns_rr_ip[0]);

    try std.testing.expectEqual(@as(u32, 120), cfg.cache_nodata_ttl);
    try std.testing.expectEqual(@as(?u32, 10), cfg.cache_min_ttl);
    try std.testing.expectEqual(@as(?u32, 300), cfg.cache_max_ttl);
    try std.testing.expectEqualStrings("local", cfg.cache_ignore[0]);
    try std.testing.expectEqual(@as(u32, 900), cfg.cleanup_interval);
    try std.testing.expectEqualStrings("/etc/polardns/sub/cache.db", cfg.cache_db.?);

    try std.testing.expect(cfg.no_ipset_blacklist);
    try std.testing.expectEqual(@as(u32, 2500), cfg.timeout_ms);
    try std.testing.expectEqual(@as(u32, 12000), cfg.tcp_idle_timeout_ms);
    try std.testing.expectEqual(@as(u32, 3000), cfg.queue_timeout_ms);
    try std.testing.expectEqual(@as(usize, 2000), cfg.max_concurrent_queries);
    try std.testing.expectEqual(@as(usize, 512), cfg.max_client_connections);
    try std.testing.expectEqual(@as(?usize, 4), cfg.worker_threads);
    try std.testing.expectEqual(@as(usize, 8), cfg.max_upstream_conns);
    try std.testing.expectEqual(@as(usize, 64), cfg.max_background_refreshes);
    try std.testing.expectEqual(@as(usize, 4 * 1024 * 1024), cfg.socket_buffer_size);
    try std.testing.expect(cfg.reuse_port);

    try std.testing.expect(cfg.cert_verify);
    try std.testing.expectEqualStrings("/etc/polardns/sub/ca.crt", cfg.ca_certs.?);

    try std.testing.expectEqualStrings("/etc/polardns/sub/app.log", cfg.log_file.?);
    try std.testing.expectEqualStrings("warn", cfg.log_level.?);
    try std.testing.expectEqualStrings("/etc/polardns/sub/m.log", cfg.log_dns_match.?);
    try std.testing.expectEqualStrings("/etc/polardns/sub/r.log", cfg.log_dns_result.?);
}

test "config: resolve relative inline ca= and unix/unixgram socket paths against workspace" {
    if (!build_info.enable_toml) return;
    const allocator = std.testing.allocator;
    const toml_content =
        \\workspace = "sub"
        \\
        \\[listeners]
        \\bind_addr = ["unix:run/dns.sock", "127.0.0.1"]
        \\listen = ["unixgram:./run/dnsgram.sock", "unix:/tmp/abs.sock"]
        \\
        \\[upstreams.direct]
        \\servers = ["tls://1.1.1.1:853|ca=certs/ca.pem|mark=50"]
        \\
        \\[upstreams.proxy]
        \\servers = ["https://8.8.8.8/dns-query#ca_certs=./certs/proxy.pem,mark=100"]
        \\
        \\[upstreams.groups.streaming]
        \\servers = ["https://dns.example/dns-query|ca=certs/stream.crt", "https://dns2.example/dns-query|ca=/etc/ssl/abs.crt"]
        \\
        \\[limits]
        \\rtt_samples = 7
        \\rtt_failure_penalty = 1500
    ;

    var parsed = try ConfigFile.parse(allocator, toml_content, "/etc/polardns/config.toml");
    defer parsed.deinit();

    try std.testing.expectEqualStrings("/etc/polardns/sub/run/dns.sock", parsed.bind_addr[0]["unix:".len..]);
    try std.testing.expectEqualStrings("unix:/etc/polardns/sub/run/dns.sock", parsed.bind_addr[0]);
    try std.testing.expectEqualStrings("unixgram:/etc/polardns/sub/run/dnsgram.sock", parsed.listen[0]);
    try std.testing.expectEqualStrings("unix:/tmp/abs.sock", parsed.listen[1]);
    try std.testing.expectEqualStrings("tls://1.1.1.1:853|ca=/etc/polardns/sub/certs/ca.pem|mark=50", parsed.direct_servers[0]);
    try std.testing.expectEqualStrings("https://8.8.8.8/dns-query#ca_certs=/etc/polardns/sub/certs/proxy.pem,mark=100", parsed.proxy_servers[0]);
    try std.testing.expectEqualStrings("https://dns.example/dns-query|ca=/etc/polardns/sub/certs/stream.crt", parsed.custom_groups[0].servers[0]);
    try std.testing.expectEqualStrings("https://dns2.example/dns-query|ca=/etc/ssl/abs.crt", parsed.custom_groups[0].servers[1]);
    try std.testing.expectEqual(@as(u32, 7), parsed.rtt_samples);
    try std.testing.expectEqual(@as(u32, 1500), parsed.rtt_failure_penalty);
}

test "config: resolveSinglePath exempts '-' and validates cache_refresh / min_ttl <= max_ttl" {
    if (!build_info.enable_toml) return;
    const allocator = std.testing.allocator;
    const toml_stdin =
        \\workspace = "/var/polardns"
        \\adblock = ["-"]
        \\[logging]
        \\log_file = "-"
    ;
    var cfg = try ConfigFile.parse(allocator, toml_stdin, "/etc/polardns/config.toml");
    defer cfg.deinit();
    try std.testing.expectEqualStrings("-", cfg.adblock[0]);
    try std.testing.expectEqualStrings("-", cfg.log_file.?);

    const bad_refresh =
        \\[cache]
        \\refresh = 101
    ;
    try std.testing.expectError(error.InvalidCacheConfig, ConfigFile.parse(allocator, bad_refresh, "c.toml"));

    const bad_ttl =
        \\[cache]
        \\min_ttl = 300
        \\max_ttl = 60
    ;
    try std.testing.expectError(error.InvalidCacheConfig, ConfigFile.parse(allocator, bad_ttl, "c.toml"));
}

test "config: trailing slash workspace, Windows backslash prefix, case-insensitive ext, and YAML escapes/depth" {
    const allocator = std.testing.allocator;

    if (build_info.enable_toml) {
        const toml_src =
            \\workspace = "/etc/polardns//"
            \\[logging]
            \\log_file = ".\\logs/app.log"
            \\[[rules]]
            \\type = "default"
            \\tag = "proxy"
        ;
        var cfg = try ConfigFile.parse(allocator, toml_src, "CONFIG.TOML");
        defer cfg.deinit();
        try std.testing.expectEqualStrings("proxy", cfg.default_tag);
        try std.testing.expectEqualStrings("/etc/polardns/logs/app.log", cfg.log_file.?);
    }

    if (build_info.enable_yaml) {
        const yaml_src =
            \\listeners:
            \\  bind_addr: ["127.0.0.1", "a\"#b"] # trailing comment
            \\logging:
            \\  log_level: "info\"#quoted" # comment after escaped quote
        ;
        var ycfg = try ConfigFile.parse(allocator, yaml_src, "CONFIG.YML");
        defer ycfg.deinit();
        try std.testing.expectEqual(@as(usize, 2), ycfg.bind_addr.len);
        try std.testing.expectEqualStrings("a\\\"#b", ycfg.bind_addr[1]);
        try std.testing.expectEqualStrings("info\\\"#quoted", ycfg.log_level.?);

        // pushSection depth overflow must free owned section string and return SectionNestingTooDeep
        const Frame = struct { indent: usize, section: []const u8, owned: bool = false };
        var st: [2]Frame = undefined;
        var st_len: usize = 0;
        try pushSection(allocator, &st, &st_len, 0, "a", false);
        try pushSection(allocator, &st, &st_len, 2, try allocator.dupe(u8, "b"), true);
        defer if (st_len > 1 and st[1].owned) allocator.free(st[1].section);
        const owned_overflow = try allocator.dupe(u8, "c");
        try std.testing.expectError(error.SectionNestingTooDeep, pushSection(allocator, &st, &st_len, 4, owned_overflow, true));
        try std.testing.expectError(error.UnsupportedConfigFormat, ConfigFile.parse(allocator, "", "config.json"));
    }
}
