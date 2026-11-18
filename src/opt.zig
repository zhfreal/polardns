//! Command line options parser and configuration merger for PolarDNS.
//!
//! Parses command-line arguments matching PolarDNS / chinadns-ng flags and aliases,
//! validates mutual exclusivity, and merges with TOML / YAML configuration files.

const std = @import("std");
const os_compat = @import("os_compat.zig");
const build_info = @import("build_info");
const config = @import("config.zig");

/// Joins a list of upstream server strings into a comma-separated string,
/// converting any commas within upstream options (after '#' or '|') to semicolons (';')
/// so that splitting the joined string on comma does not break compound options.
pub fn joinUpstreamServers(allocator: std.mem.Allocator, servers: []const []const u8) ![]u8 {
    var list = std.ArrayListUnmanaged(u8).empty;
    errdefer list.deinit(allocator);

    for (servers, 0..) |srv, idx| {
        if (idx > 0) {
            try list.append(allocator, ',');
        }
        if (std.mem.indexOfAny(u8, srv, "#|")) |delim_pos| {
            try list.appendSlice(allocator, srv[0 .. delim_pos + 1]);
            const opts = srv[delim_pos + 1 ..];
            for (opts) |c| {
                if (c == ',') {
                    try list.append(allocator, ';');
                } else {
                    try list.append(allocator, c);
                }
            }
        } else {
            try list.appendSlice(allocator, srv);
        }
    }

    return try list.toOwnedSlice(allocator);
}

fn isBoolOptionToken(s: []const u8, name: []const u8) bool {
    if (!std.mem.startsWith(u8, s, name)) return false;
    if (s.len == name.len) return true;
    const next = s[name.len];
    return next == ',' or next == ';' or next == '=' or next == ' ' or next == '\t';
}

fn isUpstreamOptionToken(trimmed_rest: []const u8) bool {
    return std.mem.startsWith(u8, trimmed_rest, "mark=") or
        std.mem.startsWith(u8, trimmed_rest, "ca=") or
        std.mem.startsWith(u8, trimmed_rest, "ca_certs=") or
        std.mem.startsWith(u8, trimmed_rest, "bootstrap=") or
        std.mem.startsWith(u8, trimmed_rest, "user_agent=") or
        std.mem.startsWith(u8, trimmed_rest, "ua=") or
        isBoolOptionToken(trimmed_rest, "cert_verify") or
        isBoolOptionToken(trimmed_rest, "verify_cert") or
        isBoolOptionToken(trimmed_rest, "insecure") or
        isBoolOptionToken(trimmed_rest, "no_verify");
}

/// Normalizes an upstream server string (e.g. from CLI arguments) by converting
/// option-delimiting commas (after '#' or '|') into semicolons (';'),
/// preserving comma separation between distinct upstream server entries.
pub fn sanitizeServerString(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var list = std.ArrayListUnmanaged(u8).empty;
    errdefer list.deinit(allocator);

    var in_options = false;
    var i: usize = 0;
    while (i < input.len) {
        const c = input[i];
        if (c == '#' or c == '|') {
            in_options = true;
            try list.append(allocator, c);
            i += 1;
        } else if (c == ',' and in_options) {
            // Check if what follows is an option attribute key (e.g. mark=, ca=, cert_verify, ua=, bootstrap=)
            const rest = input[i + 1 ..];
            const trimmed_rest = std.mem.trimStart(u8, rest, " \t");
            if (isUpstreamOptionToken(trimmed_rest)) {
                // Delimiter between options within the same server: convert to ';'
                try list.append(allocator, ';');
                i += 1;
            } else {
                // Delimiter between different servers: reset in_options and keep ','
                in_options = false;
                try list.append(allocator, ',');
                i += 1;
            }
        } else {
            try list.append(allocator, c);
            i += 1;
        }
    }

    return try list.toOwnedSlice(allocator);
}

pub const Opt = struct {
    config_file: ?[]const u8 = null,
    workspace: ?[]const u8 = null,
    user_agent: []const u8 = "PolarDNS/1.23.1",
    user_agent_explicit: bool = false,
    user_agent_owned: bool = false,

    // Listeners
    bind_addr: [][]const u8 = &.{},
    bind_port: []u16 = &.{},
    listen: [][]const u8 = &.{},
    interface: [][]const u8 = &.{},
    except_interface: [][]const u8 = &.{},
    bind_interfaces: bool = false,
    bind_dynamic: bool = false,
    udp_only: bool = false,
    reuse_port: bool = false,
    no_ipv6_link_local: bool = false,

    // Upstreams
    direct_dns: ?[]const u8 = null,
    direct_dns_all: bool = false,
    proxy_dns: ?[]const u8 = null,
    proxy_dns_all: bool = false,
    fallback_dns: ?[]const u8 = null,
    fallback_dns_all: bool = false,

    // Rules & Lists
    adblock_file: [][]const u8 = &.{},
    cli_adblock_count: usize = 0,
    chnlist_file: [][]const u8 = &.{},
    gfwlist_file: [][]const u8 = &.{},
    default_tag: []const u8 = "direct",
    default_tag_explicit: bool = false,
    default_tag_owned: bool = false,
    upstream_rule_files: [][]const u8 = &.{},
    upstream_rule_entries: [][]const u8 = &.{},
    has_upstream_rule: bool = false,

    // IPSet
    direct_sets: [][]const u8 = &.{},
    proxy_sets: [][]const u8 = &.{},
    no_ipset_blacklist: bool = false,

    // Filters & Limits
    no_ipv6: ?[]const u8 = null,
    filter_qtype: []u16 = &.{},
    timeout_ms: u32 = 1000,
    tcp_idle_timeout_ms: u32 = 10000,
    quic_idle_timeout_ms: u32 = 30000,
    queue_timeout_ms: u32 = 2000,
    max_concurrent_queries: usize = 1000,
    max_client_connections: usize = 1024,
    worker_threads: ?usize = null,
    max_upstream_conns: usize = 16,
    max_background_refreshes: usize = 256,
    socket_buffer_size: usize = 1048576,
    thread_stack_size: usize = 512 * 1024,
    thread_stack_size_explicit: bool = false,
    h3_profile: ?[]const u8 = null,
    h3_low_memory: bool = false,

    // Tuning
    out_mark: ?u32 = null,
    repeat_times: u8 = 1,
    rtt_probe_interval: u64 = 15,
    rtt_probe_interval_explicit: bool = false,
    rtt_probe_timeout_ms: u64 = 2000,
    rtt_probe_timeout_ms_explicit: bool = false,
    rtt_samples: u32 = 9,
    rtt_samples_explicit: bool = false,
    rtt_failure_penalty: u32 = 1000,
    rtt_failure_penalty_explicit: bool = false,
    cleanup_interval: u32 = 600,
    cleanup_interval_explicit: bool = false,
    socket_buffer_size_explicit: bool = false,
    timeout_ms_explicit: bool = false,
    timeout_ms_flag_explicit: bool = false,
    tcp_idle_timeout_ms_explicit: bool = false,
    quic_idle_timeout_ms_explicit: bool = false,
    queue_timeout_ms_explicit: bool = false,
    max_concurrent_queries_explicit: bool = false,
    max_client_connections_explicit: bool = false,
    max_upstream_conns_explicit: bool = false,
    max_background_refreshes_explicit: bool = false,
    repeat_times_explicit: bool = false,
    cache_size_explicit: bool = false,
    cache_stale_explicit: bool = false,
    cache_nodata_ttl_explicit: bool = false,

    // Config-merged path flags (prevent double-prefixing in validate)
    bind_addr_from_config: bool = false,
    listen_from_config: bool = false,
    hosts_from_config: bool = false,
    cache_db_from_config: bool = false,
    cert_file_from_config: bool = false,
    key_file_from_config: bool = false,
    ca_certs_from_config: bool = false,
    log_file_from_config: bool = false,
    log_dir_from_config: bool = false,
    log_dns_match_from_config: bool = false,
    log_dns_result_from_config: bool = false,
    cert_pairs_from_config: bool = false,
    direct_dns_from_config: bool = false,
    proxy_dns_from_config: bool = false,
    fallback_dns_from_config: bool = false,

    // Cache
    cache_size: usize = 0,
    cache_stale: i32 = 0,
    cache_refresh: ?u8 = null,
    cache_nodata_ttl: u32 = 60,
    cache_min_ttl: ?u32 = null,
    cache_max_ttl: ?u32 = null,
    cache_db: ?[]const u8 = null,
    cache_ignore: [][]const u8 = &.{},

    // Hosts
    hosts: ?[]const u8 = null,
    dns_rr_ip: [][]const u8 = &.{},

    // Logging
    verbose: bool = false,
    log_file: ?[]const u8 = null,
    log_dir: ?[]const u8 = null,
    log_level: ?[]const u8 = null,
    log_rotation_period: ?[]const u8 = null,
    log_rotation_size: u64 = 10 * 1024 * 1024,
    log_rotation_size_explicit: bool = false,
    log_max_files: usize = 10,
    log_max_files_explicit: bool = false,
    log_dns_match: ?[]const u8 = null,
    log_dns_result: ?[]const u8 = null,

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
    doh_path_explicit: bool = false,
    doh_path_owned: bool = false,
    cert_file: ?[]const u8 = null,
    key_file: ?[]const u8 = null,
    cert_pairs: []config.CertPair = &.{},
    strict_sni: bool = false,

    // SSL
    cert_verify: bool = false,
    ca_certs: ?[]const u8 = null,

    // Custom Group CLI parameters
    groups: [][]const u8 = &.{},
    group_upstream: [][]const u8 = &.{},
    group_dnl: [][]const u8 = &.{},
    group_sets: [][]const u8 = &.{},
    group_upstream_all: bool = false,

    // Compatibility flags
    chnlist_first: bool = false,
    noip_as_chnip: bool = false,
    fair_mode: bool = false,

    // Control flags
    help_requested: bool = false,
    version_requested: bool = false,

    // Memory tracking
    allocator: std.mem.Allocator,
    parsed_config: ?config.ConfigFile = null,

    pub fn deinit(self: *Opt) void {
        if (self.parsed_config) |*cfg| {
            cfg.deinit();
        }

        if (self.config_file) |s| self.allocator.free(s);
        if (self.workspace) |s| self.allocator.free(s);
        if (self.user_agent_owned) {
            self.allocator.free(self.user_agent);
        }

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

        for (self.upstream_rule_files) |s| self.allocator.free(s);
        if (self.upstream_rule_files.len > 0) self.allocator.free(self.upstream_rule_files);
        for (self.upstream_rule_entries) |s| self.allocator.free(s);
        if (self.upstream_rule_entries.len > 0) self.allocator.free(self.upstream_rule_entries);

        if (self.direct_dns) |s| self.allocator.free(s);
        if (self.proxy_dns) |s| self.allocator.free(s);
        if (self.fallback_dns) |s| self.allocator.free(s);

        for (self.adblock_file) |s| self.allocator.free(s);
        if (self.adblock_file.len > 0) self.allocator.free(self.adblock_file);

        for (self.chnlist_file) |s| self.allocator.free(s);
        if (self.chnlist_file.len > 0) self.allocator.free(self.chnlist_file);

        for (self.gfwlist_file) |s| self.allocator.free(s);
        if (self.gfwlist_file.len > 0) self.allocator.free(self.gfwlist_file);

        if (self.default_tag_owned) {
            self.allocator.free(self.default_tag);
        }

        for (self.direct_sets) |s| self.allocator.free(s);
        if (self.direct_sets.len > 0) self.allocator.free(self.direct_sets);

        for (self.proxy_sets) |s| self.allocator.free(s);
        if (self.proxy_sets.len > 0) self.allocator.free(self.proxy_sets);

        if (self.no_ipv6) |s| self.allocator.free(s);
        if (self.filter_qtype.len > 0) self.allocator.free(self.filter_qtype);

        if (self.cache_db) |s| self.allocator.free(s);
        if (self.hosts) |s| self.allocator.free(s);

        for (self.dns_rr_ip) |s| self.allocator.free(s);
        if (self.dns_rr_ip.len > 0) self.allocator.free(self.dns_rr_ip);

        if (self.h3_profile) |s| self.allocator.free(s);
        if (self.log_file) |s| self.allocator.free(s);
        if (self.log_dir) |s| self.allocator.free(s);
        if (self.log_level) |s| self.allocator.free(s);
        if (self.log_rotation_period) |s| self.allocator.free(s);
        if (self.log_dns_match) |s| self.allocator.free(s);
        if (self.log_dns_result) |s| self.allocator.free(s);

        for (self.cache_ignore) |s| self.allocator.free(s);
        if (self.cache_ignore.len > 0) self.allocator.free(self.cache_ignore);

        if (self.dot_port.len > 0) self.allocator.free(self.dot_port);
        if (self.doh_port.len > 0) self.allocator.free(self.doh_port);
        if (self.doh3_port.len > 0) self.allocator.free(self.doh3_port);
        if (self.doq_port.len > 0) self.allocator.free(self.doq_port);

        if (self.doh_path_owned) {
            self.allocator.free(self.doh_path);
        }
        if (self.cert_file) |s| self.allocator.free(s);
        if (self.key_file) |s| self.allocator.free(s);
        if (self.ca_certs) |s| self.allocator.free(s);

        for (self.cert_pairs) |cp| {
            self.allocator.free(cp.cert);
            if (cp.key) |k| self.allocator.free(k);
        }
        if (self.cert_pairs.len > 0) self.allocator.free(self.cert_pairs);

        for (self.groups) |s| self.allocator.free(s);
        if (self.groups.len > 0) self.allocator.free(self.groups);
        for (self.group_upstream) |s| self.allocator.free(s);
        if (self.group_upstream.len > 0) self.allocator.free(self.group_upstream);
        for (self.group_dnl) |s| self.allocator.free(s);
        if (self.group_dnl.len > 0) self.allocator.free(self.group_dnl);
        for (self.group_sets) |s| self.allocator.free(s);
        if (self.group_sets.len > 0) self.allocator.free(self.group_sets);
    }

    fn resolveCliPath(allocator: std.mem.Allocator, path: []const u8, workspace: []const u8) ![]const u8 {
        if (path.len == 0 or path[0] == '/' or std.mem.eql(u8, path, "-") or std.mem.startsWith(u8, path, "inline:")) return path;
        var clean_path = path;
        while (std.mem.startsWith(u8, clean_path, "./")) {
            clean_path = clean_path[2..];
        }
        const resolved = if (std.mem.eql(u8, workspace, "/"))
            try std.fmt.allocPrint(allocator, "/{s}", .{clean_path})
        else
            try std.fmt.allocPrint(allocator, "{s}/{s}", .{ workspace, clean_path });
        allocator.free(path);
        return resolved;
    }

    fn resolveCliPathRange(allocator: std.mem.Allocator, paths: [][]const u8, workspace: []const u8) !void {
        for (paths, 0..) |p, i| {
            paths[i] = try resolveCliPath(allocator, p, workspace);
        }
    }

    fn resolveCliUpstreamListCaPaths(allocator: std.mem.Allocator, servers_csv: []const u8, workspace: []const u8) ![]const u8 {
        if (std.mem.indexOf(u8, servers_csv, "ca=") == null and std.mem.indexOf(u8, servers_csv, "ca_certs=") == null) {
            return servers_csv;
        }
        var out = std.ArrayListUnmanaged(u8).empty;
        defer out.deinit(allocator);

        var idx: usize = 0;
        var first = true;
        while (idx < servers_csv.len) {
            const start = idx;
            var in_opts = false;
            while (idx < servers_csv.len) : (idx += 1) {
                const ch = servers_csv[idx];
                if (ch == '#' or ch == '|') {
                    in_opts = true;
                } else if (ch == ',' and !in_opts) {
                    break;
                }
            }
            const token = std.mem.trim(u8, servers_csv[start..idx], " \t");
            if (idx < servers_csv.len and servers_csv[idx] == ',') idx += 1;
            if (token.len == 0) continue;

            const dup_tok = try allocator.dupe(u8, token);
            const resolved_tok = config.resolveServerCaPath(allocator, dup_tok, workspace);
            defer allocator.free(resolved_tok);

            if (!first) try out.append(allocator, ',');
            first = false;
            try out.appendSlice(allocator, resolved_tok);
        }
        const new_csv = try out.toOwnedSlice(allocator);
        allocator.free(servers_csv);
        return new_csv;
    }

    fn resolveCliGroupUpstreamCaPaths(allocator: std.mem.Allocator, entries: [][]const u8, workspace: []const u8) !void {
        for (entries, 0..) |entry, i| {
            if (std.mem.indexOf(u8, entry, "ca=") == null and std.mem.indexOf(u8, entry, "ca_certs=") == null) continue;
            if (std.mem.indexOfAny(u8, entry, "=:")) |sep| {
                const gname = entry[0..sep];
                const sep_ch = entry[sep];
                const srv_part = try allocator.dupe(u8, entry[sep + 1 ..]);
                errdefer allocator.free(srv_part);
                const resolved_srv = try resolveCliUpstreamListCaPaths(allocator, srv_part, workspace);
                defer allocator.free(resolved_srv);
                const new_entry = try std.fmt.allocPrint(allocator, "{s}{c}{s}", .{ gname, sep_ch, resolved_srv });
                allocator.free(entry);
                entries[i] = new_entry;
            }
        }
    }

    fn resolveCliGroupDnl(allocator: std.mem.Allocator, entries: [][]const u8, workspace: []const u8) !void {
        for (entries, 0..) |entry, i| {
            var sep_idx = std.mem.indexOfScalar(u8, entry, '=');
            if (sep_idx == null) {
                sep_idx = std.mem.indexOfScalar(u8, entry, ':');
            }
            if (sep_idx) |eq| {
                const tag_name = entry[0..eq];
                const file_path = entry[eq + 1 ..];
                if (file_path.len > 0 and file_path[0] != '/' and !std.mem.startsWith(u8, file_path, "inline:")) {
                    const new_entry = try std.fmt.allocPrint(allocator, "{s}={s}/{s}", .{ tag_name, workspace, file_path });
                    allocator.free(entry);
                    entries[i] = new_entry;
                } else if (entry[eq] == ':') {
                    const new_entry = try std.fmt.allocPrint(allocator, "{s}={s}", .{ tag_name, file_path });
                    allocator.free(entry);
                    entries[i] = new_entry;
                }
            }
        }
    }

    fn resolveCliUpstreamRuleEntries(allocator: std.mem.Allocator, entries: [][]const u8, workspace: []const u8) !void {
        for (entries, 0..) |entry, i| {
            if (std.mem.lastIndexOfScalar(u8, entry, '@')) |at_idx| {
                const file_spec = entry[0..at_idx];
                const tag_part = entry[at_idx + 1 ..];
                if (file_spec.len > 0 and file_spec[0] != '/' and !std.mem.startsWith(u8, file_spec, "inline:")) {
                    const new_entry = try std.fmt.allocPrint(allocator, "{s}/{s}@{s}", .{ workspace, file_spec, tag_part });
                    allocator.free(entry);
                    entries[i] = new_entry;
                }
            } else if (std.mem.indexOfScalar(u8, entry, '=')) |eq| {
                const tag_part = entry[0..eq];
                const file_spec = entry[eq + 1 ..];
                if (file_spec.len > 0 and file_spec[0] != '/' and !std.mem.startsWith(u8, file_spec, "inline:")) {
                    const new_entry = try std.fmt.allocPrint(allocator, "{s}={s}/{s}", .{ tag_part, workspace, file_spec });
                    allocator.free(entry);
                    entries[i] = new_entry;
                }
            } else if (!std.mem.startsWith(u8, entry, "inline:") and std.mem.indexOfScalar(u8, entry, ':') != null) {
                const colon = std.mem.indexOfScalar(u8, entry, ':').?;
                const tag_part = entry[0..colon];
                const file_spec = entry[colon + 1 ..];
                if (file_spec.len > 0 and file_spec[0] != '/' and !std.mem.startsWith(u8, file_spec, "inline:")) {
                    const new_entry = try std.fmt.allocPrint(allocator, "{s}:{s}/{s}", .{ tag_part, workspace, file_spec });
                    allocator.free(entry);
                    entries[i] = new_entry;
                }
            } else if (std.mem.lastIndexOfScalar(u8, entry, ',')) |comma| {
                const file_spec = entry[0..comma];
                const tag_part = entry[comma + 1 ..];
                if (file_spec.len > 0 and file_spec[0] != '/' and !std.mem.startsWith(u8, file_spec, "inline:")) {
                    const new_entry = try std.fmt.allocPrint(allocator, "{s}/{s},{s}", .{ workspace, file_spec, tag_part });
                    allocator.free(entry);
                    entries[i] = new_entry;
                }
            } else {
                entries[i] = try resolveCliPath(allocator, entry, workspace);
            }
        }
    }

    fn pathExists(path: []const u8) bool {
        if (path.len == 0) return false;
        var buf: [1024:0]u8 = undefined;
        if (path.len < buf.len) {
            @memcpy(buf[0..path.len], path);
            buf[path.len] = 0;
            const res = os_compat.linux.open(&buf, .{ .ACCMODE = .RDONLY }, 0);
            const signed: isize = @bitCast(res);
            if (signed >= 0) {
                _ = os_compat.linux.close(@intCast(signed));
                return true;
            }
            return false;
        }
        const alloc_z = std.heap.c_allocator.allocSentinel(u8, path.len, 0) catch return false;
        defer std.heap.c_allocator.free(alloc_z);
        @memcpy(alloc_z[0..path.len], path);
        const res = os_compat.linux.open(alloc_z.ptr, .{ .ACCMODE = .RDONLY }, 0);
        const signed: isize = @bitCast(res);
        if (signed >= 0) {
            _ = os_compat.linux.close(@intCast(signed));
            return true;
        }
        return false;
    }

    pub fn isReservedGroupName(name: []const u8) bool {
        const reserved = [_][]const u8{
            "direct",
            "proxy",
            "adblock",
            "block",
            "none",
            "hosts",
            "chn",
            "gfw",
            "polar",
            "trust",
        };
        for (reserved) |r| {
            if (std.mem.eql(u8, name, r)) return true;
        }
        return false;
    }

    pub fn validate(self: *Opt) !void {
        if (self.workspace == null) {
            if (std.c.getenv("POLARDNS_WORKSPACE")) |env_ws| {
                const env_str = std.mem.span(env_ws);
                if (env_str.len > 0) {
                    self.workspace = try self.allocator.dupe(u8, env_str);
                }
            }
        }

        if (self.bind_interfaces and self.bind_dynamic) {
            return error.MutuallyExclusiveOptions;
        }
        if (self.tls_bind_interfaces and self.tls_bind_dynamic) {
            return error.MutuallyExclusiveOptions;
        }
        if (self.cache_refresh) |r| {
            if (r > 100) {
                std.debug.print("Error: --cache-refresh ({d}) must be <= 100\n", .{r});
                return error.InvalidCacheConfig;
            }
        }
        if (self.cache_min_ttl != null and self.cache_max_ttl != null and self.cache_min_ttl.? > self.cache_max_ttl.?) {
            std.debug.print("Error: --cache-min-ttl ({d}) cannot exceed --cache-max-ttl ({d})\n", .{ self.cache_min_ttl.?, self.cache_max_ttl.? });
            return error.InvalidCacheConfig;
        }

        // Validate group names
        for (self.groups) |g| {
            if (isReservedGroupName(g)) {
                return error.ReservedGroupName;
            }
        }
        if (self.parsed_config) |cfg| {
            for (cfg.custom_groups) |g| {
                if (isReservedGroupName(g.name)) {
                    return error.ReservedGroupName;
                }
            }
        }

        // Validate fallback DNS uses plain UDP/TCP only (bootstrap resolver)
        if (self.fallback_dns) |fb| {
            var it = std.mem.splitScalar(u8, fb, ',');
            while (it.next()) |raw_srv| {
                const srv = std.mem.trim(u8, raw_srv, " \t");
                if (srv.len == 0) continue;
                if (std.mem.indexOf(u8, srv, "://")) |_| {
                    if (!std.mem.startsWith(u8, srv, "udp://") and !std.mem.startsWith(u8, srv, "tcp://")) {
                        std.debug.print("Error: --fallback-dns '{s}' must be plain UDP or TCP (no encrypted/hostname transport)\n", .{srv});
                        return error.InvalidFallbackUpstream;
                    }
                }
            }
        }

        // Tag aliases
        if (std.mem.eql(u8, self.default_tag, "chn") or std.mem.eql(u8, self.default_tag, "polar")) {
            if (self.default_tag_owned) self.allocator.free(self.default_tag);
            self.default_tag = "direct";
            self.default_tag_owned = false;
        } else if (std.mem.eql(u8, self.default_tag, "gfw") or std.mem.eql(u8, self.default_tag, "trust")) {
            if (self.default_tag_owned) self.allocator.free(self.default_tag);
            self.default_tag = "proxy";
            self.default_tag_owned = false;
        }

        if (std.ascii.eqlIgnoreCase(self.default_tag, "adblock") or
            std.ascii.eqlIgnoreCase(self.default_tag, "block") or
            std.ascii.eqlIgnoreCase(self.default_tag, "hosts") or
            std.ascii.eqlIgnoreCase(self.default_tag, "none"))
        {
            std.debug.print("Error: '{s}' cannot be used as default_tag\n", .{self.default_tag});
            return error.InvalidDefaultTag;
        }
        if (!std.ascii.eqlIgnoreCase(self.default_tag, "direct") and
            !std.ascii.eqlIgnoreCase(self.default_tag, "proxy"))
        {
            var custom_defined = false;
            var custom_has_upstreams = false;
            if (self.parsed_config) |cfg_chk| {
                for (cfg_chk.custom_groups) |cg| {
                    if (std.mem.eql(u8, cg.name, self.default_tag)) {
                        custom_defined = true;
                        if (cg.servers.len > 0) custom_has_upstreams = true;
                        break;
                    }
                }
            }
            for (self.groups) |g| {
                if (std.mem.eql(u8, g, self.default_tag)) {
                    custom_defined = true;
                    break;
                }
            }
            for (self.group_upstream) |gu| {
                if (std.mem.indexOfAny(u8, gu, "=:")) |sep| {
                    if (std.mem.eql(u8, gu[0..sep], self.default_tag) and gu[sep + 1 ..].len > 0) {
                        custom_defined = true;
                        custom_has_upstreams = true;
                        break;
                    }
                }
            }
            if (!custom_defined) {
                std.debug.print("Error: Default tag '{s}' is not a defined upstream group\n", .{self.default_tag});
                return error.UndefinedRuleTag;
            }
            if (!custom_has_upstreams) {
                std.debug.print("Error: Custom group '{s}' has no upstream servers configured\n", .{self.default_tag});
                return error.NoUpstreamsConfigured;
            }
        }

        // Structured config validations (matching Rust Opt::parse)
        if (self.parsed_config) |cfg| {
            const listeners_empty = self.bind_addr.len == 0 and
                self.bind_port.len == 0 and
                self.listen.len == 0 and
                !self.enable_dot and
                !self.enable_doh and
                !self.enable_doh3 and
                !self.enable_doq;
            if (listeners_empty) {
                std.debug.print("Error: No listener configured. Set bind_addr+bind_port or listen.\n", .{});
                return error.NoListenersConfigured;
            }

            if (self.direct_dns == null and self.proxy_dns == null) {
                std.debug.print("Error: At least one of upstreams.direct or upstreams.proxy must be configured\n", .{});
                return error.NoUpstreamsConfigured;
            }

            if (cfg.adblock_url_missing_path) {
                std.debug.print("Error: Adblock rule referencing URL must specify a local path\n", .{});
                return error.RuleUrlWithoutPath;
            }

            var default_rule_count: usize = 0;
            for (cfg.rules) |r| {
                const checkGroupTagDefined = struct {
                    fn check(opt_self: *const Opt, cfg_ref: config.ConfigFile, tname: []const u8, allow_adblock: bool) !void {
                        const is_builtin = std.mem.eql(u8, tname, "direct") or
                            std.mem.eql(u8, tname, "proxy") or
                            (allow_adblock and (std.mem.eql(u8, tname, "adblock") or std.mem.eql(u8, tname, "block"))) or
                            std.mem.eql(u8, tname, "polar") or
                            std.mem.eql(u8, tname, "chn") or
                            std.mem.eql(u8, tname, "gfw") or
                            std.mem.eql(u8, tname, "trust");
                        if (is_builtin) return;

                        var is_custom = false;
                        var has_upstreams = false;
                        for (cfg_ref.custom_groups) |cg| {
                            if (std.mem.eql(u8, cg.name, tname)) {
                                is_custom = true;
                                if (cg.servers.len > 0) has_upstreams = true;
                                break;
                            }
                        }
                        for (opt_self.groups) |g| {
                            if (std.mem.eql(u8, g, tname)) {
                                is_custom = true;
                                break;
                            }
                        }
                        for (opt_self.group_upstream) |gu| {
                            if (std.mem.indexOfAny(u8, gu, "=:")) |sep| {
                                if (std.mem.eql(u8, gu[0..sep], tname) and gu[sep + 1 ..].len > 0) {
                                    is_custom = true;
                                    has_upstreams = true;
                                    break;
                                }
                            }
                        }
                        if (!is_custom) {
                            std.debug.print("Error: Tag '{s}' in rules must be a defined upstream group\n", .{tname});
                            return error.UndefinedRuleTag;
                        }
                        if (!has_upstreams) {
                            std.debug.print("Error: Custom group '{s}' has no upstream servers configured\n", .{tname});
                            return error.NoUpstreamsConfigured;
                        }
                    }
                }.check;

                if (r.rule_type == .Default) {
                    default_rule_count += 1;
                    if (std.ascii.eqlIgnoreCase(r.tag, "adblock") or
                        std.ascii.eqlIgnoreCase(r.tag, "block") or
                        std.ascii.eqlIgnoreCase(r.tag, "hosts") or
                        std.ascii.eqlIgnoreCase(r.tag, "none"))
                    {
                        std.debug.print("Error: '{s}' cannot be used as default tag\n", .{r.tag});
                        return error.InvalidDefaultTag;
                    }
                    try checkGroupTagDefined(self, cfg, r.tag, false);
                } else {
                    try checkGroupTagDefined(self, cfg, r.tag, true);
                    if (r.url != null and r.path == null) {
                        std.debug.print("Error: Upstream rule referencing URL '{s}' must specify a local path\n", .{r.url.?});
                        return error.RuleUrlWithoutPath;
                    }
                    if (r.path) |p| {
                        if (r.url == null and !std.mem.startsWith(u8, p, "inline:") and !pathExists(p)) {
                            std.debug.print("Error: Rule file not found: '{s}'\n", .{p});
                            return error.RuleFileNotFound;
                        }
                    }
                }
            }
            if (default_rule_count > 1) {
                std.debug.print("Error: Multiple type = 'default' rules are not allowed.\n", .{});
                return error.MultipleDefaultRules;
            }

            for (cfg.adblock) |ab| {
                var is_web_target = false;
                for (cfg.web_rules) |w| {
                    if (std.mem.eql(u8, w.path, ab)) {
                        is_web_target = true;
                        break;
                    }
                }
                if (!is_web_target and !std.mem.startsWith(u8, ab, "inline:") and !pathExists(ab)) {
                    std.debug.print("Error: Adblock rule file not found: '{s}'\n", .{ab});
                    return error.RuleFileNotFound;
                }
            }
        }

        // Resolve CLI paths against workspace if configured (skip config-merged paths already resolved by ConfigFile)
        if (self.workspace) |ws| {
            if (!self.bind_addr_from_config) {
                for (self.bind_addr) |*addr| addr.* = config.resolveUnixEndpointPath(self.allocator, addr.*, ws);
            }
            if (!self.listen_from_config) {
                for (self.listen) |*ep| ep.* = config.resolveUnixEndpointPath(self.allocator, ep.*, ws);
            }
            try resolveCliPathRange(self.allocator, self.chnlist_file, ws);
            try resolveCliPathRange(self.allocator, self.gfwlist_file, ws);
            const ab_cli_end = @min(self.cli_adblock_count, self.adblock_file.len);
            try resolveCliPathRange(self.allocator, self.adblock_file[0..ab_cli_end], ws);
            try resolveCliPathRange(self.allocator, self.upstream_rule_files, ws);
            try resolveCliUpstreamRuleEntries(self.allocator, self.upstream_rule_entries, ws);
            if (!self.hosts_from_config) {
                if (self.hosts) |h| self.hosts = try resolveCliPath(self.allocator, h, ws);
            }
            if (!self.cache_db_from_config) {
                if (self.cache_db) |cd| self.cache_db = try resolveCliPath(self.allocator, cd, ws);
            }
            if (!self.cert_file_from_config) {
                if (self.cert_file) |cf| self.cert_file = try resolveCliPath(self.allocator, cf, ws);
            }
            if (!self.key_file_from_config) {
                if (self.key_file) |kf| self.key_file = try resolveCliPath(self.allocator, kf, ws);
            }
            if (!self.ca_certs_from_config) {
                if (self.ca_certs) |cc| self.ca_certs = try resolveCliPath(self.allocator, cc, ws);
            }
            if (!self.log_file_from_config) {
                if (self.log_file) |lf| self.log_file = try resolveCliPath(self.allocator, lf, ws);
            }
            if (!self.log_dir_from_config) {
                if (self.log_dir) |ld| self.log_dir = try resolveCliPath(self.allocator, ld, ws);
            }
            if (!self.log_dns_match_from_config) {
                if (self.log_dns_match) |ldm| self.log_dns_match = try resolveCliPath(self.allocator, ldm, ws);
            }
            if (!self.log_dns_result_from_config) {
                if (self.log_dns_result) |ldr| self.log_dns_result = try resolveCliPath(self.allocator, ldr, ws);
            }
            try resolveCliGroupDnl(self.allocator, self.group_dnl, ws);
            if (!self.direct_dns_from_config) {
                if (self.direct_dns) |dd| self.direct_dns = try resolveCliUpstreamListCaPaths(self.allocator, dd, ws);
            }
            if (!self.proxy_dns_from_config) {
                if (self.proxy_dns) |pd| self.proxy_dns = try resolveCliUpstreamListCaPaths(self.allocator, pd, ws);
            }
            if (!self.fallback_dns_from_config) {
                if (self.fallback_dns) |fd| self.fallback_dns = try resolveCliUpstreamListCaPaths(self.allocator, fd, ws);
            }
            try resolveCliGroupUpstreamCaPaths(self.allocator, self.group_upstream, ws);
            if (!self.cert_pairs_from_config) {
                for (self.cert_pairs) |*cp| {
                    cp.cert = try resolveCliPath(self.allocator, cp.cert, ws);
                    if (cp.key) |k| {
                        cp.key = try resolveCliPath(self.allocator, k, ws);
                    }
                }
            }
        }

        // Apply defaults if still empty
        if (self.bind_addr.len == 0 and self.listen.len == 0) {
            var arr = try self.allocator.alloc([]const u8, 1);
            arr[0] = try self.allocator.dupe(u8, "127.0.0.1");
            self.bind_addr = arr;
        }

        if (self.bind_port.len == 0 and self.listen.len == 0) {
            var arr = try self.allocator.alloc(u16, 1);
            arr[0] = 53;
            self.bind_port = arr;
        }

        if (self.enable_dot and self.dot_port.len == 0) {
            const arr = try self.allocator.alloc(u16, 1);
            arr[0] = 853;
            self.dot_port = arr;
        }
        if (self.enable_doq and self.doq_port.len == 0) {
            const arr = try self.allocator.alloc(u16, 1);
            arr[0] = 853;
            self.doq_port = arr;
        }
        if (self.enable_doh and self.doh_port.len == 0) {
            const arr = try self.allocator.alloc(u16, 1);
            arr[0] = 443;
            self.doh_port = arr;
        }
        if (self.enable_doh3 and self.doh3_port.len == 0) {
            const arr = try self.allocator.alloc(u16, 1);
            arr[0] = 443;
            self.doh3_port = arr;
        }
    }

    fn normalizeGroupEntry(allocator: std.mem.Allocator, entry: []const u8) ![]u8 {
        var sep_pos: ?usize = null;
        for (entry, 0..) |c, idx| {
            if (c == '=' or c == ':') {
                sep_pos = idx;
                break;
            }
        }
        if (sep_pos) |pos| {
            if (entry[pos] == ':') {
                const tag_name = entry[0..pos];
                const val_part = entry[pos + 1 ..];
                return try std.fmt.allocPrint(allocator, "{s}={s}", .{ tag_name, val_part });
            }
        }
        return try allocator.dupe(u8, entry);
    }

    fn appendDupedStr(allocator: std.mem.Allocator, list: *std.ArrayListUnmanaged([]const u8), s: []const u8) !void {
        const duped = try allocator.dupe(u8, s);
        errdefer allocator.free(duped);
        try list.append(allocator, duped);
    }

    fn appendOwnedStr(allocator: std.mem.Allocator, list: *std.ArrayListUnmanaged([]const u8), s: []const u8) !void {
        errdefer allocator.free(s);
        try list.append(allocator, s);
    }

    fn dupeStringSlice(allocator: std.mem.Allocator, src: []const []const u8) ![][]const u8 {
        var arr = try allocator.alloc([]const u8, src.len);
        var init_count: usize = 0;
        errdefer {
            for (arr[0..init_count]) |s| allocator.free(s);
            allocator.free(arr);
        }
        for (src, 0..) |s, idx| {
            arr[idx] = try allocator.dupe(u8, s);
            init_count += 1;
        }
        return arr;
    }

    fn appendCommaSplit(allocator: std.mem.Allocator, list: *std.ArrayListUnmanaged([]const u8), raw: []const u8) !void {
        var it = std.mem.splitScalar(u8, raw, ',');
        while (it.next()) |item| {
            const trimmed = std.mem.trim(u8, item, " \t");
            if (trimmed.len > 0) {
                try appendDupedStr(allocator, list, trimmed);
            }
        }
    }

    fn freeAndAssignOptStr(allocator: std.mem.Allocator, target: *?[]const u8, new_val: []const u8) !void {
        const duped = try allocator.dupe(u8, new_val);
        if (target.*) |old| allocator.free(old);
        target.* = duped;
    }

    fn appendCertPairs(allocator: std.mem.Allocator, list: *std.ArrayListUnmanaged(config.CertPair), cp_str: []const u8) !void {
        var pair_it = std.mem.splitScalar(u8, cp_str, ';');
        while (pair_it.next()) |raw_pair| {
            const pair = std.mem.trim(u8, raw_pair, " \t");
            if (pair.len == 0) continue;
            if (std.mem.indexOfScalar(u8, pair, ',')) |comma| {
                const cert = std.mem.trim(u8, pair[0..comma], " \t");
                const key = std.mem.trim(u8, pair[comma + 1 ..], " \t");
                if (cert.len == 0) continue;
                const cert_dup = try allocator.dupe(u8, cert);
                errdefer allocator.free(cert_dup);
                const key_dup = if (key.len > 0) try allocator.dupe(u8, key) else null;
                errdefer if (key_dup) |k| allocator.free(k);
                try list.append(allocator, .{
                    .cert = cert_dup,
                    .key = key_dup,
                });
            } else {
                const cert_dup = try allocator.dupe(u8, pair);
                errdefer allocator.free(cert_dup);
                try list.append(allocator, .{
                    .cert = cert_dup,
                    .key = null,
                });
            }
        }
    }

    fn shortFlagCanonical(ch: u8) ?struct { long: []const u8, takes_val: bool, optional_val: bool = false } {
        return switch (ch) {
            'h' => .{ .long = "--help", .takes_val = false },
            'V' => .{ .long = "--version", .takes_val = false },
            'z' => .{ .long = "--bind-interfaces", .takes_val = false },
            'r' => .{ .long = "--reuse-port", .takes_val = false },
            'M' => .{ .long = "--chnlist-first", .takes_val = false },
            'n' => .{ .long = "--noip-as-chnip", .takes_val = false },
            'f' => .{ .long = "--fair-mode", .takes_val = false },
            'v' => .{ .long = "--verbose", .takes_val = false },
            'C' => .{ .long = "--config", .takes_val = true },
            'w' => .{ .long = "--workspace", .takes_val = true },
            'b', 'a' => .{ .long = "--bind-addr", .takes_val = true },
            'p', 'l' => .{ .long = "--bind-port", .takes_val = true },
            'L' => .{ .long = "--listen", .takes_val = true },
            'i' => .{ .long = "--interface", .takes_val = true },
            'I' => .{ .long = "--except-interface", .takes_val = true },
            'c' => .{ .long = "--direct-dns", .takes_val = true },
            't' => .{ .long = "--proxy-dns", .takes_val = true },
            'B' => .{ .long = "--adblock", .takes_val = true },
            'm' => .{ .long = "--chnlist-file", .takes_val = true },
            'g' => .{ .long = "--gfwlist-file", .takes_val = true },
            'd' => .{ .long = "--default-tag", .takes_val = true },
            'A' => .{ .long = "--proxy-sets", .takes_val = true },
            'o' => .{ .long = "--timeout-sec", .takes_val = true },
            'N' => .{ .long = "--no-ipv6", .takes_val = true, .optional_val = true },
            else => null,
        };
    }

    pub fn parseArgsRaw(allocator: std.mem.Allocator, args: []const []const u8) !Opt {
        var opt = Opt{ .allocator = allocator };
        errdefer opt.deinit();

        var bind_addrs = std.ArrayListUnmanaged([]const u8).empty;
        defer bind_addrs.deinit(allocator);
        var bind_ports = std.ArrayListUnmanaged(u16).empty;
        defer bind_ports.deinit(allocator);
        var listen_list = std.ArrayListUnmanaged([]const u8).empty;
        defer listen_list.deinit(allocator);
        var iface_list = std.ArrayListUnmanaged([]const u8).empty;
        defer iface_list.deinit(allocator);
        var except_iface_list = std.ArrayListUnmanaged([]const u8).empty;
        defer except_iface_list.deinit(allocator);
        var tls_iface_list = std.ArrayListUnmanaged([]const u8).empty;
        defer tls_iface_list.deinit(allocator);
        var tls_except_iface_list = std.ArrayListUnmanaged([]const u8).empty;
        defer tls_except_iface_list.deinit(allocator);
        var tls_bind_addr_list = std.ArrayListUnmanaged([]const u8).empty;
        defer tls_bind_addr_list.deinit(allocator);

        var adblock_list = std.ArrayListUnmanaged([]const u8).empty;
        defer adblock_list.deinit(allocator);
        var chnlist_list = std.ArrayListUnmanaged([]const u8).empty;
        defer chnlist_list.deinit(allocator);
        var gfwlist_list = std.ArrayListUnmanaged([]const u8).empty;
        defer gfwlist_list.deinit(allocator);
        var direct_sets_list = std.ArrayListUnmanaged([]const u8).empty;
        defer direct_sets_list.deinit(allocator);
        var proxy_sets_list = std.ArrayListUnmanaged([]const u8).empty;
        defer proxy_sets_list.deinit(allocator);
        var dns_rr_ip_list = std.ArrayListUnmanaged([]const u8).empty;
        defer dns_rr_ip_list.deinit(allocator);

        var dot_ports = std.ArrayListUnmanaged(u16).empty;
        defer dot_ports.deinit(allocator);
        var doh_ports = std.ArrayListUnmanaged(u16).empty;
        defer doh_ports.deinit(allocator);
        var doh3_ports = std.ArrayListUnmanaged(u16).empty;
        defer doh3_ports.deinit(allocator);
        var doq_ports = std.ArrayListUnmanaged(u16).empty;
        defer doq_ports.deinit(allocator);

        var filter_qtype_list = std.ArrayListUnmanaged(u16).empty;
        defer filter_qtype_list.deinit(allocator);
        var cache_ignore_list = std.ArrayListUnmanaged([]const u8).empty;
        defer cache_ignore_list.deinit(allocator);
        var cert_pairs_list = std.ArrayListUnmanaged(config.CertPair).empty;
        defer cert_pairs_list.deinit(allocator);
        var groups_list = std.ArrayListUnmanaged([]const u8).empty;
        defer groups_list.deinit(allocator);
        var group_upstream_list = std.ArrayListUnmanaged([]const u8).empty;
        defer group_upstream_list.deinit(allocator);
        var group_dnl_list = std.ArrayListUnmanaged([]const u8).empty;
        defer group_dnl_list.deinit(allocator);
        var group_sets_list = std.ArrayListUnmanaged([]const u8).empty;
        defer group_sets_list.deinit(allocator);
        var upstream_rule_files_list = std.ArrayListUnmanaged([]const u8).empty;
        defer upstream_rule_files_list.deinit(allocator);
        var upstream_rule_entries_list = std.ArrayListUnmanaged([]const u8).empty;
        defer upstream_rule_entries_list.deinit(allocator);

        errdefer {
            const str_lists = [_]*std.ArrayListUnmanaged([]const u8){
                &bind_addrs,          &listen_list,               &iface_list,         &except_iface_list,
                &tls_iface_list,      &tls_except_iface_list,     &tls_bind_addr_list, &adblock_list,
                &chnlist_list,        &gfwlist_list,              &direct_sets_list,   &proxy_sets_list,
                &dns_rr_ip_list,      &cache_ignore_list,         &groups_list,        &group_upstream_list,
                &group_dnl_list,      &group_sets_list,           &upstream_rule_files_list,
                &upstream_rule_entries_list,
            };
            for (str_lists) |lst| {
                for (lst.items) |item| allocator.free(item);
            }
            for (cert_pairs_list.items) |cp| {
                allocator.free(cp.cert);
                if (cp.key) |k| allocator.free(k);
            }
        }

        var warned_noip = false;
        var warned_fair = false;
        var warned_verdict = false;
        var warned_timeout_sec = false;

        var i: usize = 0;
        while (i < args.len) : (i += 1) {
            const arg = args[i];

            // Handle grouped / attached POSIX short flags: `-vr`, `-vl 1054`, `-l1054`, `-b=127.0.0.1`
            var short_tokens_buf: [64]struct { key: []const u8, val: ?[]const u8 } = undefined;
            var short_tokens_len: usize = 0;
            var is_short_arg = false;

            if (arg.len >= 2 and arg[0] == '-' and arg[1] != '-') {
                is_short_arg = true;
                var j: usize = 1;
                while (j < arg.len) : (j += 1) {
                    const spec = shortFlagCanonical(arg[j]) orelse return error.InvalidOption;
                    if (!spec.takes_val) {
                        if (short_tokens_len >= short_tokens_buf.len) return error.InvalidOption;
                        short_tokens_buf[short_tokens_len] = .{ .key = spec.long, .val = null };
                        short_tokens_len += 1;
                    } else {
                        var attached_val: ?[]const u8 = null;
                        if (j + 1 < arg.len) {
                            const rest = arg[j + 1 ..];
                            attached_val = if (rest[0] == '=') rest[1..] else rest;
                        } else if (spec.optional_val) {
                            if (i + 1 < args.len and args[i + 1].len > 0 and args[i + 1][0] != '-') {
                                i += 1;
                                attached_val = args[i];
                            }
                        } else if (i + 1 < args.len) {
                            i += 1;
                            attached_val = args[i];
                        }
                        if (short_tokens_len >= short_tokens_buf.len) return error.InvalidOption;
                        short_tokens_buf[short_tokens_len] = .{ .key = spec.long, .val = attached_val };
                        short_tokens_len += 1;
                        break;
                    }
                }
            }

            if (!is_short_arg) {
                if (std.mem.indexOfScalar(u8, arg, '=')) |eq| {
                    short_tokens_buf[0] = .{ .key = arg[0..eq], .val = arg[eq + 1 ..] };
                } else {
                    short_tokens_buf[0] = .{ .key = arg, .val = null };
                }
                short_tokens_len = 1;
            }

            for (short_tokens_buf[0..short_tokens_len]) |tok| {
                const key = tok.key;
                const val = tok.val;

                if (std.mem.eql(u8, key, "--help")) {
                    opt.help_requested = true;
                    return opt;
                }
                if (std.mem.eql(u8, key, "--version")) {
                    opt.version_requested = true;
                    return opt;
                }

                if (std.mem.eql(u8, key, "--config")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |path| try freeAndAssignOptStr(allocator, &opt.config_file, path);
                } else if (std.mem.eql(u8, key, "--workspace")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |path| try freeAndAssignOptStr(allocator, &opt.workspace, path);
                } else if (std.mem.eql(u8, key, "--user-agent") or std.mem.eql(u8, key, "--user_agent")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |ua| {
                        const duped = try allocator.dupe(u8, ua);
                        if (opt.user_agent_owned) allocator.free(opt.user_agent);
                        opt.user_agent = duped;
                        opt.user_agent_owned = true;
                        opt.user_agent_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--bind-addr") or std.mem.eql(u8, key, "--bind-address") or
                    std.mem.eql(u8, key, "--listen-address"))
                {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |addrs| try appendCommaSplit(allocator, &bind_addrs, addrs);
                } else if (std.mem.eql(u8, key, "--port") or std.mem.eql(u8, key, "--bind-port") or
                    std.mem.eql(u8, key, "--dns-port"))
                {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |ports| {
                        var it = std.mem.splitScalar(u8, ports, ',');
                        while (it.next()) |item| {
                            const trimmed = std.mem.trim(u8, item, " \t");
                            if (std.fmt.parseInt(u16, trimmed, 10)) |p| {
                                try bind_ports.append(allocator, p);
                            } else |_| {}
                        }
                    }
                } else if (std.mem.eql(u8, key, "--listen")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |l| try appendCommaSplit(allocator, &listen_list, l);
                } else if (std.mem.eql(u8, key, "--interface")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |iface| try appendCommaSplit(allocator, &iface_list, iface);
                } else if (std.mem.eql(u8, key, "--except-interface")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |iface| try appendCommaSplit(allocator, &except_iface_list, iface);
                } else if (std.mem.eql(u8, key, "--bind-interfaces")) {
                    opt.bind_interfaces = true;
                } else if (std.mem.eql(u8, key, "--bind-dynamic") or std.mem.eql(u8, key, "--bind")) {
                    opt.bind_dynamic = true;
                } else if (std.mem.eql(u8, key, "--no-ipv6-link-local")) {
                    opt.no_ipv6_link_local = true;
                } else if (std.mem.eql(u8, key, "--udp-only")) {
                    opt.udp_only = true;
                } else if (std.mem.eql(u8, key, "--reuse-port")) {
                    opt.reuse_port = true;
                } else if (std.mem.eql(u8, key, "--direct-dns") or std.mem.eql(u8, key, "--china-dns") or std.mem.eql(u8, key, "--polar-dns")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        const san = try sanitizeServerString(allocator, s);
                        if (opt.direct_dns) |old| allocator.free(old);
                        opt.direct_dns = san;
                    }
                } else if (std.mem.eql(u8, key, "--direct-dns-all") or std.mem.eql(u8, key, "--china-dns-all") or std.mem.eql(u8, key, "--polar-dns-all")) {
                    opt.direct_dns_all = true;
                } else if (std.mem.eql(u8, key, "--proxy-dns") or std.mem.eql(u8, key, "--trust-dns")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        const san = try sanitizeServerString(allocator, s);
                        if (opt.proxy_dns) |old| allocator.free(old);
                        opt.proxy_dns = san;
                    }
                } else if (std.mem.eql(u8, key, "--proxy-dns-all") or std.mem.eql(u8, key, "--trust-dns-all")) {
                    opt.proxy_dns_all = true;
                } else if (std.mem.eql(u8, key, "--fallback-dns")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        const san = try sanitizeServerString(allocator, s);
                        if (opt.fallback_dns) |old| allocator.free(old);
                        opt.fallback_dns = san;
                    }
                } else if (std.mem.eql(u8, key, "--fallback-dns-all")) {
                    opt.fallback_dns_all = true;
                } else if (std.mem.eql(u8, key, "--adblock")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |path| try appendCommaSplit(allocator, &adblock_list, path);
                } else if (std.mem.eql(u8, key, "--chnlist-file") or std.mem.eql(u8, key, "--directlist-file") or std.mem.eql(u8, key, "--polarlist-file")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |path| try appendCommaSplit(allocator, &chnlist_list, path);
                } else if (std.mem.eql(u8, key, "--gfwlist-file")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |path| try appendCommaSplit(allocator, &gfwlist_list, path);
                } else if (std.mem.eql(u8, key, "--default-tag")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |tag| {
                        const duped = try allocator.dupe(u8, tag);
                        if (opt.default_tag_owned) allocator.free(opt.default_tag);
                        opt.default_tag = duped;
                        opt.default_tag_owned = true;
                        opt.default_tag_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--direct-sets") or std.mem.eql(u8, key, "--chn-sets") or std.mem.eql(u8, key, "--add-tagchn-ip") or std.mem.eql(u8, key, "--polar-sets") or std.mem.eql(u8, key, "--add-tagdirect-ip") or std.mem.eql(u8, key, "--add-tagpolar-ip")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |sets| try appendCommaSplit(allocator, &direct_sets_list, sets);
                } else if (std.mem.eql(u8, key, "--chnlist-first") or std.mem.eql(u8, key, "--directlist-first") or std.mem.eql(u8, key, "--polarlist-first")) {
                    opt.chnlist_first = true;
                } else if (std.mem.eql(u8, key, "--noip-as-directip") or std.mem.eql(u8, key, "--noip-as-polarip") or std.mem.eql(u8, key, "--noip-as-chnip")) {
                    opt.noip_as_chnip = true;
                    if (!warned_noip) {
                        warned_noip = true;
                        std.debug.print("Warning: --noip-as-chnip / -n is deprecated and ignored in this version.\n", .{});
                    }
                } else if (std.mem.eql(u8, key, "--fair-mode")) {
                    opt.fair_mode = true;
                    if (!warned_fair) {
                        warned_fair = true;
                        std.debug.print("Warning: --fair-mode / -f is deprecated and ignored in this version.\n", .{});
                    }
                } else if (std.mem.eql(u8, key, "--proxy-sets") or std.mem.eql(u8, key, "--gfw-sets") or std.mem.eql(u8, key, "--add-taggfw-ip")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |sets| try appendCommaSplit(allocator, &proxy_sets_list, sets);
                } else if (std.mem.eql(u8, key, "--no-ipv6")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len and args[i + 1].len > 0 and args[i + 1][0] != '-') blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (opt.no_ipv6) |old| allocator.free(old);
                    opt.no_ipv6 = if (v) |s| try allocator.dupe(u8, s) else try allocator.dupe(u8, "all");
                } else if (std.mem.eql(u8, key, "--filter-qtype")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |types| {
                        var it = std.mem.splitScalar(u8, types, ',');
                        while (it.next()) |item| {
                            if (std.fmt.parseInt(u16, std.mem.trim(u8, item, " \t"), 10)) |qt| {
                                try filter_qtype_list.append(allocator, qt);
                            } else |_| {}
                        }
                    }
                } else if (std.mem.eql(u8, key, "--cache")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        opt.cache_size = std.fmt.parseInt(usize, s, 10) catch 0;
                        opt.cache_size_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--verdict-cache")) {
                    _ = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (!warned_verdict) {
                        warned_verdict = true;
                        std.debug.print("Warning: --verdict-cache and --verdict-cache-db are deprecated and ignored because verdict-based routing has been discarded.\n", .{});
                    }
                } else if (std.mem.eql(u8, key, "--cache-stale")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        opt.cache_stale = std.fmt.parseInt(i32, s, 10) catch 0;
                        opt.cache_stale_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--cache-refresh")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        if (std.fmt.parseInt(u32, s, 10)) |r| {
                            if (r > 100) return error.InvalidCacheConfig;
                            opt.cache_refresh = @intCast(r);
                        } else |_| {
                            opt.cache_refresh = null;
                        }
                    }
                } else if (std.mem.eql(u8, key, "--cache-nodata-ttl")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        opt.cache_nodata_ttl = std.fmt.parseInt(u32, s, 10) catch 60;
                        opt.cache_nodata_ttl_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--cache-min-ttl")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| opt.cache_min_ttl = std.fmt.parseInt(u32, s, 10) catch null;
                } else if (std.mem.eql(u8, key, "--cache-max-ttl")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| opt.cache_max_ttl = std.fmt.parseInt(u32, s, 10) catch null;
                } else if (std.mem.eql(u8, key, "--cache-db")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| try freeAndAssignOptStr(allocator, &opt.cache_db, s);
                } else if (std.mem.eql(u8, key, "--verdict-cache-db")) {
                    _ = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (!warned_verdict) {
                        warned_verdict = true;
                        std.debug.print("Warning: --verdict-cache and --verdict-cache-db are deprecated and ignored because verdict-based routing has been discarded.\n", .{});
                    }
                } else if (std.mem.eql(u8, key, "--cache-ignore")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |domains| try appendCommaSplit(allocator, &cache_ignore_list, domains);
                } else if (std.mem.eql(u8, key, "--hosts")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| try freeAndAssignOptStr(allocator, &opt.hosts, s);
                } else if (std.mem.eql(u8, key, "--dns-rr-ip")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| try appendDupedStr(allocator, &dns_rr_ip_list, s);
                } else if (std.mem.eql(u8, key, "--no-ipset-blacklist")) {
                    opt.no_ipset_blacklist = true;
                } else if (std.mem.eql(u8, key, "--timeout-sec")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (!warned_timeout_sec) {
                        warned_timeout_sec = true;
                        std.debug.print("Warning: --timeout-sec / -o is deprecated. Please use --timeout-ms instead.\n", .{});
                    }
                    if (v) |s| {
                        if (std.fmt.parseInt(u32, s, 10)) |sec| {
                            if (!opt.timeout_ms_flag_explicit) {
                                opt.timeout_ms = sec *| 1000;
                            }
                            opt.timeout_ms_explicit = true;
                        } else |_| {}
                    }
                } else if (std.mem.eql(u8, key, "--timeout-ms")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        opt.timeout_ms = std.fmt.parseInt(u32, s, 10) catch 1000;
                        opt.timeout_ms_explicit = true;
                        opt.timeout_ms_flag_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--tcp-idle-timeout-ms")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        opt.tcp_idle_timeout_ms = std.fmt.parseInt(u32, s, 10) catch 10000;
                        opt.tcp_idle_timeout_ms_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--quic-idle-timeout-ms")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        opt.quic_idle_timeout_ms = std.fmt.parseInt(u32, s, 10) catch 30000;
                        opt.quic_idle_timeout_ms_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--queue-timeout-ms") or std.mem.eql(u8, key, "--queue-timeout")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        opt.queue_timeout_ms = std.fmt.parseInt(u32, s, 10) catch 2000;
                        opt.queue_timeout_ms_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--max-concurrent-queries")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        opt.max_concurrent_queries = std.fmt.parseInt(usize, s, 10) catch 1000;
                        opt.max_concurrent_queries_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--max-client-connections")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        opt.max_client_connections = std.fmt.parseInt(usize, s, 10) catch 1024;
                        opt.max_client_connections_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--thread-stack-size")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        if (config.parseSize(s)) |sz| {
                            if (std.math.cast(usize, sz)) |usz| {
                                opt.thread_stack_size = usz;
                                opt.thread_stack_size_explicit = true;
                            }
                        }
                    }
                } else if (std.mem.eql(u8, key, "--h3-profile")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| try freeAndAssignOptStr(allocator, &opt.h3_profile, s);
                } else if (std.mem.eql(u8, key, "--h3-low-memory")) {
                    opt.h3_low_memory = true;
                } else if (std.mem.eql(u8, key, "--worker-threads") or std.mem.eql(u8, key, "--threads")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| opt.worker_threads = std.fmt.parseInt(usize, s, 10) catch null;
                } else if (std.mem.eql(u8, key, "--verbose")) {
                    opt.verbose = true;
                } else if (std.mem.eql(u8, key, "--log-level")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |ll| try freeAndAssignOptStr(allocator, &opt.log_level, ll);
                } else if (std.mem.eql(u8, key, "--log-file")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| try freeAndAssignOptStr(allocator, &opt.log_file, s);
                } else if (std.mem.eql(u8, key, "--log-dir")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| try freeAndAssignOptStr(allocator, &opt.log_dir, s);
                } else if (std.mem.eql(u8, key, "--log-rotation-period")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| try freeAndAssignOptStr(allocator, &opt.log_rotation_period, s);
                } else if (std.mem.eql(u8, key, "--log-rotation-size")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        if (config.parseSize(s)) |sz| {
                            opt.log_rotation_size = sz;
                            opt.log_rotation_size_explicit = true;
                        }
                    }
                } else if (std.mem.eql(u8, key, "--log-max-files")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        opt.log_max_files = std.fmt.parseInt(usize, s, 10) catch 10;
                        opt.log_max_files_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--log-dns-match")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| try freeAndAssignOptStr(allocator, &opt.log_dns_match, s);
                } else if (std.mem.eql(u8, key, "--log-dns-result")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| try freeAndAssignOptStr(allocator, &opt.log_dns_result, s);
                } else if (std.mem.eql(u8, key, "--enable-dot")) {
                    opt.enable_dot = true;
                } else if (std.mem.eql(u8, key, "--dot-port") or std.mem.eql(u8, key, "--tls-port")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |ports| {
                        var it = std.mem.splitScalar(u8, ports, ',');
                        while (it.next()) |item| {
                            if (std.fmt.parseInt(u16, std.mem.trim(u8, item, " \t"), 10)) |p| {
                                try dot_ports.append(allocator, p);
                            } else |_| {}
                        }
                    }
                } else if (std.mem.eql(u8, key, "--enable-doh")) {
                    opt.enable_doh = true;
                } else if (std.mem.eql(u8, key, "--doh-path")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |p| {
                        const duped = try allocator.dupe(u8, p);
                        if (opt.doh_path_owned) allocator.free(opt.doh_path);
                        opt.doh_path = duped;
                        opt.doh_path_owned = true;
                        opt.doh_path_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--doh-port")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |ports| {
                        var it = std.mem.splitScalar(u8, ports, ',');
                        while (it.next()) |item| {
                            if (std.fmt.parseInt(u16, std.mem.trim(u8, item, " \t"), 10)) |p| {
                                try doh_ports.append(allocator, p);
                            } else |_| {}
                        }
                    }
                } else if (std.mem.eql(u8, key, "--enable-doh3")) {
                    opt.enable_doh3 = true;
                } else if (std.mem.eql(u8, key, "--doh3-port")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |ports| {
                        var it = std.mem.splitScalar(u8, ports, ',');
                        while (it.next()) |item| {
                            if (std.fmt.parseInt(u16, std.mem.trim(u8, item, " \t"), 10)) |p| {
                                try doh3_ports.append(allocator, p);
                            } else |_| {}
                        }
                    }
                } else if (std.mem.eql(u8, key, "--enable-doq")) {
                    opt.enable_doq = true;
                } else if (std.mem.eql(u8, key, "--doq-port")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |ports| {
                        var it = std.mem.splitScalar(u8, ports, ',');
                        while (it.next()) |item| {
                            if (std.fmt.parseInt(u16, std.mem.trim(u8, item, " \t"), 10)) |p| {
                                try doq_ports.append(allocator, p);
                            } else |_| {}
                        }
                    }
                } else if (std.mem.eql(u8, key, "--cert-file")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| try freeAndAssignOptStr(allocator, &opt.cert_file, s);
                } else if (std.mem.eql(u8, key, "--key-file")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| try freeAndAssignOptStr(allocator, &opt.key_file, s);
                } else if (std.mem.eql(u8, key, "--strict-sni")) {
                    opt.strict_sni = true;
                } else if (std.mem.eql(u8, key, "--cert-pair")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |cp_str| try appendCertPairs(allocator, &cert_pairs_list, cp_str);
                } else if (std.mem.eql(u8, key, "--cert-verify")) {
                    opt.cert_verify = true;
                } else if (std.mem.eql(u8, key, "--ca-certs")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |ca| try freeAndAssignOptStr(allocator, &opt.ca_certs, ca);
                } else if (std.mem.eql(u8, key, "--tls-interface")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |ifaces| try appendCommaSplit(allocator, &tls_iface_list, ifaces);
                } else if (std.mem.eql(u8, key, "--tls-except-interface")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |ifaces| try appendCommaSplit(allocator, &tls_except_iface_list, ifaces);
                } else if (std.mem.eql(u8, key, "--tls-bind-interfaces")) {
                    opt.tls_bind_interfaces = true;
                } else if (std.mem.eql(u8, key, "--tls-bind-dynamic") or std.mem.eql(u8, key, "--tls-bind")) {
                    opt.tls_bind_dynamic = true;
                } else if (std.mem.eql(u8, key, "--tls-bind-addr") or std.mem.eql(u8, key, "--tls-bind-address") or std.mem.eql(u8, key, "--tls-listen-address")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |addrs| try appendCommaSplit(allocator, &tls_bind_addr_list, addrs);
                } else if (std.mem.eql(u8, key, "--no-tls-ipv6-link-local")) {
                    opt.no_tls_ipv6_link_local = true;
                } else if (std.mem.eql(u8, key, "--enable-tls12")) {
                    opt.enable_tls12 = true;
                } else if (std.mem.eql(u8, key, "--group")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |g| try appendDupedStr(allocator, &groups_list, g);
                } else if (std.mem.eql(u8, key, "--group-upstream")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |gu| {
                        const norm = try normalizeGroupEntry(allocator, gu);
                        try appendOwnedStr(allocator, &group_upstream_list, norm);
                    }
                } else if (std.mem.eql(u8, key, "--group-dnl")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |gd| {
                        const norm = try normalizeGroupEntry(allocator, gd);
                        defer allocator.free(norm);
                        if (std.mem.indexOfScalar(u8, norm, '=')) |eq| {
                            const tag_part = norm[0..eq];
                            const files_part = norm[eq + 1 ..];
                            var fit = std.mem.splitScalar(u8, files_part, ',');
                            while (fit.next()) |f_raw| {
                                const f_trim = std.mem.trim(u8, f_raw, " \t");
                                if (f_trim.len > 0) {
                                    const entry = try std.fmt.allocPrint(allocator, "{s}={s}", .{ tag_part, f_trim });
                                    try appendOwnedStr(allocator, &group_dnl_list, entry);
                                }
                            }
                        } else {
                            try appendDupedStr(allocator, &group_dnl_list, norm);
                        }
                    }
                } else if (std.mem.eql(u8, key, "--group-sets") or std.mem.eql(u8, key, "--group-ipset")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |gs| {
                        const norm = try normalizeGroupEntry(allocator, gs);
                        try appendOwnedStr(allocator, &group_sets_list, norm);
                    }
                } else if (std.mem.eql(u8, key, "--group-upstream-all")) {
                    opt.group_upstream_all = true;
                } else if (std.mem.eql(u8, key, "--out-mark")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| opt.out_mark = std.fmt.parseInt(u32, s, 0) catch null;
                } else if (std.mem.eql(u8, key, "--repeat-times")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        opt.repeat_times = std.fmt.parseInt(u8, s, 10) catch 1;
                        opt.repeat_times_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--rtt-samples")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        opt.rtt_samples = std.fmt.parseInt(u32, s, 10) catch 9;
                        opt.rtt_samples_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--rtt-failure-penalty")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        opt.rtt_failure_penalty = std.fmt.parseInt(u32, s, 10) catch 1000;
                        opt.rtt_failure_penalty_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--rtt-probe-interval")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        opt.rtt_probe_interval = std.fmt.parseInt(u64, s, 10) catch 15;
                        opt.rtt_probe_interval_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--rtt-probe-timeout-ms") or std.mem.eql(u8, key, "--rtt-probe-timeout")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        opt.rtt_probe_timeout_ms = std.fmt.parseInt(u64, s, 10) catch 2000;
                        opt.rtt_probe_timeout_ms_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--cleanup-interval") or std.mem.eql(u8, key, "--cache-cleanup-interval")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        opt.cleanup_interval = std.fmt.parseInt(u32, s, 10) catch 600;
                        opt.cleanup_interval_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--max-upstream-conns")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        opt.max_upstream_conns = std.fmt.parseInt(usize, s, 10) catch 16;
                        opt.max_upstream_conns_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--max-background-refreshes")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        opt.max_background_refreshes = std.fmt.parseInt(usize, s, 10) catch 256;
                        opt.max_background_refreshes_explicit = true;
                    }
                } else if (std.mem.eql(u8, key, "--socket-buffer-size")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |s| {
                        if (config.parseSize(s)) |sz| {
                            if (std.math.cast(usize, sz)) |usz| {
                                opt.socket_buffer_size = usz;
                                opt.socket_buffer_size_explicit = true;
                            }
                        }
                    }
                } else if (std.mem.eql(u8, key, "--upstream-rule")) {
                    const v = val orelse if (!is_short_arg and i + 1 < args.len) blk: {
                        i += 1;
                        break :blk args[i];
                    } else null;
                    if (v) |rule| {
                        opt.has_upstream_rule = true;
                        try appendDupedStr(allocator, &upstream_rule_entries_list, rule);
                        if (std.mem.lastIndexOfScalar(u8, rule, '@')) |at_idx| {
                            const file_spec = rule[0..at_idx];
                            const tag_name = rule[at_idx + 1 ..];
                            const entry = try std.fmt.allocPrint(allocator, "{s}={s}", .{ tag_name, file_spec });
                            try appendOwnedStr(allocator, &group_dnl_list, entry);
                        } else if (std.mem.indexOfScalar(u8, rule, '=') != null or (!std.mem.startsWith(u8, rule, "inline:") and std.mem.indexOfScalar(u8, rule, ':') != null)) {
                            const norm = try normalizeGroupEntry(allocator, rule);
                            try appendOwnedStr(allocator, &group_dnl_list, norm);
                        } else {
                            try appendDupedStr(allocator, &upstream_rule_files_list, rule);
                        }
                    }
                } else {
                    return error.InvalidOption;
                }
            }
        }

        if (bind_addrs.items.len > 0) opt.bind_addr = try bind_addrs.toOwnedSlice(allocator);
        if (bind_ports.items.len > 0) opt.bind_port = try bind_ports.toOwnedSlice(allocator);
        if (listen_list.items.len > 0) opt.listen = try listen_list.toOwnedSlice(allocator);
        if (iface_list.items.len > 0) opt.interface = try iface_list.toOwnedSlice(allocator);
        if (except_iface_list.items.len > 0) opt.except_interface = try except_iface_list.toOwnedSlice(allocator);
        if (tls_iface_list.items.len > 0) opt.tls_interface = try tls_iface_list.toOwnedSlice(allocator);
        if (tls_except_iface_list.items.len > 0) opt.tls_except_interface = try tls_except_iface_list.toOwnedSlice(allocator);
        if (tls_bind_addr_list.items.len > 0) opt.tls_bind_addr = try tls_bind_addr_list.toOwnedSlice(allocator);

        if (adblock_list.items.len > 0) {
            opt.cli_adblock_count = adblock_list.items.len;
            opt.adblock_file = try adblock_list.toOwnedSlice(allocator);
        }
        if (chnlist_list.items.len > 0) opt.chnlist_file = try chnlist_list.toOwnedSlice(allocator);
        if (gfwlist_list.items.len > 0) opt.gfwlist_file = try gfwlist_list.toOwnedSlice(allocator);
        if (direct_sets_list.items.len > 0) opt.direct_sets = try direct_sets_list.toOwnedSlice(allocator);
        if (proxy_sets_list.items.len > 0) opt.proxy_sets = try proxy_sets_list.toOwnedSlice(allocator);
        if (dns_rr_ip_list.items.len > 0) opt.dns_rr_ip = try dns_rr_ip_list.toOwnedSlice(allocator);

        if (dot_ports.items.len > 0) opt.dot_port = try dot_ports.toOwnedSlice(allocator);
        if (doh_ports.items.len > 0) opt.doh_port = try doh_ports.toOwnedSlice(allocator);
        if (doh3_ports.items.len > 0) opt.doh3_port = try doh3_ports.toOwnedSlice(allocator);
        if (doq_ports.items.len > 0) opt.doq_port = try doq_ports.toOwnedSlice(allocator);

        if (filter_qtype_list.items.len > 0) opt.filter_qtype = try filter_qtype_list.toOwnedSlice(allocator);
        if (cache_ignore_list.items.len > 0) opt.cache_ignore = try cache_ignore_list.toOwnedSlice(allocator);
        if (cert_pairs_list.items.len > 0) opt.cert_pairs = try cert_pairs_list.toOwnedSlice(allocator);
        if (groups_list.items.len > 0) opt.groups = try groups_list.toOwnedSlice(allocator);
        if (group_upstream_list.items.len > 0) opt.group_upstream = try group_upstream_list.toOwnedSlice(allocator);
        if (group_dnl_list.items.len > 0) opt.group_dnl = try group_dnl_list.toOwnedSlice(allocator);
        if (group_sets_list.items.len > 0) opt.group_sets = try group_sets_list.toOwnedSlice(allocator);
        if (upstream_rule_files_list.items.len > 0) opt.upstream_rule_files = try upstream_rule_files_list.toOwnedSlice(allocator);
        if (upstream_rule_entries_list.items.len > 0) opt.upstream_rule_entries = try upstream_rule_entries_list.toOwnedSlice(allocator);

        return opt;
    }

    pub fn parseArgs(allocator: std.mem.Allocator, args: []const []const u8) !Opt {
        var opt = try parseArgsRaw(allocator, args);
        errdefer opt.deinit();
        if (opt.help_requested or opt.version_requested) return opt;

        if (opt.workspace == null) {
            if (std.c.getenv("POLARDNS_WORKSPACE")) |env_ws| {
                const env_str = std.mem.span(env_ws);
                if (env_str.len > 0) {
                    opt.workspace = try allocator.dupe(u8, env_str);
                }
            }
        }

        if (opt.config_file) |cfg_path| {
            try opt.loadAndMergeConfig(cfg_path);
        }

        try opt.validate();
        return opt;
    }

    pub fn loadAndMergeConfig(self: *Opt, config_path: []const u8) !void {
        const content = readFileAlloc(self.allocator, config_path, 10 * 1024 * 1024) catch |err| {
            std.debug.print("Error: Failed to read config file '{s}': {}\n", .{ config_path, err });
            return err;
        };
        defer self.allocator.free(content);

        var cfg = try config.ConfigFile.parseWithWorkspace(self.allocator, content, config_path, self.workspace);
        errdefer cfg.deinit();
        try self.mergeConfig(&cfg);
        self.parsed_config = cfg;
    }

    pub fn mergeConfig(self: *Opt, cfg: *const config.ConfigFile) !void {
        if (self.workspace == null and cfg.workspace != null) {
            self.workspace = try self.allocator.dupe(u8, cfg.workspace.?);
        }
        if (!self.user_agent_explicit and cfg.user_agent != null) {
            const duped = try self.allocator.dupe(u8, cfg.user_agent.?);
            if (self.user_agent_owned) self.allocator.free(self.user_agent);
            self.user_agent = duped;
            self.user_agent_owned = true;
        }

        if (self.bind_addr.len == 0 and cfg.bind_addr.len > 0) {
            self.bind_addr = try dupeStringSlice(self.allocator, cfg.bind_addr);
            self.bind_addr_from_config = true;
        }

        if (self.bind_port.len == 0 and cfg.bind_port.len > 0) {
            const arr = try self.allocator.alloc(u16, cfg.bind_port.len);
            @memcpy(arr, cfg.bind_port);
            self.bind_port = arr;
        }

        if (self.listen.len == 0 and cfg.listen.len > 0) {
            self.listen = try dupeStringSlice(self.allocator, cfg.listen);
            self.listen_from_config = true;
        }

        if (self.interface.len == 0 and cfg.interface.len > 0) {
            self.interface = try dupeStringSlice(self.allocator, cfg.interface);
        }

        if (self.except_interface.len == 0 and cfg.except_interface.len > 0) {
            self.except_interface = try dupeStringSlice(self.allocator, cfg.except_interface);
        }

        if (!self.bind_interfaces and cfg.bind_interfaces) self.bind_interfaces = true;
        if (!self.bind_dynamic and cfg.bind_dynamic) self.bind_dynamic = true;
        if (!self.udp_only and cfg.udp_only) self.udp_only = true;
        if (!self.no_ipv6_link_local and cfg.no_ipv6_link_local) self.no_ipv6_link_local = true;

        if (self.tls_interface.len == 0 and cfg.tls_interface.len > 0) {
            self.tls_interface = try dupeStringSlice(self.allocator, cfg.tls_interface);
        }

        if (self.tls_except_interface.len == 0 and cfg.tls_except_interface.len > 0) {
            self.tls_except_interface = try dupeStringSlice(self.allocator, cfg.tls_except_interface);
        }

        if (!self.tls_bind_interfaces and cfg.tls_bind_interfaces) self.tls_bind_interfaces = true;
        if (!self.tls_bind_dynamic and cfg.tls_bind_dynamic) self.tls_bind_dynamic = true;

        if (self.tls_bind_addr.len == 0 and cfg.tls_bind_addr.len > 0) {
            self.tls_bind_addr = try dupeStringSlice(self.allocator, cfg.tls_bind_addr);
        }

        if (!self.no_tls_ipv6_link_local and cfg.no_tls_ipv6_link_local) self.no_tls_ipv6_link_local = true;
        if (!self.enable_tls12 and cfg.enable_tls12) self.enable_tls12 = true;

        if (self.direct_dns == null and cfg.direct_servers.len > 0) {
            self.direct_dns = try joinUpstreamServers(self.allocator, cfg.direct_servers);
            self.direct_dns_from_config = true;
        }
        if (!self.direct_dns_all and cfg.direct_all) self.direct_dns_all = true;

        if (self.proxy_dns == null and cfg.proxy_servers.len > 0) {
            self.proxy_dns = try joinUpstreamServers(self.allocator, cfg.proxy_servers);
            self.proxy_dns_from_config = true;
        }
        if (!self.proxy_dns_all and cfg.proxy_all) self.proxy_dns_all = true;

        if (self.fallback_dns == null and cfg.fallback_servers.len > 0) {
            self.fallback_dns = try joinUpstreamServers(self.allocator, cfg.fallback_servers);
            self.fallback_dns_from_config = true;
        }
        if (!self.fallback_dns_all and cfg.fallback_all) self.fallback_dns_all = true;

        if (self.direct_sets.len == 0 and cfg.direct_sets.len > 0) {
            self.direct_sets = try dupeStringSlice(self.allocator, cfg.direct_sets);
        }

        if (self.proxy_sets.len == 0 and cfg.proxy_sets.len > 0) {
            self.proxy_sets = try dupeStringSlice(self.allocator, cfg.proxy_sets);
        }

        if (cfg.adblock.len > 0) {
            var ab_list = std.ArrayListUnmanaged([]const u8).empty;
            var added_count: usize = 0;
            errdefer {
                const start = ab_list.items.len - added_count;
                for (ab_list.items[start..]) |s| self.allocator.free(s);
                ab_list.deinit(self.allocator);
            }
            try ab_list.appendSlice(self.allocator, self.adblock_file);
            for (cfg.adblock) |cfg_ab| {
                var exists = false;
                for (ab_list.items) |cur| {
                    if (std.mem.eql(u8, cur, cfg_ab)) {
                        exists = true;
                        break;
                    }
                }
                if (!exists) {
                    const dup = try self.allocator.dupe(u8, cfg_ab);
                    errdefer self.allocator.free(dup);
                    try ab_list.append(self.allocator, dup);
                    added_count += 1;
                }
            }
            const new_ab = try ab_list.toOwnedSlice(self.allocator);
            if (self.adblock_file.len > 0) self.allocator.free(self.adblock_file);
            self.adblock_file = new_ab;
        }

        if (!self.default_tag_explicit and !std.mem.eql(u8, cfg.default_tag, "direct")) {
            const duped = try self.allocator.dupe(u8, cfg.default_tag);
            if (self.default_tag_owned) self.allocator.free(self.default_tag);
            self.default_tag = duped;
            self.default_tag_owned = true;
        }

        if (!self.no_ipset_blacklist and cfg.no_ipset_blacklist) self.no_ipset_blacklist = true;
        if (self.no_ipv6 == null and cfg.no_ipv6 != null) {
            self.no_ipv6 = try self.allocator.dupe(u8, cfg.no_ipv6.?);
        }
        if (cfg.filter_qtype.len > 0) {
            const arr = try self.allocator.alloc(u16, self.filter_qtype.len + cfg.filter_qtype.len);
            if (self.filter_qtype.len > 0) {
                @memcpy(arr[0..self.filter_qtype.len], self.filter_qtype);
                self.allocator.free(self.filter_qtype);
            }
            @memcpy(arr[self.filter_qtype.len..], cfg.filter_qtype);
            self.filter_qtype = arr;
        }

        if (!self.cache_size_explicit and cfg.cache_size > 0) self.cache_size = cfg.cache_size;
        if (!self.cache_stale_explicit and cfg.cache_stale != 0) self.cache_stale = cfg.cache_stale;
        if (self.cache_refresh == null and cfg.cache_refresh != null) self.cache_refresh = cfg.cache_refresh;
        if (!self.cache_nodata_ttl_explicit and cfg.cache_nodata_ttl != 60) self.cache_nodata_ttl = cfg.cache_nodata_ttl;
        if (self.cache_min_ttl == null and cfg.cache_min_ttl != null) self.cache_min_ttl = cfg.cache_min_ttl;
        if (self.cache_max_ttl == null and cfg.cache_max_ttl != null) self.cache_max_ttl = cfg.cache_max_ttl;
        if (self.cache_db == null and cfg.cache_db != null) {
            self.cache_db = try self.allocator.dupe(u8, cfg.cache_db.?);
            self.cache_db_from_config = true;
        }
        if (self.cache_ignore.len == 0 and cfg.cache_ignore.len > 0) {
            self.cache_ignore = try dupeStringSlice(self.allocator, cfg.cache_ignore);
        }

        if (self.hosts == null and cfg.hosts_file != null) {
            self.hosts = try self.allocator.dupe(u8, cfg.hosts_file.?);
            self.hosts_from_config = true;
        }
        if (self.dns_rr_ip.len == 0 and cfg.dns_rr_ip.len > 0) {
            self.dns_rr_ip = try dupeStringSlice(self.allocator, cfg.dns_rr_ip);
        }

        if (!self.timeout_ms_explicit and cfg.timeout_ms != 1000) self.timeout_ms = cfg.timeout_ms;
        if (!self.tcp_idle_timeout_ms_explicit and cfg.tcp_idle_timeout_ms != 10000) self.tcp_idle_timeout_ms = cfg.tcp_idle_timeout_ms;
        if (!self.quic_idle_timeout_ms_explicit and cfg.quic_idle_timeout_ms != 30000) self.quic_idle_timeout_ms = cfg.quic_idle_timeout_ms;
        if (!self.queue_timeout_ms_explicit and (cfg.queue_timeout_ms_explicit or cfg.queue_timeout_ms != 2000)) self.queue_timeout_ms = cfg.queue_timeout_ms;
        if (!self.max_concurrent_queries_explicit and cfg.max_concurrent_queries != 1000) self.max_concurrent_queries = cfg.max_concurrent_queries;
        if (!self.max_client_connections_explicit and (cfg.max_client_connections_explicit or cfg.max_client_connections != 1024)) self.max_client_connections = cfg.max_client_connections;
        if (self.worker_threads == null and cfg.worker_threads != null) self.worker_threads = cfg.worker_threads;
        if (!self.reuse_port and cfg.reuse_port) self.reuse_port = true;
        if (!self.max_upstream_conns_explicit and cfg.max_upstream_conns != 16) self.max_upstream_conns = cfg.max_upstream_conns;
        if (!self.max_background_refreshes_explicit and cfg.max_background_refreshes != 256) self.max_background_refreshes = cfg.max_background_refreshes;
        if (!self.socket_buffer_size_explicit and cfg.socket_buffer_size != 1048576) self.socket_buffer_size = cfg.socket_buffer_size;
        if (!self.cleanup_interval_explicit and cfg.cleanup_interval != 600) self.cleanup_interval = cfg.cleanup_interval;
        if (!self.thread_stack_size_explicit) self.thread_stack_size = cfg.thread_stack_size;
        if (self.h3_profile == null and cfg.h3_profile != null) {
            self.h3_profile = try self.allocator.dupe(u8, cfg.h3_profile.?);
            if (std.mem.eql(u8, cfg.h3_profile.?, "low")) self.h3_low_memory = true;
        }
        if (!self.h3_low_memory and cfg.h3_low_memory) self.h3_low_memory = true;

        if (self.out_mark == null and cfg.out_mark != null) self.out_mark = cfg.out_mark;
        if (!self.repeat_times_explicit and cfg.repeat_times != 1) self.repeat_times = cfg.repeat_times;
        if (!self.group_upstream_all and cfg.group_upstream_all) self.group_upstream_all = true;
        if (!self.rtt_samples_explicit) self.rtt_samples = cfg.rtt_samples;
        if (!self.rtt_failure_penalty_explicit) self.rtt_failure_penalty = cfg.rtt_failure_penalty;
        if (!self.rtt_probe_interval_explicit and (cfg.rtt_probe_interval_explicit or cfg.rtt_probe_interval != 15)) self.rtt_probe_interval = cfg.rtt_probe_interval;
        if (!self.rtt_probe_timeout_ms_explicit and (cfg.rtt_probe_timeout_ms_explicit or cfg.rtt_probe_timeout_ms != 2000)) self.rtt_probe_timeout_ms = cfg.rtt_probe_timeout_ms;

        if (!self.verbose and cfg.verbose) self.verbose = true;
        if (self.log_level == null and cfg.log_level != null) self.log_level = try self.allocator.dupe(u8, cfg.log_level.?);
        if (self.log_file == null and cfg.log_file != null) {
            self.log_file = try self.allocator.dupe(u8, cfg.log_file.?);
            self.log_file_from_config = true;
        }
        if (self.log_dir == null and cfg.log_dir != null) {
            self.log_dir = try self.allocator.dupe(u8, cfg.log_dir.?);
            self.log_dir_from_config = true;
        }
        if (self.log_rotation_period == null and cfg.log_rotation_period != null) self.log_rotation_period = try self.allocator.dupe(u8, cfg.log_rotation_period.?);
        if (!self.log_rotation_size_explicit) self.log_rotation_size = cfg.log_rotation_size;
        if (!self.log_max_files_explicit) self.log_max_files = cfg.log_max_files;
        if (self.log_dns_match == null and cfg.log_dns_match != null) {
            self.log_dns_match = try self.allocator.dupe(u8, cfg.log_dns_match.?);
            self.log_dns_match_from_config = true;
        }
        if (self.log_dns_result == null and cfg.log_dns_result != null) {
            self.log_dns_result = try self.allocator.dupe(u8, cfg.log_dns_result.?);
            self.log_dns_result_from_config = true;
        }

        if (!self.enable_dot and cfg.enable_dot) self.enable_dot = true;
        if (self.dot_port.len == 0 and cfg.dot_port.len > 0) {
            const arr = try self.allocator.alloc(u16, cfg.dot_port.len);
            @memcpy(arr, cfg.dot_port);
            self.dot_port = arr;
        }
        if (!self.enable_doh and cfg.enable_doh) self.enable_doh = true;
        if (self.doh_port.len == 0 and cfg.doh_port.len > 0) {
            const arr = try self.allocator.alloc(u16, cfg.doh_port.len);
            @memcpy(arr, cfg.doh_port);
            self.doh_port = arr;
        }
        if (!self.enable_doh3 and cfg.enable_doh3) self.enable_doh3 = true;
        if (self.doh3_port.len == 0 and cfg.doh3_port.len > 0) {
            const arr = try self.allocator.alloc(u16, cfg.doh3_port.len);
            @memcpy(arr, cfg.doh3_port);
            self.doh3_port = arr;
        }
        if (!self.enable_doq and cfg.enable_doq) self.enable_doq = true;
        if (self.doq_port.len == 0 and cfg.doq_port.len > 0) {
            const arr = try self.allocator.alloc(u16, cfg.doq_port.len);
            @memcpy(arr, cfg.doq_port);
            self.doq_port = arr;
        }
        if (!self.doh_path_explicit and !std.mem.eql(u8, cfg.doh_path, "/dns-query")) {
            const duped = try self.allocator.dupe(u8, cfg.doh_path);
            if (self.doh_path_owned) self.allocator.free(self.doh_path);
            self.doh_path = duped;
            self.doh_path_owned = true;
        }

        if (self.cert_file == null and cfg.cert_file != null) {
            self.cert_file = try self.allocator.dupe(u8, cfg.cert_file.?);
            self.cert_file_from_config = true;
        }
        if (self.key_file == null and cfg.key_file != null) {
            self.key_file = try self.allocator.dupe(u8, cfg.key_file.?);
            self.key_file_from_config = true;
        }
        if (!self.strict_sni and cfg.strict_sni) self.strict_sni = true;

        if (self.cert_pairs.len == 0 and cfg.cert_pairs.len > 0) {
            var arr = try self.allocator.alloc(config.CertPair, cfg.cert_pairs.len);
            var init_count: usize = 0;
            errdefer {
                for (arr[0..init_count]) |cp| {
                    self.allocator.free(cp.cert);
                    if (cp.key) |k| self.allocator.free(k);
                }
                self.allocator.free(arr);
            }
            for (cfg.cert_pairs, 0..) |cp, idx| {
                const cert = try self.allocator.dupe(u8, cp.cert);
                errdefer self.allocator.free(cert);
                const key = if (cp.key) |k| try self.allocator.dupe(u8, k) else null;
                arr[idx] = .{
                    .cert = cert,
                    .key = key,
                };
                init_count += 1;
            }
            self.cert_pairs = arr;
            self.cert_pairs_from_config = true;
        }
        if (!self.cert_verify and cfg.cert_verify) self.cert_verify = true;
        if (self.ca_certs == null and cfg.ca_certs != null) {
            self.ca_certs = try self.allocator.dupe(u8, cfg.ca_certs.?);
            self.ca_certs_from_config = true;
        }
    }

    pub fn helpText() []const u8 {
        const header = std.fmt.comptimePrint(
            \\PolarDNS {s}
            \\Next Generation DNS Proxy (Zig Rewrite)
            \\
        , .{build_info.VERSION});
        return header ++
            \\
            \\Usage: polardns [OPTIONS]
            \\
            \\Options:
            \\  -C, --config <FILE>              Config file path (.toml or .yaml)
            \\  -w, --workspace <DIR>            Workspace base directory for resolving relative paths
            \\      --user-agent <STR>           User-Agent header string (alias: --user_agent) [default: PolarDNS/1.23.1]
            \\  -b, -a, --bind-addr <ADDRS>      Bind addresses (aliases: --bind-address, --listen-address) [default: 127.0.0.1]
            \\  -p, -l, --port <PORTS>           DNS listener ports, comma-separated (aliases: --bind-port, --dns-port) [default: 53]
            \\  -L, --listen <ENDPOINT>          Listen on specific endpoint(s), comma-separated (e.g. 127.0.0.1:53, unix:/sock)
            \\  -i, --interface <IFACES>         Bind to specific interfaces (comma-separated)
            \\  -I, --except-interface <IF>      Do not listen on specific interfaces (comma-separated)
            \\  -z, --bind-interfaces            Bind only to specified interfaces statically via SO_BINDTODEVICE
            \\      --bind-dynamic, --bind       Bind to specific interface IPs dynamically via Netlink
            \\      --no-ipv6-link-local         Disable binding to IPv6 Link-Local (fe80::/10) addresses globally
            \\      --udp-only                   Listen on UDP only
            \\  -r, --reuse-port                 Enable SO_REUSEPORT
            \\  -c, --direct-dns <SERVER>        Direct DNS server(s) (aliases: --china-dns, --polar-dns)
            \\      --direct-dns-all             Query all direct DNS servers (aliases: --china-dns-all, --polar-dns-all)
            \\  -t, --proxy-dns <SERVER>         Proxy / trusted DNS server(s) (alias: --trust-dns)
            \\      --proxy-dns-all              Query all proxy DNS servers (alias: --trust-dns-all)
            \\      --fallback-dns <SERVER>      Bootstrap UDP/TCP DNS server(s) for resolving DoT/DoH hostnames
            \\      --fallback-dns-all           Query all fallback DNS servers simultaneously
            \\  -B, --adblock <FILE>             Adblock domain list file(s) (comma-separated)
            \\  -m, --chnlist-file <FILE>        Direct domain list file(s) (aliases: --directlist-file, --polarlist-file)
            \\  -g, --gfwlist-file <FILE>        Proxy domain list file(s) (comma-separated)
            \\  -M, --chnlist-first              Prefer direct list first (aliases: --directlist-first, --polarlist-first)
            \\  -d, --default-tag <TAG>          Default routing tag for unmatched domains [default: direct]
            \\      --group <NAME>               Register custom routing group name
            \\      --group-upstream <G=SRV>     Upstream server(s) for custom routing group
            \\      --group-dnl <G=FILE>         Rule list file(s) for custom routing group
            \\      --group-sets <G=SETS>        Firewall sets for custom routing group (alias: --group-ipset)
            \\      --group-upstream-all         Query all upstreams for all custom groups simultaneously
            \\      --upstream-rule <SPEC>       Custom upstream rule (file@tag, inline:...@tag, or manifest file)
            \\      --direct-sets <SETS>         Direct ipset/nftsets (aliases: --chn-sets, --polar-sets, --add-tagdirect-ip, --add-tagpolar-ip, --add-tagchn-ip)
            \\  -A, --proxy-sets <SETS>          Proxy ipset/nftsets (aliases: --gfw-sets, --add-taggfw-ip)
            \\  -N, --no-ipv6 [RULE]             Filter IPv6 queries/responses (e.g. all, direct, proxy)
            \\  -n, --noip-as-directip           [DEPRECATED] Ignored compatibility flag (aliases: --noip-as-polarip, --noip-as-chnip)
            \\  -f, --fair-mode                  [DEPRECATED] Ignored compatibility flag
            \\      --filter-qtype <TYPES>       Drop queries for specific DNS record types
            \\      --cache <SIZE>               DNS cache size (0 to disable)
            \\      --cache-stale <SECS>         Serve stale cache entries for this many seconds
            \\      --cache-refresh <PCT>        Proactive prefetch threshold percentage
            \\      --cache-nodata-ttl <SEC>     TTL for nodata responses [default: 60]
            \\      --cache-min-ttl <SEC>        Minimum cache TTL
            \\      --cache-max-ttl <SEC>        Maximum cache TTL
            \\      --cache-ignore <DOMAINS>     Ignore DNS cache for specific domain suffixes (comma-separated)
            \\      --cleanup-interval <SEC>     Periodic cache cleanup interval in seconds [default: 600, alias: --cache-cleanup-interval]
            \\      --cache-db <FILE>            Binary cache database persistence file
            \\      --verdict-cache <SIZE>       [DEPRECATED] Ignored no-op flag
            \\      --verdict-cache-db <FILE>    [DEPRECATED] Ignored no-op flag
            \\      --hosts <FILE>               Load /etc/hosts file
            \\      --dns-rr-ip <RECORDS>        Custom local resource records (name1,name2=ip1,ip2)
            \\      --no-ipset-blacklist         Disable built-in bogon/RFC1918 blacklist for ipset
            \\  -o, --timeout-sec <SEC>          [DEPRECATED] Upstream query timeout in seconds (use --timeout-ms)
            \\      --timeout-ms <MS>            Upstream query timeout in milliseconds [default: 1000]
            \\      --tcp-idle-timeout-ms <MS>   TCP connection idle timeout [default: 10000]
            \\      --quic-idle-timeout-ms <MS>  QUIC idle timeout [default: 30000]
            \\      --queue-timeout-ms <MS>      Query queue timeout (alias: --queue-timeout) [default: 2000]
            \\      --max-concurrent-queries <N> Maximum concurrent queries [default: 1000]
            \\      --max-client-connections <N> Maximum client connections [default: 1024]
            \\      --worker-threads <N>         Worker threads count (alias: --threads)
            \\      --thread-stack-size <SZ>     Worker thread stack size in bytes [default: 524288]
            \\      --h3-profile <PROFILE>       HTTP/3 performance profile (balanced, low, high)
            \\      --h3-low-memory              Ultra-low memory mode for HTTP/3
            \\      --socket-buffer-size <N>     OS socket buffer size in bytes [default: 1048576]
            \\      --max-upstream-conns <N>     Maximum persistent upstream connections [default: 16]
            \\      --max-background-refreshes <N> Maximum background refreshes [default: 256]
            \\      --repeat-times <N>           Repeat query times [default: 1]
            \\      --out-mark <MARK>            Firewall fwmark for outgoing traffic
            \\      --rtt-samples <N>            RTT measurement sample window size [default: 9]
            \\      --rtt-failure-penalty <N>    Penalty added to RTT on upstream failure in ms [default: 1000]
            \\      --rtt-probe-interval <SEC>   Interval for background active RTT probe [default: 15]
            \\      --rtt-probe-timeout-ms <MS>  Timeout for background active RTT probe (alias: --rtt-probe-timeout) [default: 2000]
            \\  -v, --verbose                    Enable verbose logging
            \\      --log-file <FILE>            Write log output to file
            \\      --log-dir <DIR>              Directory for rotated log files
            \\      --log-level <LVL>            Log level (trace, debug, info, warn, error)
            \\      --log-rotation-period <P>    Log rotation period (hourly, daily, never)
            \\      --log-rotation-size <SZ>     Log rotation maximum file size [default: 10M]
            \\      --log-max-files <N>          Maximum rotated log files to retain [default: 10]
            \\      --log-dns-match <FILE>       Log domain match routing results to file
            \\      --log-dns-result <FILE>      Log resolved DNS results to file
            \\      --enable-dot                 Enable DNS-over-TLS (DoT) listener
            \\      --dot-port <PORTS>           DoT listener ports (alias: --tls-port) [default: 853]
            \\      --enable-doh                 Enable DNS-over-HTTPS (DoH) listener
            \\      --doh-port <PORTS>           DoH listener ports [default: 443]
            \\      --enable-doh3                Enable DNS-over-HTTP/3 (DoH3) listener
            \\      --doh3-port <PORTS>          DoH3 listener ports [default: 443]
            \\      --enable-doq                 Enable DNS-over-QUIC (DoQ) listener
            \\      --doq-port <PORTS>           DoQ listener ports [default: 853]
            \\      --doh-path <PATH>            HTTP path for DoH/DoH3 queries [default: /dns-query]
            \\      --cert-file <FILE>           TLS certificate chain file (PEM)
            \\      --key-file <FILE>            TLS private key file (PEM)
            \\      --cert-pair <PAIR>           Certificate and key pairs (cert[,key];...)
            \\      --strict-sni                 Require matching SNI in client TLS handshakes
            \\      --tls-interface <IFACES>     Interfaces for TLS listeners
            \\      --tls-except-interface <IF>  Interfaces excluded from TLS listeners
            \\      --tls-bind-interfaces        Bind TLS listeners strictly to interfaces via SO_BINDTODEVICE
            \\      --tls-bind-dynamic           Bind TLS listeners dynamically (alias: --tls-bind)
            \\      --tls-bind-addr <ADDRS>      Bind addresses for TLS listeners (aliases: --tls-bind-address, --tls-listen-address)
            \\      --no-tls-ipv6-link-local     Disable IPv6 Link-Local for TLS listeners
            \\      --enable-tls12               Enable TLS 1.2 support
            \\      --cert-verify                Verify upstream TLS certificates
            \\      --ca-certs <FILE>            Custom CA certificates file for upstream verification
            \\  -h, --help                       Print help information
            \\  -V, --version                    Print version information
            \\
        ;
    }

    pub fn printHelp() void {
        const text = helpText();
        _ = os_compat.posix.system.write(os_compat.posix.STDOUT_FILENO, text.ptr, text.len);
    }
};

fn readFileAlloc(allocator: std.mem.Allocator, path: []const u8, max_size: usize) ![]u8 {
    var path_z: [512:0]u8 = undefined;
    if (path.len >= path_z.len) return error.NameTooLong;
    @memcpy(path_z[0..path.len], path);
    path_z[path.len] = 0;

    const res = os_compat.linux.open(&path_z, .{ .ACCMODE = .RDONLY }, 0);
    const signed_res: isize = @bitCast(res);
    if (signed_res < 0) return error.FileNotFound;
    const fd: i32 = @intCast(signed_res);
    defer _ = os_compat.linux.close(fd);

    var list = std.ArrayListUnmanaged(u8).empty;
    defer list.deinit(allocator);

    var chunk: [4096]u8 = undefined;
    while (true) {
        const rc = os_compat.linux.read(fd, &chunk, chunk.len);
        const signed: isize = @bitCast(rc);
        if (signed <= 0) break;
        const n: usize = @intCast(signed);
        if (list.items.len + n > max_size) return error.FileTooBig;
        try list.appendSlice(allocator, chunk[0..n]);
    }
    return try list.toOwnedSlice(allocator);
}

// --------------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------------

test "opt: parse CLI flags and default values" {
    const allocator = std.testing.allocator;
    const args = [_][]const u8{
        "-b",
        "127.0.0.1,::1",
        "-p",
        "5353",
        "-c",
        "114.114.114.114",
        "-t",
        "8.8.8.8",
        "-v",
        "-r",
    };

    var opt = try Opt.parseArgs(allocator, &args);
    defer opt.deinit();

    try std.testing.expectEqual(@as(usize, 2), opt.bind_addr.len);
    try std.testing.expectEqualStrings("127.0.0.1", opt.bind_addr[0]);
    try std.testing.expectEqualStrings("::1", opt.bind_addr[1]);
    try std.testing.expectEqual(@as(usize, 1), opt.bind_port.len);
    try std.testing.expectEqual(@as(u16, 5353), opt.bind_port[0]);
    try std.testing.expectEqualStrings("114.114.114.114", opt.direct_dns.?);
    try std.testing.expectEqualStrings("8.8.8.8", opt.proxy_dns.?);
    try std.testing.expect(opt.verbose);
    try std.testing.expect(opt.reuse_port);
}

test "opt: mutually exclusive bind flags" {
    const allocator = std.testing.allocator;
    const args = [_][]const u8{
        "-z",
        "--bind-dynamic",
    };

    const res = Opt.parseArgs(allocator, &args);
    try std.testing.expectError(error.MutuallyExclusiveOptions, res);
}

test "opt: merge with TOML config" {
    const allocator = std.testing.allocator;
    const toml_content =
        \\[listeners]
        \\bind_addr = ["127.0.0.1"]
        \\bind_port = [1053]
        \\
        \\[upstreams.direct]
        \\servers = ["114.114.114.114"]
        \\
        \\[upstreams.proxy]
        \\servers = ["8.8.8.8"]
        \\
        \\[logging]
        \\verbose = true
    ;

    var cfg = try config.ConfigFile.parse(allocator, toml_content, "/etc/polardns/config.toml");
    defer cfg.deinit();

    // CLI overrides proxy_dns but inherits bind_addr, bind_port, direct_dns, verbose from config
    const args = [_][]const u8{
        "-t",
        "1.1.1.1",
    };

    var opt = try Opt.parseArgsRaw(allocator, &args);
    defer opt.deinit();

    try opt.mergeConfig(&cfg);
    try opt.validate();

    try std.testing.expectEqual(@as(usize, 1), opt.bind_addr.len);
    try std.testing.expectEqualStrings("127.0.0.1", opt.bind_addr[0]);
    try std.testing.expectEqual(@as(u16, 1053), opt.bind_port[0]);
    try std.testing.expectEqualStrings("114.114.114.114", opt.direct_dns.?);
    // Overridden by CLI:
    try std.testing.expectEqualStrings("1.1.1.1", opt.proxy_dns.?);
    try std.testing.expect(opt.verbose);
}

test "opt: explicit CLI flags with default values are not overwritten by config" {
    const allocator = std.testing.allocator;
    const toml_content =
        \\[limits]
        \\timeout_ms = 500
        \\tcp_idle_timeout_ms = 5000
        \\queue_timeout_ms = 1200
        \\max_concurrent_queries = 500
        \\max_client_connections = 400
        \\max_upstream_conns = 8
        \\
        \\[upstreams.tuning]
        \\repeat_times = 3
        \\
        \\[cache]
        \\nodata_ttl = 30
    ;

    var cfg = try config.ConfigFile.parse(allocator, toml_content, "config.toml");
    defer cfg.deinit();

    // 1. Explicitly passing CLI flags that happen to match Opt default values
    const args_explicit = [_][]const u8{
        "--timeout-ms",
        "1000",
        "--tcp-idle-timeout-ms",
        "10000",
        "--queue-timeout-ms",
        "2000",
        "--max-concurrent-queries",
        "1000",
        "--max-client-connections",
        "1024",
        "--max-upstream-conns",
        "16",
        "--repeat-times",
        "1",
        "--cache-nodata-ttl",
        "60",
    };

    var opt_explicit = try Opt.parseArgsRaw(allocator, &args_explicit);
    defer opt_explicit.deinit();

    try opt_explicit.mergeConfig(&cfg);
    try opt_explicit.validate();

    // Values must NOT be overwritten by config
    try std.testing.expectEqual(@as(u32, 1000), opt_explicit.timeout_ms);
    try std.testing.expectEqual(@as(u32, 10000), opt_explicit.tcp_idle_timeout_ms);
    try std.testing.expectEqual(@as(u32, 2000), opt_explicit.queue_timeout_ms);
    try std.testing.expectEqual(@as(usize, 1000), opt_explicit.max_concurrent_queries);
    try std.testing.expectEqual(@as(usize, 1024), opt_explicit.max_client_connections);
    try std.testing.expectEqual(@as(usize, 16), opt_explicit.max_upstream_conns);
    try std.testing.expectEqual(@as(u8, 1), opt_explicit.repeat_times);
    try std.testing.expectEqual(@as(u32, 60), opt_explicit.cache_nodata_ttl);

    // 2. Without explicit CLI flags, config values MUST be adopted
    var opt_default = try Opt.parseArgsRaw(allocator, &.{});
    defer opt_default.deinit();

    try opt_default.mergeConfig(&cfg);
    try opt_default.validate();

    try std.testing.expectEqual(@as(u32, 500), opt_default.timeout_ms);
    try std.testing.expectEqual(@as(u32, 5000), opt_default.tcp_idle_timeout_ms);
    try std.testing.expectEqual(@as(u32, 1200), opt_default.queue_timeout_ms);
    try std.testing.expectEqual(@as(usize, 500), opt_default.max_concurrent_queries);
    try std.testing.expectEqual(@as(usize, 400), opt_default.max_client_connections);
    try std.testing.expectEqual(@as(usize, 8), opt_default.max_upstream_conns);
    try std.testing.expectEqual(@as(u8, 3), opt_default.repeat_times);
    try std.testing.expectEqual(@as(u32, 30), opt_default.cache_nodata_ttl);
}

test "opt: mergeConfig maps limits.max_client_connections and queue_timeout_ms from TOML and YAML" {
    const allocator = std.testing.allocator;

    // TOML mapping
    const toml_text =
        \\[limits]
        \\max_client_connections = 512
        \\queue_timeout_ms = 1500
        \\rtt_probe_interval = 15
        \\rtt_probe_timeout_ms = 1800
    ;
    var cfg_toml = try config.ConfigFile.parse(allocator, toml_text, "test.toml");
    defer cfg_toml.deinit();

    var opt_toml = try Opt.parseArgsRaw(allocator, &.{});
    defer opt_toml.deinit();
    try opt_toml.mergeConfig(&cfg_toml);
    try std.testing.expectEqual(@as(usize, 512), opt_toml.max_client_connections);
    try std.testing.expectEqual(@as(u32, 1500), opt_toml.queue_timeout_ms);
    try std.testing.expectEqual(@as(u64, 15), opt_toml.rtt_probe_interval);
    try std.testing.expectEqual(@as(u64, 1800), opt_toml.rtt_probe_timeout_ms);

    // YAML mapping
    if (@import("build_info").enable_yaml) {
        const yaml_text =
            \\limits:
            \\  max_client_connections: 768
            \\  queue_timeout_ms: 3200
            \\  rtt_probe_interval: 20
            \\  rtt_probe_timeout_ms: 2500
        ;
        var cfg_yaml = try config.ConfigFile.parse(allocator, yaml_text, "test.yaml");
        defer cfg_yaml.deinit();

        var opt_yaml = try Opt.parseArgsRaw(allocator, &.{});
        defer opt_yaml.deinit();
        try opt_yaml.mergeConfig(&cfg_yaml);
        try std.testing.expectEqual(@as(usize, 768), opt_yaml.max_client_connections);
        try std.testing.expectEqual(@as(u32, 3200), opt_yaml.queue_timeout_ms);
        try std.testing.expectEqual(@as(u64, 20), opt_yaml.rtt_probe_interval);
        try std.testing.expectEqual(@as(u64, 2500), opt_yaml.rtt_probe_timeout_ms);
    }
}

test "opt: parse advanced CLI flags" {
    const allocator = std.testing.allocator;
    const args = [_][]const u8{
        "--filter-qtype",
        "28,65",
        "--cache-ignore",
        "apple.com,icloud.com",
        "--log-level",
        "debug",
        "--max-client-connections",
        "2048",
        "--doh-path",
        "/custom-dns",
        "--cert-pair",
        "cert.pem,key.pem",
        "--group-upstream",
        "streaming=https://dns.example/dns-query",
        "--group-dnl",
        "streaming=rules.txt",
        "--group-sets",
        "streaming=stream4,stream6",
        "--group-upstream-all",
        "--cert-verify",
        "--ca-certs",
        "/etc/ssl/ca.crt",
    };

    var opt = try Opt.parseArgs(allocator, &args);
    defer opt.deinit();

    try std.testing.expectEqual(@as(usize, 2), opt.filter_qtype.len);
    try std.testing.expectEqual(@as(u16, 28), opt.filter_qtype[0]);
    try std.testing.expectEqual(@as(u16, 65), opt.filter_qtype[1]);

    try std.testing.expectEqual(@as(usize, 2), opt.cache_ignore.len);
    try std.testing.expectEqualStrings("apple.com", opt.cache_ignore[0]);
    try std.testing.expectEqualStrings("icloud.com", opt.cache_ignore[1]);

    try std.testing.expectEqualStrings("debug", opt.log_level.?);
    try std.testing.expectEqual(@as(usize, 2048), opt.max_client_connections);
    try std.testing.expectEqualStrings("/custom-dns", opt.doh_path);

    try std.testing.expectEqual(@as(usize, 1), opt.cert_pairs.len);
    try std.testing.expectEqualStrings("cert.pem", opt.cert_pairs[0].cert);
    try std.testing.expectEqualStrings("key.pem", opt.cert_pairs[0].key.?);

    try std.testing.expectEqual(@as(usize, 1), opt.group_upstream.len);
    try std.testing.expectEqual(@as(usize, 1), opt.group_dnl.len);
    try std.testing.expectEqual(@as(usize, 1), opt.group_sets.len);
    try std.testing.expect(opt.group_upstream_all);
    try std.testing.expect(opt.cert_verify);
    try std.testing.expectEqualStrings("/etc/ssl/ca.crt", opt.ca_certs.?);
}

test "opt: load and merge examples/config.toml" {
    const allocator = std.testing.allocator;
    const toml_content = readFileAlloc(allocator, "examples/config.toml", 1024 * 1024) catch return;
    defer allocator.free(toml_content);

    var cfg = try config.ConfigFile.parse(allocator, toml_content, "examples/config.toml");
    defer cfg.deinit();

    var opt = try Opt.parseArgsRaw(allocator, &.{});
    defer opt.deinit();
    try opt.mergeConfig(&cfg);
    try opt.validate();

    try std.testing.expectEqualStrings("/etc/polardns", opt.workspace.?);
    try std.testing.expectEqual(@as(usize, 2), opt.bind_addr.len);
    try std.testing.expectEqualStrings("127.0.0.1", opt.bind_addr[0]);
    try std.testing.expectEqualStrings("::1", opt.bind_addr[1]);
    try std.testing.expectEqual(@as(u16, 1054), opt.bind_port[0]);

    // Upstreams joined by comma
    try std.testing.expectEqualStrings("223.5.5.5|mark=50,119.29.29.29", opt.direct_dns.?);
    try std.testing.expectEqualStrings("tls://1.1.1.1:853|mark=100,https://1.1.1.1/dns-query", opt.proxy_dns.?);
    try std.testing.expectEqualStrings("223.5.5.5|mark=150", opt.fallback_dns.?);

    try std.testing.expectEqual(@as(usize, 2), opt.direct_sets.len);
    try std.testing.expectEqual(@as(usize, 2), opt.proxy_sets.len);

    // Cache & Limits
    try std.testing.expectEqual(@as(usize, 4096), opt.cache_size);
    try std.testing.expectEqual(@as(i32, 86400), opt.cache_stale);
    try std.testing.expectEqual(@as(u8, 20), opt.cache_refresh.?);
    try std.testing.expectEqual(@as(u32, 60), opt.cache_nodata_ttl);
    try std.testing.expectEqual(@as(u32, 600), opt.cleanup_interval);
    try std.testing.expectEqual(@as(usize, 1), opt.cache_ignore.len);
    try std.testing.expectEqualStrings("apple.com", opt.cache_ignore[0]);

    try std.testing.expectEqual(@as(u32, 1000), opt.timeout_ms);
    try std.testing.expectEqual(@as(u32, 10000), opt.tcp_idle_timeout_ms);
    try std.testing.expectEqual(@as(u32, 2000), opt.queue_timeout_ms);
    try std.testing.expectEqual(@as(usize, 1000), opt.max_concurrent_queries);
    try std.testing.expectEqual(@as(usize, 1024), opt.max_client_connections);
    try std.testing.expectEqual(@as(usize, 16), opt.max_upstream_conns);
    try std.testing.expectEqual(@as(usize, 256), opt.max_background_refreshes);
    try std.testing.expectEqual(@as(usize, 1048576), opt.socket_buffer_size);
    try std.testing.expect(!opt.reuse_port);

    // Tuning & SSL
    try std.testing.expectEqual(@as(u8, 1), opt.repeat_times);
    try std.testing.expectEqual(@as(?u32, 100), opt.out_mark);
    try std.testing.expect(!opt.group_upstream_all);
    try std.testing.expect(!opt.cert_verify);
    try std.testing.expect(opt.ca_certs != null);

    // Logging
    try std.testing.expectEqualStrings("info", opt.log_level.?);
    try std.testing.expect(opt.log_dns_match != null);

    // Custom Groups in cfg
    try std.testing.expectEqual(@as(usize, 2), cfg.custom_groups.len);
    try std.testing.expectEqualStrings("streaming", cfg.custom_groups[0].name);
    try std.testing.expectEqualStrings("work", cfg.custom_groups[1].name);
}

test "opt: load and merge examples/config.yaml" {
    if (!@import("build_info").enable_yaml) return;
    const allocator = std.testing.allocator;
    const yaml_content = readFileAlloc(allocator, "examples/config.yaml", 1024 * 1024) catch return;
    defer allocator.free(yaml_content);

    var cfg = try config.ConfigFile.parse(allocator, yaml_content, "examples/config.yaml");
    defer cfg.deinit();

    var opt = try Opt.parseArgsRaw(allocator, &.{});
    defer opt.deinit();
    try opt.mergeConfig(&cfg);
    try opt.validate();

    try std.testing.expectEqualStrings("/etc/polardns", opt.workspace.?);
    try std.testing.expectEqual(@as(usize, 2), opt.bind_addr.len);
    try std.testing.expectEqualStrings("127.0.0.1", opt.bind_addr[0]);
    try std.testing.expectEqualStrings("::1", opt.bind_addr[1]);
    try std.testing.expectEqual(@as(u16, 1054), opt.bind_port[0]);

    // Upstreams joined by comma
    try std.testing.expectEqualStrings("223.5.5.5|mark=50,119.29.29.29", opt.direct_dns.?);
    try std.testing.expectEqualStrings("tls://1.1.1.1:853|mark=100,https://1.1.1.1/dns-query", opt.proxy_dns.?);
    try std.testing.expectEqualStrings("223.5.5.5|mark=150", opt.fallback_dns.?);

    try std.testing.expectEqual(@as(usize, 2), opt.direct_sets.len);
    try std.testing.expectEqual(@as(usize, 2), opt.proxy_sets.len);

    // Cache & Limits
    try std.testing.expectEqual(@as(usize, 4096), opt.cache_size);
    try std.testing.expectEqual(@as(i32, 86400), opt.cache_stale);
    try std.testing.expectEqual(@as(u8, 20), opt.cache_refresh.?);
    try std.testing.expectEqual(@as(u32, 60), opt.cache_nodata_ttl);
    try std.testing.expectEqual(@as(u32, 600), opt.cleanup_interval);
    try std.testing.expectEqual(@as(usize, 1), opt.cache_ignore.len);
    try std.testing.expectEqualStrings("apple.com", opt.cache_ignore[0]);

    try std.testing.expectEqual(@as(u32, 1000), opt.timeout_ms);
    try std.testing.expectEqual(@as(u32, 10000), opt.tcp_idle_timeout_ms);
    try std.testing.expectEqual(@as(u32, 2000), opt.queue_timeout_ms);
    try std.testing.expectEqual(@as(usize, 1000), opt.max_concurrent_queries);
    try std.testing.expectEqual(@as(usize, 1024), opt.max_client_connections);
    try std.testing.expectEqual(@as(usize, 16), opt.max_upstream_conns);
    try std.testing.expectEqual(@as(usize, 256), opt.max_background_refreshes);
    try std.testing.expectEqual(@as(usize, 1048576), opt.socket_buffer_size);
    try std.testing.expect(!opt.reuse_port);

    // Tuning & SSL
    try std.testing.expectEqual(@as(u8, 1), opt.repeat_times);
    try std.testing.expectEqual(@as(?u32, 100), opt.out_mark);
    try std.testing.expect(!opt.group_upstream_all);
    try std.testing.expect(!opt.cert_verify);
    try std.testing.expect(opt.ca_certs != null);

    // Logging
    try std.testing.expectEqualStrings("info", opt.log_level.?);
    try std.testing.expect(opt.log_dns_match != null);

    // Custom Groups in cfg
    try std.testing.expectEqual(@as(usize, 2), cfg.custom_groups.len);
    try std.testing.expectEqualStrings("streaming", cfg.custom_groups[0].name);
    try std.testing.expectEqualStrings("work", cfg.custom_groups[1].name);
}

test "opt: resolve CLI paths against workspace" {
    const allocator = std.testing.allocator;
    const args = [_][]const u8{
        "-w",
        "/etc/polardns",
        "-m",
        "rules/chn.txt",
        "-g",
        "rules/gfw.txt",
        "-B",
        "rules/adblock.txt",
        "--hosts",
        "hosts.txt",
        "--cache-db",
        "cache.db",
        "--group-dnl",
        "media=rules/media.txt",
        "-N",
        "direct,proxy",
        "--cleanup-interval",
        "300",
        "--socket-buffer-size",
        "2097152",
    };

    var opt = try Opt.parseArgs(allocator, &args);
    defer opt.deinit();

    try std.testing.expectEqualStrings("/etc/polardns/rules/chn.txt", opt.chnlist_file[0]);
    try std.testing.expectEqualStrings("/etc/polardns/rules/gfw.txt", opt.gfwlist_file[0]);
    try std.testing.expectEqualStrings("/etc/polardns/rules/adblock.txt", opt.adblock_file[0]);
    try std.testing.expectEqualStrings("/etc/polardns/hosts.txt", opt.hosts.?);
    try std.testing.expectEqualStrings("/etc/polardns/cache.db", opt.cache_db.?);
    try std.testing.expectEqualStrings("media=/etc/polardns/rules/media.txt", opt.group_dnl[0]);

    try std.testing.expectEqualStrings("direct,proxy", opt.no_ipv6.?);
    try std.testing.expectEqual(@as(u32, 300), opt.cleanup_interval);
    try std.testing.expectEqual(@as(usize, 2097152), opt.socket_buffer_size);
}

test "opt: test unknown flag and alias" {
    const allocator = std.testing.allocator;
    
    // Test alias
    const args1 = [_][]const u8{"--upstream-rule", "streaming=rules.txt"};
    var o1 = try Opt.parseArgsRaw(allocator, &args1);
    defer o1.deinit();
    try std.testing.expectEqual(@as(usize, 1), o1.group_dnl.len);
    try std.testing.expectEqualStrings("streaming=rules.txt", o1.group_dnl[0]);

    // Test unknown flag
    const args2 = [_][]const u8{"--unknown-flag"};
    const o2 = Opt.parseArgsRaw(allocator, &args2);
    try std.testing.expectError(error.InvalidOption, o2);
}

test "opt: joinUpstreamServers and sanitizeServerString compound options" {
    const allocator = std.testing.allocator;

    // Normal servers without compound options
    const servers_normal = [_][]const u8{ "223.5.5.5|mark=50", "119.29.29.29" };
    const joined_normal = try joinUpstreamServers(allocator, &servers_normal);
    defer allocator.free(joined_normal);
    try std.testing.expectEqualStrings("223.5.5.5|mark=50,119.29.29.29", joined_normal);

    // Servers with compound comma-separated options (hash and pipe)
    const servers_compound = [_][]const u8{
        "8.8.8.8#mark=100,ca=/path/to/ca.crt,bootstrap=1.1.1.1",
        "tls://1.1.1.1:853|mark=200,ca=/etc/ssl/cert.pem",
    };
    const joined_compound = try joinUpstreamServers(allocator, &servers_compound);
    defer allocator.free(joined_compound);
    try std.testing.expectEqualStrings(
        "8.8.8.8#mark=100;ca=/path/to/ca.crt;bootstrap=1.1.1.1,tls://1.1.1.1:853|mark=200;ca=/etc/ssl/cert.pem",
        joined_compound,
    );

    // When split on comma, exactly 2 upstream servers must be recovered
    var it = std.mem.splitScalar(u8, joined_compound, ',');
    const srv1 = it.next().?;
    const srv2 = it.next().?;
    try std.testing.expect(it.next() == null);
    try std.testing.expectEqualStrings("8.8.8.8#mark=100;ca=/path/to/ca.crt;bootstrap=1.1.1.1", srv1);
    try std.testing.expectEqualStrings("tls://1.1.1.1:853|mark=200;ca=/etc/ssl/cert.pem", srv2);

    // Test sanitizeServerString on CLI-style input with multiple servers and compound options
    const cli_input = "8.8.8.8#mark=100,ca=/foo.crt,1.1.1.1|mark=200,bootstrap=1.0.0.1";
    const sanitized_cli = try sanitizeServerString(allocator, cli_input);
    defer allocator.free(sanitized_cli);
    try std.testing.expectEqualStrings(
        "8.8.8.8#mark=100;ca=/foo.crt,1.1.1.1|mark=200;bootstrap=1.0.0.1",
        sanitized_cli,
    );
}

test "opt: mergeConfig preserves compound options without breaking" {
    const allocator = std.testing.allocator;

    var cfg = config.ConfigFile{
        .allocator = allocator,
    };
    defer cfg.deinit();

    var direct_arr = try allocator.alloc([]const u8, 2);
    direct_arr[0] = try allocator.dupe(u8, "223.5.5.5|mark=50,ca=/ca1.crt");
    direct_arr[1] = try allocator.dupe(u8, "119.29.29.29");
    cfg.direct_servers = direct_arr;

    var proxy_arr = try allocator.alloc([]const u8, 1);
    proxy_arr[0] = try allocator.dupe(u8, "tls://1.1.1.1:853#mark=100,ca=/ca2.crt,bootstrap=8.8.8.8");
    cfg.proxy_servers = proxy_arr;

    var fallback_arr = try allocator.alloc([]const u8, 1);
    fallback_arr[0] = try allocator.dupe(u8, "223.5.5.5|mark=150;bootstrap=1.1.1.1");
    cfg.fallback_servers = fallback_arr;

    var opt = Opt{ .allocator = allocator };
    defer opt.deinit();

    try opt.mergeConfig(&cfg);

    try std.testing.expectEqualStrings("223.5.5.5|mark=50;ca=/ca1.crt,119.29.29.29", opt.direct_dns.?);
    try std.testing.expectEqualStrings("tls://1.1.1.1:853#mark=100;ca=/ca2.crt;bootstrap=8.8.8.8", opt.proxy_dns.?);
    try std.testing.expectEqualStrings("223.5.5.5|mark=150;bootstrap=1.1.1.1", opt.fallback_dns.?);
}

test "opt: parse new CLI flags and legacy aliases" {
    const allocator = std.testing.allocator;
    const args = [_][]const u8{
        "--no-ipv6-link-local",
        "--tls-interface",
        "eth0,wg0",
        "--tls-except-interface",
        "lo",
        "--tls-bind-interfaces",
        "--tls-bind-addr",
        "127.0.0.1,::1",
        "--no-tls-ipv6-link-local",
        "--enable-tls12",
        "--rtt-samples",
        "8",
        "--rtt-failure-penalty",
        "1500",
        "--thread-stack-size",
        "1M",
        "--h3-profile",
        "low",
        "--h3-low-memory",
        "--log-dir",
        "/var/log/polardns",
        "--log-rotation-period",
        "daily",
        "--log-rotation-size",
        "20M",
        "--log-max-files",
        "10",
        "--cache-cleanup-interval",
        "300",
        "--verdict-cache",
        "8192",
        "--verdict-cache-db",
        "verdict.db",
        "--polar-dns",
        "223.5.5.5",
        "--polar-dns-all",
        "--polarlist-file",
        "chn.txt",
        "--polar-sets",
        "direct_set4,direct_set6",
        "-M",
        "-n",
        "-f",
    };

    var opt = try Opt.parseArgsRaw(allocator, &args);
    defer opt.deinit();

    try std.testing.expect(opt.no_ipv6_link_local);
    try std.testing.expectEqual(@as(usize, 2), opt.tls_interface.len);
    try std.testing.expectEqualStrings("eth0", opt.tls_interface[0]);
    try std.testing.expectEqualStrings("wg0", opt.tls_interface[1]);
    try std.testing.expectEqual(@as(usize, 1), opt.tls_except_interface.len);
    try std.testing.expectEqualStrings("lo", opt.tls_except_interface[0]);
    try std.testing.expect(opt.tls_bind_interfaces);
    try std.testing.expectEqual(@as(usize, 2), opt.tls_bind_addr.len);
    try std.testing.expectEqualStrings("127.0.0.1", opt.tls_bind_addr[0]);
    try std.testing.expectEqualStrings("::1", opt.tls_bind_addr[1]);
    try std.testing.expect(opt.no_tls_ipv6_link_local);
    try std.testing.expect(opt.enable_tls12);

    try std.testing.expectEqual(@as(u32, 8), opt.rtt_samples);
    try std.testing.expectEqual(@as(u32, 1500), opt.rtt_failure_penalty);
    try std.testing.expectEqual(@as(usize, 1024 * 1024), opt.thread_stack_size);
    try std.testing.expectEqualStrings("low", opt.h3_profile.?);
    try std.testing.expect(opt.h3_low_memory);

    try std.testing.expectEqualStrings("/var/log/polardns", opt.log_dir.?);
    try std.testing.expectEqualStrings("daily", opt.log_rotation_period.?);
    try std.testing.expectEqual(@as(u64, 20 * 1024 * 1024), opt.log_rotation_size);
    try std.testing.expectEqual(@as(usize, 10), opt.log_max_files);

    try std.testing.expectEqual(@as(u32, 300), opt.cleanup_interval);
    // --verdict-cache* are deprecated no-ops
    try std.testing.expectEqual(@as(usize, 0), opt.cache_size);
    try std.testing.expect(opt.cache_db == null);

    try std.testing.expectEqualStrings("223.5.5.5", opt.direct_dns.?);
    try std.testing.expect(opt.direct_dns_all);
    try std.testing.expectEqual(@as(usize, 1), opt.chnlist_file.len);
    try std.testing.expectEqualStrings("chn.txt", opt.chnlist_file[0]);
    try std.testing.expectEqual(@as(usize, 2), opt.direct_sets.len);
    try std.testing.expectEqualStrings("direct_set4", opt.direct_sets[0]);
    try std.testing.expectEqualStrings("direct_set6", opt.direct_sets[1]);

    try std.testing.expect(opt.chnlist_first);
    try std.testing.expect(opt.noip_as_chnip);
    try std.testing.expect(opt.fair_mode);
}

test "opt: group delimiter normalization and reserved group names" {
    const allocator = std.testing.allocator;

    const args = [_][]const u8{
        "--group",
        "customgrp",
        "--group-upstream",
        "customgrp:https://dns.custom/query",
        "--group-dnl",
        "customgrp:custom.txt",
        "--group-sets",
        "customgrp:cset1,cset2",
    };

    var opt = try Opt.parseArgsRaw(allocator, &args);
    defer opt.deinit();

    try std.testing.expectEqual(@as(usize, 1), opt.groups.len);
    try std.testing.expectEqualStrings("customgrp", opt.groups[0]);
    try std.testing.expectEqual(@as(usize, 1), opt.group_upstream.len);
    try std.testing.expectEqualStrings("customgrp=https://dns.custom/query", opt.group_upstream[0]);
    try std.testing.expectEqual(@as(usize, 1), opt.group_dnl.len);
    try std.testing.expectEqualStrings("customgrp=custom.txt", opt.group_dnl[0]);
    try std.testing.expectEqual(@as(usize, 1), opt.group_sets.len);
    try std.testing.expectEqualStrings("customgrp=cset1,cset2", opt.group_sets[0]);

    try opt.validate();

    const reserved_args = [_][]const u8{
        "--group",
        "direct",
    };
    var opt_reserved = try Opt.parseArgsRaw(allocator, &reserved_args);
    defer opt_reserved.deinit();
    try std.testing.expectError(error.ReservedGroupName, opt_reserved.validate());
}

test "opt: upstream-rule specs and manifest file routing" {
    const allocator = std.testing.allocator;

    const args = [_][]const u8{
        "--upstream-rule",
        "rules/streaming.txt@streaming",
        "--upstream-rule",
        "inline:base64:c29tZWRvbWFpbi5jb20=@streaming",
        "--upstream-rule",
        "custom=rules/custom.txt",
        "--upstream-rule",
        "rules/manifest.conf",
    };

    var opt = try Opt.parseArgsRaw(allocator, &args);
    defer opt.deinit();

    try std.testing.expectEqual(@as(usize, 3), opt.group_dnl.len);
    try std.testing.expectEqualStrings("streaming=rules/streaming.txt", opt.group_dnl[0]);
    try std.testing.expectEqualStrings("streaming=inline:base64:c29tZWRvbWFpbi5jb20=", opt.group_dnl[1]);
    try std.testing.expectEqualStrings("custom=rules/custom.txt", opt.group_dnl[2]);

    try std.testing.expectEqual(@as(usize, 1), opt.upstream_rule_files.len);
    try std.testing.expectEqualStrings("rules/manifest.conf", opt.upstream_rule_files[0]);
}

test "opt: mergeConfig with all new options from ConfigFile" {
    const allocator = std.testing.allocator;

    var cfg = config.ConfigFile{
        .allocator = allocator,
        .no_ipv6_link_local = true,
        .tls_bind_interfaces = true,
        .no_tls_ipv6_link_local = true,
        .enable_tls12 = true,
        .rtt_samples = 9,
        .rtt_failure_penalty = 1200,
        .thread_stack_size = 256 * 1024,
        .h3_low_memory = true,
        .log_rotation_size = 50 * 1024 * 1024,
        .log_max_files = 15,
    };
    defer cfg.deinit();

    var tls_iface_arr = try allocator.alloc([]const u8, 1);
    tls_iface_arr[0] = try allocator.dupe(u8, "ppp0");
    cfg.tls_interface = tls_iface_arr;

    var tls_ex_arr = try allocator.alloc([]const u8, 1);
    tls_ex_arr[0] = try allocator.dupe(u8, "lo");
    cfg.tls_except_interface = tls_ex_arr;

    var tls_addr_arr = try allocator.alloc([]const u8, 1);
    tls_addr_arr[0] = try allocator.dupe(u8, "192.168.1.1");
    cfg.tls_bind_addr = tls_addr_arr;

    cfg.h3_profile = try allocator.dupe(u8, "low");
    cfg.log_dir = try allocator.dupe(u8, "/var/log/polardns");
    cfg.log_rotation_period = try allocator.dupe(u8, "hourly");

    var opt = Opt{ .allocator = allocator };
    defer opt.deinit();

    try opt.mergeConfig(&cfg);

    try std.testing.expect(opt.no_ipv6_link_local);
    try std.testing.expectEqual(@as(usize, 1), opt.tls_interface.len);
    try std.testing.expectEqualStrings("ppp0", opt.tls_interface[0]);
    try std.testing.expectEqual(@as(usize, 1), opt.tls_except_interface.len);
    try std.testing.expectEqualStrings("lo", opt.tls_except_interface[0]);
    try std.testing.expect(opt.tls_bind_interfaces);
    try std.testing.expectEqual(@as(usize, 1), opt.tls_bind_addr.len);
    try std.testing.expectEqualStrings("192.168.1.1", opt.tls_bind_addr[0]);
    try std.testing.expect(opt.no_tls_ipv6_link_local);
    try std.testing.expect(opt.enable_tls12);

    try std.testing.expectEqual(@as(u32, 9), opt.rtt_samples);
    try std.testing.expectEqual(@as(u32, 1200), opt.rtt_failure_penalty);
    try std.testing.expectEqual(@as(usize, 256 * 1024), opt.thread_stack_size);
    try std.testing.expectEqualStrings("low", opt.h3_profile.?);
    try std.testing.expect(opt.h3_low_memory);

    try std.testing.expectEqualStrings("/var/log/polardns", opt.log_dir.?);
    try std.testing.expectEqualStrings("hourly", opt.log_rotation_period.?);
    try std.testing.expectEqual(@as(u64, 50 * 1024 * 1024), opt.log_rotation_size);
    try std.testing.expectEqual(@as(usize, 15), opt.log_max_files);
}

test "opt: mutually exclusive tls_bind_interfaces and tls_bind_dynamic" {
    const allocator = std.testing.allocator;
    const args = [_][]const u8{
        "--tls-bind-interfaces",
        "--tls-bind-dynamic",
    };

    const res = Opt.parseArgs(allocator, &args);
    try std.testing.expectError(error.MutuallyExclusiveOptions, res);
}

test "opt: workspace resolution for upstream_rule_files and log_dir" {
    const allocator = std.testing.allocator;
    const args = [_][]const u8{
        "-w",
        "/etc/polardns",
        "--upstream-rule",
        "rules/upstream.manifest",
        "--log-dir",
        "logs",
    };

    var opt = try Opt.parseArgs(allocator, &args);
    defer opt.deinit();

    try std.testing.expectEqualStrings("/etc/polardns", opt.workspace.?);
    try std.testing.expectEqual(@as(usize, 1), opt.upstream_rule_files.len);
    try std.testing.expectEqualStrings("/etc/polardns/rules/upstream.manifest", opt.upstream_rule_files[0]);
    try std.testing.expectEqualStrings("/etc/polardns/logs", opt.log_dir.?);
}

test "opt: short-flag grouping, attached values, comma/semicolon splitting, and sanitizeServerString" {
    const allocator = std.testing.allocator;
    const args = [_][]const u8{
        "-b127.0.0.1",
        "-vl",
        "1054",
        "-vr",
        "-Nproxy",
        "-L",
        "127.0.0.1:5353,::1:5353",
        "-i",
        "eth0,wg0",
        "-I",
        "lo,docker*",
        "-B",
        "ab1.txt,ab2.txt",
        "-m",
        "chn1.txt,chn2.txt",
        "-g",
        "gfw1.txt,gfw2.txt",
        "--group-dnl",
        "stream=s1.txt,s2.txt",
        "--cert-pair",
        "a.crt,a.key;b.crt,b.key",
        "-t",
        "tls://8.8.8.8#cert_verify,ua=CustomUA/1.0,insecure,1.1.1.1",
    };

    var opt = try Opt.parseArgs(allocator, &args);
    defer opt.deinit();

    try std.testing.expectEqualStrings("127.0.0.1", opt.bind_addr[0]);
    try std.testing.expectEqual(@as(u16, 1054), opt.bind_port[0]);
    try std.testing.expect(opt.verbose);
    try std.testing.expect(opt.reuse_port);
    try std.testing.expectEqualStrings("proxy", opt.no_ipv6.?);

    try std.testing.expectEqual(@as(usize, 2), opt.listen.len);
    try std.testing.expectEqualStrings("127.0.0.1:5353", opt.listen[0]);
    try std.testing.expectEqualStrings("::1:5353", opt.listen[1]);
    try std.testing.expectEqual(@as(usize, 2), opt.interface.len);
    try std.testing.expectEqual(@as(usize, 2), opt.except_interface.len);
    try std.testing.expectEqual(@as(usize, 2), opt.adblock_file.len);
    try std.testing.expectEqual(@as(usize, 2), opt.chnlist_file.len);
    try std.testing.expectEqual(@as(usize, 2), opt.gfwlist_file.len);
    try std.testing.expectEqual(@as(usize, 2), opt.group_dnl.len);
    try std.testing.expectEqualStrings("stream=s1.txt", opt.group_dnl[0]);
    try std.testing.expectEqualStrings("stream=s2.txt", opt.group_dnl[1]);
    try std.testing.expectEqual(@as(usize, 2), opt.cert_pairs.len);
    try std.testing.expectEqualStrings("a.crt", opt.cert_pairs[0].cert);
    try std.testing.expectEqualStrings("b.key", opt.cert_pairs[1].key.?);
    try std.testing.expectEqualStrings("tls://8.8.8.8#cert_verify;ua=CustomUA/1.0;insecure,1.1.1.1", opt.proxy_dns.?);
}

test "opt: explicit CLI defaults, extend merge, timeout_ms precedence, and no double-prefixing" {
    const allocator = std.testing.allocator;
    const toml_content =
        \\workspace = "."
        \\user_agent = "FromConfig/1.0"
        \\adblock = ["cfg_ab.txt"]
        \\filter_qtype = [65]
        \\[listeners.tls]
        \\doh_path = "/cfg-doh"
        \\cert_file = "test.crt"
        \\[limits]
        \\timeout_ms = 500
        \\[[rules]]
        \\type = "default"
        \\tag = "proxy"
    ;
    var cfg = try config.ConfigFile.parse(allocator, toml_content, "config.toml");
    defer cfg.deinit();

    // Passing explicit CLI values matching defaults, plus repeated scalar strings (testing leak-free replacement)
    const args = [_][]const u8{
        "-d",
        "proxy",
        "-d",
        "direct",
        "--user-agent",
        "TempUA",
        "--user-agent",
        "PolarDNS/1.23.1",
        "--doh-path",
        "/dns-query",
        "--filter-qtype",
        "28",
        "--adblock",
        "cli_ab.txt",
        "--timeout-ms",
        "750",
        "-o",
        "3",
        "--hosts",
        "cli_hosts",
    };

    var opt = try Opt.parseArgsRaw(allocator, &args);
    defer opt.deinit();
    try opt.mergeConfig(&cfg);
    try opt.validate();

    // Explicit CLI defaults preserved
    try std.testing.expectEqualStrings("direct", opt.default_tag);
    try std.testing.expectEqualStrings("PolarDNS/1.23.1", opt.user_agent);
    try std.testing.expectEqualStrings("/dns-query", opt.doh_path);
    // --timeout-ms always takes precedence over -o
    try std.testing.expectEqual(@as(u32, 750), opt.timeout_ms);
    // filter_qtype & adblock extend-merged
    try std.testing.expectEqualSlices(u16, &.{ 28, 65 }, opt.filter_qtype);
    try std.testing.expectEqual(@as(usize, 2), opt.adblock_file.len);
    try std.testing.expectEqualStrings("./cli_ab.txt", opt.adblock_file[0]);
    try std.testing.expectEqualStrings("./cfg_ab.txt", opt.adblock_file[1]);
    // Config-merged paths are NOT double-prefixed ("././test.crt"), while CLI path is resolved once
    try std.testing.expectEqualStrings("./test.crt", opt.cert_file.?);
    try std.testing.expectEqualStrings("./cli_hosts", opt.hosts.?);
    // Aligned defaults
    try std.testing.expectEqual(@as(u32, 9), opt.rtt_samples);
    try std.testing.expectEqual(@as(u64, 15), opt.rtt_probe_interval);
    try std.testing.expectEqual(@as(usize, 10), opt.log_max_files);
}

test "opt: validation errors (reserved groups, fallback protocol, structured config rules)" {
    const allocator = std.testing.allocator;

    // 1. Reserved group names "block" and "none"
    {
        var opt_blk = try Opt.parseArgsRaw(allocator, &.{ "--group", "block" });
        defer opt_blk.deinit();
        try std.testing.expectError(error.ReservedGroupName, opt_blk.validate());

        var opt_none = try Opt.parseArgsRaw(allocator, &.{ "--group", "none" });
        defer opt_none.deinit();
        try std.testing.expectError(error.ReservedGroupName, opt_none.validate());
    }

    // 2. Non-UDP/TCP fallback-dns rejected
    {
        var opt_fb = try Opt.parseArgsRaw(allocator, &.{ "--fallback-dns", "https://1.1.1.1/dns-query" });
        defer opt_fb.deinit();
        try std.testing.expectError(error.InvalidFallbackUpstream, opt_fb.validate());
    }

    // 3. Structured config: empty listeners
    {
        var opt = Opt{ .allocator = allocator };
        defer opt.deinit();
        opt.parsed_config = try config.ConfigFile.parse(allocator, "[upstreams.direct]\nservers = [\"1.1.1.1\"]\n", "c.toml");
        try opt.mergeConfig(&opt.parsed_config.?);
        try std.testing.expectError(error.NoListenersConfigured, opt.validate());
    }

    // 4. Structured config: empty upstreams
    {
        var opt = Opt{ .allocator = allocator };
        defer opt.deinit();
        opt.parsed_config = try config.ConfigFile.parse(allocator, "[listeners]\nbind_port = [1054]\n", "c.toml");
        try opt.mergeConfig(&opt.parsed_config.?);
        try std.testing.expectError(error.NoUpstreamsConfigured, opt.validate());
    }

    // 5. Structured config: multiple default rules & adblock default & url without path & undefined tag & missing rule file
    {
        const bad_multi =
            \\[listeners]
            \\bind_port = [1054]
            \\[upstreams.direct]
            \\servers = ["1.1.1.1"]
            \\[[rules]]
            \\type = "default"
            \\tag = "direct"
            \\[[rules]]
            \\type = "default"
            \\tag = "proxy"
        ;
        var opt = Opt{ .allocator = allocator };
        defer opt.deinit();
        opt.parsed_config = try config.ConfigFile.parse(allocator, bad_multi, "c.toml");
        try opt.mergeConfig(&opt.parsed_config.?);
        try std.testing.expectError(error.MultipleDefaultRules, opt.validate());
    }
    {
        const bad_ab =
            \\[listeners]
            \\bind_port = [1054]
            \\[upstreams.direct]
            \\servers = ["1.1.1.1"]
            \\[[rules]]
            \\type = "default"
            \\tag = "adblock"
        ;
        var opt = Opt{ .allocator = allocator };
        defer opt.deinit();
        opt.parsed_config = try config.ConfigFile.parse(allocator, bad_ab, "c.toml");
        try opt.mergeConfig(&opt.parsed_config.?);
        try std.testing.expectError(error.InvalidDefaultTag, opt.validate());
    }
    {
        const bad_url =
            \\[listeners]
            \\bind_port = [1054]
            \\[upstreams.direct]
            \\servers = ["1.1.1.1"]
            \\[[rules]]
            \\type = "upstream"
            \\url = "https://example.com/list.txt"
            \\tag = "direct"
        ;
        var opt = Opt{ .allocator = allocator };
        defer opt.deinit();
        opt.parsed_config = try config.ConfigFile.parse(allocator, bad_url, "c.toml");
        try opt.mergeConfig(&opt.parsed_config.?);
        try std.testing.expectError(error.RuleUrlWithoutPath, opt.validate());
    }
    {
        const bad_tag =
            \\[listeners]
            \\bind_port = [1054]
            \\[upstreams.direct]
            \\servers = ["1.1.1.1"]
            \\[[rules]]
            \\type = "upstream"
            \\domains = ["example.com"]
            \\tag = "nonexistent_group"
        ;
        var opt = Opt{ .allocator = allocator };
        defer opt.deinit();
        opt.parsed_config = try config.ConfigFile.parse(allocator, bad_tag, "c.toml");
        try opt.mergeConfig(&opt.parsed_config.?);
        try std.testing.expectError(error.UndefinedRuleTag, opt.validate());
    }
    {
        const bad_file =
            \\[listeners]
            \\bind_port = [1054]
            \\[upstreams.direct]
            \\servers = ["1.1.1.1"]
            \\[[rules]]
            \\type = "upstream"
            \\path = "/nonexistent/polardns_missing_rule_file.txt"
            \\tag = "direct"
        ;
        var opt = Opt{ .allocator = allocator };
        defer opt.deinit();
        opt.parsed_config = try config.ConfigFile.parse(allocator, bad_file, "c.toml");
        try opt.mergeConfig(&opt.parsed_config.?);
        try std.testing.expectError(error.RuleFileNotFound, opt.validate());
    }
}

test "opt: helpText includes VERSION once without duplicating commit or features" {
    const help = Opt.helpText();
    try std.testing.expect(std.mem.indexOf(u8, help, build_info.VERSION) != null);
    const first_commit = std.mem.indexOf(u8, help, build_info.GIT_COMMIT);
    try std.testing.expect(first_commit != null);
    try std.testing.expect(std.mem.indexOfPos(u8, help, first_commit.? + build_info.GIT_COMMIT.len, build_info.GIT_COMMIT) == null);
    try std.testing.expect(std.mem.indexOf(u8, help, "--cache-ignore") != null);
    try std.testing.expect(std.mem.indexOf(u8, help, "--timeout-sec") != null);
}

test "opt: custom group empty servers validation and CLI unix socket workspace resolution" {
    const allocator = std.testing.allocator;

    // 1. Custom group defined in config without servers and without CLI --group-upstream must fail validation
    {
        const bad_grp =
            \\[listeners]
            \\bind_port = [1054]
            \\[upstreams.direct]
            \\servers = ["1.1.1.1"]
            \\[upstreams.groups.emptygrp]
            \\no_ipv6 = true
            \\[[rules]]
            \\type = "upstream"
            \\domains = ["example.com"]
            \\tag = "emptygrp"
        ;
        var o = Opt{ .allocator = allocator };
        defer o.deinit();
        o.parsed_config = try config.ConfigFile.parse(allocator, bad_grp, "c.toml");
        try o.mergeConfig(&o.parsed_config.?);
        try std.testing.expectError(error.NoUpstreamsConfigured, o.validate());
    }

    // 2. Providing --group-upstream on CLI satisfies upstream requirement for custom group
    {
        const grp_toml =
            \\[listeners]
            \\bind_port = [1054]
            \\[upstreams.direct]
            \\servers = ["1.1.1.1"]
            \\[[rules]]
            \\type = "upstream"
            \\domains = ["example.com"]
            \\tag = "cligrp"
        ;
        var o = try Opt.parseArgsRaw(allocator, &.{ "--group-upstream", "cligrp=8.8.8.8", "-w", "/var/polardns", "-L", "unix:run/q.sock" });
        defer o.deinit();
        o.parsed_config = try config.ConfigFile.parse(allocator, grp_toml, "c.toml");
        try o.mergeConfig(&o.parsed_config.?);
        try o.validate();
        try std.testing.expectEqualStrings("unix:/var/polardns/run/q.sock", o.listen[0]);
    }
}

test "opt: rule tag aliases block and trust, CLI ca= workspace resolution, and cert_pairs_from_config" {
    const allocator = std.testing.allocator;
    const toml_rules =
        \\workspace = "subws"
        \\[listeners]
        \\bind_port = [1054]
        \\[listeners.tls]
        \\cert_pairs = [
        \\    { cert = "server.crt", key = "server.key" }
        \\]
        \\[upstreams.direct]
        \\servers = ["1.1.1.1"]
        \\[upstreams.proxy]
        \\servers = ["8.8.8.8"]
        \\[[rules]]
        \\type = "upstream"
        \\domains = ["ads.example.com"]
        \\tag = "block"
        \\[[rules]]
        \\type = "upstream"
        \\domains = ["video.example.com"]
        \\tag = "trust"
    ;
    var o = try Opt.parseArgsRaw(allocator, &.{
        "--proxy-dns",
        "tls://1.1.1.1:853#ca=certs/ca.pem",
        "--group-upstream",
        "custom1=https://dns.google/dns-query|ca=certs/grp.pem",
    });
    defer o.deinit();
    o.parsed_config = try config.ConfigFile.parse(allocator, toml_rules, "/etc/polardns/config.toml");
    try o.mergeConfig(&o.parsed_config.?);
    try o.validate();

    // cert_pairs from config must be resolved once against /etc/polardns/subws, not double-prefixed
    try std.testing.expectEqual(@as(usize, 1), o.cert_pairs.len);
    try std.testing.expectEqualStrings("/etc/polardns/subws/server.crt", o.cert_pairs[0].cert);
    try std.testing.expectEqualStrings("/etc/polardns/subws/server.key", o.cert_pairs[0].key.?);

    // CLI --proxy-dns and --group-upstream ca= paths resolved against workspace
    try std.testing.expectEqualStrings("tls://1.1.1.1:853#ca=/etc/polardns/subws/certs/ca.pem", o.proxy_dns.?);
    try std.testing.expectEqualStrings("custom1=https://dns.google/dns-query|ca=/etc/polardns/subws/certs/grp.pem", o.group_upstream[0]);
}

test "opt: '-' path exemption, --timeout-sec saturation, and cache TTL/refresh validation" {
    const allocator = std.testing.allocator;

    var o1 = try Opt.parseArgs(allocator, &.{ "-w", "/var/polardns", "--log-file", "-", "--timeout-sec", "5000000" });
    defer o1.deinit();
    try std.testing.expectEqualStrings("-", o1.log_file.?);
    try std.testing.expectEqual(std.math.maxInt(u32), o1.timeout_ms);

    try std.testing.expectError(error.InvalidCacheConfig, Opt.parseArgs(allocator, &.{ "--cache-refresh", "120" }));
    try std.testing.expectError(error.InvalidCacheConfig, Opt.parseArgs(allocator, &.{ "--cache-min-ttl", "300", "--cache-max-ttl", "60" }));
}
