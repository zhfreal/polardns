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
const build_info = @import("build_info");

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
};

pub const WebRule = struct {
    tag: []const u8,
    url: []const u8,
    path: []const u8,
    refresh: u64 = 86400,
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

    // TLS Listeners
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

    // Rules
    rules: []RuleConfig = &.{},
    default_tag: []const u8 = "direct",
    adblock: [][]const u8 = &.{},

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
    max_concurrent_queries: usize = 1000,
    max_client_connections: usize = 1024,
    worker_threads: ?usize = null,
    reuse_port: bool = false,
    max_upstream_conns: usize = 16,
    max_background_refreshes: usize = 256,
    socket_buffer_size: usize = 1048576,

    // SSL
    cert_verify: bool = false,
    ca_certs: ?[]const u8 = null,

    // Logging
    verbose: bool = false,
    log_file: ?[]const u8 = null,
    log_level: ?[]const u8 = null,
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

        const is_yaml = if (config_path) |p|
            std.mem.endsWith(u8, p, ".yaml") or std.mem.endsWith(u8, p, ".yml")
        else
            false;
        const is_toml = if (config_path) |p|
            std.mem.endsWith(u8, p, ".toml")
        else
            !is_yaml;

        if (is_yaml) {
            if (!build_info.enable_yaml) {
                return error.YamlSupportDisabled;
            }
            try cfg.parseYaml(content);
        } else if (is_toml) {
            try cfg.parseToml(content);
        } else {
            return error.UnsupportedConfigFormat;
        }

        if (workspace_override) |ws| {
            if (cfg.workspace) |old_ws| cfg.allocator.free(old_ws);
            cfg.workspace = try cfg.allocator.dupe(u8, ws);
        }

        // Path resolution
        const config_dir = if (config_path) |p|
            if (std.mem.lastIndexOfScalar(u8, p, '/')) |idx| p[0..idx] else "."
        else
            ".";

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

        if (self.log_file) |lf| self.allocator.free(lf);
        if (self.log_level) |ll| self.allocator.free(ll);
        if (self.log_dns_match) |ldm| self.allocator.free(ldm);
        if (self.log_dns_result) |ldr| self.allocator.free(ldr);

        if (self.filter_qtype.len > 0) self.allocator.free(self.filter_qtype);

        for (self.web_rules) |w| {
            self.allocator.free(w.tag);
            self.allocator.free(w.url);
            self.allocator.free(w.path);
        }
        if (self.web_rules.len > 0) self.allocator.free(self.web_rules);
    }

    pub fn resolveAllPaths(self: *ConfigFile, base_dir: []const u8) void {
        const root = if (self.workspace) |ws| ws else base_dir;

        if (self.cert_file) |cf| self.cert_file = resolveSinglePath(self.allocator, cf, root);
        if (self.key_file) |kf| self.key_file = resolveSinglePath(self.allocator, kf, root);
        if (self.hosts_file) |hf| self.hosts_file = resolveSinglePath(self.allocator, hf, root);
        if (self.cache_db) |cd| self.cache_db = resolveSinglePath(self.allocator, cd, root);
        if (self.log_file) |lf| self.log_file = resolveSinglePath(self.allocator, lf, root);
        if (self.log_dns_match) |ldm| self.log_dns_match = resolveSinglePath(self.allocator, ldm, root);
        if (self.log_dns_result) |ldr| self.log_dns_result = resolveSinglePath(self.allocator, ldr, root);

        if (self.ca_certs) |cc| self.ca_certs = resolveSinglePath(self.allocator, cc, root);

        for (self.rules) |*r| {
            if (r.path) |p| r.path = resolveSinglePath(self.allocator, p, root);
        }
        for (self.cert_pairs) |*cp| {
            cp.cert = resolveSinglePath(self.allocator, cp.cert, root);
            if (cp.key) |k| cp.key = resolveSinglePath(self.allocator, k, root);
        }
        for (self.web_rules) |*w| {
            w.path = resolveSinglePath(self.allocator, w.path, root);
        }
    }

    fn parseToml(self: *ConfigFile, content: []const u8) !void {
        var current_section: []const u8 = "";
        var in_rule_array = false;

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
        var dns_rr_ip_toml_list = std.ArrayListUnmanaged([]const u8).empty;

        var current_rule_type: RuleType = .Upstream;
        var current_rule_tag: ?[]const u8 = null;
        var current_rule_path: ?[]const u8 = null;
        var current_rule_url: ?[]const u8 = null;
        var current_rule_refresh: ?u64 = null;
        var current_rule_domains = std.ArrayListUnmanaged([]const u8).empty;

        var it = std.mem.splitScalar(u8, content, '\n');
        while (it.next()) |line_raw| {
            const line = std.mem.trim(u8, line_raw, " \t\r");
            if (line.len == 0 or line[0] == '#') continue;

            if (std.mem.startsWith(u8, line, "[[") and std.mem.endsWith(u8, line, "]]")) {
                if (in_rule_array) {
                    try rules_list.append(self.allocator, .{
                        .rule_type = current_rule_type,
                        .tag = current_rule_tag orelse try self.allocator.dupe(u8, "direct"),
                        .path = current_rule_path,
                        .url = current_rule_url,
                        .refresh = current_rule_refresh,
                        .domains = try current_rule_domains.toOwnedSlice(self.allocator),
                    });
                    current_rule_tag = null;
                    current_rule_path = null;
                    current_rule_url = null;
                    current_rule_refresh = null;
                    current_rule_domains = std.ArrayListUnmanaged([]const u8).empty;
                }
                const name = line[2 .. line.len - 2];
                if (std.mem.eql(u8, name, "rules")) {
                    in_rule_array = true;
                    current_rule_type = .Upstream;
                } else {
                    in_rule_array = false;
                }
                current_section = name;
                continue;
            }

            if (line[0] == '[' and line[line.len - 1] == ']') {
                if (in_rule_array) {
                    try rules_list.append(self.allocator, .{
                        .rule_type = current_rule_type,
                        .tag = current_rule_tag orelse try self.allocator.dupe(u8, "direct"),
                        .path = current_rule_path,
                        .url = current_rule_url,
                        .refresh = current_rule_refresh,
                        .domains = try current_rule_domains.toOwnedSlice(self.allocator),
                    });
                    current_rule_tag = null;
                    current_rule_path = null;
                    current_rule_url = null;
                    current_rule_refresh = null;
                    current_rule_domains = std.ArrayListUnmanaged([]const u8).empty;
                }
                in_rule_array = false;
                current_section = line[1 .. line.len - 1];
                continue;
            }

            // Parse key = value
            const eq_idx = std.mem.indexOfScalar(u8, line, '=') orelse continue;
            const key = std.mem.trim(u8, line[0..eq_idx], " \t");
            const val_raw = std.mem.trim(u8, line[eq_idx + 1 ..], " \t\r");

            // Multiline brackets handling
            var mb = std.ArrayListUnmanaged(u8).empty;
            defer mb.deinit(self.allocator);
            var is_multiline = false;

            const stripped_val_raw = std.mem.trim(u8, stripYamlComment(val_raw), " \t\r");
            if (countChar(stripped_val_raw, '[') > countChar(stripped_val_raw, ']')) {
                is_multiline = true;
                try mb.appendSlice(self.allocator, stripped_val_raw);
                while (it.next()) |next_line| {
                    const stripped_next = std.mem.trim(u8, stripYamlComment(next_line), " \t\r");
                    if (stripped_next.len > 0) {
                        try mb.append(self.allocator, ' ');
                        try mb.appendSlice(self.allocator, stripped_next);
                    }
                    if (countChar(mb.items, '[') <= countChar(mb.items, ']')) {
                        break;
                    }
                }
            }
            const val = if (is_multiline) mb.items else stripped_val_raw;

            if (in_rule_array) {
                if (std.mem.eql(u8, key, "type")) {
                    const parsed_str = parseTomlString(val);
                    if (std.mem.eql(u8, parsed_str, "default")) {
                        current_rule_type = .Default;
                    } else {
                        current_rule_type = .Upstream;
                    }
                } else if (std.mem.eql(u8, key, "tag")) {
                    if (current_rule_tag) |t| self.allocator.free(t);
                    current_rule_tag = try self.allocator.dupe(u8, parseTomlString(val));
                } else if (std.mem.eql(u8, key, "path")) {
                    if (current_rule_path) |p| self.allocator.free(p);
                    current_rule_path = try self.allocator.dupe(u8, parseTomlString(val));
                } else if (std.mem.eql(u8, key, "url")) {
                    if (current_rule_url) |u| self.allocator.free(u);
                    current_rule_url = try self.allocator.dupe(u8, parseTomlString(val));
                } else if (std.mem.eql(u8, key, "refresh")) {
                    current_rule_refresh = std.fmt.parseInt(u64, val, 10) catch null;
                } else if (std.mem.eql(u8, key, "domains")) {
                    try parseStringArray(self.allocator, val, &current_rule_domains);
                }
                continue;
            }

            // Top level or sections
            if (std.mem.eql(u8, current_section, "")) {
                if (std.mem.eql(u8, key, "workspace")) {
                    if (self.workspace) |ws| self.allocator.free(ws);
                    self.workspace = try self.allocator.dupe(u8, parseTomlString(val));
                } else if (std.mem.eql(u8, key, "user-agent") or std.mem.eql(u8, key, "user_agent")) {
                    if (self.user_agent) |ua| self.allocator.free(ua);
                    self.user_agent = try self.allocator.dupe(u8, parseTomlString(val));
                } else if (std.mem.eql(u8, key, "adblock")) {
                    try parseStringArray(self.allocator, val, &adblock_list);
                } else if (std.mem.eql(u8, key, "no_ipv6")) {
                    if (self.no_ipv6) |n6| self.allocator.free(n6);
                    if (parseTomlBool(val)) {
                        self.no_ipv6 = try self.allocator.dupe(u8, "all");
                    } else if (isExplicitFalse(val)) {
                        self.no_ipv6 = null;
                    } else {
                        const s = parseTomlString(val);
                        if (s.len > 0) {
                            self.no_ipv6 = try self.allocator.dupe(u8, s);
                        } else {
                            self.no_ipv6 = null;
                        }
                    }
                } else if (std.mem.eql(u8, key, "filter_qtype")) {
                    try parseU16Array(self.allocator, val, &filter_qtype_list);
                }
            } else if (std.mem.eql(u8, current_section, "listeners")) {
                if (std.mem.eql(u8, key, "bind_addr")) {
                    try parseStringArray(self.allocator, val, &bind_addrs);
                } else if (std.mem.eql(u8, key, "bind_port")) {
                    try parseU16Array(self.allocator, val, &bind_ports);
                } else if (std.mem.eql(u8, key, "udp_only")) {
                    self.udp_only = parseTomlBool(val);
                } else if (std.mem.eql(u8, key, "listen")) {
                    try parseStringArray(self.allocator, val, &listen_list);
                } else if (std.mem.eql(u8, key, "interface")) {
                    try parseStringArray(self.allocator, val, &iface_list);
                } else if (std.mem.eql(u8, key, "except_interface")) {
                    try parseStringArray(self.allocator, val, &except_iface_list);
                } else if (std.mem.eql(u8, key, "bind_interfaces")) {
                    self.bind_interfaces = parseTomlBool(val);
                } else if (std.mem.eql(u8, key, "bind_dynamic")) {
                    self.bind_dynamic = parseTomlBool(val);
                }
            } else if (std.mem.eql(u8, current_section, "listeners.tls")) {
                if (std.mem.eql(u8, key, "enable_dot")) {
                    self.enable_dot = parseTomlBool(val);
                } else if (std.mem.eql(u8, key, "dot_port")) {
                    try parseU16Array(self.allocator, val, &dot_ports);
                } else if (std.mem.eql(u8, key, "enable_doh")) {
                    self.enable_doh = parseTomlBool(val);
                } else if (std.mem.eql(u8, key, "doh_port")) {
                    try parseU16Array(self.allocator, val, &doh_ports);
                } else if (std.mem.eql(u8, key, "enable_doh3")) {
                    self.enable_doh3 = parseTomlBool(val);
                } else if (std.mem.eql(u8, key, "doh3_port")) {
                    try parseU16Array(self.allocator, val, &doh3_ports);
                } else if (std.mem.eql(u8, key, "enable_doq")) {
                    self.enable_doq = parseTomlBool(val);
                } else if (std.mem.eql(u8, key, "doq_port")) {
                    try parseU16Array(self.allocator, val, &doq_ports);
                } else if (std.mem.eql(u8, key, "doh_path")) {
                    if (self.doh_path_owned) self.allocator.free(self.doh_path);
                    self.doh_path = try self.allocator.dupe(u8, parseTomlString(val));
                    self.doh_path_owned = true;
                } else if (std.mem.eql(u8, key, "cert_file")) {
                    if (self.cert_file) |cf| self.allocator.free(cf);
                    self.cert_file = try self.allocator.dupe(u8, parseTomlString(val));
                } else if (std.mem.eql(u8, key, "key_file")) {
                    if (self.key_file) |kf| self.allocator.free(kf);
                    self.key_file = try self.allocator.dupe(u8, parseTomlString(val));
                } else if (std.mem.eql(u8, key, "strict_sni")) {
                    self.strict_sni = parseTomlBool(val);
                } else if (std.mem.eql(u8, key, "quic_idle_timeout_ms")) {
                    self.quic_idle_timeout_ms = std.fmt.parseInt(u32, parseTomlString(val), 10) catch 30000;
                } else if (std.mem.eql(u8, key, "cert_pairs")) {
                    try parseCertPairs(self.allocator, val, &cert_pairs_list);
                }
            } else if (std.mem.eql(u8, current_section, "upstreams.direct")) {
                if (std.mem.eql(u8, key, "servers")) {
                    try parseStringArray(self.allocator, val, &direct_srv);
                } else if (std.mem.eql(u8, key, "sets")) {
                    try parseStringArray(self.allocator, val, &direct_sets_list);
                } else if (std.mem.eql(u8, key, "filter_qtype")) {
                    try parseU16Array(self.allocator, val, &direct_filter_qtype_list);
                } else if (std.mem.eql(u8, key, "no_ipv6")) {
                    self.direct_no_ipv6 = parseTomlBool(val);
                } else if (std.mem.eql(u8, key, "all")) {
                    self.direct_all = parseTomlBool(val);
                }
            } else if (std.mem.eql(u8, current_section, "upstreams.proxy")) {
                if (std.mem.eql(u8, key, "servers")) {
                    try parseStringArray(self.allocator, val, &proxy_srv);
                } else if (std.mem.eql(u8, key, "sets")) {
                    try parseStringArray(self.allocator, val, &proxy_sets_list);
                } else if (std.mem.eql(u8, key, "filter_qtype")) {
                    try parseU16Array(self.allocator, val, &proxy_filter_qtype_list);
                } else if (std.mem.eql(u8, key, "no_ipv6")) {
                    self.proxy_no_ipv6 = parseTomlBool(val);
                } else if (std.mem.eql(u8, key, "all")) {
                    self.proxy_all = parseTomlBool(val);
                }
            } else if (std.mem.eql(u8, current_section, "upstreams.fallback")) {
                if (std.mem.eql(u8, key, "servers")) {
                    try parseStringArray(self.allocator, val, &fallback_srv);
                } else if (std.mem.eql(u8, key, "all")) {
                    self.fallback_all = parseTomlBool(val);
                }
            } else if (std.mem.eql(u8, current_section, "upstreams.tuning")) {
                if (std.mem.eql(u8, key, "repeat_times")) {
                    self.repeat_times = std.fmt.parseInt(u8, val, 10) catch 1;
                } else if (std.mem.eql(u8, key, "out_mark")) {
                    self.out_mark = std.fmt.parseInt(u32, val, 10) catch null;
                } else if (std.mem.eql(u8, key, "group_upstream_all")) {
                    self.group_upstream_all = parseTomlBool(val);
                }
            } else if (std.mem.startsWith(u8, current_section, "upstreams.groups.")) {
                const group_name = current_section["upstreams.groups.".len..];
                var found = false;
                for (groups_list.items) |*g| {
                    if (std.mem.eql(u8, g.name, group_name)) {
                        found = true;
                        if (std.mem.eql(u8, key, "servers")) {
                            var s_arr = std.ArrayListUnmanaged([]const u8).empty;
                            try parseStringArray(self.allocator, val, &s_arr);
                            g.servers = try s_arr.toOwnedSlice(self.allocator);
                        } else if (std.mem.eql(u8, key, "sets")) {
                            var s_arr = std.ArrayListUnmanaged([]const u8).empty;
                            try parseStringArray(self.allocator, val, &s_arr);
                            g.sets = try s_arr.toOwnedSlice(self.allocator);
                        } else if (std.mem.eql(u8, key, "filter_qtype")) {
                            var q_arr = std.ArrayListUnmanaged(u16).empty;
                            try parseU16Array(self.allocator, val, &q_arr);
                            g.filter_qtype = try q_arr.toOwnedSlice(self.allocator);
                        } else if (std.mem.eql(u8, key, "no_ipv6")) {
                            g.no_ipv6 = parseTomlBool(val);
                        } else if (std.mem.eql(u8, key, "all")) {
                            g.all = parseTomlBool(val);
                        }
                        break;
                    }
                }
                if (!found) {
                    var new_g = UpstreamGroupConfig{
                        .name = try self.allocator.dupe(u8, group_name),
                    };
                    if (std.mem.eql(u8, key, "servers")) {
                        var s_arr = std.ArrayListUnmanaged([]const u8).empty;
                        try parseStringArray(self.allocator, val, &s_arr);
                        new_g.servers = try s_arr.toOwnedSlice(self.allocator);
                    } else if (std.mem.eql(u8, key, "sets")) {
                        var s_arr = std.ArrayListUnmanaged([]const u8).empty;
                        try parseStringArray(self.allocator, val, &s_arr);
                        new_g.sets = try s_arr.toOwnedSlice(self.allocator);
                    } else if (std.mem.eql(u8, key, "filter_qtype")) {
                        var q_arr = std.ArrayListUnmanaged(u16).empty;
                        try parseU16Array(self.allocator, val, &q_arr);
                        new_g.filter_qtype = try q_arr.toOwnedSlice(self.allocator);
                    } else if (std.mem.eql(u8, key, "no_ipv6")) {
                        new_g.no_ipv6 = parseTomlBool(val);
                    } else if (std.mem.eql(u8, key, "all")) {
                        new_g.all = parseTomlBool(val);
                    }
                    try groups_list.append(self.allocator, new_g);
                }
            } else if (std.mem.eql(u8, current_section, "hosts")) {
                if (std.mem.eql(u8, key, "hosts_file")) {
                    if (self.hosts_file) |hf| self.allocator.free(hf);
                    self.hosts_file = try self.allocator.dupe(u8, parseTomlString(val));
                }
            } else if (std.mem.eql(u8, current_section, "hosts.rr_records")) {
                const domain = parseTomlString(key);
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
                            try dns_rr_ip_toml_list.append(self.allocator, entry);
                        }
                    }
                }
            } else if (std.mem.eql(u8, current_section, "cache")) {
                if (std.mem.eql(u8, key, "size")) {
                    self.cache_size = std.fmt.parseInt(usize, val, 10) catch 0;
                } else if (std.mem.eql(u8, key, "stale")) {
                    self.cache_stale = std.fmt.parseInt(i32, val, 10) catch 0;
                } else if (std.mem.eql(u8, key, "refresh")) {
                    self.cache_refresh = std.fmt.parseInt(u8, val, 10) catch null;
                } else if (std.mem.eql(u8, key, "cleanup_interval")) {
                    self.cleanup_interval = std.fmt.parseInt(u32, parseTomlString(val), 10) catch 600;
                } else if (std.mem.eql(u8, key, "db") or std.mem.eql(u8, key, "db_path")) {
                    if (self.cache_db) |cd| self.allocator.free(cd);
                    self.cache_db = try self.allocator.dupe(u8, parseTomlString(val));
                } else if (std.mem.eql(u8, key, "nodata_ttl")) {
                    self.cache_nodata_ttl = std.fmt.parseInt(u32, val, 10) catch 60;
                } else if (std.mem.eql(u8, key, "min_ttl")) {
                    self.cache_min_ttl = std.fmt.parseInt(u32, val, 10) catch null;
                } else if (std.mem.eql(u8, key, "max_ttl")) {
                    self.cache_max_ttl = std.fmt.parseInt(u32, val, 10) catch null;
                } else if (std.mem.eql(u8, key, "cache_ignore")) {
                    try parseStringArray(self.allocator, val, &cache_ignore_list);
                }
            } else if (std.mem.eql(u8, current_section, "ipset")) {
                if (std.mem.eql(u8, key, "direct_sets") or std.mem.eql(u8, key, "polar_sets")) {
                    try parseStringArray(self.allocator, val, &direct_sets_list);
                } else if (std.mem.eql(u8, key, "proxy_sets") or std.mem.eql(u8, key, "gfw_sets")) {
                    try parseStringArray(self.allocator, val, &proxy_sets_list);
                } else if (std.mem.eql(u8, key, "no_ipset_blacklist")) {
                    self.no_ipset_blacklist = parseTomlBool(val);
                }
            } else if (std.mem.eql(u8, current_section, "limits")) {
                if (std.mem.eql(u8, key, "timeout_ms")) {
                    self.timeout_ms = std.fmt.parseInt(u32, val, 10) catch 1000;
                } else if (std.mem.eql(u8, key, "tcp_idle_timeout_ms")) {
                    self.tcp_idle_timeout_ms = std.fmt.parseInt(u32, val, 10) catch 10000;
                } else if (std.mem.eql(u8, key, "quic_idle_timeout_ms")) {
                    self.quic_idle_timeout_ms = std.fmt.parseInt(u32, val, 10) catch 30000;
                } else if (std.mem.eql(u8, key, "queue_timeout_ms")) {
                    self.queue_timeout_ms = std.fmt.parseInt(u32, val, 10) catch 2000;
                } else if (std.mem.eql(u8, key, "max_concurrent_queries")) {
                    self.max_concurrent_queries = std.fmt.parseInt(usize, val, 10) catch 1000;
                } else if (std.mem.eql(u8, key, "max_client_connections")) {
                    self.max_client_connections = std.fmt.parseInt(usize, val, 10) catch 1024;
                } else if (std.mem.eql(u8, key, "worker_threads")) {
                    self.worker_threads = std.fmt.parseInt(usize, val, 10) catch null;
                } else if (std.mem.eql(u8, key, "reuse_port")) {
                    self.reuse_port = parseTomlBool(val);
                } else if (std.mem.eql(u8, key, "max_upstream_conns")) {
                    self.max_upstream_conns = std.fmt.parseInt(usize, val, 10) catch 16;
                } else if (std.mem.eql(u8, key, "max_background_refreshes")) {
                    self.max_background_refreshes = std.fmt.parseInt(usize, val, 10) catch 256;
                } else if (std.mem.eql(u8, key, "socket_buffer_size")) {
                    self.socket_buffer_size = std.fmt.parseInt(usize, val, 10) catch 1048576;
                }
            } else if (std.mem.eql(u8, current_section, "ssl")) {
                if (std.mem.eql(u8, key, "cert_verify")) {
                    self.cert_verify = parseTomlBool(val);
                } else if (std.mem.eql(u8, key, "ca_certs")) {
                    if (self.ca_certs) |cc| self.allocator.free(cc);
                    self.ca_certs = try self.allocator.dupe(u8, parseTomlString(val));
                }
            } else if (std.mem.eql(u8, current_section, "logging")) {
                if (std.mem.eql(u8, key, "verbose")) {
                    self.verbose = parseTomlBool(val);
                } else if (std.mem.eql(u8, key, "log_level")) {
                    if (self.log_level) |ll| self.allocator.free(ll);
                    self.log_level = try self.allocator.dupe(u8, parseTomlString(val));
                } else if (std.mem.eql(u8, key, "log_file")) {
                    if (self.log_file) |lf| self.allocator.free(lf);
                    self.log_file = try self.allocator.dupe(u8, parseTomlString(val));
                } else if (std.mem.eql(u8, key, "log_dns_match")) {
                    if (self.log_dns_match) |ldm| self.allocator.free(ldm);
                    self.log_dns_match = try self.allocator.dupe(u8, parseTomlString(val));
                } else if (std.mem.eql(u8, key, "log_dns_result")) {
                    if (self.log_dns_result) |ldr| self.allocator.free(ldr);
                    self.log_dns_result = try self.allocator.dupe(u8, parseTomlString(val));
                }
            }
        }

        if (in_rule_array) {
            try rules_list.append(self.allocator, .{
                .rule_type = current_rule_type,
                .tag = current_rule_tag orelse try self.allocator.dupe(u8, "direct"),
                .path = current_rule_path,
                .url = current_rule_url,
                .refresh = current_rule_refresh,
                .domains = try current_rule_domains.toOwnedSlice(self.allocator),
            });
        }

        self.bind_addr = try bind_addrs.toOwnedSlice(self.allocator);
        self.bind_port = try bind_ports.toOwnedSlice(self.allocator);
        self.listen = try listen_list.toOwnedSlice(self.allocator);
        self.interface = try iface_list.toOwnedSlice(self.allocator);
        self.except_interface = try except_iface_list.toOwnedSlice(self.allocator);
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
        if (dns_rr_ip_toml_list.items.len > 0) self.dns_rr_ip = try dns_rr_ip_toml_list.toOwnedSlice(self.allocator);
        if (filter_qtype_list.items.len > 0) self.filter_qtype = try filter_qtype_list.toOwnedSlice(self.allocator);
        if (direct_filter_qtype_list.items.len > 0) self.direct_filter_qtype = try direct_filter_qtype_list.toOwnedSlice(self.allocator);
        if (proxy_filter_qtype_list.items.len > 0) self.proxy_filter_qtype = try proxy_filter_qtype_list.toOwnedSlice(self.allocator);
        if (cache_ignore_list.items.len > 0) self.cache_ignore = try cache_ignore_list.toOwnedSlice(self.allocator);

        // Find default rule tag if specified
        for (self.rules) |r| {
            if (r.rule_type == .Default) {
                self.default_tag = r.tag;
                break;
            }
        }

        // Populate web_rules from rules
        var web_rules_list = std.ArrayListUnmanaged(WebRule).empty;
        for (self.rules) |r| {
            if (r.url != null and r.path != null) {
                try web_rules_list.append(self.allocator, .{
                    .tag = try self.allocator.dupe(u8, r.tag),
                    .url = try self.allocator.dupe(u8, r.url.?),
                    .path = try self.allocator.dupe(u8, r.path.?),
                    .refresh = r.refresh orelse 86400,
                });
            }
        }
        if (web_rules_list.items.len > 0) {
            self.web_rules = try web_rules_list.toOwnedSlice(self.allocator);
        }
    }

    fn parseYaml(self: *ConfigFile, content: []const u8) !void {
        if (!build_info.enable_yaml) return error.YamlSupportDisabled;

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
        var dns_rr_ip_list = std.ArrayListUnmanaged([]const u8).empty;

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

        // Stack frame for section hierarchy
        const Frame = struct {
            indent: usize,
            section: [64]u8,
            section_len: usize,

            fn getSection(frame: *const @This()) []const u8 {
                return frame.section[0..frame.section_len];
            }
        };

        var stack: [16]Frame = undefined;
        var stack_len: usize = 0;

        var active_list_key: ?[]const u8 = null;
        var active_list_indent: usize = 0;

        var line_it = std.mem.splitScalar(u8, content, '\n');
        while (line_it.next()) |raw_line| {
            const stripped = stripYamlComment(raw_line);
            var line_indent: usize = 0;
            while (line_indent < stripped.len and stripped[line_indent] == ' ') line_indent += 1;
            const line = std.mem.trim(u8, stripped[line_indent..], " \t\r");
            if (line.len == 0) continue;

            const is_list_item = line[0] == '-' and (line.len == 1 or line[1] == ' ' or line[1] == '\t');

            // Pop frames based on indent
            if (!is_list_item) {
                while (stack_len > 0 and stack[stack_len - 1].indent >= line_indent) {
                    if (std.mem.eql(u8, stack[stack_len - 1].getSection(), "rules")) {
                        try commitPendingRule(self.allocator, &rules_list, &current_rule_type, &current_rule_tag, &current_rule_path, &current_rule_url, &current_rule_refresh, &current_rule_domains, &in_rule);
                    }
                    try commitPendingCertPair(self.allocator, &cert_pairs_list, &pending_cert, &pending_key);
                    stack_len -= 1;
                }
                if (line_indent <= active_list_indent) {
                    active_list_key = null;
                }
            } else {
                while (stack_len > 0 and stack[stack_len - 1].indent > line_indent) {
                    if (std.mem.eql(u8, stack[stack_len - 1].getSection(), "rules")) {
                        try commitPendingRule(self.allocator, &rules_list, &current_rule_type, &current_rule_tag, &current_rule_path, &current_rule_url, &current_rule_refresh, &current_rule_domains, &in_rule);
                    }
                    try commitPendingCertPair(self.allocator, &cert_pairs_list, &pending_cert, &pending_key);
                    stack_len -= 1;
                }
            }

            const current_section = if (stack_len > 0) stack[stack_len - 1].getSection() else "";

            if (is_list_item) {
                const item_raw = if (line.len > 1) std.mem.trim(u8, line[2..], " \t") else "";

                if (std.mem.eql(u8, current_section, "rules")) {
                    if (in_rule and rule_active_list != null and std.mem.eql(u8, rule_active_list.?, "domains") and line_indent > rule_indent) {
                        const domain = parseYamlString(item_raw);
                        if (domain.len > 0) {
                            try current_rule_domains.append(self.allocator, try self.allocator.dupe(u8, domain));
                        }
                        continue;
                    }

                    try commitPendingRule(self.allocator, &rules_list, &current_rule_type, &current_rule_tag, &current_rule_path, &current_rule_url, &current_rule_refresh, &current_rule_domains, &in_rule);
                    in_rule = true;
                    rule_indent = line_indent;
                    rule_active_list = null;

                    if (item_raw.len > 0) {
                        if (splitYamlKeyValue(item_raw)) |kv| {
                            applyRuleKey(self.allocator, kv.key, kv.val, &current_rule_type, &current_rule_tag, &current_rule_path, &current_rule_url, &current_rule_refresh, &current_rule_domains, &rule_active_list) catch {};
                        }
                    }
                    continue;
                }

                if (std.mem.eql(u8, current_section, "listeners.tls") and active_list_key != null and std.mem.eql(u8, active_list_key.?, "cert_pairs")) {
                    try commitPendingCertPair(self.allocator, &cert_pairs_list, &pending_cert, &pending_key);
                    if (item_raw.len > 0) {
                        if (splitYamlKeyValue(item_raw)) |kv| {
                            if (std.mem.eql(u8, kv.key, "cert")) {
                                pending_cert = try self.allocator.dupe(u8, parseYamlString(kv.val));
                            } else if (std.mem.eql(u8, kv.key, "key")) {
                                pending_key = try self.allocator.dupe(u8, parseYamlString(kv.val));
                            }
                        }
                    }
                    continue;
                }

                const val_item = parseYamlString(item_raw);
                if (val_item.len == 0) continue;

                if (std.mem.eql(u8, current_section, "") and active_list_key != null) {
                    if (std.mem.eql(u8, active_list_key.?, "adblock")) {
                        try adblock_list.append(self.allocator, try self.allocator.dupe(u8, val_item));
                    } else if (std.mem.eql(u8, active_list_key.?, "filter_qtype")) {
                        if (std.fmt.parseInt(u16, std.mem.trim(u8, val_item, " \t\r\""), 10)) |qt| {
                            try filter_qtype_list.append(self.allocator, qt);
                        } else |_| {}
                    }
                } else if (std.mem.eql(u8, current_section, "listeners")) {
                    if (active_list_key) |k| {
                        if (std.mem.eql(u8, k, "bind_addr")) {
                            try bind_addrs.append(self.allocator, try self.allocator.dupe(u8, val_item));
                        } else if (std.mem.eql(u8, k, "bind_port")) {
                            if (std.fmt.parseInt(u16, val_item, 10)) |p| try bind_ports.append(self.allocator, p) else |_| {}
                        } else if (std.mem.eql(u8, k, "listen")) {
                            try listen_list.append(self.allocator, try self.allocator.dupe(u8, val_item));
                        } else if (std.mem.eql(u8, k, "interface")) {
                            try iface_list.append(self.allocator, try self.allocator.dupe(u8, val_item));
                        } else if (std.mem.eql(u8, k, "except_interface")) {
                            try except_iface_list.append(self.allocator, try self.allocator.dupe(u8, val_item));
                        }
                    }
                } else if (std.mem.eql(u8, current_section, "listeners.tls")) {
                    if (active_list_key) |k| {
                        if (std.mem.eql(u8, k, "dot_port")) {
                            if (std.fmt.parseInt(u16, val_item, 10)) |p| try dot_ports.append(self.allocator, p) else |_| {}
                        } else if (std.mem.eql(u8, k, "doh_port")) {
                            if (std.fmt.parseInt(u16, val_item, 10)) |p| try doh_ports.append(self.allocator, p) else |_| {}
                        } else if (std.mem.eql(u8, k, "doh3_port")) {
                            if (std.fmt.parseInt(u16, val_item, 10)) |p| try doh3_ports.append(self.allocator, p) else |_| {}
                        } else if (std.mem.eql(u8, k, "doq_port")) {
                            if (std.fmt.parseInt(u16, val_item, 10)) |p| try doq_ports.append(self.allocator, p) else |_| {}
                        }
                    }
                } else if (std.mem.eql(u8, current_section, "upstreams.direct")) {
                    if (active_list_key) |k| {
                        if (std.mem.eql(u8, k, "servers")) {
                            try direct_srv.append(self.allocator, try self.allocator.dupe(u8, val_item));
                        } else if (std.mem.eql(u8, k, "sets")) {
                            try direct_sets_list.append(self.allocator, try self.allocator.dupe(u8, val_item));
                        } else if (std.mem.eql(u8, k, "filter_qtype")) {
                            if (std.fmt.parseInt(u16, std.mem.trim(u8, val_item, " \t\r\""), 10)) |qt| {
                                try direct_filter_qtype_list.append(self.allocator, qt);
                            } else |_| {}
                        }
                    }
                } else if (std.mem.eql(u8, current_section, "upstreams.proxy")) {
                    if (active_list_key) |k| {
                        if (std.mem.eql(u8, k, "servers")) {
                            try proxy_srv.append(self.allocator, try self.allocator.dupe(u8, val_item));
                        } else if (std.mem.eql(u8, k, "sets")) {
                            try proxy_sets_list.append(self.allocator, try self.allocator.dupe(u8, val_item));
                        } else if (std.mem.eql(u8, k, "filter_qtype")) {
                            if (std.fmt.parseInt(u16, std.mem.trim(u8, val_item, " \t\r\""), 10)) |qt| {
                                try proxy_filter_qtype_list.append(self.allocator, qt);
                            } else |_| {}
                        }
                    }
                } else if (std.mem.eql(u8, current_section, "upstreams.fallback")) {
                    if (active_list_key) |k| {
                        if (std.mem.eql(u8, k, "servers")) {
                            try fallback_srv.append(self.allocator, try self.allocator.dupe(u8, val_item));
                        }
                    }
                } else if (std.mem.startsWith(u8, current_section, "upstreams.groups.")) {
                    const group_name = current_section["upstreams.groups.".len..];
                    if (getOrCreateGroup(self.allocator, &groups_list, group_name)) |g| {
                        if (active_list_key) |k| {
                            if (std.mem.eql(u8, k, "servers")) {
                                try appendStringToGroupServers(self.allocator, g, val_item);
                            } else if (std.mem.eql(u8, k, "sets")) {
                                try appendStringToGroupSets(self.allocator, g, val_item);
                            } else if (std.mem.eql(u8, k, "filter_qtype")) {
                                try appendU16ToGroupFilterQtype(self.allocator, g, val_item);
                            }
                        }
                    } else |_| {}
                } else if (std.mem.eql(u8, current_section, "ipset")) {
                    if (active_list_key) |k| {
                        if (std.mem.eql(u8, k, "direct_sets") or std.mem.eql(u8, k, "polar_sets")) {
                            try direct_sets_list.append(self.allocator, try self.allocator.dupe(u8, val_item));
                        } else if (std.mem.eql(u8, k, "proxy_sets") or std.mem.eql(u8, k, "gfw_sets")) {
                            try proxy_sets_list.append(self.allocator, try self.allocator.dupe(u8, val_item));
                        }
                    }
                } else if (std.mem.eql(u8, current_section, "cache")) {
                    if (active_list_key) |k| {
                        if (std.mem.eql(u8, k, "cache_ignore")) {
                            try cache_ignore_list.append(self.allocator, try self.allocator.dupe(u8, val_item));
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
                    rule_active_list = key;
                } else {
                    rule_active_list = null;
                    applyRuleKey(self.allocator, key, val, &current_rule_type, &current_rule_tag, &current_rule_path, &current_rule_url, &current_rule_refresh, &current_rule_domains, &rule_active_list) catch {};
                }
                continue;
            }

            if (std.mem.eql(u8, current_section, "listeners.tls") and active_list_key != null and std.mem.eql(u8, active_list_key.?, "cert_pairs")) {
                if (std.mem.eql(u8, key, "cert")) {
                    pending_cert = try self.allocator.dupe(u8, parseYamlString(val));
                } else if (std.mem.eql(u8, key, "key")) {
                    pending_key = try self.allocator.dupe(u8, parseYamlString(val));
                }
                try commitPendingCertPair(self.allocator, &cert_pairs_list, &pending_cert, &pending_key);
                continue;
            }

            if (val.len == 0) {
                const parent = current_section;
                if (parent.len == 0) {
                    if (std.mem.eql(u8, key, "listeners")) {
                        pushSection(&stack, &stack_len, line_indent, "listeners");
                    } else if (std.mem.eql(u8, key, "upstreams")) {
                        pushSection(&stack, &stack_len, line_indent, "upstreams");
                    } else if (std.mem.eql(u8, key, "rules")) {
                        pushSection(&stack, &stack_len, line_indent, "rules");
                    } else if (std.mem.eql(u8, key, "hosts")) {
                        pushSection(&stack, &stack_len, line_indent, "hosts");
                    } else if (std.mem.eql(u8, key, "cache")) {
                        pushSection(&stack, &stack_len, line_indent, "cache");
                    } else if (std.mem.eql(u8, key, "ssl")) {
                        pushSection(&stack, &stack_len, line_indent, "ssl");
                    } else if (std.mem.eql(u8, key, "ipset")) {
                        pushSection(&stack, &stack_len, line_indent, "ipset");
                    } else if (std.mem.eql(u8, key, "limits")) {
                        pushSection(&stack, &stack_len, line_indent, "limits");
                    } else if (std.mem.eql(u8, key, "logging")) {
                        pushSection(&stack, &stack_len, line_indent, "logging");
                    } else {
                        active_list_key = key;
                        active_list_indent = line_indent;
                    }
                } else if (std.mem.eql(u8, parent, "listeners")) {
                    if (std.mem.eql(u8, key, "tls")) {
                        pushSection(&stack, &stack_len, line_indent, "listeners.tls");
                    } else {
                        active_list_key = key;
                        active_list_indent = line_indent;
                    }
                } else if (std.mem.eql(u8, parent, "upstreams")) {
                    if (std.mem.eql(u8, key, "direct")) {
                        pushSection(&stack, &stack_len, line_indent, "upstreams.direct");
                    } else if (std.mem.eql(u8, key, "proxy")) {
                        pushSection(&stack, &stack_len, line_indent, "upstreams.proxy");
                    } else if (std.mem.eql(u8, key, "fallback")) {
                        pushSection(&stack, &stack_len, line_indent, "upstreams.fallback");
                    } else if (std.mem.eql(u8, key, "groups")) {
                        pushSection(&stack, &stack_len, line_indent, "upstreams.groups");
                    } else if (std.mem.eql(u8, key, "tuning")) {
                        pushSection(&stack, &stack_len, line_indent, "upstreams.tuning");
                    } else {
                        active_list_key = key;
                        active_list_indent = line_indent;
                    }
                } else if (std.mem.eql(u8, parent, "upstreams.groups")) {
                    var s_buf: [64]u8 = undefined;
                    const sec = std.fmt.bufPrint(&s_buf, "upstreams.groups.{s}", .{key}) catch "upstreams.groups";
                    pushSection(&stack, &stack_len, line_indent, sec);
                    _ = getOrCreateGroup(self.allocator, &groups_list, key) catch {};
                } else {
                    active_list_key = key;
                    active_list_indent = line_indent;
                }
            } else {
                if (std.mem.eql(u8, current_section, "")) {
                    if (std.mem.eql(u8, key, "workspace")) {
                        if (self.workspace) |ws| self.allocator.free(ws);
                        self.workspace = try self.allocator.dupe(u8, parseYamlString(val));
                    } else if (std.mem.eql(u8, key, "user_agent") or std.mem.eql(u8, key, "user-agent")) {
                        if (self.user_agent) |ua| self.allocator.free(ua);
                        self.user_agent = try self.allocator.dupe(u8, parseYamlString(val));
                    } else if (std.mem.eql(u8, key, "adblock")) {
                        try parseStringArray(self.allocator, val, &adblock_list);
                    } else if (std.mem.eql(u8, key, "no_ipv6")) {
                        if (self.no_ipv6) |n6| self.allocator.free(n6);
                        if (parseYamlBool(val)) {
                            self.no_ipv6 = try self.allocator.dupe(u8, "all");
                        } else if (isExplicitFalse(val)) {
                            self.no_ipv6 = null;
                        } else {
                            const s = parseYamlString(val);
                            if (s.len > 0) {
                                self.no_ipv6 = try self.allocator.dupe(u8, s);
                            } else {
                                self.no_ipv6 = null;
                            }
                        }
                    } else if (std.mem.eql(u8, key, "filter_qtype")) {
                        try parseU16Array(self.allocator, val, &filter_qtype_list);
                    }
                } else if (std.mem.eql(u8, current_section, "listeners")) {
                    if (std.mem.eql(u8, key, "bind_addr")) {
                        try parseStringArray(self.allocator, val, &bind_addrs);
                    } else if (std.mem.eql(u8, key, "bind_port")) {
                        try parseU16Array(self.allocator, val, &bind_ports);
                    } else if (std.mem.eql(u8, key, "udp_only")) {
                        self.udp_only = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "listen")) {
                        try parseStringArray(self.allocator, val, &listen_list);
                    } else if (std.mem.eql(u8, key, "interface")) {
                        try parseStringArray(self.allocator, val, &iface_list);
                    } else if (std.mem.eql(u8, key, "except_interface")) {
                        try parseStringArray(self.allocator, val, &except_iface_list);
                    } else if (std.mem.eql(u8, key, "bind_interfaces")) {
                        self.bind_interfaces = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "bind_dynamic")) {
                        self.bind_dynamic = parseYamlBool(val);
                    }
                } else if (std.mem.eql(u8, current_section, "listeners.tls")) {
                    if (std.mem.eql(u8, key, "enable_dot")) {
                        self.enable_dot = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "dot_port")) {
                        try parseU16Array(self.allocator, val, &dot_ports);
                    } else if (std.mem.eql(u8, key, "enable_doh")) {
                        self.enable_doh = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "doh_port")) {
                        try parseU16Array(self.allocator, val, &doh_ports);
                    } else if (std.mem.eql(u8, key, "enable_doh3")) {
                        self.enable_doh3 = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "doh3_port")) {
                        try parseU16Array(self.allocator, val, &doh3_ports);
                    } else if (std.mem.eql(u8, key, "enable_doq")) {
                        self.enable_doq = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "doq_port")) {
                        try parseU16Array(self.allocator, val, &doq_ports);
                    } else if (std.mem.eql(u8, key, "doh_path")) {
                        if (self.doh_path_owned) self.allocator.free(self.doh_path);
                        self.doh_path = try self.allocator.dupe(u8, parseYamlString(val));
                        self.doh_path_owned = true;
                    } else if (std.mem.eql(u8, key, "cert_file")) {
                        if (self.cert_file) |cf| self.allocator.free(cf);
                        self.cert_file = try self.allocator.dupe(u8, parseYamlString(val));
                    } else if (std.mem.eql(u8, key, "key_file")) {
                        if (self.key_file) |kf| self.allocator.free(kf);
                        self.key_file = try self.allocator.dupe(u8, parseYamlString(val));
                    } else if (std.mem.eql(u8, key, "strict_sni")) {
                        self.strict_sni = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "quic_idle_timeout_ms")) {
                        self.quic_idle_timeout_ms = std.fmt.parseInt(u32, parseYamlString(val), 10) catch 30000;
                    } else if (std.mem.eql(u8, key, "cert_pairs")) {
                        try parseCertPairs(self.allocator, val, &cert_pairs_list);
                    }
                } else if (std.mem.eql(u8, current_section, "upstreams.direct")) {
                    if (std.mem.eql(u8, key, "servers")) {
                        try parseStringArray(self.allocator, val, &direct_srv);
                    } else if (std.mem.eql(u8, key, "no_ipv6")) {
                        self.direct_no_ipv6 = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "all")) {
                        self.direct_all = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "sets")) {
                        try parseStringArray(self.allocator, val, &direct_sets_list);
                    } else if (std.mem.eql(u8, key, "filter_qtype")) {
                        try parseU16Array(self.allocator, val, &direct_filter_qtype_list);
                    }
                } else if (std.mem.eql(u8, current_section, "upstreams.proxy")) {
                    if (std.mem.eql(u8, key, "servers")) {
                        try parseStringArray(self.allocator, val, &proxy_srv);
                    } else if (std.mem.eql(u8, key, "no_ipv6")) {
                        self.proxy_no_ipv6 = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "all")) {
                        self.proxy_all = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "sets")) {
                        try parseStringArray(self.allocator, val, &proxy_sets_list);
                    } else if (std.mem.eql(u8, key, "filter_qtype")) {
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
                    if (getOrCreateGroup(self.allocator, &groups_list, group_name)) |g| {
                        if (std.mem.eql(u8, key, "servers")) {
                            var s_arr = std.ArrayListUnmanaged([]const u8).empty;
                            try parseStringArray(self.allocator, val, &s_arr);
                            g.servers = try s_arr.toOwnedSlice(self.allocator);
                        } else if (std.mem.eql(u8, key, "sets")) {
                            var s_arr = std.ArrayListUnmanaged([]const u8).empty;
                            try parseStringArray(self.allocator, val, &s_arr);
                            g.sets = try s_arr.toOwnedSlice(self.allocator);
                        } else if (std.mem.eql(u8, key, "no_ipv6")) {
                            g.no_ipv6 = parseYamlBool(val);
                        } else if (std.mem.eql(u8, key, "all")) {
                            g.all = parseYamlBool(val);
                        } else if (std.mem.eql(u8, key, "filter_qtype")) {
                            var q_arr = std.ArrayListUnmanaged(u16).empty;
                            try parseU16Array(self.allocator, val, &q_arr);
                            g.filter_qtype = try q_arr.toOwnedSlice(self.allocator);
                        }
                    } else |_| {}
                } else if (std.mem.eql(u8, current_section, "upstreams.tuning")) {
                    if (std.mem.eql(u8, key, "repeat_times")) {
                        self.repeat_times = std.fmt.parseInt(u8, parseYamlString(val), 10) catch 1;
                    } else if (std.mem.eql(u8, key, "out_mark")) {
                        self.out_mark = std.fmt.parseInt(u32, parseYamlString(val), 10) catch null;
                    } else if (std.mem.eql(u8, key, "group_upstream_all")) {
                        self.group_upstream_all = parseYamlBool(val);
                    }
                } else if (std.mem.eql(u8, current_section, "hosts") or std.mem.eql(u8, current_section, "hosts.rr_records")) {
                    if (std.mem.eql(u8, key, "hosts_file")) {
                        if (self.hosts_file) |hf| self.allocator.free(hf);
                        self.hosts_file = try self.allocator.dupe(u8, parseYamlString(val));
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
                                    try dns_rr_ip_list.append(self.allocator, entry);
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
                        self.cache_refresh = std.fmt.parseInt(u8, parseYamlString(val), 10) catch null;
                    } else if (std.mem.eql(u8, key, "cleanup_interval")) {
                        self.cleanup_interval = std.fmt.parseInt(u32, parseYamlString(val), 10) catch 600;
                    } else if (std.mem.eql(u8, key, "nodata_ttl")) {
                        self.cache_nodata_ttl = std.fmt.parseInt(u32, parseYamlString(val), 10) catch 60;
                    } else if (std.mem.eql(u8, key, "min_ttl")) {
                        self.cache_min_ttl = std.fmt.parseInt(u32, parseYamlString(val), 10) catch null;
                    } else if (std.mem.eql(u8, key, "max_ttl")) {
                        self.cache_max_ttl = std.fmt.parseInt(u32, parseYamlString(val), 10) catch null;
                    } else if (std.mem.eql(u8, key, "cache_ignore")) {
                        try parseStringArray(self.allocator, val, &cache_ignore_list);
                    } else if (std.mem.eql(u8, key, "db_path") or std.mem.eql(u8, key, "db")) {
                        if (self.cache_db) |cd| self.allocator.free(cd);
                        self.cache_db = try self.allocator.dupe(u8, parseYamlString(val));
                    }
                } else if (std.mem.eql(u8, current_section, "ipset")) {
                    if (std.mem.eql(u8, key, "direct_sets") or std.mem.eql(u8, key, "polar_sets")) {
                        try parseStringArray(self.allocator, val, &direct_sets_list);
                    } else if (std.mem.eql(u8, key, "proxy_sets") or std.mem.eql(u8, key, "gfw_sets")) {
                        try parseStringArray(self.allocator, val, &proxy_sets_list);
                    } else if (std.mem.eql(u8, key, "no_ipset_blacklist")) {
                        self.no_ipset_blacklist = parseYamlBool(val);
                    }
                } else if (std.mem.eql(u8, current_section, "limits")) {
                    if (std.mem.eql(u8, key, "timeout_ms")) {
                        self.timeout_ms = std.fmt.parseInt(u32, parseYamlString(val), 10) catch 1000;
                    } else if (std.mem.eql(u8, key, "tcp_idle_timeout_ms")) {
                        self.tcp_idle_timeout_ms = std.fmt.parseInt(u32, parseYamlString(val), 10) catch 10000;
                    } else if (std.mem.eql(u8, key, "quic_idle_timeout_ms")) {
                        self.quic_idle_timeout_ms = std.fmt.parseInt(u32, parseYamlString(val), 10) catch 30000;
                    } else if (std.mem.eql(u8, key, "queue_timeout_ms")) {
                        self.queue_timeout_ms = std.fmt.parseInt(u32, parseYamlString(val), 10) catch 2000;
                    } else if (std.mem.eql(u8, key, "max_concurrent_queries")) {
                        self.max_concurrent_queries = std.fmt.parseInt(usize, parseYamlString(val), 10) catch 1000;
                    } else if (std.mem.eql(u8, key, "max_client_connections")) {
                        self.max_client_connections = std.fmt.parseInt(usize, parseYamlString(val), 10) catch 1024;
                    } else if (std.mem.eql(u8, key, "worker_threads")) {
                        self.worker_threads = std.fmt.parseInt(usize, parseYamlString(val), 10) catch null;
                    } else if (std.mem.eql(u8, key, "reuse_port")) {
                        self.reuse_port = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "max_upstream_conns")) {
                        self.max_upstream_conns = std.fmt.parseInt(usize, parseYamlString(val), 10) catch 16;
                    } else if (std.mem.eql(u8, key, "max_background_refreshes")) {
                        self.max_background_refreshes = std.fmt.parseInt(usize, parseYamlString(val), 10) catch 256;
                    } else if (std.mem.eql(u8, key, "socket_buffer_size")) {
                        self.socket_buffer_size = std.fmt.parseInt(usize, parseYamlString(val), 10) catch 1048576;
                    }
                } else if (std.mem.eql(u8, current_section, "ssl")) {
                    if (std.mem.eql(u8, key, "cert_verify")) {
                        self.cert_verify = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "ca_certs")) {
                        if (self.ca_certs) |cc| self.allocator.free(cc);
                        self.ca_certs = try self.allocator.dupe(u8, parseYamlString(val));
                    }
                } else if (std.mem.eql(u8, current_section, "logging")) {
                    if (std.mem.eql(u8, key, "verbose")) {
                        self.verbose = parseYamlBool(val);
                    } else if (std.mem.eql(u8, key, "log_file")) {
                        if (self.log_file) |lf| self.allocator.free(lf);
                        self.log_file = try self.allocator.dupe(u8, parseYamlString(val));
                    } else if (std.mem.eql(u8, key, "log_level")) {
                        if (self.log_level) |ll| self.allocator.free(ll);
                        self.log_level = try self.allocator.dupe(u8, parseYamlString(val));
                    } else if (std.mem.eql(u8, key, "log_dns_match")) {
                        if (self.log_dns_match) |ldm| self.allocator.free(ldm);
                        self.log_dns_match = try self.allocator.dupe(u8, parseYamlString(val));
                    } else if (std.mem.eql(u8, key, "log_dns_result")) {
                        if (self.log_dns_result) |ldr| self.allocator.free(ldr);
                        self.log_dns_result = try self.allocator.dupe(u8, parseYamlString(val));
                    }
                }
            }
        }

        try commitPendingRule(self.allocator, &rules_list, &current_rule_type, &current_rule_tag, &current_rule_path, &current_rule_url, &current_rule_refresh, &current_rule_domains, &in_rule);
        try commitPendingCertPair(self.allocator, &cert_pairs_list, &pending_cert, &pending_key);

        self.bind_addr = try bind_addrs.toOwnedSlice(self.allocator);
        self.bind_port = try bind_ports.toOwnedSlice(self.allocator);
        self.listen = try listen_list.toOwnedSlice(self.allocator);
        self.interface = try iface_list.toOwnedSlice(self.allocator);
        self.except_interface = try except_iface_list.toOwnedSlice(self.allocator);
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
        if (filter_qtype_list.items.len > 0) self.filter_qtype = try filter_qtype_list.toOwnedSlice(self.allocator);
        if (direct_filter_qtype_list.items.len > 0) self.direct_filter_qtype = try direct_filter_qtype_list.toOwnedSlice(self.allocator);
        if (proxy_filter_qtype_list.items.len > 0) self.proxy_filter_qtype = try proxy_filter_qtype_list.toOwnedSlice(self.allocator);
        if (cache_ignore_list.items.len > 0) self.cache_ignore = try cache_ignore_list.toOwnedSlice(self.allocator);
        if (dns_rr_ip_list.items.len > 0) self.dns_rr_ip = try dns_rr_ip_list.toOwnedSlice(self.allocator);

        for (self.rules) |r| {
            if (r.rule_type == .Default) {
                self.default_tag = r.tag;
                break;
            }
        }

        // Populate web_rules from rules
        var web_rules_list = std.ArrayListUnmanaged(WebRule).empty;
        for (self.rules) |r| {
            if (r.url != null and r.path != null) {
                try web_rules_list.append(self.allocator, .{
                    .tag = try self.allocator.dupe(u8, r.tag),
                    .url = try self.allocator.dupe(u8, r.url.?),
                    .path = try self.allocator.dupe(u8, r.path.?),
                    .refresh = r.refresh orelse 86400,
                });
            }
        }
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
    try list.append(allocator, .{
        .rule_type = r_type.*,
        .tag = r_tag.* orelse try allocator.dupe(u8, "direct"),
        .path = r_path.*,
        .url = r_url.*,
        .refresh = r_refresh.*,
        .domains = try r_domains.toOwnedSlice(allocator),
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

fn pushSection(stack: anytype, stack_len: *usize, indent: usize, section_str: []const u8) void {
    if (stack_len.* < stack.len) {
        var f = &stack[stack_len.*];
        f.indent = indent;
        const copy_len = @min(section_str.len, f.section.len);
        @memcpy(f.section[0..copy_len], section_str[0..copy_len]);
        f.section_len = copy_len;
        stack_len.* += 1;
    }
}

fn stripYamlComment(line: []const u8) []const u8 {
    var in_single = false;
    var in_double = false;
    for (line, 0..) |c, i| {
        if (c == '\'' and !in_double) {
            in_single = !in_single;
        } else if (c == '"' and !in_single) {
            in_double = !in_double;
        } else if (c == '#' and !in_single and !in_double) {
            return line[0..i];
        }
    }
    return line;
}

fn splitYamlKeyValue(line: []const u8) ?struct { key: []const u8, val: []const u8 } {
    var in_single = false;
    var in_double = false;
    for (line, 0..) |c, i| {
        if (c == '\'' and !in_double) {
            in_single = !in_single;
        } else if (c == '"' and !in_single) {
            in_double = !in_double;
        } else if (c == ':' and !in_single and !in_double) {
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
        if (rule_tag.*) |t| allocator.free(t);
        rule_tag.* = try allocator.dupe(u8, parseYamlString(val));
    } else if (std.mem.eql(u8, key, "path")) {
        if (rule_path.*) |p| allocator.free(p);
        rule_path.* = try allocator.dupe(u8, parseYamlString(val));
    } else if (std.mem.eql(u8, key, "url")) {
        if (rule_url.*) |u| allocator.free(u);
        rule_url.* = try allocator.dupe(u8, parseYamlString(val));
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
    try list.append(allocator, new_g);
    return &list.items[list.items.len - 1];
}

fn appendStringToGroupServers(allocator: std.mem.Allocator, group: *UpstreamGroupConfig, server: []const u8) !void {
    var s_arr = std.ArrayListUnmanaged([]const u8).empty;
    for (group.servers) |s| {
        try s_arr.append(allocator, s);
    }
    if (group.servers.len > 0) allocator.free(group.servers);
    try s_arr.append(allocator, try allocator.dupe(u8, server));
    group.servers = try s_arr.toOwnedSlice(allocator);
}

fn appendStringToGroupSets(allocator: std.mem.Allocator, group: *UpstreamGroupConfig, set_name: []const u8) !void {
    var s_arr = std.ArrayListUnmanaged([]const u8).empty;
    for (group.sets) |s| {
        try s_arr.append(allocator, s);
    }
    if (group.sets.len > 0) allocator.free(group.sets);
    try s_arr.append(allocator, try allocator.dupe(u8, set_name));
    group.sets = try s_arr.toOwnedSlice(allocator);
}

fn appendU16ToGroupFilterQtype(allocator: std.mem.Allocator, group: *UpstreamGroupConfig, qtype_str: []const u8) !void {
    const q = std.fmt.parseInt(u16, std.mem.trim(u8, qtype_str, " \t\r\""), 10) catch return;
    var q_arr = std.ArrayListUnmanaged(u16).empty;
    for (group.filter_qtype) |item| {
        try q_arr.append(allocator, item);
    }
    if (group.filter_qtype.len > 0) allocator.free(group.filter_qtype);
    try q_arr.append(allocator, q);
    group.filter_qtype = try q_arr.toOwnedSlice(allocator);
}

const parseTomlString = parseYamlString;
const parseTomlBool = parseYamlBool;

fn countChar(s: []const u8, c: u8) usize {
    var count: usize = 0;
    for (s) |ch| {
        if (ch == c) count += 1;
    }
    return count;
}

fn resolveSinglePath(allocator: std.mem.Allocator, path: []const u8, base_dir: []const u8) []const u8 {
    if (path.len == 0 or path[0] == '/' or std.mem.startsWith(u8, path, "inline:")) return path;
    const resolved = std.fmt.allocPrint(allocator, "{s}/{s}", .{ base_dir, path }) catch return path;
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
        const item = parseYamlString(raw_item);
        if (item.len > 0) {
            try list.append(allocator, try allocator.dupe(u8, item));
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
        const item = std.mem.trim(u8, item_raw, " \t\r\"");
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
        var key_str: ?[]const u8 = null;

        var it = std.mem.splitScalar(u8, inner, ',');
        while (it.next()) |part| {
            var sep: u8 = '=';
            if (std.mem.indexOfScalar(u8, part, '=') == null and std.mem.indexOfScalar(u8, part, ':') != null) {
                sep = ':';
            }
            var kv = std.mem.splitScalar(u8, part, sep);
            const k = std.mem.trim(u8, kv.next() orelse continue, " \t");
            const v = parseYamlString(kv.next() orelse continue);
            if (std.mem.eql(u8, k, "cert")) {
                cert_str = try allocator.dupe(u8, v);
            } else if (std.mem.eql(u8, k, "key")) {
                key_str = try allocator.dupe(u8, v);
            }
        }

        if (cert_str != null) {
            try list.append(allocator, .{
                .cert = cert_str.?,
                .key = key_str,
            });
        } else {
            if (key_str) |k| allocator.free(k);
        }
    }
}

// --------------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------------

test "config: parse full TOML configuration" {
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

    try std.testing.expectEqualStrings(".", cfg.workspace.?);
    try std.testing.expectEqualStrings("PolarDNS/1.23.0", cfg.user_agent.?);
    try std.testing.expectEqual(@as(usize, 2), cfg.bind_addr.len);
    try std.testing.expectEqualStrings("127.0.0.1", cfg.bind_addr[0]);
    try std.testing.expectEqual(@as(u16, 1053), cfg.bind_port[0]);
    try std.testing.expect(cfg.enable_dot);
    try std.testing.expectEqual(@as(u16, 8530), cfg.dot_port[0]);
    try std.testing.expectEqual(@as(usize, 1), cfg.cert_pairs.len);
    try std.testing.expectEqualStrings("./test.crt", cfg.cert_pairs[0].cert);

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

    try std.testing.expectEqualStrings(".", cfg.workspace.?);
    try std.testing.expectEqualStrings("PolarDNS/1.23.0", cfg.user_agent.?);
    try std.testing.expectEqual(@as(usize, 2), cfg.bind_addr.len);
    try std.testing.expectEqualStrings("127.0.0.1", cfg.bind_addr[0]);
    try std.testing.expectEqual(@as(u16, 1053), cfg.bind_port[0]);
    try std.testing.expect(cfg.enable_dot);
    try std.testing.expectEqual(@as(u16, 8530), cfg.dot_port[0]);
    try std.testing.expectEqual(@as(usize, 1), cfg.cert_pairs.len);
    try std.testing.expectEqualStrings("./test.crt", cfg.cert_pairs[0].cert);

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

fn readFileAlloc(allocator: std.mem.Allocator, path: []const u8, max_size: usize) ![]u8 {
    var path_z: [512:0]u8 = undefined;
    if (path.len >= path_z.len) return error.NameTooLong;
    @memcpy(path_z[0..path.len], path);
    path_z[path.len] = 0;

    const res = std.os.linux.open(&path_z, .{ .ACCMODE = .RDONLY }, 0);
    const signed_res: isize = @bitCast(res);
    if (signed_res < 0) return error.FileNotFound;
    const fd: i32 = @intCast(signed_res);
    defer _ = std.os.linux.close(fd);

    var list = std.ArrayListUnmanaged(u8).empty;
    errdefer list.deinit(allocator);

    var chunk: [4096]u8 = undefined;
    while (true) {
        const rc = std.os.linux.read(fd, &chunk, chunk.len);
        if (rc < 0) return error.ReadFailed;
        if (rc == 0) break;
        const n: usize = @intCast(rc);
        if (list.items.len + n > max_size) return error.FileTooLarge;
        try list.appendSlice(allocator, chunk[0..n]);
    }

    return list.toOwnedSlice(allocator);
}

test "config: load examples/config.toml" {
    const allocator = std.testing.allocator;
    const content = readFileAlloc(allocator, "examples/config.toml", 1024 * 1024) catch return;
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
    const content = readFileAlloc(allocator, "examples/config.yaml", 1024 * 1024) catch return;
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
    const toml_content =
        \\no_ipv6 = "direct,proxy"
    ;
    const allocator = std.testing.allocator;
    var cfg = try ConfigFile.parse(allocator, toml_content, "test.toml");
    defer cfg.deinit();

    try std.testing.expect(cfg.no_ipv6 != null);
    try std.testing.expectEqualStrings("direct,proxy", cfg.no_ipv6.?);
}
