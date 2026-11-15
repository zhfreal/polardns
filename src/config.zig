//! Configuration file loader for PolarDNS (.toml and .conf).
//!
//! Parses PolarDNS structured TOML configuration:
//! - [listeners], [listeners.tls] (ports, DoT/DoH/DoH3/DoQ, cert_pairs)
//! - [upstreams.direct], [upstreams.proxy], [upstreams.groups.<name>], [upstreams.fallback]
//! - [[rules]] (type = "upstream", tag = "...", domains = [...], path = "...")
//! - [[rules]] (type = "default", tag = "...")
//! - [hosts], [cache], [ipset], [limits], [logging]
//! - Relative path resolution relative to workspace / config dir

const std = @import("std");

pub const CertPair = struct {
    cert: []const u8,
    key: []const u8,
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
    direct_all: bool = false,
    proxy_servers: [][]const u8 = &.{},
    proxy_no_ipv6: bool = false,
    proxy_all: bool = false,
    fallback_servers: [][]const u8 = &.{},
    fallback_all: bool = false,
    custom_groups: []UpstreamGroupConfig = &.{},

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
        var cfg = ConfigFile{ .allocator = allocator };

        const is_toml = if (config_path) |p| std.mem.endsWith(u8, p, ".toml") else true;

        if (is_toml) {
            try cfg.parseToml(content);
        } else {
            try cfg.parseConf(content);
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
            self.allocator.free(cp.key);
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
            if (g.filter_qtype.len > 0) self.allocator.free(g.filter_qtype);
        }
        if (self.custom_groups.len > 0) self.allocator.free(self.custom_groups);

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

        for (self.direct_sets) |s| self.allocator.free(s);
        if (self.direct_sets.len > 0) self.allocator.free(self.direct_sets);

        for (self.proxy_sets) |s| self.allocator.free(s);
        if (self.proxy_sets.len > 0) self.allocator.free(self.proxy_sets);

        if (self.log_file) |lf| self.allocator.free(lf);
        if (self.log_level) |ll| self.allocator.free(ll);
        if (self.log_dns_match) |ldm| self.allocator.free(ldm);
        if (self.log_dns_result) |ldr| self.allocator.free(ldr);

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

        for (self.rules) |*r| {
            if (r.path) |p| r.path = resolveSinglePath(self.allocator, p, root);
        }
        for (self.cert_pairs) |*cp| {
            cp.cert = resolveSinglePath(self.allocator, cp.cert, root);
            cp.key = resolveSinglePath(self.allocator, cp.key, root);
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

            if (countChar(val_raw, '[') > countChar(val_raw, ']')) {
                is_multiline = true;
                try mb.appendSlice(self.allocator, val_raw);
                while (it.next()) |next_line| {
                    const trimmed_next = std.mem.trim(u8, next_line, " \t\r");
                    try mb.append(self.allocator, ' ');
                    try mb.appendSlice(self.allocator, trimmed_next);
                    if (countChar(mb.items, '[') <= countChar(mb.items, ']')) {
                        break;
                    }
                }
            }
            const val = if (is_multiline) mb.items else val_raw;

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
                } else if (std.mem.eql(u8, key, "cert_pairs")) {
                    try parseCertPairs(self.allocator, val, &cert_pairs_list);
                }
            } else if (std.mem.eql(u8, current_section, "upstreams.direct")) {
                if (std.mem.eql(u8, key, "servers")) {
                    try parseStringArray(self.allocator, val, &direct_srv);
                } else if (std.mem.eql(u8, key, "no_ipv6")) {
                    self.direct_no_ipv6 = parseTomlBool(val);
                } else if (std.mem.eql(u8, key, "all")) {
                    self.direct_all = parseTomlBool(val);
                }
            } else if (std.mem.eql(u8, current_section, "upstreams.proxy")) {
                if (std.mem.eql(u8, key, "servers")) {
                    try parseStringArray(self.allocator, val, &proxy_srv);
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
            } else if (std.mem.eql(u8, current_section, "cache")) {
                if (std.mem.eql(u8, key, "size")) {
                    self.cache_size = std.fmt.parseInt(usize, val, 10) catch 0;
                } else if (std.mem.eql(u8, key, "stale")) {
                    self.cache_stale = std.fmt.parseInt(i32, val, 10) catch 0;
                } else if (std.mem.eql(u8, key, "refresh")) {
                    self.cache_refresh = std.fmt.parseInt(u8, val, 10) catch null;
                } else if (std.mem.eql(u8, key, "db")) {
                    if (self.cache_db) |cd| self.allocator.free(cd);
                    self.cache_db = try self.allocator.dupe(u8, parseTomlString(val));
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
                } else if (std.mem.eql(u8, key, "max_concurrent_queries")) {
                    self.max_concurrent_queries = std.fmt.parseInt(usize, val, 10) catch 1000;
                }
            } else if (std.mem.eql(u8, current_section, "logging")) {
                if (std.mem.eql(u8, key, "verbose")) {
                    self.verbose = parseTomlBool(val);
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

        // Find default rule tag if specified
        for (self.rules) |r| {
            if (r.rule_type == .Default) {
                self.default_tag = r.tag;
                break;
            }
        }
    }

    fn parseConf(self: *ConfigFile, content: []const u8) !void {
        var it = std.mem.splitScalar(u8, content, '\n');
        var bind_addrs = std.ArrayListUnmanaged([]const u8).empty;
        var bind_ports = std.ArrayListUnmanaged(u16).empty;
        var direct_srv = std.ArrayListUnmanaged([]const u8).empty;
        var proxy_srv = std.ArrayListUnmanaged([]const u8).empty;

        while (it.next()) |line_raw| {
            const line = std.mem.trim(u8, line_raw, " \t\r");
            if (line.len == 0 or line[0] == '#') continue;

            const split_idx = std.mem.indexOfAny(u8, line, " \t=") orelse line.len;
            const key = std.mem.trim(u8, line[0..split_idx], " \t");
            const val = if (split_idx < line.len)
                std.mem.trim(u8, line[split_idx + 1 ..], " \t=")
            else
                "";

            if (std.mem.eql(u8, key, "bind-addr") or std.mem.eql(u8, key, "bind-address")) {
                try bind_addrs.append(self.allocator, try self.allocator.dupe(u8, val));
            } else if (std.mem.eql(u8, key, "bind-port") or std.mem.eql(u8, key, "port")) {
                if (std.fmt.parseInt(u16, val, 10)) |p| {
                    try bind_ports.append(self.allocator, p);
                } else |_| {}
            } else if (std.mem.eql(u8, key, "direct-dns") or std.mem.eql(u8, key, "polar-dns")) {
                try direct_srv.append(self.allocator, try self.allocator.dupe(u8, val));
            } else if (std.mem.eql(u8, key, "proxy-dns") or std.mem.eql(u8, key, "trust-dns")) {
                try proxy_srv.append(self.allocator, try self.allocator.dupe(u8, val));
            } else if (std.mem.eql(u8, key, "cache")) {
                self.cache_size = std.fmt.parseInt(usize, val, 10) catch 0;
            } else if (std.mem.eql(u8, key, "verbose")) {
                self.verbose = true;
            }
        }

        if (bind_addrs.items.len > 0) self.bind_addr = try bind_addrs.toOwnedSlice(self.allocator);
        if (bind_ports.items.len > 0) self.bind_port = try bind_ports.toOwnedSlice(self.allocator);
        if (direct_srv.items.len > 0) self.direct_servers = try direct_srv.toOwnedSlice(self.allocator);
        if (proxy_srv.items.len > 0) self.proxy_servers = try proxy_srv.toOwnedSlice(self.allocator);
    }
};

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

fn parseTomlString(val: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, val, " \t\r");
    if (trimmed.len >= 2 and ((trimmed[0] == '"' and trimmed[trimmed.len - 1] == '"') or
        (trimmed[0] == '\'' and trimmed[trimmed.len - 1] == '\'')))
    {
        return trimmed[1 .. trimmed.len - 1];
    }
    return trimmed;
}

fn parseTomlBool(val: []const u8) bool {
    const s = std.mem.trim(u8, val, " \t\r");
    return std.mem.eql(u8, s, "true") or std.mem.eql(u8, s, "1");
}

fn parseStringArray(allocator: std.mem.Allocator, val: []const u8, list: *std.ArrayListUnmanaged([]const u8)) !void {
    var s = std.mem.trim(u8, val, " \t\r");
    if (s.len >= 2 and s[0] == '[' and s[s.len - 1] == ']') {
        s = s[1 .. s.len - 1];
    }

    var it = std.mem.splitScalar(u8, s, ',');
    while (it.next()) |item_raw| {
        const item = parseTomlString(item_raw);
        if (item.len > 0) {
            try list.append(allocator, try allocator.dupe(u8, item));
        }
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
            var kv = std.mem.splitScalar(u8, part, '=');
            const k = std.mem.trim(u8, kv.next() orelse continue, " \t");
            const v = parseTomlString(kv.next() orelse continue);
            if (std.mem.eql(u8, k, "cert")) {
                cert_str = try allocator.dupe(u8, v);
            } else if (std.mem.eql(u8, k, "key")) {
                key_str = try allocator.dupe(u8, v);
            }
        }

        if (cert_str != null and key_str != null) {
            try list.append(allocator, .{
                .cert = cert_str.?,
                .key = key_str.?,
            });
        } else {
            if (cert_str) |c| allocator.free(c);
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

test "config: parse .conf configuration" {
    const conf_content =
        \\# Sample legacy conf
        \\bind-addr 127.0.0.1
        \\bind-addr 0.0.0.0
        \\direct-dns 114.114.114.114
        \\proxy-dns 8.8.8.8
        \\verbose
    ;

    const allocator = std.testing.allocator;
    var cfg = try ConfigFile.parse(allocator, conf_content, "/etc/polardns/chinadns-ng.conf");
    defer cfg.deinit();

    try std.testing.expectEqual(@as(usize, 2), cfg.bind_addr.len);
    try std.testing.expectEqualStrings("127.0.0.1", cfg.bind_addr[0]);
    try std.testing.expectEqualStrings("0.0.0.0", cfg.bind_addr[1]);
    try std.testing.expectEqual(@as(usize, 1), cfg.direct_servers.len);
    try std.testing.expectEqualStrings("114.114.114.114", cfg.direct_servers[0]);
    try std.testing.expectEqual(@as(usize, 1), cfg.proxy_servers.len);
    try std.testing.expectEqualStrings("8.8.8.8", cfg.proxy_servers[0]);
    try std.testing.expect(cfg.verbose);
}
