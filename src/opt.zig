//! Command line options parser and configuration merger for PolarDNS.
//!
//! Parses command-line arguments matching PolarDNS / chinadns-ng flags and aliases,
//! validates mutual exclusivity, and merges with TOML / YAML configuration files.

const std = @import("std");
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
            // Check if what follows is an option attribute key (e.g. mark=, ca=, ca_certs=, bootstrap=)
            const rest = input[i + 1 ..];
            const trimmed_rest = std.mem.trimStart(u8, rest, " \t");
            if (std.mem.startsWith(u8, trimmed_rest, "mark=") or
                std.mem.startsWith(u8, trimmed_rest, "ca=") or
                std.mem.startsWith(u8, trimmed_rest, "ca_certs=") or
                std.mem.startsWith(u8, trimmed_rest, "bootstrap="))
            {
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
    user_agent: []const u8 = "PolarDNS/1.23.0",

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

    // Upstreams
    direct_dns: ?[]const u8 = null,
    direct_dns_all: bool = false,
    proxy_dns: ?[]const u8 = null,
    proxy_dns_all: bool = false,
    fallback_dns: ?[]const u8 = null,
    fallback_dns_all: bool = false,

    // Rules & Lists
    adblock_file: [][]const u8 = &.{},
    chnlist_file: [][]const u8 = &.{},
    gfwlist_file: [][]const u8 = &.{},
    default_tag: []const u8 = "direct",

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

    // Tuning
    out_mark: ?u32 = null,
    repeat_times: u8 = 1,
    cleanup_interval: u32 = 600,
    cleanup_interval_explicit: bool = false,
    socket_buffer_size_explicit: bool = false,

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
    log_level: ?[]const u8 = null,
    log_dns_match: ?[]const u8 = null,
    log_dns_result: ?[]const u8 = null,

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
    cert_file: ?[]const u8 = null,
    key_file: ?[]const u8 = null,
    cert_pairs: []config.CertPair = &.{},
    strict_sni: bool = false,

    // SSL
    cert_verify: bool = false,
    ca_certs: ?[]const u8 = null,

    // Custom Group CLI parameters
    group_upstream: [][]const u8 = &.{},
    group_dnl: [][]const u8 = &.{},
    group_sets: [][]const u8 = &.{},
    group_upstream_all: bool = false,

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
        if (!std.mem.eql(u8, self.user_agent, "PolarDNS/1.23.0")) {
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

        if (self.direct_dns) |s| self.allocator.free(s);
        if (self.proxy_dns) |s| self.allocator.free(s);
        if (self.fallback_dns) |s| self.allocator.free(s);

        for (self.adblock_file) |s| self.allocator.free(s);
        if (self.adblock_file.len > 0) self.allocator.free(self.adblock_file);

        for (self.chnlist_file) |s| self.allocator.free(s);
        if (self.chnlist_file.len > 0) self.allocator.free(self.chnlist_file);

        for (self.gfwlist_file) |s| self.allocator.free(s);
        if (self.gfwlist_file.len > 0) self.allocator.free(self.gfwlist_file);

        if (!std.mem.eql(u8, self.default_tag, "direct") and !std.mem.eql(u8, self.default_tag, "proxy")) {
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

        if (self.log_file) |s| self.allocator.free(s);
        if (self.log_level) |s| self.allocator.free(s);
        if (self.log_dns_match) |s| self.allocator.free(s);
        if (self.log_dns_result) |s| self.allocator.free(s);

        for (self.cache_ignore) |s| self.allocator.free(s);
        if (self.cache_ignore.len > 0) self.allocator.free(self.cache_ignore);

        if (self.dot_port.len > 0) self.allocator.free(self.dot_port);
        if (self.doh_port.len > 0) self.allocator.free(self.doh_port);
        if (self.doh3_port.len > 0) self.allocator.free(self.doh3_port);
        if (self.doq_port.len > 0) self.allocator.free(self.doq_port);

        if (!std.mem.eql(u8, self.doh_path, "/dns-query")) {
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

        for (self.group_upstream) |s| self.allocator.free(s);
        if (self.group_upstream.len > 0) self.allocator.free(self.group_upstream);
        for (self.group_dnl) |s| self.allocator.free(s);
        if (self.group_dnl.len > 0) self.allocator.free(self.group_dnl);
        for (self.group_sets) |s| self.allocator.free(s);
        if (self.group_sets.len > 0) self.allocator.free(self.group_sets);
    }

    fn resolveCliPath(allocator: std.mem.Allocator, path: []const u8, workspace: []const u8) ![]const u8 {
        if (path.len == 0 or path[0] == '/' or std.mem.startsWith(u8, path, "inline:")) return path;
        const resolved = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ workspace, path });
        allocator.free(path);
        return resolved;
    }

    fn resolveCliPathSlice(allocator: std.mem.Allocator, paths: [][]const u8, workspace: []const u8) !void {
        for (paths, 0..) |p, i| {
            paths[i] = try resolveCliPath(allocator, p, workspace);
        }
    }

    fn resolveCliGroupDnl(allocator: std.mem.Allocator, entries: [][]const u8, workspace: []const u8) !void {
        for (entries, 0..) |entry, i| {
            if (std.mem.indexOfScalar(u8, entry, '=')) |eq| {
                const tag_name = entry[0..eq];
                const file_path = entry[eq + 1 ..];
                if (file_path.len > 0 and file_path[0] != '/') {
                    const new_entry = try std.fmt.allocPrint(allocator, "{s}={s}/{s}", .{ tag_name, workspace, file_path });
                    allocator.free(entry);
                    entries[i] = new_entry;
                }
            }
        }
    }

    pub fn validate(self: *Opt) !void {
        if (self.bind_interfaces and self.bind_dynamic) {
            return error.MutuallyExclusiveOptions;
        }

        // Tag aliases
        if (std.mem.eql(u8, self.default_tag, "chn") or std.mem.eql(u8, self.default_tag, "polar")) {
            if (!std.mem.eql(u8, self.default_tag, "direct") and !std.mem.eql(u8, self.default_tag, "proxy")) {
                self.allocator.free(self.default_tag);
            }
            self.default_tag = "direct";
        } else if (std.mem.eql(u8, self.default_tag, "gfw") or std.mem.eql(u8, self.default_tag, "trust")) {
            if (!std.mem.eql(u8, self.default_tag, "direct") and !std.mem.eql(u8, self.default_tag, "proxy")) {
                self.allocator.free(self.default_tag);
            }
            self.default_tag = "proxy";
        }

        // Resolve CLI paths against workspace if configured
        if (self.workspace) |ws| {
            try resolveCliPathSlice(self.allocator, self.chnlist_file, ws);
            try resolveCliPathSlice(self.allocator, self.gfwlist_file, ws);
            try resolveCliPathSlice(self.allocator, self.adblock_file, ws);
            if (self.hosts) |h| self.hosts = try resolveCliPath(self.allocator, h, ws);
            if (self.cache_db) |cd| self.cache_db = try resolveCliPath(self.allocator, cd, ws);
            if (self.cert_file) |cf| self.cert_file = try resolveCliPath(self.allocator, cf, ws);
            if (self.key_file) |kf| self.key_file = try resolveCliPath(self.allocator, kf, ws);
            if (self.ca_certs) |cc| self.ca_certs = try resolveCliPath(self.allocator, cc, ws);
            if (self.log_file) |lf| self.log_file = try resolveCliPath(self.allocator, lf, ws);
            if (self.log_dns_match) |ldm| self.log_dns_match = try resolveCliPath(self.allocator, ldm, ws);
            if (self.log_dns_result) |ldr| self.log_dns_result = try resolveCliPath(self.allocator, ldr, ws);
            try resolveCliGroupDnl(self.allocator, self.group_dnl, ws);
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

    pub fn parseArgsRaw(allocator: std.mem.Allocator, args: []const []const u8) !Opt {
        var opt = Opt{ .allocator = allocator };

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
        var group_upstream_list = std.ArrayListUnmanaged([]const u8).empty;
        defer group_upstream_list.deinit(allocator);
        var group_dnl_list = std.ArrayListUnmanaged([]const u8).empty;
        defer group_dnl_list.deinit(allocator);
        var group_sets_list = std.ArrayListUnmanaged([]const u8).empty;
        defer group_sets_list.deinit(allocator);

        var i: usize = 0;
        while (i < args.len) : (i += 1) {
            const arg = args[i];

            if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
                opt.help_requested = true;
                return opt;
            }
            if (std.mem.eql(u8, arg, "-V") or std.mem.eql(u8, arg, "--version")) {
                opt.version_requested = true;
                return opt;
            }

            // Flag with value in next arg or after '='
            var key: []const u8 = arg;
            var val: ?[]const u8 = null;
            if (std.mem.indexOfScalar(u8, arg, '=')) |eq| {
                key = arg[0..eq];
                val = arg[eq + 1 ..];
            }

            if (std.mem.eql(u8, key, "-C") or std.mem.eql(u8, key, "--config")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |path| opt.config_file = try allocator.dupe(u8, path);
            } else if (std.mem.eql(u8, key, "-w") or std.mem.eql(u8, key, "--workspace")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |path| opt.workspace = try allocator.dupe(u8, path);
            } else if (std.mem.eql(u8, key, "--user-agent") or std.mem.eql(u8, key, "--user_agent")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |ua| opt.user_agent = try allocator.dupe(u8, ua);
            } else if (std.mem.eql(u8, key, "-b") or std.mem.eql(u8, key, "-a") or
                std.mem.eql(u8, key, "--bind-addr") or std.mem.eql(u8, key, "--bind-address") or
                std.mem.eql(u8, key, "--listen-address"))
            {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |addrs| {
                    var it = std.mem.splitScalar(u8, addrs, ',');
                    while (it.next()) |item| {
                        const trimmed = std.mem.trim(u8, item, " \t");
                        if (trimmed.len > 0) try bind_addrs.append(allocator, try allocator.dupe(u8, trimmed));
                    }
                }
            } else if (std.mem.eql(u8, key, "-p") or std.mem.eql(u8, key, "-l") or
                std.mem.eql(u8, key, "--port") or std.mem.eql(u8, key, "--bind-port") or
                std.mem.eql(u8, key, "--dns-port"))
            {
                const v = val orelse if (i + 1 < args.len) blk: {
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
            } else if (std.mem.eql(u8, key, "-L") or std.mem.eql(u8, key, "--listen")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |l| try listen_list.append(allocator, try allocator.dupe(u8, l));
            } else if (std.mem.eql(u8, key, "-i") or std.mem.eql(u8, key, "--interface")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |iface| try iface_list.append(allocator, try allocator.dupe(u8, iface));
            } else if (std.mem.eql(u8, key, "-I") or std.mem.eql(u8, key, "--except-interface")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |iface| try except_iface_list.append(allocator, try allocator.dupe(u8, iface));
            } else if (std.mem.eql(u8, key, "-z") or std.mem.eql(u8, key, "--bind-interfaces")) {
                opt.bind_interfaces = true;
            } else if (std.mem.eql(u8, key, "--bind-dynamic") or std.mem.eql(u8, key, "--bind")) {
                opt.bind_dynamic = true;
            } else if (std.mem.eql(u8, key, "--udp-only")) {
                opt.udp_only = true;
            } else if (std.mem.eql(u8, key, "-r") or std.mem.eql(u8, key, "--reuse-port")) {
                opt.reuse_port = true;
            } else if (std.mem.eql(u8, key, "-c") or std.mem.eql(u8, key, "--direct-dns") or std.mem.eql(u8, key, "--china-dns")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.direct_dns = try sanitizeServerString(allocator, s);
            } else if (std.mem.eql(u8, key, "--direct-dns-all") or std.mem.eql(u8, key, "--china-dns-all")) {
                opt.direct_dns_all = true;
            } else if (std.mem.eql(u8, key, "-t") or std.mem.eql(u8, key, "--proxy-dns") or std.mem.eql(u8, key, "--trust-dns")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.proxy_dns = try sanitizeServerString(allocator, s);
            } else if (std.mem.eql(u8, key, "--proxy-dns-all") or std.mem.eql(u8, key, "--trust-dns-all")) {
                opt.proxy_dns_all = true;
            } else if (std.mem.eql(u8, key, "--fallback-dns")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.fallback_dns = try sanitizeServerString(allocator, s);
            } else if (std.mem.eql(u8, key, "--fallback-dns-all")) {
                opt.fallback_dns_all = true;
            } else if (std.mem.eql(u8, key, "-B") or std.mem.eql(u8, key, "--adblock")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |path| try adblock_list.append(allocator, try allocator.dupe(u8, path));
            } else if (std.mem.eql(u8, key, "-m") or std.mem.eql(u8, key, "--chnlist-file") or std.mem.eql(u8, key, "--directlist-file")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |path| try chnlist_list.append(allocator, try allocator.dupe(u8, path));
            } else if (std.mem.eql(u8, key, "-g") or std.mem.eql(u8, key, "--gfwlist-file")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |path| try gfwlist_list.append(allocator, try allocator.dupe(u8, path));
            } else if (std.mem.eql(u8, key, "-d") or std.mem.eql(u8, key, "--default-tag")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |tag| opt.default_tag = try allocator.dupe(u8, tag);
            } else if (std.mem.eql(u8, key, "--direct-sets") or std.mem.eql(u8, key, "--chn-sets") or std.mem.eql(u8, key, "--add-tagchn-ip")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |sets| {
                    var it = std.mem.splitScalar(u8, sets, ',');
                    while (it.next()) |item| {
                        const trimmed = std.mem.trim(u8, item, " \t");
                        if (trimmed.len > 0) try direct_sets_list.append(allocator, try allocator.dupe(u8, trimmed));
                    }
                }
            } else if (std.mem.eql(u8, key, "-A") or std.mem.eql(u8, key, "--proxy-sets") or std.mem.eql(u8, key, "--gfw-sets") or std.mem.eql(u8, key, "--add-taggfw-ip")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |sets| {
                    var it = std.mem.splitScalar(u8, sets, ',');
                    while (it.next()) |item| {
                        const trimmed = std.mem.trim(u8, item, " \t");
                        if (trimmed.len > 0) try proxy_sets_list.append(allocator, try allocator.dupe(u8, trimmed));
                    }
                }
            } else if (std.mem.eql(u8, key, "-N") or std.mem.eql(u8, key, "--no-ipv6")) {
                const v = val orelse if (i + 1 < args.len and args[i + 1].len > 0 and args[i + 1][0] != '-') blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (opt.no_ipv6) |old| allocator.free(old);
                opt.no_ipv6 = if (v) |s| try allocator.dupe(u8, s) else try allocator.dupe(u8, "all");
            } else if (std.mem.eql(u8, key, "--filter-qtype")) {
                const v = val orelse if (i + 1 < args.len) blk: {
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
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.cache_size = std.fmt.parseInt(usize, s, 10) catch 0;
            } else if (std.mem.eql(u8, key, "--cache-stale")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.cache_stale = std.fmt.parseInt(i32, s, 10) catch 0;
            } else if (std.mem.eql(u8, key, "--cache-refresh")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.cache_refresh = std.fmt.parseInt(u8, s, 10) catch null;
            } else if (std.mem.eql(u8, key, "--cache-nodata-ttl")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.cache_nodata_ttl = std.fmt.parseInt(u32, s, 10) catch 60;
            } else if (std.mem.eql(u8, key, "--cache-min-ttl")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.cache_min_ttl = std.fmt.parseInt(u32, s, 10) catch null;
            } else if (std.mem.eql(u8, key, "--cache-max-ttl")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.cache_max_ttl = std.fmt.parseInt(u32, s, 10) catch null;
            } else if (std.mem.eql(u8, key, "--cache-db")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.cache_db = try allocator.dupe(u8, s);
            } else if (std.mem.eql(u8, key, "--cache-ignore")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |domains| {
                    var it = std.mem.splitScalar(u8, domains, ',');
                    while (it.next()) |item| {
                        const trimmed = std.mem.trim(u8, item, " \t");
                        if (trimmed.len > 0) try cache_ignore_list.append(allocator, try allocator.dupe(u8, trimmed));
                    }
                }
            } else if (std.mem.eql(u8, key, "--hosts")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.hosts = try allocator.dupe(u8, s);
            } else if (std.mem.eql(u8, key, "--dns-rr-ip")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| try dns_rr_ip_list.append(allocator, try allocator.dupe(u8, s));
            } else if (std.mem.eql(u8, key, "--no-ipset-blacklist")) {
                opt.no_ipset_blacklist = true;
            } else if (std.mem.eql(u8, key, "-o") or std.mem.eql(u8, key, "--timeout-sec")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| {
                    if (std.fmt.parseInt(u32, s, 10)) |sec| {
                        opt.timeout_ms = sec * 1000;
                    } else |_| {}
                }
            } else if (std.mem.eql(u8, key, "--timeout-ms")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.timeout_ms = std.fmt.parseInt(u32, s, 10) catch 1000;
            } else if (std.mem.eql(u8, key, "--tcp-idle-timeout-ms")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.tcp_idle_timeout_ms = std.fmt.parseInt(u32, s, 10) catch 10000;
            } else if (std.mem.eql(u8, key, "--quic-idle-timeout-ms")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.quic_idle_timeout_ms = std.fmt.parseInt(u32, s, 10) catch 30000;
            } else if (std.mem.eql(u8, key, "--queue-timeout-ms") or std.mem.eql(u8, key, "--queue-timeout")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.queue_timeout_ms = std.fmt.parseInt(u32, s, 10) catch 2000;
            } else if (std.mem.eql(u8, key, "--max-concurrent-queries")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.max_concurrent_queries = std.fmt.parseInt(usize, s, 10) catch 1000;
            } else if (std.mem.eql(u8, key, "--max-client-connections")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.max_client_connections = std.fmt.parseInt(usize, s, 10) catch 1024;
            } else if (std.mem.eql(u8, key, "--worker-threads") or std.mem.eql(u8, key, "--threads")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.worker_threads = std.fmt.parseInt(usize, s, 10) catch null;
            } else if (std.mem.eql(u8, key, "-v") or std.mem.eql(u8, key, "--verbose")) {
                opt.verbose = true;
            } else if (std.mem.eql(u8, key, "--log-level")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |ll| opt.log_level = try allocator.dupe(u8, ll);
            } else if (std.mem.eql(u8, key, "--log-file")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.log_file = try allocator.dupe(u8, s);
            } else if (std.mem.eql(u8, key, "--log-dns-match")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.log_dns_match = try allocator.dupe(u8, s);
            } else if (std.mem.eql(u8, key, "--log-dns-result")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.log_dns_result = try allocator.dupe(u8, s);
            } else if (std.mem.eql(u8, key, "--enable-dot")) {
                opt.enable_dot = true;
            } else if (std.mem.eql(u8, key, "--dot-port") or std.mem.eql(u8, key, "--tls-port")) {
                const v = val orelse if (i + 1 < args.len) blk: {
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
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |p| opt.doh_path = try allocator.dupe(u8, p);
            } else if (std.mem.eql(u8, key, "--doh-port")) {
                const v = val orelse if (i + 1 < args.len) blk: {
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
                const v = val orelse if (i + 1 < args.len) blk: {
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
                const v = val orelse if (i + 1 < args.len) blk: {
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
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.cert_file = try allocator.dupe(u8, s);
            } else if (std.mem.eql(u8, key, "--key-file")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.key_file = try allocator.dupe(u8, s);
            } else if (std.mem.eql(u8, key, "--strict-sni")) {
                opt.strict_sni = true;
            } else if (std.mem.eql(u8, key, "--cert-pair")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |cp_str| {
                    if (std.mem.indexOfScalar(u8, cp_str, ',')) |comma| {
                        try cert_pairs_list.append(allocator, .{
                            .cert = try allocator.dupe(u8, cp_str[0..comma]),
                            .key = try allocator.dupe(u8, cp_str[comma + 1 ..]),
                        });
                    } else {
                        try cert_pairs_list.append(allocator, .{
                            .cert = try allocator.dupe(u8, cp_str),
                            .key = null,
                        });
                    }
                }
            } else if (std.mem.eql(u8, key, "--cert-verify")) {
                opt.cert_verify = true;
            } else if (std.mem.eql(u8, key, "--ca-certs")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |ca| opt.ca_certs = try allocator.dupe(u8, ca);
            } else if (std.mem.eql(u8, key, "--group-upstream")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |gu| try group_upstream_list.append(allocator, try allocator.dupe(u8, gu));
            } else if (std.mem.eql(u8, key, "--group-dnl")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |gd| try group_dnl_list.append(allocator, try allocator.dupe(u8, gd));
            } else if (std.mem.eql(u8, key, "--group-sets") or std.mem.eql(u8, key, "--group-ipset")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |gs| try group_sets_list.append(allocator, try allocator.dupe(u8, gs));
            } else if (std.mem.eql(u8, key, "--group-upstream-all")) {
                opt.group_upstream_all = true;
            } else if (std.mem.eql(u8, key, "--out-mark")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.out_mark = std.fmt.parseInt(u32, s, 0) catch null;
            } else if (std.mem.eql(u8, key, "--repeat-times")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.repeat_times = std.fmt.parseInt(u8, s, 10) catch 1;
            } else if (std.mem.eql(u8, key, "--cleanup-interval")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| {
                    opt.cleanup_interval = std.fmt.parseInt(u32, s, 10) catch 600;
                    opt.cleanup_interval_explicit = true;
                }
            } else if (std.mem.eql(u8, key, "--max-upstream-conns")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.max_upstream_conns = std.fmt.parseInt(usize, s, 10) catch 16;
            } else if (std.mem.eql(u8, key, "--max-background-refreshes")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.max_background_refreshes = std.fmt.parseInt(usize, s, 10) catch 256;
            } else if (std.mem.eql(u8, key, "--socket-buffer-size")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| {
                    opt.socket_buffer_size = std.fmt.parseInt(usize, s, 10) catch 1048576;
                    opt.socket_buffer_size_explicit = true;
                }
            }
        }

        if (bind_addrs.items.len > 0) opt.bind_addr = try bind_addrs.toOwnedSlice(allocator);
        if (bind_ports.items.len > 0) opt.bind_port = try bind_ports.toOwnedSlice(allocator);
        if (listen_list.items.len > 0) opt.listen = try listen_list.toOwnedSlice(allocator);
        if (iface_list.items.len > 0) opt.interface = try iface_list.toOwnedSlice(allocator);
        if (except_iface_list.items.len > 0) opt.except_interface = try except_iface_list.toOwnedSlice(allocator);

        if (adblock_list.items.len > 0) opt.adblock_file = try adblock_list.toOwnedSlice(allocator);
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
        if (group_upstream_list.items.len > 0) opt.group_upstream = try group_upstream_list.toOwnedSlice(allocator);
        if (group_dnl_list.items.len > 0) opt.group_dnl = try group_dnl_list.toOwnedSlice(allocator);
        if (group_sets_list.items.len > 0) opt.group_sets = try group_sets_list.toOwnedSlice(allocator);

        return opt;
    }

    pub fn parseArgs(allocator: std.mem.Allocator, args: []const []const u8) !Opt {
        var opt = try parseArgsRaw(allocator, args);
        if (opt.help_requested or opt.version_requested) return opt;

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
        try self.mergeConfig(&cfg);
        self.parsed_config = cfg;
    }

    pub fn mergeConfig(self: *Opt, cfg: *const config.ConfigFile) !void {
        if (self.workspace == null and cfg.workspace != null) {
            self.workspace = try self.allocator.dupe(u8, cfg.workspace.?);
        }
        if (std.mem.eql(u8, self.user_agent, "PolarDNS/1.23.0") and cfg.user_agent != null) {
            self.user_agent = try self.allocator.dupe(u8, cfg.user_agent.?);
        }

        if (self.bind_addr.len == 0 and cfg.bind_addr.len > 0) {
            var arr = try self.allocator.alloc([]const u8, cfg.bind_addr.len);
            for (cfg.bind_addr, 0..) |s, idx| arr[idx] = try self.allocator.dupe(u8, s);
            self.bind_addr = arr;
        }

        if (self.bind_port.len == 0 and cfg.bind_port.len > 0) {
            const arr = try self.allocator.alloc(u16, cfg.bind_port.len);
            @memcpy(arr, cfg.bind_port);
            self.bind_port = arr;
        }

        if (self.listen.len == 0 and cfg.listen.len > 0) {
            var arr = try self.allocator.alloc([]const u8, cfg.listen.len);
            for (cfg.listen, 0..) |s, idx| arr[idx] = try self.allocator.dupe(u8, s);
            self.listen = arr;
        }

        if (self.interface.len == 0 and cfg.interface.len > 0) {
            var arr = try self.allocator.alloc([]const u8, cfg.interface.len);
            for (cfg.interface, 0..) |s, idx| arr[idx] = try self.allocator.dupe(u8, s);
            self.interface = arr;
        }

        if (self.except_interface.len == 0 and cfg.except_interface.len > 0) {
            var arr = try self.allocator.alloc([]const u8, cfg.except_interface.len);
            for (cfg.except_interface, 0..) |s, idx| arr[idx] = try self.allocator.dupe(u8, s);
            self.except_interface = arr;
        }

        if (!self.bind_interfaces and cfg.bind_interfaces) self.bind_interfaces = true;
        if (!self.bind_dynamic and cfg.bind_dynamic) self.bind_dynamic = true;
        if (!self.udp_only and cfg.udp_only) self.udp_only = true;

        if (self.direct_dns == null and cfg.direct_servers.len > 0) {
            self.direct_dns = try joinUpstreamServers(self.allocator, cfg.direct_servers);
        }
        if (!self.direct_dns_all and cfg.direct_all) self.direct_dns_all = true;

        if (self.proxy_dns == null and cfg.proxy_servers.len > 0) {
            self.proxy_dns = try joinUpstreamServers(self.allocator, cfg.proxy_servers);
        }
        if (!self.proxy_dns_all and cfg.proxy_all) self.proxy_dns_all = true;

        if (self.fallback_dns == null and cfg.fallback_servers.len > 0) {
            self.fallback_dns = try joinUpstreamServers(self.allocator, cfg.fallback_servers);
        }
        if (!self.fallback_dns_all and cfg.fallback_all) self.fallback_dns_all = true;

        if (self.direct_sets.len == 0 and cfg.direct_sets.len > 0) {
            var arr = try self.allocator.alloc([]const u8, cfg.direct_sets.len);
            for (cfg.direct_sets, 0..) |s, idx| arr[idx] = try self.allocator.dupe(u8, s);
            self.direct_sets = arr;
        }

        if (self.proxy_sets.len == 0 and cfg.proxy_sets.len > 0) {
            var arr = try self.allocator.alloc([]const u8, cfg.proxy_sets.len);
            for (cfg.proxy_sets, 0..) |s, idx| arr[idx] = try self.allocator.dupe(u8, s);
            self.proxy_sets = arr;
        }

        if (self.adblock_file.len == 0 and cfg.adblock.len > 0) {
            var arr = try self.allocator.alloc([]const u8, cfg.adblock.len);
            for (cfg.adblock, 0..) |s, idx| arr[idx] = try self.allocator.dupe(u8, s);
            self.adblock_file = arr;
        }

        if (std.mem.eql(u8, self.default_tag, "direct") and !std.mem.eql(u8, cfg.default_tag, "direct")) {
            self.default_tag = try self.allocator.dupe(u8, cfg.default_tag);
        }

        if (!self.no_ipset_blacklist and cfg.no_ipset_blacklist) self.no_ipset_blacklist = true;
        if (self.no_ipv6 == null and cfg.no_ipv6 != null) {
            self.no_ipv6 = try self.allocator.dupe(u8, cfg.no_ipv6.?);
        }
        if (self.filter_qtype.len == 0 and cfg.filter_qtype.len > 0) {
            const arr = try self.allocator.alloc(u16, cfg.filter_qtype.len);
            @memcpy(arr, cfg.filter_qtype);
            self.filter_qtype = arr;
        }

        if (self.cache_size == 0 and cfg.cache_size > 0) self.cache_size = cfg.cache_size;
        if (self.cache_stale == 0 and cfg.cache_stale != 0) self.cache_stale = cfg.cache_stale;
        if (self.cache_refresh == null and cfg.cache_refresh != null) self.cache_refresh = cfg.cache_refresh;
        if (self.cache_nodata_ttl == 60 and cfg.cache_nodata_ttl != 60) self.cache_nodata_ttl = cfg.cache_nodata_ttl;
        if (self.cache_min_ttl == null and cfg.cache_min_ttl != null) self.cache_min_ttl = cfg.cache_min_ttl;
        if (self.cache_max_ttl == null and cfg.cache_max_ttl != null) self.cache_max_ttl = cfg.cache_max_ttl;
        if (self.cache_db == null and cfg.cache_db != null) self.cache_db = try self.allocator.dupe(u8, cfg.cache_db.?);
        if (self.cache_ignore.len == 0 and cfg.cache_ignore.len > 0) {
            var arr = try self.allocator.alloc([]const u8, cfg.cache_ignore.len);
            for (cfg.cache_ignore, 0..) |s, idx| arr[idx] = try self.allocator.dupe(u8, s);
            self.cache_ignore = arr;
        }

        if (self.hosts == null and cfg.hosts_file != null) self.hosts = try self.allocator.dupe(u8, cfg.hosts_file.?);
        if (self.dns_rr_ip.len == 0 and cfg.dns_rr_ip.len > 0) {
            var arr = try self.allocator.alloc([]const u8, cfg.dns_rr_ip.len);
            for (cfg.dns_rr_ip, 0..) |s, idx| arr[idx] = try self.allocator.dupe(u8, s);
            self.dns_rr_ip = arr;
        }

        if (self.timeout_ms == 1000 and cfg.timeout_ms != 1000) self.timeout_ms = cfg.timeout_ms;
        if (self.tcp_idle_timeout_ms == 10000 and cfg.tcp_idle_timeout_ms != 10000) self.tcp_idle_timeout_ms = cfg.tcp_idle_timeout_ms;
        if (self.quic_idle_timeout_ms == 30000 and cfg.quic_idle_timeout_ms != 30000) self.quic_idle_timeout_ms = cfg.quic_idle_timeout_ms;
        if (self.queue_timeout_ms == 2000 and cfg.queue_timeout_ms != 2000) self.queue_timeout_ms = cfg.queue_timeout_ms;
        if (self.max_concurrent_queries == 1000 and cfg.max_concurrent_queries != 1000) self.max_concurrent_queries = cfg.max_concurrent_queries;
        if (self.max_client_connections == 1024 and cfg.max_client_connections != 1024) self.max_client_connections = cfg.max_client_connections;
        if (self.worker_threads == null and cfg.worker_threads != null) self.worker_threads = cfg.worker_threads;
        if (!self.reuse_port and cfg.reuse_port) self.reuse_port = true;
        if (self.max_upstream_conns == 16 and cfg.max_upstream_conns != 16) self.max_upstream_conns = cfg.max_upstream_conns;
        if (self.max_background_refreshes == 256 and cfg.max_background_refreshes != 256) self.max_background_refreshes = cfg.max_background_refreshes;
        if (!self.socket_buffer_size_explicit and cfg.socket_buffer_size != 1048576) self.socket_buffer_size = cfg.socket_buffer_size;
        if (!self.cleanup_interval_explicit and cfg.cleanup_interval != 600) self.cleanup_interval = cfg.cleanup_interval;

        if (self.out_mark == null and cfg.out_mark != null) self.out_mark = cfg.out_mark;
        if (self.repeat_times == 1 and cfg.repeat_times != 1) self.repeat_times = cfg.repeat_times;
        if (!self.group_upstream_all and cfg.group_upstream_all) self.group_upstream_all = true;

        if (!self.verbose and cfg.verbose) self.verbose = true;
        if (self.log_level == null and cfg.log_level != null) self.log_level = try self.allocator.dupe(u8, cfg.log_level.?);
        if (self.log_file == null and cfg.log_file != null) self.log_file = try self.allocator.dupe(u8, cfg.log_file.?);
        if (self.log_dns_match == null and cfg.log_dns_match != null) self.log_dns_match = try self.allocator.dupe(u8, cfg.log_dns_match.?);
        if (self.log_dns_result == null and cfg.log_dns_result != null) self.log_dns_result = try self.allocator.dupe(u8, cfg.log_dns_result.?);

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
        if (std.mem.eql(u8, self.doh_path, "/dns-query") and !std.mem.eql(u8, cfg.doh_path, "/dns-query")) {
            self.doh_path = try self.allocator.dupe(u8, cfg.doh_path);
        }

        if (self.cert_file == null and cfg.cert_file != null) self.cert_file = try self.allocator.dupe(u8, cfg.cert_file.?);
        if (self.key_file == null and cfg.key_file != null) self.key_file = try self.allocator.dupe(u8, cfg.key_file.?);
        if (!self.strict_sni and cfg.strict_sni) self.strict_sni = true;

        if (self.cert_pairs.len == 0 and cfg.cert_pairs.len > 0) {
            var arr = try self.allocator.alloc(config.CertPair, cfg.cert_pairs.len);
            for (cfg.cert_pairs, 0..) |cp, idx| {
                arr[idx] = .{
                    .cert = try self.allocator.dupe(u8, cp.cert),
                    .key = if (cp.key) |k| try self.allocator.dupe(u8, k) else null,
                };
            }
            self.cert_pairs = arr;
        }
        if (!self.cert_verify and cfg.cert_verify) self.cert_verify = true;
        if (self.ca_certs == null and cfg.ca_certs != null) self.ca_certs = try self.allocator.dupe(u8, cfg.ca_certs.?);
    }

    pub fn printHelp() void {
        const text =
            \\PolarDNS 1.23.0
            \\Next Generation DNS Proxy (Zig Rewrite)
            \\
            \\Usage: polardns [OPTIONS]
            \\
            \\Options:
            \\  -C, --config <FILE>           Config file path (.toml or .yaml)
            \\  -w, --workspace <DIR>         Workspace base directory for resolving relative paths
            \\      --user-agent <STR>        User-Agent header string [default: PolarDNS/1.23.0]
            \\  -b, --bind-addr <ADDRS>       Bind addresses (e.g. 127.0.0.1, ::1, unix:/path) [default: 127.0.0.1]
            \\  -p, --port <PORTS>            DNS listener ports (comma-separated) [default: 53]
            \\  -L, --listen <ENDPOINT>       Listen on specific endpoint (e.g. 127.0.0.1:53, unix:/sock)
            \\  -i, --interface <IFACES>      Bind to specific interfaces
            \\  -I, --except-interface <IF>   Do not listen on specific interfaces
            \\  -z, --bind-interfaces         Bind only to specified interfaces statically via SO_BINDTODEVICE
            \\      --bind-dynamic            Bind to specific interface IPs dynamically via Netlink
            \\      --udp-only                Listen on UDP only
            \\  -r, --reuse-port              Enable SO_REUSEPORT
            \\  -c, --direct-dns <SERVER>     Direct / domestic DNS server(s)
            \\      --direct-dns-all          Query all direct DNS servers simultaneously
            \\  -t, --proxy-dns <SERVER>      Proxy / trusted DNS server(s)
            \\      --proxy-dns-all           Query all proxy DNS servers simultaneously
            \\      --fallback-dns <SERVER>   Bootstrap DNS server(s) for resolving DoT/DoH hostnames
            \\      --fallback-dns-all        Query all fallback DNS servers simultaneously
            \\  -B, --adblock <FILE>          Adblock domain list file(s)
            \\  -m, --chnlist-file <FILE>     Direct domain list file(s)
            \\  -g, --gfwlist-file <FILE>     Proxy domain list file(s)
            \\  -d, --default-tag <TAG>       Default routing tag for unmatched domains [default: direct]
            \\      --group-upstream <G=SRV>  Upstream server for custom routing group
            \\      --group-dnl <G=FILE>      Rule list file for custom routing group
            \\      --group-sets <G=SETS>     Firewall sets for custom routing group
            \\      --group-upstream-all      Query all upstreams for all custom groups simultaneously
            \\      --direct-sets <SETS>      Direct ipset / nftables sets (e.g. chnroute, nft:inet:fw:chn)
            \\  -A, --proxy-sets <SETS>       Proxy ipset / nftables sets (e.g. gfwlist, nft:inet:fw:gfw)
            \\  -N, --no-ipv6 [RULE]          Filter IPv6 queries/responses (e.g. all, direct, proxy)
            \\      --filter-qtype <TYPES>    Drop queries for specific DNS record types
            \\      --cache <SIZE>            DNS cache size (0 to disable)
            \\      --cache-stale <SECS>      Serve stale cache entries for this many seconds
            \\      --cache-refresh <PCT>     Proactive prefetch threshold percentage
            \\      --cleanup-interval <SEC>  Periodic cache cleanup interval in seconds [default: 600]
            \\      --cache-db <FILE>         Binary cache database persistence file
            \\      --hosts <FILE>            Load /etc/hosts file
            \\      --dns-rr-ip <RECORDS>     Custom local resource records (name1,name2=ip1,ip2)
            \\      --no-ipset-blacklist      Disable built-in bogon/RFC1918 blacklist for ipset
            \\      --timeout-ms <MS>         Upstream query timeout in milliseconds [default: 1000]
            \\      --socket-buffer-size <N>  OS socket buffer size in bytes [default: 1048576]
            \\      --worker-threads <N>      Worker threads count
            \\  -v, --verbose                 Enable verbose logging
            \\      --log-file <FILE>         Write log output to file
            \\      --log-dns-match <FILE>    Log domain match routing results to file
            \\      --log-dns-result <FILE>   Log resolved DNS results to file
            \\      --enable-dot              Enable DNS-over-TLS (DoT) listener
            \\      --dot-port <PORTS>        DoT listener ports [default: 853]
            \\      --enable-doh              Enable DNS-over-HTTPS (DoH) listener
            \\      --doh-port <PORTS>        DoH listener ports [default: 443]
            \\      --cert-file <FILE>        TLS certificate chain file (PEM)
            \\      --key-file <FILE>         TLS private key file (PEM)
            \\  -h, --help                    Print help information
            \\  -V, --version                 Print version information
            \\
        ;
        _ = std.posix.system.write(std.posix.STDOUT_FILENO, text.ptr, text.len);
    }

    pub fn printVersion() void {
        const text = "PolarDNS 1.23.0\n";
        _ = std.posix.system.write(std.posix.STDOUT_FILENO, text.ptr, text.len);
    }
};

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
    defer list.deinit(allocator);

    var chunk: [4096]u8 = undefined;
    while (true) {
        const rc = std.os.linux.read(fd, &chunk, chunk.len);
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
    const args = [_][]const u8{
        "--config",
        "examples/config.toml",
    };

    var opt = Opt.parseArgs(allocator, &args) catch return;
    defer opt.deinit();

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

    // Custom Groups in parsed_config
    try std.testing.expect(opt.parsed_config != null);
    try std.testing.expectEqual(@as(usize, 2), opt.parsed_config.?.custom_groups.len);
    try std.testing.expectEqualStrings("streaming", opt.parsed_config.?.custom_groups[0].name);
    try std.testing.expectEqualStrings("work", opt.parsed_config.?.custom_groups[1].name);
}

test "opt: load and merge examples/config.yaml" {
    if (!@import("build_info").enable_yaml) return;
    const allocator = std.testing.allocator;
    const args = [_][]const u8{
        "--config",
        "examples/config.yaml",
    };

    var opt = Opt.parseArgs(allocator, &args) catch return;
    defer opt.deinit();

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

    // Custom Groups in parsed_config
    try std.testing.expect(opt.parsed_config != null);
    try std.testing.expectEqual(@as(usize, 2), opt.parsed_config.?.custom_groups.len);
    try std.testing.expectEqualStrings("streaming", opt.parsed_config.?.custom_groups[0].name);
    try std.testing.expectEqualStrings("work", opt.parsed_config.?.custom_groups[1].name);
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

test "opt: no-ipv6 empty string does not panic" {
    const allocator = std.testing.allocator;
    const args = [_][]const u8{
        "-N",
        "",
    };

    var opt = try Opt.parseArgs(allocator, &args);
    defer opt.deinit();

    try std.testing.expectEqualStrings("all", opt.no_ipv6.?);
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
