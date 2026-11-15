//! Command line options parser and configuration merger for PolarDNS.
//!
//! Parses command-line arguments matching PolarDNS / chinadns-ng flags and aliases,
//! validates mutual exclusivity, and merges with TOML / YAML configuration files.

const std = @import("std");
const config = @import("config.zig");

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
    worker_threads: ?usize = null,

    // Cache
    cache_size: usize = 0,
    cache_stale: i32 = 0,
    cache_refresh: ?u8 = null,
    cache_nodata_ttl: u32 = 60,
    cache_min_ttl: ?u32 = null,
    cache_max_ttl: ?u32 = null,
    cache_db: ?[]const u8 = null,

    // Hosts
    hosts: ?[]const u8 = null,
    dns_rr_ip: [][]const u8 = &.{},

    // Logging
    verbose: bool = false,
    log_file: ?[]const u8 = null,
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
    strict_sni: bool = false,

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
        if (self.log_dns_match) |s| self.allocator.free(s);
        if (self.log_dns_result) |s| self.allocator.free(s);

        if (self.dot_port.len > 0) self.allocator.free(self.dot_port);
        if (self.doh_port.len > 0) self.allocator.free(self.doh_port);
        if (self.doh3_port.len > 0) self.allocator.free(self.doh3_port);
        if (self.doq_port.len > 0) self.allocator.free(self.doq_port);

        if (!std.mem.eql(u8, self.doh_path, "/dns-query")) {
            self.allocator.free(self.doh_path);
        }
        if (self.cert_file) |s| self.allocator.free(s);
        if (self.key_file) |s| self.allocator.free(s);
    }

    pub fn validate(self: *Opt) !void {
        if (self.bind_interfaces and self.bind_dynamic) {
            return error.MutuallyExclusiveOptions;
        }

        // Tag aliases
        if (std.mem.eql(u8, self.default_tag, "chn") or std.mem.eql(u8, self.default_tag, "polar")) {
            self.default_tag = "direct";
        } else if (std.mem.eql(u8, self.default_tag, "gfw") or std.mem.eql(u8, self.default_tag, "trust")) {
            self.default_tag = "proxy";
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
                if (v) |s| opt.direct_dns = try allocator.dupe(u8, s);
            } else if (std.mem.eql(u8, key, "--direct-dns-all") or std.mem.eql(u8, key, "--china-dns-all")) {
                opt.direct_dns_all = true;
            } else if (std.mem.eql(u8, key, "-t") or std.mem.eql(u8, key, "--proxy-dns") or std.mem.eql(u8, key, "--trust-dns")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.proxy_dns = try allocator.dupe(u8, s);
            } else if (std.mem.eql(u8, key, "--proxy-dns-all") or std.mem.eql(u8, key, "--trust-dns-all")) {
                opt.proxy_dns_all = true;
            } else if (std.mem.eql(u8, key, "--fallback-dns")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.fallback_dns = try allocator.dupe(u8, s);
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
                const v = val orelse if (i + 1 < args.len and args[i + 1][0] != '-') blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                opt.no_ipv6 = if (v) |s| try allocator.dupe(u8, s) else try allocator.dupe(u8, "all");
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
            } else if (std.mem.eql(u8, key, "--worker-threads") or std.mem.eql(u8, key, "--threads")) {
                const v = val orelse if (i + 1 < args.len) blk: {
                    i += 1;
                    break :blk args[i];
                } else null;
                if (v) |s| opt.worker_threads = std.fmt.parseInt(usize, s, 10) catch null;
            } else if (std.mem.eql(u8, key, "-v") or std.mem.eql(u8, key, "--verbose")) {
                opt.verbose = true;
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

        var cfg = try config.ConfigFile.parse(self.allocator, content, config_path);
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
            self.direct_dns = try self.allocator.dupe(u8, cfg.direct_servers[0]);
        }
        if (!self.direct_dns_all and cfg.direct_all) self.direct_dns_all = true;

        if (self.proxy_dns == null and cfg.proxy_servers.len > 0) {
            self.proxy_dns = try self.allocator.dupe(u8, cfg.proxy_servers[0]);
        }
        if (!self.proxy_dns_all and cfg.proxy_all) self.proxy_dns_all = true;

        if (self.fallback_dns == null and cfg.fallback_servers.len > 0) {
            self.fallback_dns = try self.allocator.dupe(u8, cfg.fallback_servers[0]);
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

        if (self.cache_size == 0 and cfg.cache_size > 0) self.cache_size = cfg.cache_size;
        if (self.cache_stale == 0 and cfg.cache_stale != 0) self.cache_stale = cfg.cache_stale;
        if (self.cache_refresh == null and cfg.cache_refresh != null) self.cache_refresh = cfg.cache_refresh;
        if (self.cache_db == null and cfg.cache_db != null) self.cache_db = try self.allocator.dupe(u8, cfg.cache_db.?);

        if (self.hosts == null and cfg.hosts_file != null) self.hosts = try self.allocator.dupe(u8, cfg.hosts_file.?);
        if (self.dns_rr_ip.len == 0 and cfg.dns_rr_ip.len > 0) {
            var arr = try self.allocator.alloc([]const u8, cfg.dns_rr_ip.len);
            for (cfg.dns_rr_ip, 0..) |s, idx| arr[idx] = try self.allocator.dupe(u8, s);
            self.dns_rr_ip = arr;
        }

        if (!self.verbose and cfg.verbose) self.verbose = true;
        if (self.log_file == null and cfg.log_file != null) self.log_file = try self.allocator.dupe(u8, cfg.log_file.?);
        if (self.log_dns_match == null and cfg.log_dns_match != null) self.log_dns_match = try self.allocator.dupe(u8, cfg.log_dns_match.?);
        if (self.log_dns_result == null and cfg.log_dns_result != null) self.log_dns_result = try self.allocator.dupe(u8, cfg.log_dns_result.?);

        if (!self.enable_dot and cfg.enable_dot) self.enable_dot = true;
        if (!self.enable_doh and cfg.enable_doh) self.enable_doh = true;
        if (!self.enable_doh3 and cfg.enable_doh3) self.enable_doh3 = true;
        if (!self.enable_doq and cfg.enable_doq) self.enable_doq = true;

        if (self.cert_file == null and cfg.cert_file != null) self.cert_file = try self.allocator.dupe(u8, cfg.cert_file.?);
        if (self.key_file == null and cfg.key_file != null) self.key_file = try self.allocator.dupe(u8, cfg.key_file.?);
        if (!self.strict_sni and cfg.strict_sni) self.strict_sni = true;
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
            \\  -B, --adblock <FILE>          Adblock domain list file(s)
            \\  -m, --chnlist-file <FILE>     Direct domain list file(s)
            \\  -g, --gfwlist-file <FILE>     Proxy domain list file(s)
            \\  -d, --default-tag <TAG>       Default routing tag for unmatched domains [default: direct]
            \\      --direct-sets <SETS>      Direct ipset / nftables sets (e.g. chnroute, nft:inet:fw:chn)
            \\  -A, --proxy-sets <SETS>       Proxy ipset / nftables sets (e.g. gfwlist, nft:inet:fw:gfw)
            \\  -N, --no-ipv6 [RULE]          Filter IPv6 queries/responses (e.g. all, direct, proxy)
            \\      --cache <SIZE>            DNS cache size (0 to disable)
            \\      --cache-stale <SECS>      Serve stale cache entries for this many seconds
            \\      --cache-refresh <PCT>     Proactive prefetch threshold percentage
            \\      --cache-db <FILE>         Binary cache database persistence file
            \\      --hosts <FILE>            Load /etc/hosts file
            \\      --dns-rr-ip <RECORDS>     Custom local resource records (name1,name2=ip1,ip2)
            \\      --no-ipset-blacklist      Disable built-in bogon/RFC1918 blacklist for ipset
            \\      --timeout-ms <MS>         Upstream query timeout in milliseconds [default: 1000]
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
