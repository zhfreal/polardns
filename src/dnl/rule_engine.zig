const std = @import("std");
const tag_mod = @import("../tag.zig");
pub const Tag = tag_mod.Tag;
pub const matcher_mod = @import("matcher.zig");
pub const DnlMatcher = matcher_mod.DnlMatcher;
pub const MatchResult = matcher_mod.MatchResult;

const build_info = @import("build_info");

pub const enable_yaml: bool = build_info.enable_yaml;
pub const enable_file_log: bool = build_info.enable_file_log;

pub const RwLock = struct {
    state: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

    const WRITER_BIT: u32 = 1 << 31;

    pub fn lockShared(self: *RwLock) void {
        var spins: usize = 0;
        while (true) {
            const s = self.state.load(.monotonic);
            if (s & WRITER_BIT == 0) {
                if (self.state.cmpxchgWeak(s, s + 1, .acquire, .monotonic) == null) {
                    return;
                }
            }
            spins += 1;
            if (spins > 1000) {
                std.Thread.yield() catch {};
                spins = 0;
            } else {
                std.atomic.spinLoopHint();
            }
        }
    }

    pub fn unlockShared(self: *RwLock) void {
        _ = self.state.fetchSub(1, .release);
    }

    pub fn lock(self: *RwLock) void {
        var spins: usize = 0;
        while (true) {
            if (self.state.cmpxchgWeak(0, WRITER_BIT, .acquire, .monotonic) == null) {
                return;
            }
            spins += 1;
            if (spins > 1000) {
                std.Thread.yield() catch {};
                spins = 0;
            } else {
                std.atomic.spinLoopHint();
            }
        }
    }

    pub fn unlock(self: *RwLock) void {
        self.state.store(0, .release);
    }
};

pub const MatchLogger = struct {
    path: []const u8,
    fd: std.atomic.Value(i32) = std.atomic.Value(i32).init(-1),
    lock: RwLock = .{},
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator, path: []const u8) !*MatchLogger {
        const owned_path = try allocator.dupe(u8, path);
        errdefer allocator.free(owned_path);

        const self = try allocator.create(MatchLogger);
        errdefer allocator.destroy(self);
        self.* = .{
            .path = owned_path,
            .fd = std.atomic.Value(i32).init(-1),
            .allocator = allocator,
        };

        try self.openFile();
        return self;
    }

    pub fn deinit(self: *MatchLogger) void {
        self.closeFile();
        self.allocator.free(self.path);
        self.allocator.destroy(self);
    }

    fn openFile(self: *MatchLogger) !void {
        var path_z: [512:0]u8 = undefined;
        if (self.path.len >= path_z.len) return error.NameTooLong;
        @memcpy(path_z[0..self.path.len], self.path);
        path_z[self.path.len] = 0;

        const res = std.os.linux.open(&path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true }, 0o644);
        const signed_res: isize = @bitCast(res);
        if (signed_res < 0) return error.OpenFileFailed;
        const fd: i32 = @intCast(signed_res);

        self.fd.store(fd, .release);
    }

    fn closeFile(self: *MatchLogger) void {
        const fd = self.fd.swap(-1, .acq_rel);
        if (fd >= 0) {
            _ = std.os.linux.close(fd);
        }
    }

    pub fn reopen(self: *MatchLogger) !void {
        self.lock.lock();
        defer self.lock.unlock();

        self.closeFile();
        try self.openFile();
    }

    pub fn log(self: *MatchLogger, domain: []const u8, tag: Tag, rule: []const u8) void {
        const fd = self.fd.load(.acquire);
        if (fd < 0) return;

        var buf: [512]u8 = undefined;
        const tag_name = tag.name();
        const line = std.fmt.bufPrint(&buf, "{s},{s},{s}\n", .{ domain, tag_name, rule }) catch return;

        self.lock.lock();
        defer self.lock.unlock();

        var written: usize = 0;
        while (written < line.len) {
            const rc = std.os.linux.write(fd, line[written..].ptr, line.len - written);
            const signed: isize = @bitCast(rc);
            if (signed <= 0) break;
            written += @intCast(signed);
        }
    }
};

pub const RuleEngine = struct {
    allocator: std.mem.Allocator,
    lock: RwLock = .{},
    adblock: DnlMatcher,
    routing: DnlMatcher,
    logger: ?*MatchLogger = null,

    pub fn init(allocator: std.mem.Allocator) !RuleEngine {
        return .{
            .allocator = allocator,
            .adblock = try DnlMatcher.init(allocator),
            .routing = try DnlMatcher.init(allocator),
            .logger = null,
        };
    }

    pub fn deinit(self: *RuleEngine) void {
        self.lock.lock();
        defer self.lock.unlock();

        self.adblock.deinit();
        self.routing.deinit();
        if (self.logger) |lg| {
            lg.deinit();
            self.logger = null;
        }
    }

    pub fn setLogger(self: *RuleEngine, logger: *MatchLogger) void {
        self.lock.lock();
        defer self.lock.unlock();
        self.logger = logger;
    }

    pub fn checkAdblock(self: *const RuleEngine, domain: []const u8) ?[]const u8 {
        var non_const = @constCast(self);
        non_const.lock.lockShared();
        defer non_const.lock.unlockShared();

        if (self.adblock.count() == 0) return null;

        if (self.adblock.match(domain)) |res| {
            if (res.tag.eql(Tag.Adblock)) {
                if (self.logger) |lg| {
                    lg.log(domain, Tag.Adblock, res.pattern);
                }
                return res.pattern;
            }
        }
        return null;
    }

    pub fn getTag(self: *const RuleEngine, domain: []const u8, default_tag: Tag) Tag {
        const res = self.getTagWithRule(domain, default_tag);
        return res.tag;
    }

    pub fn getTagWithRule(self: *const RuleEngine, domain: []const u8, default_tag: Tag) struct { tag: Tag, rule: ?[]const u8 } {
        var non_const = @constCast(self);
        non_const.lock.lockShared();
        defer non_const.lock.unlockShared();

        if (self.routing.count() > 0) {
            if (self.routing.match(domain)) |res| {
                if (self.logger) |lg| {
                    lg.log(domain, res.tag, res.pattern);
                }
                return .{ .tag = res.tag, .rule = res.pattern };
            }
        }

        if (self.logger) |lg| {
            lg.log(domain, default_tag, "none");
        }
        return .{ .tag = default_tag, .rule = null };
    }

    pub fn loadAdblockFile(self: *RuleEngine, path_or_spec: []const u8) !void {
        try self.loadFileIntoMatcher(&self.adblock, path_or_spec, Tag.Adblock, true);
    }

    pub fn loadRoutingFile(self: *RuleEngine, path_or_spec: []const u8, default_tag: Tag) !void {
        try self.loadFileIntoMatcher(&self.routing, path_or_spec, default_tag, false);
    }

    pub fn loadFileIntoMatcher(self: *RuleEngine, matcher: *DnlMatcher, path_or_spec: []const u8, default_tag: Tag, is_adblock: bool) !void {
        var target_tag = default_tag;
        var clean_path = path_or_spec;

        // Check @tag suffix: e.g. "path/to/file.txt@proxy"
        if (std.mem.lastIndexOfScalar(u8, path_or_spec, '@')) |at_idx| {
            const tag_str = path_or_spec[at_idx + 1 ..];
            if (Tag.fromName(tag_str)) |t| {
                target_tag = t;
                clean_path = path_or_spec[0..at_idx];
            }
        }

        // Check inline base64: "inline:base64:<data>"
        const b64_prefix = "inline:base64:";
        if (std.mem.startsWith(u8, clean_path, b64_prefix)) {
            const b64_data = clean_path[b64_prefix.len..];
            const max_decoded_len = std.base64.standard.Decoder.calcSizeForSlice(b64_data) catch return error.InvalidBase64;
            const decoded_buf = try self.allocator.alloc(u8, max_decoded_len);
            defer self.allocator.free(decoded_buf);

            try std.base64.standard.Decoder.decode(decoded_buf, b64_data);
            try self.parseContent(matcher, decoded_buf, target_tag, false, is_adblock);
            return;
        }

        const is_yaml = if (enable_yaml)
            (std.mem.endsWith(u8, clean_path, ".yaml") or std.mem.endsWith(u8, clean_path, ".yml"))
        else
            false;

        // Read file contents
        var path_z: [512:0]u8 = undefined;
        if (clean_path.len >= path_z.len) return error.NameTooLong;
        @memcpy(path_z[0..clean_path.len], clean_path);
        path_z[clean_path.len] = 0;

        const res = std.os.linux.open(&path_z, .{ .ACCMODE = .RDONLY }, 0);
        const signed_res: isize = @bitCast(res);
        if (signed_res < 0) return error.FileNotFound;
        const fd: i32 = @intCast(signed_res);
        defer _ = std.os.linux.close(fd);

        var buf: [131072]u8 = undefined;
        var total_read: usize = 0;
        while (true) {
            const rc = std.os.linux.read(fd, buf[total_read..].ptr, buf.len - total_read);
            const signed: isize = @bitCast(rc);
            if (signed <= 0) break;
            total_read += @intCast(signed);
            if (total_read >= buf.len) break;
        }

        try self.parseContent(matcher, buf[0..total_read], target_tag, is_yaml, is_adblock);
    }

    pub fn parseContent(self: *RuleEngine, matcher: *DnlMatcher, content: []const u8, default_tag: Tag, is_yaml_hint: bool, is_adblock: bool) !void {
        _ = is_adblock;
        var in_rule_array = false;
        var is_yaml = if (enable_yaml) is_yaml_hint else false;

        var line_it = std.mem.splitScalar(u8, content, '\n');
        while (line_it.next()) |raw_line| {
            var line = stripComment(raw_line);
            line = std.mem.trim(u8, line, " \t\r\n");
            if (line.len == 0 or std.mem.startsWith(u8, line, "//")) continue;

            if (enable_yaml and (std.mem.eql(u8, line, "payload:") or std.mem.eql(u8, line, "rules:"))) {
                is_yaml = true;
                in_rule_array = true;
                continue;
            }

            if (enable_yaml and is_yaml) {
                if (in_rule_array and line[0] == '-') {
                    var item = std.mem.trim(u8, line[1..], " \t\r\n");
                    item = stripQuotes(item);
                    try self.parseRuleItem(matcher, item, default_tag);
                }
            } else {
                try self.parseRuleItem(matcher, line, default_tag);
            }
        }
    }

    fn parseRuleItem(self: *RuleEngine, matcher: *DnlMatcher, raw_item: []const u8, default_tag: Tag) !void {
        _ = self;
        var item = stripQuotes(std.mem.trim(u8, raw_item, " \t\r\n"));
        if (item.len == 0 or item[0] == '#' or std.mem.startsWith(u8, item, "//")) return;

        var tag = default_tag;

        // Check for classical inline @tag syntax: "domain.com @direct"
        if (std.mem.lastIndexOfScalar(u8, item, '@')) |at_pos| {
            const tag_str = std.mem.trim(u8, item[at_pos + 1 ..], " \t\r\n");
            if (Tag.fromName(tag_str)) |t| {
                tag = t;
                item = std.mem.trim(u8, item[0..at_pos], " \t\r\n");
            }
        }

        // Clash / Mihomo comma separated rule: e.g. "DOMAIN,example.com" or "DOMAIN-SUFFIX,google.com"
        if (std.mem.indexOfScalar(u8, item, ',')) |comma_pos| {
            const rule_type = std.mem.trim(u8, item[0..comma_pos], " \t\r\n");
            const rest = std.mem.trim(u8, item[comma_pos + 1 ..], " \t\r\n");

            var type_upper_buf: [32]u8 = undefined;
            if (rule_type.len <= type_upper_buf.len) {
                for (rule_type, 0..) |c, i| type_upper_buf[i] = std.ascii.toUpper(c);
                const type_upper = type_upper_buf[0..rule_type.len];

                if (std.mem.eql(u8, type_upper, "DOMAIN")) {
                    const domain = firstField(rest);
                    try matcher.addExact(domain, tag, item);
                    return;
                } else if (std.mem.eql(u8, type_upper, "DOMAIN-SUFFIX")) {
                    const domain = firstField(rest);
                    try matcher.addSuffix(domain, tag, item);
                    return;
                } else if (std.mem.eql(u8, type_upper, "DOMAIN-KEYWORD")) {
                    const kw = firstField(rest);
                    try matcher.addKeyword(kw, tag, item);
                    return;
                } else if (std.mem.eql(u8, type_upper, "DOMAIN-WILDCARD")) {
                    const pat = firstField(rest);
                    try matcher.addClassicalWildcard(pat, tag);
                    return;
                } else if (isNonDomainRuleType(type_upper)) {
                    // Non-domain Clash types (IP-CIDR, GEOIP, PROCESS-NAME, etc.): ignore
                    return;
                }
            }
        }

        // Check if there are whitespace separated fields
        var tok_it = std.mem.tokenizeAny(u8, item, " \t");
        const first_tok = tok_it.next() orelse return;

        // Skip standalone IP CIDR blocks (e.g. 10.0.0.0/8)
        if (std.mem.indexOfScalar(u8, first_tok, '/') != null) return;

        // If first token is an IP (like hosts line): parse subsequent tokens
        if (isIpAddr(first_tok)) {
            while (tok_it.next()) |domain_tok| {
                try parseSingleToken(matcher, domain_tok, tag);
            }
            return;
        }

        try parseSingleToken(matcher, first_tok, tag);
    }
};

fn parseSingleToken(matcher: *DnlMatcher, token: []const u8, tag: Tag) !void {
    if (token.len == 0) return;

    if (std.mem.startsWith(u8, token, "+.")) {
        try matcher.addSuffix(token[2..], tag, token);
    } else if (std.mem.startsWith(u8, token, ".")) {
        try matcher.addSubdomainOnly(token[1..], tag, token);
    } else if (matcher_mod.containsWildcard(token)) {
        try matcher.addProviderWildcard(token, tag);
    } else {
        try matcher.addExact(token, tag, token);
    }
}

fn firstField(value: []const u8) []const u8 {
    if (std.mem.indexOfScalar(u8, value, ',')) |idx| {
        return std.mem.trim(u8, value[0..idx], " \t\r\n");
    }
    return std.mem.trim(u8, value, " \t\r\n");
}

fn stripQuotes(value: []const u8) []const u8 {
    if (value.len >= 2 and ((value[0] == '\'' and value[value.len - 1] == '\'') or
        (value[0] == '"' and value[value.len - 1] == '"')))
    {
        return value[1 .. value.len - 1];
    }
    return value;
}

fn stripComment(line: []const u8) []const u8 {
    if (std.mem.indexOfScalar(u8, line, '#')) |idx| {
        return line[0..idx];
    }
    return line;
}

fn isNonDomainRuleType(rule_type: []const u8) bool {
    const non_domain = [_][]const u8{
        "IP-CIDR",      "IP-CIDR6",     "SRC-IP-CIDR", "GEOIP",    "IP-ASN",
        "PROCESS-NAME", "PROCESS-PATH", "DST-PORT",    "SRC-PORT", "IN-PORT",
        "IN-TYPE",      "IN-NAME",      "NETWORK",     "RULE-SET", "AND",
        "OR",           "NOT",          "SUB-RULE",    "MATCH",    "PAYLOAD",
    };
    for (non_domain) |nd| {
        if (std.mem.eql(u8, rule_type, nd)) return true;
    }
    return false;
}

fn isIpAddr(token: []const u8) bool {
    if (std.Io.net.Ip4Address.parse(token, 0)) |_| return true else |_| {}
    if (std.Io.net.Ip6Address.parse(token, 0)) |_| return true else |_| {}
    return false;
}

pub fn buildNxdomain(query: []const u8, out_allocator: std.mem.Allocator) ![]u8 {
    if (query.len < 12) return error.InvalidQuery;
    var idx: usize = 12;
    while (idx < query.len) {
        const len = query[idx];
        if (len == 0) {
            idx += 1 + 4; // null byte + qtype(2) + qclass(2)
            break;
        }
        if ((len & 0xc0) == 0xc0) {
            idx += 2 + 4;
            break;
        }
        idx += 1 + len;
    }
    if (idx > query.len) return error.InvalidQuery;

    const total_len = idx;
    const out = try out_allocator.alloc(u8, total_len);
    @memcpy(out[0..total_len], query[0..total_len]);

    const rd_bit: u8 = query[2] & 0x01;
    out[2] = 0x84 | rd_bit; // QR=1, AA=1, RD=query.rd
    out[3] = 0x83; // RA=1 (0x80) | RCODE=3 (NXDOMAIN)

    std.mem.writeInt(u16, out[4..6][0..2], 1, .big); // QDCOUNT = 1
    std.mem.writeInt(u16, out[6..8][0..2], 0, .big); // ANCOUNT = 0
    std.mem.writeInt(u16, out[8..10][0..2], 0, .big); // NSCOUNT = 0
    std.mem.writeInt(u16, out[10..12][0..2], 0, .big); // ARCOUNT = 0

    return out;
}

var global_engine_instance: ?RuleEngine = null;
var global_engine_lock: RwLock = .{};

pub fn getGlobalEngine(allocator: std.mem.Allocator) !*RuleEngine {
    global_engine_lock.lock();
    defer global_engine_lock.unlock();
    if (global_engine_instance == null) {
        global_engine_instance = try RuleEngine.init(allocator);
    }
    return &global_engine_instance.?;
}

pub fn deinitGlobalEngine() void {
    global_engine_lock.lock();
    defer global_engine_lock.unlock();
    if (global_engine_instance) |*ge| {
        ge.deinit();
        global_engine_instance = null;
    }
}

test "rule_engine Clash provider and classical rules" {
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    const rules_content =
        \\# comment line
        \\baidu.com # exact match
        \\+.cn @direct
        \\+.google.com @proxy
        \\*.twitter.com @proxy
        \\.example.com @proxy
        \\* @proxy
    ;
    try engine.parseContent(&engine.routing, rules_content, Tag.Direct, false, false);

    // Exact
    try std.testing.expect(engine.getTag("baidu.com", Tag.Direct).eql(Tag.Direct));
    // Suffix
    try std.testing.expect(engine.getTag("cn", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("news.cn", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("google.com", Tag.Direct).eql(Tag.Proxy));
    try std.testing.expect(engine.getTag("www.google.com", Tag.Direct).eql(Tag.Proxy));

    // Provider wildcard *.twitter.com
    try std.testing.expect(engine.getTag("api.twitter.com", Tag.Direct).eql(Tag.Proxy));

    // Subdomain only
    try std.testing.expect(engine.getTag("example.com", Tag.Direct).eql(Tag.Direct)); // root does not match
    try std.testing.expect(engine.getTag("sub.example.com", Tag.Direct).eql(Tag.Proxy));

    // Single label wildcard *
    try std.testing.expect(engine.getTag("localhost", Tag.Direct).eql(Tag.Proxy));
}

test "rule_engine YAML Clash format" {
    if (!enable_yaml) return;
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    const yaml_content =
        \\payload:
        \\  - '+.000webhost.com' # comment
        \\  - "+.0rz.tw"
        \\  - '1000giri.net'
        \\rules:
        \\  - DOMAIN-SUFFIX,rules-array.test
        \\  - DOMAIN,exact.test
        \\  - DOMAIN-KEYWORD,secretword
        \\  - DOMAIN-WILDCARD,*.wildtest.org
        \\  - IP-CIDR,192.168.0.0/16 # should be ignored
    ;
    try engine.parseContent(&engine.routing, yaml_content, Tag.Direct, true, false);

    try std.testing.expect(engine.getTag("000webhost.com", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("sub.000webhost.com", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("0rz.tw", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("1000giri.net", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("rules-array.test", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("exact.test", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("has-secretword-here.com", Tag.Proxy).eql(Tag.Direct));
    try std.testing.expect(engine.getTag("api.wildtest.org", Tag.Proxy).eql(Tag.Direct));
}

test "rule_engine adblock check and NXDOMAIN synthesis" {
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    const adblock_rules =
        \\+.adservice.google.com
        \\DOMAIN,analytics.badsite.com
        \\DOMAIN-KEYWORD,trackingserver
    ;
    try engine.parseContent(&engine.adblock, adblock_rules, Tag.Adblock, false, true);

    try std.testing.expect(engine.checkAdblock("adservice.google.com") != null);
    try std.testing.expect(engine.checkAdblock("pagead2.adservice.google.com") != null);
    try std.testing.expect(engine.checkAdblock("analytics.badsite.com") != null);
    try std.testing.expect(engine.checkAdblock("sub.trackingserver.net") != null);
    try std.testing.expect(engine.checkAdblock("clean-domain.org") == null);

    // Test NXDOMAIN response
    const query = "\x77\x88\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09analytics\x07badsite\x03com\x00\x00\x01\x00\x01";
    const nx_resp = try buildNxdomain(query, allocator);
    defer allocator.free(nx_resp);

    try std.testing.expectEqual([2]u8{ 0x77, 0x88 }, nx_resp[0..2].*);
    try std.testing.expectEqual(@as(u8, 0x85), nx_resp[2]); // QR=1, AA=1, RD=1
    try std.testing.expectEqual(@as(u8, 0x83), nx_resp[3]); // RA=1, RCODE=3 (NXDOMAIN)
}

test "rule_engine match logging and reopen" {
    const allocator = std.testing.allocator;
    var engine = try RuleEngine.init(allocator);
    defer engine.deinit();

    const log_path = "/tmp/test_polardns_match.log";
    const log_path_z = "/tmp/test_polardns_match.log\x00";
    defer _ = std.os.linux.unlink(log_path_z.ptr);

    const logger = try MatchLogger.init(allocator, log_path);
    engine.setLogger(logger);

    try engine.parseContent(&engine.routing, "google.com @proxy\n", Tag.Direct, false, false);
    _ = engine.getTag("google.com", Tag.Direct);

    // Reopen log file (log rotation)
    try logger.reopen();
    _ = engine.getTag("google.com", Tag.Direct);

    // Verify log file has content
    const fd_res = std.os.linux.open(log_path_z.ptr, .{ .ACCMODE = .RDONLY }, 0);
    const fd: i32 = @intCast(fd_res);
    try std.testing.expect(fd >= 0);
    var buf: [256]u8 = undefined;
    const n = std.os.linux.read(fd, &buf, buf.len);
    _ = std.os.linux.close(fd);

    try std.testing.expect(n > 0);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "google.com,proxy,google.com") != null);
}
