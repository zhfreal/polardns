const std = @import("std");
const tag_mod = @import("../tag.zig");
pub const Tag = tag_mod.Tag;

pub const RuleId = u32;

pub const MatchResult = struct {
    rule_id: RuleId,
    tag: Tag,
    pattern: []const u8,
};

pub const SuffixMatchType = enum {
    none,
    suffix, // Matches domain and all its subdomains (+.domain or DOMAIN-SUFFIX)
    subdomain_only, // Matches only strict subdomains (.domain)
};

pub const TrieNode = struct {
    children: std.StringHashMap(*TrieNode),
    match_type: SuffixMatchType = .none,
    rule_id: ?RuleId = null,

    pub fn init(allocator: std.mem.Allocator) !*TrieNode {
        const node = try allocator.create(TrieNode);
        node.* = .{
            .children = std.StringHashMap(*TrieNode).init(allocator),
            .match_type = .none,
            .rule_id = null,
        };
        return node;
    }

    pub fn deinit(self: *TrieNode, allocator: std.mem.Allocator) void {
        var it = self.children.iterator();
        while (it.next()) |entry| {
            allocator.free(entry.key_ptr.*);
            entry.value_ptr.*.deinit(allocator);
        }
        self.children.deinit();
        allocator.destroy(self);
    }
};

pub const SuffixTrie = struct {
    root: *TrieNode,
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) !SuffixTrie {
        const root = try TrieNode.init(allocator);
        return .{
            .root = root,
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *SuffixTrie) void {
        self.root.deinit(self.allocator);
    }

    pub fn insert(self: *SuffixTrie, domain: []const u8, match_type: SuffixMatchType, rule_id: RuleId) !void {
        var labels_buf: [32][]const u8 = undefined;
        var label_count: usize = 0;

        var it = std.mem.splitScalar(u8, domain, '.');
        while (it.next()) |label| {
            if (label.len == 0) continue;
            if (label_count < labels_buf.len) {
                labels_buf[label_count] = label;
                label_count += 1;
            }
        }

        var cur = self.root;
        var i: usize = label_count;
        while (i > 0) {
            i -= 1;
            const label = labels_buf[i];

            const gop = try cur.children.getOrPut(label);
            if (!gop.found_existing) {
                const owned_key = try self.allocator.dupe(u8, label);
                gop.key_ptr.* = owned_key;
                gop.value_ptr.* = try TrieNode.init(self.allocator);
            }
            cur = gop.value_ptr.*;
        }

        if (cur.rule_id == null or rule_id < cur.rule_id.?) {
            cur.rule_id = rule_id;
            cur.match_type = match_type;
        }
    }

    pub fn match(self: *const SuffixTrie, domain: []const u8, current_best: ?RuleId) ?RuleId {
        var labels_buf: [32][]const u8 = undefined;
        var label_count: usize = 0;

        var it = std.mem.splitScalar(u8, domain, '.');
        while (it.next()) |label| {
            if (label.len == 0) continue;
            if (label_count < labels_buf.len) {
                labels_buf[label_count] = label;
                label_count += 1;
            }
        }

        var best = current_best;
        var cur = self.root;
        var i: usize = label_count;
        var depth: usize = 0;

        while (i > 0) {
            i -= 1;
            const label = labels_buf[i];
            depth += 1;

            if (cur.children.get(label)) |child| {
                cur = child;
                if (cur.rule_id) |rid| {
                    if (cur.match_type == .suffix) {
                        if (best == null or rid < best.?) {
                            best = rid;
                            if (best == 0) return 0;
                        }
                    } else if (cur.match_type == .subdomain_only) {
                        if (depth < label_count) {
                            if (best == null or rid < best.?) {
                                best = rid;
                                if (best == 0) return 0;
                            }
                        }
                    }
                }
            } else {
                break;
            }
        }

        return best;
    }
};

pub const KeywordRule = struct {
    rule_id: RuleId,
    needle: []const u8,
};

pub const ProviderWildcardRule = struct {
    rule_id: RuleId,
    labels: [][]const u8, // Owned labels
};

pub const ClassicalGlobRule = struct {
    rule_id: RuleId,
    pattern: []const u8,
};

pub fn globMatch(pattern: []const u8, value: []const u8) bool {
    if (std.mem.eql(u8, pattern, "*")) return true;

    var p_idx: usize = 0;
    var v_idx: usize = 0;
    var star_idx: ?usize = null;
    var star_val_idx: usize = 0;

    while (v_idx < value.len) {
        if (p_idx < pattern.len and (pattern[p_idx] == value[v_idx] or pattern[p_idx] == '?')) {
            p_idx += 1;
            v_idx += 1;
        } else if (p_idx < pattern.len and pattern[p_idx] == '*') {
            star_idx = p_idx;
            p_idx += 1;
            star_val_idx = v_idx;
        } else if (star_idx) |star| {
            p_idx = star + 1;
            star_val_idx += 1;
            v_idx = star_val_idx;
        } else {
            return false;
        }
    }

    while (p_idx < pattern.len and pattern[p_idx] == '*') {
        p_idx += 1;
    }
    return p_idx == pattern.len;
}

pub fn providerWildcardMatches(rule: *const ProviderWildcardRule, domain: []const u8) bool {
    var label_count: usize = 0;
    var it = std.mem.splitScalar(u8, domain, '.');
    while (it.next()) |label| {
        if (label_count >= rule.labels.len) return false;
        if (!globMatch(rule.labels[label_count], label)) return false;
        label_count += 1;
    }
    return label_count == rule.labels.len;
}

pub const DnlMatcher = struct {
    allocator: std.mem.Allocator,
    rules: std.ArrayList(Tag),
    patterns: std.ArrayList([]const u8),
    exact: std.AutoHashMap(u64, RuleId),
    suffix_trie: SuffixTrie,
    provider_wildcards: std.ArrayList(ProviderWildcardRule),
    wildcard_buckets: std.AutoHashMap(u64, std.ArrayList(usize)),
    wildcard_fallback: std.ArrayList(usize),
    classical_wildcards: std.ArrayList(ClassicalGlobRule),
    keywords: std.ArrayList(KeywordRule),

    pub fn init(allocator: std.mem.Allocator) !DnlMatcher {
        return .{
            .allocator = allocator,
            .rules = std.ArrayList(Tag).empty,
            .patterns = std.ArrayList([]const u8).empty,
            .exact = std.AutoHashMap(u64, RuleId).init(allocator),
            .suffix_trie = try SuffixTrie.init(allocator),
            .provider_wildcards = std.ArrayList(ProviderWildcardRule).empty,
            .wildcard_buckets = std.AutoHashMap(u64, std.ArrayList(usize)).init(allocator),
            .wildcard_fallback = std.ArrayList(usize).empty,
            .classical_wildcards = std.ArrayList(ClassicalGlobRule).empty,
            .keywords = std.ArrayList(KeywordRule).empty,
        };
    }

    pub fn deinit(self: *DnlMatcher) void {
        for (self.patterns.items) |pat| {
            self.allocator.free(pat);
        }
        self.patterns.deinit(self.allocator);
        self.rules.deinit(self.allocator);
        self.exact.deinit();
        self.suffix_trie.deinit();

        for (self.provider_wildcards.items) |pw| {
            for (pw.labels) |lbl| {
                self.allocator.free(lbl);
            }
            self.allocator.free(pw.labels);
        }
        self.provider_wildcards.deinit(self.allocator);

        var wb_it = self.wildcard_buckets.iterator();
        while (wb_it.next()) |entry| {
            entry.value_ptr.deinit(self.allocator);
        }
        self.wildcard_buckets.deinit();
        self.wildcard_fallback.deinit(self.allocator);

        for (self.classical_wildcards.items) |cw| {
            self.allocator.free(cw.pattern);
        }
        self.classical_wildcards.deinit(self.allocator);

        for (self.keywords.items) |kw| {
            self.allocator.free(kw.needle);
        }
        self.keywords.deinit(self.allocator);
    }

    pub fn count(self: *const DnlMatcher) usize {
        return self.rules.items.len;
    }

    fn pushRule(self: *DnlMatcher, tag: Tag, pattern: []const u8) !RuleId {
        const id: RuleId = @intCast(self.rules.items.len);
        try self.rules.append(self.allocator, tag);
        const owned_pat = try self.allocator.dupe(u8, pattern);
        errdefer self.allocator.free(owned_pat);
        try self.patterns.append(self.allocator, owned_pat);
        return id;
    }

    pub fn addExact(self: *DnlMatcher, domain: []const u8, tag: Tag, pattern: []const u8) !void {
        var lower_buf: [256]u8 = undefined;
        const norm = normalizeDomain(domain, &lower_buf) orelse return;

        const hash = std.hash.Wyhash.hash(0, norm);
        if (!self.exact.contains(hash)) {
            const rule_id = try self.pushRule(tag, pattern);
            try self.exact.put(hash, rule_id);
        }
    }

    pub fn addSuffix(self: *DnlMatcher, domain: []const u8, tag: Tag, pattern: []const u8) !void {
        var lower_buf: [256]u8 = undefined;
        const norm = normalizeDomain(domain, &lower_buf) orelse return;

        const rule_id = try self.pushRule(tag, pattern);
        try self.suffix_trie.insert(norm, .suffix, rule_id);
    }

    pub fn addSubdomainOnly(self: *DnlMatcher, domain: []const u8, tag: Tag, pattern: []const u8) !void {
        var lower_buf: [256]u8 = undefined;
        const norm = normalizeDomain(domain, &lower_buf) orelse return;

        const rule_id = try self.pushRule(tag, pattern);
        try self.suffix_trie.insert(norm, .subdomain_only, rule_id);
    }

    pub fn addKeyword(self: *DnlMatcher, keyword: []const u8, tag: Tag, pattern: []const u8) !void {
        var lower_buf: [256]u8 = undefined;
        const norm = normalizeWord(keyword, &lower_buf) orelse return;

        const rule_id = try self.pushRule(tag, pattern);
        const owned_needle = try self.allocator.dupe(u8, norm);
        errdefer self.allocator.free(owned_needle);

        try self.keywords.append(self.allocator, .{
            .rule_id = rule_id,
            .needle = owned_needle,
        });
    }

    pub fn addClassicalWildcard(self: *DnlMatcher, pattern: []const u8, tag: Tag) !void {
        var lower_buf: [256]u8 = undefined;
        const norm = normalizeWord(pattern, &lower_buf) orelse return;

        const rule_id = try self.pushRule(tag, pattern);
        const owned_pattern = try self.allocator.dupe(u8, norm);
        errdefer self.allocator.free(owned_pattern);

        try self.classical_wildcards.append(self.allocator, .{
            .rule_id = rule_id,
            .pattern = owned_pattern,
        });
    }

    pub fn addProviderWildcard(self: *DnlMatcher, pattern: []const u8, tag: Tag) !void {
        var lower_buf: [256]u8 = undefined;
        const norm = normalizeDomain(pattern, &lower_buf) orelse return;

        if (!containsWildcard(norm)) {
            try self.addExact(norm, tag, pattern);
            return;
        }

        const rule_id = try self.pushRule(tag, pattern);

        var labels_list = std.ArrayList([]const u8).empty;
        errdefer {
            for (labels_list.items) |l| self.allocator.free(l);
            labels_list.deinit(self.allocator);
        }

        var it = std.mem.splitScalar(u8, norm, '.');
        while (it.next()) |label| {
            const owned = try self.allocator.dupe(u8, label);
            try labels_list.append(self.allocator, owned);
        }

        const wildcard_idx = self.provider_wildcards.items.len;
        const owned_labels_slice = try labels_list.toOwnedSlice(self.allocator);

        try self.provider_wildcards.append(self.allocator, .{
            .rule_id = rule_id,
            .labels = owned_labels_slice,
        });

        // Fixed suffix for bucketing (e.g. for `*.twitter.com` -> `twitter.com`)
        if (getFixedSuffix(norm)) |suffix| {
            const hash = std.hash.Wyhash.hash(0, suffix);
            const gop = try self.wildcard_buckets.getOrPut(hash);
            if (!gop.found_existing) {
                gop.value_ptr.* = std.ArrayList(usize).empty;
            }
            try gop.value_ptr.append(self.allocator, wildcard_idx);
        } else {
            try self.wildcard_fallback.append(self.allocator, wildcard_idx);
        }
    }

    pub fn match(self: *const DnlMatcher, domain_raw: []const u8) ?MatchResult {
        var lower_buf: [256]u8 = undefined;
        const norm = normalizeDomain(domain_raw, &lower_buf) orelse return null;

        var best: ?RuleId = null;

        // 1. Exact match via 64-bit Wyhash table
        const hash = std.hash.Wyhash.hash(0, norm);
        if (self.exact.get(hash)) |rid| {
            best = rid;
            if (best == 0) return self.makeResult(0);
        }

        // 2. Reverse-label Suffix Trie match
        best = self.suffix_trie.match(norm, best);
        if (best == 0) return self.makeResult(0);

        // 3. Provider wildcard bucket matches
        if (self.wildcard_buckets.count() > 0) {
            // Walk suffixes to find matching buckets
            var suffix = norm;
            while (true) {
                const s_hash = std.hash.Wyhash.hash(0, suffix);
                if (self.wildcard_buckets.get(s_hash)) |bucket| {
                    for (bucket.items) |idx| {
                        const rule = &self.provider_wildcards.items[idx];
                        if (best == null or rule.rule_id < best.?) {
                            if (providerWildcardMatches(rule, norm)) {
                                best = rule.rule_id;
                                if (best == 0) return self.makeResult(0);
                            }
                        }
                    }
                }
                const dot_pos = std.mem.indexOfScalar(u8, suffix, '.') orelse break;
                suffix = suffix[dot_pos + 1 ..];
            }
        }

        // 4. Provider wildcard fallback matches (e.g. `*` or wildcard in TLD)
        for (self.wildcard_fallback.items) |idx| {
            const rule = &self.provider_wildcards.items[idx];
            if (best == null or rule.rule_id < best.?) {
                if (providerWildcardMatches(rule, norm)) {
                    best = rule.rule_id;
                    if (best == 0) return self.makeResult(0);
                }
            }
        }

        // 5. Classical glob wildcards
        for (self.classical_wildcards.items) |*rule| {
            if (best == null or rule.rule_id < best.?) {
                if (globMatch(rule.pattern, norm)) {
                    best = rule.rule_id;
                    if (best == 0) return self.makeResult(0);
                }
            }
        }

        // 6. Substring keywords
        for (self.keywords.items) |*rule| {
            if (best == null or rule.rule_id < best.?) {
                if (std.mem.indexOf(u8, norm, rule.needle) != null) {
                    best = rule.rule_id;
                    if (best == 0) return self.makeResult(0);
                }
            }
        }

        if (best) |rid| {
            return self.makeResult(rid);
        }
        return null;
    }

    fn makeResult(self: *const DnlMatcher, rule_id: RuleId) MatchResult {
        return .{
            .rule_id = rule_id,
            .tag = self.rules.items[rule_id],
            .pattern = self.patterns.items[rule_id],
        };
    }
};

pub fn normalizeDomain(domain: []const u8, out_buf: []u8) ?[]const u8 {
    var trimmed = std.mem.trim(u8, domain, " \t\r\n");
    if (trimmed.len > 1 and trimmed[trimmed.len - 1] == '.') {
        trimmed = trimmed[0 .. trimmed.len - 1];
    }
    if (trimmed.len == 0 or trimmed.len > out_buf.len) return null;
    if (trimmed[0] == '.' or trimmed[trimmed.len - 1] == '.') return null;

    for (trimmed, 0..) |c, i| {
        out_buf[i] = std.ascii.toLower(c);
    }
    return out_buf[0..trimmed.len];
}

pub fn normalizeWord(word: []const u8, out_buf: []u8) ?[]const u8 {
    const trimmed = std.mem.trim(u8, word, " \t\r\n");
    if (trimmed.len == 0 or trimmed.len > out_buf.len) return null;
    for (trimmed, 0..) |c, i| {
        out_buf[i] = std.ascii.toLower(c);
    }
    return out_buf[0..trimmed.len];
}

pub fn containsWildcard(str: []const u8) bool {
    for (str) |c| {
        if (c == '*' or c == '?') return true;
    }
    return false;
}

pub fn getFixedSuffix(pattern: []const u8) ?[]const u8 {
    var it = std.mem.splitBackwardsScalar(u8, pattern, '.');
    var suffix_start: usize = pattern.len;
    while (it.next()) |label| {
        if (containsWildcard(label)) {
            if (suffix_start < pattern.len) {
                return pattern[suffix_start..];
            }
            return null;
        }
        suffix_start = @intFromPtr(label.ptr) - @intFromPtr(pattern.ptr);
    }
    return null;
}

test "dnl matcher exact, suffix, provider wildcard, keyword" {
    const allocator = std.testing.allocator;
    var matcher = try DnlMatcher.init(allocator);
    defer matcher.deinit();

    try matcher.addExact("baidu.com", .direct, "baidu.com");
    try matcher.addSuffix("google.com", .proxy, "+.google.com");
    try matcher.addSubdomainOnly("example.com", .proxy, ".example.com");
    try matcher.addProviderWildcard("*.twitter.com", .proxy);
    try matcher.addProviderWildcard("*", .proxy);
    try matcher.addClassicalWildcard("*.wildcard.org", .proxy);
    try matcher.addKeyword("badword", .adblock, "DOMAIN-KEYWORD,badword");

    // Exact
    const res_exact = matcher.match("baidu.com").?;
    try std.testing.expectEqual(Tag.direct, res_exact.tag);
    // www.baidu.com is not exact baidu.com, and does not match single-label provider wildcard `*`
    try std.testing.expect(matcher.match("www.baidu.com") == null);

    // Single label matches provider wildcard `*`
    const res_localhost = matcher.match("localhost").?;
    try std.testing.expectEqual(Tag.proxy, res_localhost.tag);

    // Suffix
    const res_g1 = matcher.match("google.com").?;
    try std.testing.expectEqual(Tag.proxy, res_g1.tag);
    const res_g2 = matcher.match("mail.google.com").?;
    try std.testing.expectEqual(Tag.proxy, res_g2.tag);

    // Subdomain only
    try std.testing.expect(matcher.match("example.com") == null); // root does not match subdomain_only
    try std.testing.expectEqual(Tag.proxy, matcher.match("sub.example.com").?.tag);

    // Provider wildcard *.twitter.com matches 1 level subdomain
    try std.testing.expectEqual(Tag.proxy, matcher.match("api.twitter.com").?.tag);
    try std.testing.expect(matcher.match("twitter.com") == null); // root does not match *.twitter.com
    try std.testing.expect(matcher.match("v1.api.twitter.com") == null); // >1 level does not match *.twitter.com

    // Classical wildcard
    try std.testing.expectEqual(Tag.proxy, matcher.match("sub.wildcard.org").?.tag);

    // Keyword
    try std.testing.expectEqual(Tag.adblock, matcher.match("my-badword-site.cn").?.tag);
}
