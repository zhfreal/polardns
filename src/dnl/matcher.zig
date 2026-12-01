const std = @import("std");
const build_info = @import("build_info");
const os_compat = @import("../os_compat.zig");
const tag_mod = @import("../tag.zig");
pub const Tag = tag_mod.Tag;

pub const enable_regex: bool = if (@hasDecl(build_info, "enable_regex")) build_info.enable_regex else true;
pub const enable_aho_corasick: bool = if (@hasDecl(build_info, "enable_aho_corasick")) build_info.enable_aho_corasick else true;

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

/// Compact flat hash-based suffix and strict-subdomain matcher (replaces pointer-heavy per-label TrieNode tree,
/// cutting memory overhead by ~20x on large 500k+ rule sets while preserving first-rule-wins semantics).
fn generateHashSeed() u64 {
    var seed: u64 = 0;
    if (os_compat.posix.system.getrandom(std.mem.asBytes(&seed), @sizeOf(u64), 0) != @sizeOf(u64)) {
        var ts: os_compat.posix.timespec = undefined;
        _ = os_compat.posix.system.clock_gettime(.MONOTONIC, &ts);
        seed = @as(u64, @bitCast(@as(i64, ts.sec))) ^ (@as(u64, @bitCast(@as(i64, ts.nsec))) << 32) ^ 0x9e3779b97f4a7c15;
    }
    return seed;
}

const IdentityU64Context = struct {
    pub fn hash(_: @This(), key: u64) u64 {
        return key;
    }
    pub fn eql(_: @This(), a: u64, b: u64) bool {
        return a == b;
    }
};

pub const SuffixTrie = struct {
    suffix: std.HashMap(u64, RuleId, IdentityU64Context, std.hash_map.default_max_load_percentage),
    subdomain: std.HashMap(u64, RuleId, IdentityU64Context, std.hash_map.default_max_load_percentage),
    hash_seed: u64 = 0,
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) !SuffixTrie {
        return initWithSeed(allocator, 0);
    }

    pub fn initWithSeed(allocator: std.mem.Allocator, hash_seed: u64) !SuffixTrie {
        return .{
            .suffix = std.HashMap(u64, RuleId, IdentityU64Context, std.hash_map.default_max_load_percentage).init(allocator),
            .subdomain = std.HashMap(u64, RuleId, IdentityU64Context, std.hash_map.default_max_load_percentage).init(allocator),
            .hash_seed = hash_seed,
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *SuffixTrie) void {
        self.suffix.deinit();
        self.subdomain.deinit();
    }

    pub fn insert(self: *SuffixTrie, domain: []const u8, match_type: SuffixMatchType, rule_id: RuleId) !void {
        const hash = std.hash.Wyhash.hash(self.hash_seed, domain);
        switch (match_type) {
            .suffix => {
                const gop = try self.suffix.getOrPut(hash);
                if (!gop.found_existing or rule_id < gop.value_ptr.*) {
                    gop.value_ptr.* = rule_id;
                }
            },
            .subdomain_only => {
                const gop = try self.subdomain.getOrPut(hash);
                if (!gop.found_existing or rule_id < gop.value_ptr.*) {
                    gop.value_ptr.* = rule_id;
                }
            },
            .none => {},
        }
    }

    pub fn match(self: *const SuffixTrie, domain: []const u8, current_best: ?RuleId) ?RuleId {
        if (self.suffix.count() == 0 and self.subdomain.count() == 0) return current_best;

        var best = current_best;
        var cur = domain;
        var is_strict_sub = false;
        while (true) {
            const h = std.hash.Wyhash.hash(self.hash_seed, cur);
            if (self.suffix.get(h)) |rid| {
                if (best == null or rid < best.?) {
                    best = rid;
                    if (best == 0) return 0;
                }
            }
            if (is_strict_sub) {
                if (self.subdomain.get(h)) |rid| {
                    if (best == null or rid < best.?) {
                        best = rid;
                        if (best == 0) return 0;
                    }
                }
            }
            const dot_pos = std.mem.indexOfScalar(u8, cur, '.') orelse break;
            cur = cur[dot_pos + 1 ..];
            is_strict_sub = true;
        }
        return best;
    }
};

pub const KeywordRule = struct {
    rule_id: RuleId,
    needle: []const u8,
};

pub const KeywordBucketEntry = struct {
    rule_id: RuleId,
    keyword_idx: u32,
    len: u16,
    char2: u8 = 0,
};

pub const ProviderWildcardRule = struct {
    rule_id: RuleId,
    pattern: []const u8, // Owned normalized pattern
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
    var pat_it = std.mem.splitScalar(u8, rule.pattern, '.');
    var dom_it = std.mem.splitScalar(u8, domain, '.');
    while (true) {
        const p_lbl = pat_it.next();
        const d_lbl = dom_it.next();
        if (p_lbl == null and d_lbl == null) return true;
        if (p_lbl == null or d_lbl == null) return false;
        if (!globMatch(p_lbl.?, d_lbl.?)) return false;
    }
}

pub const CharSet = struct {
    bits: [4]u64 = .{ 0, 0, 0, 0 },

    pub fn setExact(self: *CharSet, c: u8) void {
        self.bits[c / 64] |= @as(u64, 1) << @truncate(c % 64);
    }

    pub fn set(self: *CharSet, c: u8) void {
        self.setExact(std.ascii.toLower(c));
        self.setExact(std.ascii.toUpper(c));
    }

    pub fn addChar(self: *CharSet, c: u8, case_insensitive: bool) void {
        if (case_insensitive) {
            self.set(c);
        } else {
            self.setExact(c);
        }
    }

    pub fn orWith(self: *CharSet, other: CharSet) void {
        for (0..4) |i| {
            self.bits[i] |= other.bits[i];
        }
    }

    pub fn isSet(self: *const CharSet, c: u8) bool {
        return (self.bits[c / 64] & (@as(u64, 1) << @truncate(c % 64))) != 0;
    }

    pub fn invert(self: *CharSet) void {
        self.bits[0] = ~self.bits[0];
        self.bits[1] = ~self.bits[1];
        self.bits[2] = ~self.bits[2];
        self.bits[3] = ~self.bits[3];
    }

    fn digitSet(negated: bool) CharSet {
        var cs = CharSet{};
        var ch: u8 = '0';
        while (ch <= '9') : (ch += 1) cs.setExact(ch);
        if (negated) cs.invert();
        return cs;
    }

    fn wordSet(negated: bool) CharSet {
        var cs = CharSet{};
        var ch: u8 = '0';
        while (ch <= '9') : (ch += 1) cs.setExact(ch);
        ch = 'a';
        while (ch <= 'z') : (ch += 1) cs.setExact(ch);
        ch = 'A';
        while (ch <= 'Z') : (ch += 1) cs.setExact(ch);
        cs.setExact('_');
        if (negated) cs.invert();
        return cs;
    }

    fn spaceSet(negated: bool) CharSet {
        var cs = CharSet{};
        cs.setExact(' ');
        cs.setExact('\t');
        cs.setExact('\r');
        cs.setExact('\n');
        cs.setExact(0x0B);
        cs.setExact(0x0C);
        if (negated) cs.invert();
        return cs;
    }
};

pub const RegexInst = struct {
    op: Op,
    arg1: u16 = 0,
    arg2: u16 = 0,

    pub const Op = enum(u8) {
        char,
        any,
        class,
        assert_start,
        assert_end,
        assert_word_boundary,
        assert_non_word_boundary,
        split,
        jump,
        match,
    };
};

const AstNode = struct {
    tag: NodeTag,
    data: Data,

    const NodeTag = enum {
        char,
        any,
        class,
        assert_start,
        assert_end,
        assert_word_boundary,
        assert_non_word_boundary,
        concat,
        alt,
        star,
        plus,
        quest,
    };

    const Data = union {
        char_lit: struct { ch: u8, case_insensitive: bool },
        class_idx: u16,
        children: []const *AstNode,
        child: *AstNode,
        none: void,
    };
};

const MAX_REGEX_DEPTH: u16 = 64;

const RegexParser = struct {
    input: []const u8,
    pos: usize = 0,
    depth: u16 = 0,
    case_insensitive: bool = true,
    arena: std.mem.Allocator,
    classes: std.ArrayList(CharSet),

    fn createNode(self: *RegexParser, tag: AstNode.NodeTag, data: AstNode.Data) !*AstNode {
        const node = try self.arena.create(AstNode);
        node.* = .{ .tag = tag, .data = data };
        return node;
    }

    fn addClass(self: *RegexParser, cs: CharSet) !u16 {
        if (self.classes.items.len >= std.math.maxInt(u16)) return error.RegexTooComplex;
        const idx: u16 = @intCast(self.classes.items.len);
        try self.classes.append(self.arena, cs);
        return idx;
    }
};

fn parseHexDigit(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => null,
    };
}

fn parseEscapedByte(p: *RegexParser, esc: u8) !u8 {
    return switch (esc) {
        't' => '\t',
        'n' => '\n',
        'r' => '\r',
        'f' => 0x0C,
        'v' => 0x0B,
        'x' => {
            if (p.pos + 2 > p.input.len) return error.InvalidEscape;
            const hi = parseHexDigit(p.input[p.pos]) orelse return error.InvalidEscape;
            const lo = parseHexDigit(p.input[p.pos + 1]) orelse return error.InvalidEscape;
            p.pos += 2;
            return (hi << 4) | lo;
        },
        else => esc,
    };
}

fn parseClass(p: *RegexParser) !*AstNode {
    p.pos += 1; // skip '['
    if (p.pos >= p.input.len) return error.UnmatchedBracket;

    var negated = false;
    if (p.input[p.pos] == '^') {
        negated = true;
        p.pos += 1;
    }

    var cs = CharSet{};
    while (p.pos < p.input.len and p.input[p.pos] != ']') {
        const start_c = blk: {
            if (p.input[p.pos] == '\\') {
                p.pos += 1;
                if (p.pos >= p.input.len) return error.TrailingBackslash;
                const esc = p.input[p.pos];
                p.pos += 1;
                switch (esc) {
                    'd' => {
                        cs.orWith(CharSet.digitSet(false));
                        continue;
                    },
                    'D' => {
                        cs.orWith(CharSet.digitSet(true));
                        continue;
                    },
                    'w' => {
                        cs.orWith(CharSet.wordSet(false));
                        continue;
                    },
                    'W' => {
                        cs.orWith(CharSet.wordSet(true));
                        continue;
                    },
                    's' => {
                        cs.orWith(CharSet.spaceSet(false));
                        continue;
                    },
                    'S' => {
                        cs.orWith(CharSet.spaceSet(true));
                        continue;
                    },
                    else => break :blk try parseEscapedByte(p, esc),
                }
            } else {
                const c = p.input[p.pos];
                p.pos += 1;
                break :blk c;
            }
        };

        if (p.pos + 1 < p.input.len and p.input[p.pos] == '-' and p.input[p.pos + 1] != ']') {
            p.pos += 1; // skip '-'
            const end_c = if (p.input[p.pos] == '\\') blk: {
                p.pos += 1;
                if (p.pos >= p.input.len) return error.TrailingBackslash;
                const esc = p.input[p.pos];
                p.pos += 1;
                switch (esc) {
                    'd', 'D', 'w', 'W', 's', 'S' => return error.InvalidEscape,
                    else => {},
                }
                break :blk try parseEscapedByte(p, esc);
            } else blk: {
                const c = p.input[p.pos];
                p.pos += 1;
                break :blk c;
            };

            const lo = @min(start_c, end_c);
            const hi = @max(start_c, end_c);
            var ch: u16 = lo;
            while (ch <= hi) : (ch += 1) {
                cs.addChar(@intCast(ch), p.case_insensitive);
            }
        } else {
            cs.addChar(start_c, p.case_insensitive);
        }
    }

    if (p.pos >= p.input.len or p.input[p.pos] != ']') return error.UnmatchedBracket;
    p.pos += 1; // skip ']'

    if (negated) {
        cs.invert();
    }

    const idx = try p.addClass(cs);
    return p.createNode(.class, .{ .class_idx = idx });
}

fn parseAtom(p: *RegexParser) !*AstNode {
    if (p.pos >= p.input.len) return error.UnexpectedEof;
    const c = p.input[p.pos];
    if (c == '^') {
        p.pos += 1;
        return p.createNode(.assert_start, .{ .none = {} });
    }
    if (c == '$') {
        p.pos += 1;
        return p.createNode(.assert_end, .{ .none = {} });
    }
    if (c == '.') {
        p.pos += 1;
        return p.createNode(.any, .{ .none = {} });
    }
    if (c == '(') {
        p.pos += 1;
        const saved_ci = p.case_insensitive;
        if (p.pos < p.input.len and p.input[p.pos] == '?') {
            p.pos += 1;
            var new_ci = p.case_insensitive;
            var neg = false;
            while (p.pos < p.input.len) {
                const fc = p.input[p.pos];
                if (fc == ':') {
                    p.pos += 1;
                    p.case_insensitive = new_ci;
                    const inner = try parseAlt(p);
                    p.case_insensitive = saved_ci;
                    if (p.pos >= p.input.len or p.input[p.pos] != ')') return error.UnmatchedParen;
                    p.pos += 1;
                    return inner;
                } else if (fc == ')') {
                    p.pos += 1;
                    p.case_insensitive = new_ci;
                    return p.createNode(.concat, .{ .children = &[_]*AstNode{} });
                } else if (fc == '-') {
                    neg = true;
                    p.pos += 1;
                } else if (fc == 'i') {
                    new_ci = !neg;
                    p.pos += 1;
                } else if (fc == 'm' or fc == 's' or fc == 'u' or fc == 'U' or fc == 'x') {
                    p.pos += 1;
                } else {
                    return error.UnsupportedGroup;
                }
            }
            return error.UnmatchedParen;
        }
        const inner = try parseAlt(p);
        p.case_insensitive = saved_ci;
        if (p.pos >= p.input.len or p.input[p.pos] != ')') return error.UnmatchedParen;
        p.pos += 1;
        return inner;
    }
    if (c == '[') {
        return try parseClass(p);
    }
    if (c == '\\') {
        p.pos += 1;
        if (p.pos >= p.input.len) return error.TrailingBackslash;
        const esc = p.input[p.pos];
        p.pos += 1;
        switch (esc) {
            'b' => return p.createNode(.assert_word_boundary, .{ .none = {} }),
            'B' => return p.createNode(.assert_non_word_boundary, .{ .none = {} }),
            'd' => return p.createNode(.class, .{ .class_idx = try p.addClass(CharSet.digitSet(false)) }),
            'D' => return p.createNode(.class, .{ .class_idx = try p.addClass(CharSet.digitSet(true)) }),
            'w' => return p.createNode(.class, .{ .class_idx = try p.addClass(CharSet.wordSet(false)) }),
            'W' => return p.createNode(.class, .{ .class_idx = try p.addClass(CharSet.wordSet(true)) }),
            's' => return p.createNode(.class, .{ .class_idx = try p.addClass(CharSet.spaceSet(false)) }),
            'S' => return p.createNode(.class, .{ .class_idx = try p.addClass(CharSet.spaceSet(true)) }),
            else => {
                const byte = try parseEscapedByte(p, esc);
                const ch = if (p.case_insensitive) std.ascii.toLower(byte) else byte;
                return p.createNode(.char, .{ .char_lit = .{ .ch = ch, .case_insensitive = p.case_insensitive } });
            },
        }
    }
    if (c == '*' or c == '+' or c == '?') return error.InvalidRepeat;
    p.pos += 1;
    const ch = if (p.case_insensitive) std.ascii.toLower(c) else c;
    return p.createNode(.char, .{ .char_lit = .{ .ch = ch, .case_insensitive = p.case_insensitive } });
}

fn checkNoStackedQuantifier(p: *const RegexParser) !void {
    if (p.pos < p.input.len) {
        switch (p.input[p.pos]) {
            '*', '+', '?', '{' => return error.InvalidRepeat,
            else => {},
        }
    }
}

fn parsePiece(p: *RegexParser) !*AstNode {
    const atom = try parseAtom(p);
    if (p.pos >= p.input.len) return atom;

    const c = p.input[p.pos];
    if (c == '*') {
        p.pos += 1;
        if (p.pos < p.input.len and p.input[p.pos] == '?') p.pos += 1;
        try checkNoStackedQuantifier(p);
        if (atom.tag == .concat and atom.data.children.len == 0) return atom;
        return p.createNode(.star, .{ .child = atom });
    }
    if (c == '+') {
        p.pos += 1;
        if (p.pos < p.input.len and p.input[p.pos] == '?') p.pos += 1;
        try checkNoStackedQuantifier(p);
        if (atom.tag == .concat and atom.data.children.len == 0) return atom;
        return p.createNode(.plus, .{ .child = atom });
    }
    if (c == '?') {
        p.pos += 1;
        if (p.pos < p.input.len and p.input[p.pos] == '?') p.pos += 1;
        try checkNoStackedQuantifier(p);
        if (atom.tag == .concat and atom.data.children.len == 0) return atom;
        return p.createNode(.quest, .{ .child = atom });
    }
    if (c == '{') {
        p.pos += 1;
        var min_rep: usize = 0;
        var has_min = false;
        while (p.pos < p.input.len and p.input[p.pos] >= '0' and p.input[p.pos] <= '9') : (p.pos += 1) {
            has_min = true;
            min_rep = min_rep * 10 + (p.input[p.pos] - '0');
            if (min_rep > 64) return error.RegexTooComplex;
        }
        if (!has_min) return error.InvalidRepeat;

        var max_rep: ?usize = min_rep;
        if (p.pos < p.input.len and p.input[p.pos] == ',') {
            p.pos += 1;
            if (p.pos < p.input.len and p.input[p.pos] == '}') {
                max_rep = null;
            } else {
                var m: usize = 0;
                var has_max = false;
                while (p.pos < p.input.len and p.input[p.pos] >= '0' and p.input[p.pos] <= '9') : (p.pos += 1) {
                    has_max = true;
                    m = m * 10 + (p.input[p.pos] - '0');
                    if (m > 64) return error.RegexTooComplex;
                }
                if (!has_max) return error.InvalidRepeat;
                max_rep = m;
            }
        }
        if (p.pos >= p.input.len or p.input[p.pos] != '}') return error.InvalidRepeat;
        p.pos += 1;
        if (p.pos < p.input.len and p.input[p.pos] == '?') p.pos += 1;
        try checkNoStackedQuantifier(p);

        if (max_rep != null and max_rep.? < min_rep) return error.InvalidRepeat;

        if (atom.tag == .concat and atom.data.children.len == 0) return atom;

        var rep_list = std.ArrayList(*AstNode).empty;
        defer rep_list.deinit(p.arena);

        var i: usize = 0;
        while (i < min_rep) : (i += 1) {
            try rep_list.append(p.arena, atom);
        }

        if (max_rep) |max_val| {
            var j = min_rep;
            while (j < max_val) : (j += 1) {
                const q = try p.createNode(.quest, .{ .child = atom });
                try rep_list.append(p.arena, q);
            }
        } else {
            const s = try p.createNode(.star, .{ .child = atom });
            try rep_list.append(p.arena, s);
        }

        const rep_children = try p.arena.dupe(*AstNode, rep_list.items);
        return p.createNode(.concat, .{ .children = rep_children });
    }

    return atom;
}

fn parseConcat(p: *RegexParser) !*AstNode {
    var list = std.ArrayList(*AstNode).empty;
    defer list.deinit(p.arena);

    while (p.pos < p.input.len) {
        const c = p.input[p.pos];
        if (c == '|' or c == ')') break;
        const piece = try parsePiece(p);
        try list.append(p.arena, piece);
    }

    if (list.items.len == 0) {
        return p.createNode(.concat, .{ .children = &[_]*AstNode{} });
    }
    if (list.items.len == 1) {
        return list.items[0];
    }
    const children = try p.arena.dupe(*AstNode, list.items);
    return p.createNode(.concat, .{ .children = children });
}

fn parseAlt(p: *RegexParser) anyerror!*AstNode {
    if (p.depth >= MAX_REGEX_DEPTH) return error.RegexTooComplex;
    p.depth += 1;
    defer p.depth -= 1;

    var list = std.ArrayList(*AstNode).empty;
    defer list.deinit(p.arena);

    const first = try parseConcat(p);
    try list.append(p.arena, first);

    while (p.pos < p.input.len and p.input[p.pos] == '|') {
        p.pos += 1;
        const next = try parseConcat(p);
        try list.append(p.arena, next);
    }

    if (list.items.len == 1) {
        return list.items[0];
    }
    const children = try p.arena.dupe(*AstNode, list.items);
    return p.createNode(.alt, .{ .children = children });
}

const MAX_REGEX_INSTS: usize = 4096;
const MAX_REGEX_WORDS: usize = MAX_REGEX_INSTS / 64;
const MAX_REGEX_EMIT_STEPS: usize = MAX_REGEX_INSTS * 4;

const EmitError = std.mem.Allocator.Error || error{RegexTooComplex};

fn emitNode(node: *const AstNode, insts: *std.ArrayList(RegexInst), alloc: std.mem.Allocator, steps: *usize) EmitError!void {
    steps.* += 1;
    if (steps.* > MAX_REGEX_EMIT_STEPS) return error.RegexTooComplex;
    if (insts.items.len >= MAX_REGEX_INSTS - 4) return error.RegexTooComplex;

    switch (node.tag) {
        .char => {
            try insts.append(alloc, .{
                .op = .char,
                .arg1 = node.data.char_lit.ch,
                .arg2 = if (node.data.char_lit.case_insensitive) 1 else 0,
            });
        },
        .any => {
            try insts.append(alloc, .{ .op = .any });
        },
        .class => {
            try insts.append(alloc, .{ .op = .class, .arg1 = node.data.class_idx });
        },
        .assert_start => {
            try insts.append(alloc, .{ .op = .assert_start });
        },
        .assert_end => {
            try insts.append(alloc, .{ .op = .assert_end });
        },
        .assert_word_boundary => {
            try insts.append(alloc, .{ .op = .assert_word_boundary });
        },
        .assert_non_word_boundary => {
            try insts.append(alloc, .{ .op = .assert_non_word_boundary });
        },
        .concat => {
            for (node.data.children) |child| {
                try emitNode(child, insts, alloc, steps);
            }
        },
        .star => {
            const s_idx = insts.items.len;
            try insts.append(alloc, .{ .op = .split, .arg1 = @intCast(s_idx + 1), .arg2 = 0 });
            try emitNode(node.data.child, insts, alloc, steps);
            if (insts.items.len >= MAX_REGEX_INSTS - 1) return error.RegexTooComplex;
            try insts.append(alloc, .{ .op = .jump, .arg1 = @intCast(s_idx) });
            insts.items[s_idx].arg2 = @intCast(insts.items.len);
        },
        .plus => {
            const start_idx = insts.items.len;
            try emitNode(node.data.child, insts, alloc, steps);
            if (insts.items.len >= MAX_REGEX_INSTS - 1) return error.RegexTooComplex;
            try insts.append(alloc, .{ .op = .split, .arg1 = @intCast(start_idx), .arg2 = @intCast(insts.items.len + 1) });
        },
        .quest => {
            const s_idx = insts.items.len;
            try insts.append(alloc, .{ .op = .split, .arg1 = @intCast(s_idx + 1), .arg2 = 0 });
            try emitNode(node.data.child, insts, alloc, steps);
            if (insts.items.len > MAX_REGEX_INSTS) return error.RegexTooComplex;
            insts.items[s_idx].arg2 = @intCast(insts.items.len);
        },
        .alt => {
            const branches = node.data.children;
            if (branches.len == 0) return;
            if (branches.len == 1) {
                try emitNode(branches[0], insts, alloc, steps);
                return;
            }

            var jump_indices = std.ArrayList(usize).empty;
            defer jump_indices.deinit(alloc);

            var i: usize = 0;
            while (i + 1 < branches.len) : (i += 1) {
                if (insts.items.len >= MAX_REGEX_INSTS - 2) return error.RegexTooComplex;
                const s_idx = insts.items.len;
                try insts.append(alloc, .{ .op = .split, .arg1 = @intCast(s_idx + 1), .arg2 = 0 });
                try emitNode(branches[i], insts, alloc, steps);
                if (insts.items.len >= MAX_REGEX_INSTS - 1) return error.RegexTooComplex;
                const j_idx = insts.items.len;
                try insts.append(alloc, .{ .op = .jump, .arg1 = 0 });
                try jump_indices.append(alloc, j_idx);
                insts.items[s_idx].arg2 = @intCast(insts.items.len);
            }
            try emitNode(branches[branches.len - 1], insts, alloc, steps);

            if (insts.items.len > MAX_REGEX_INSTS) return error.RegexTooComplex;
            const end_idx: u16 = @intCast(insts.items.len);
            for (jump_indices.items) |j_idx| {
                insts.items[j_idx].arg1 = end_idx;
            }
        },
    }
}

fn isAstStartAnchored(node: *const AstNode) bool {
    return switch (node.tag) {
        .assert_start => true,
        .concat => {
            for (node.data.children) |child| {
                if (child.tag == .concat and child.data.children.len == 0) continue; // skipped (?i) flag node
                return isAstStartAnchored(child);
            }
            return false;
        },
        .alt => {
            if (node.data.children.len == 0) return false;
            for (node.data.children) |branch| {
                if (!isAstStartAnchored(branch)) return false;
            }
            return true;
        },
        else => false,
    };
}

inline fn isRegexWordChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_';
}

pub const Regex = struct {
    instructions: []RegexInst,
    classes: []CharSet,
    anchored_start: bool,
    allocator: std.mem.Allocator,

    pub fn deinit(self: *Regex) void {
        self.allocator.free(self.instructions);
        self.allocator.free(self.classes);
    }

    fn addState(
        insts: []const RegexInst,
        states: []u64,
        visited: []u64,
        pending: []u64,
        start_pc: u16,
        text: []const u8,
        pos: usize,
    ) bool {
        if (start_pc >= insts.len) return false;
        const start_word = start_pc / 64;
        if (start_word >= states.len) return false;
        const start_bit = @as(u64, 1) << @truncate(start_pc % 64);
        if ((states[start_word] & start_bit) != 0) return false;

        switch (insts[start_pc].op) {
            .char, .any, .class => {
                states[start_word] |= start_bit;
                return false;
            },
            .match => return true,
            else => {},
        }

        @memset(visited, 0);
        @memset(pending, 0);
        pending[start_word] = start_bit;

        while (true) {
            var any_backward = false;
            var wi: usize = 0;
            while (wi < pending.len) : (wi += 1) {
                var w = pending[wi];
                if (w == 0) continue;
                pending[wi] = 0;

                while (w != 0) {
                    const tz = @ctz(w);
                    w &= w - 1;
                    const pc: u16 = @intCast(wi * 64 + tz);
                    if (pc >= insts.len) continue;
                    const bit = @as(u64, 1) << @truncate(tz);
                    if ((visited[wi] & bit) != 0) continue;
                    visited[wi] |= bit;

                    const inst = insts[pc];
                    var t1: ?u16 = null;
                    var t2: ?u16 = null;
                    switch (inst.op) {
                        .split => {
                            t1 = inst.arg1;
                            t2 = inst.arg2;
                        },
                        .jump => {
                            t1 = inst.arg1;
                        },
                        .assert_start => {
                            if (pos == 0) t1 = pc + 1;
                        },
                        .assert_end => {
                            if (pos == text.len) t1 = pc + 1;
                        },
                        .assert_word_boundary => {
                            const left_word = pos > 0 and isRegexWordChar(text[pos - 1]);
                            const right_word = pos < text.len and isRegexWordChar(text[pos]);
                            if (left_word != right_word) t1 = pc + 1;
                        },
                        .assert_non_word_boundary => {
                            const left_word = pos > 0 and isRegexWordChar(text[pos - 1]);
                            const right_word = pos < text.len and isRegexWordChar(text[pos]);
                            if (left_word == right_word) t1 = pc + 1;
                        },
                        .match => return true,
                        .char, .any, .class => {
                            states[wi] |= bit;
                            continue;
                        },
                    }

                    inline for (.{ t1, t2 }) |opt_t| {
                        if (opt_t) |target| {
                            if (target < insts.len) {
                                const tw = target / 64;
                                const tbit = @as(u64, 1) << @truncate(target % 64);
                                if (tw < visited.len and (visited[tw] & tbit) == 0) {
                                    if (tw == wi) {
                                        w |= tbit;
                                    } else {
                                        pending[tw] |= tbit;
                                        if (tw < wi) any_backward = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if (!any_backward) break;
        }
        return false;
    }

    pub fn matches(self: *const Regex, text: []const u8) bool {
        if (self.instructions.len == 0 or self.instructions.len > MAX_REGEX_INSTS) return false;

        const word_count = (self.instructions.len + 63) / 64;
        var stack_cur: [MAX_REGEX_WORDS]u64 = undefined;
        var stack_next: [MAX_REGEX_WORDS]u64 = undefined;
        var stack_visited: [MAX_REGEX_WORDS]u64 = undefined;
        var stack_pending: [MAX_REGEX_WORDS]u64 = undefined;

        const cur_states = stack_cur[0..word_count];
        const next_states = stack_next[0..word_count];
        const visited_states = stack_visited[0..word_count];
        const pending_states = stack_pending[0..word_count];
        @memset(cur_states, 0);

        if (addState(self.instructions, cur_states, visited_states, pending_states, 0, text, 0)) {
            return true;
        }

        var pos: usize = 0;
        while (pos < text.len) : (pos += 1) {
            const c = text[pos];
            @memset(next_states, 0);
            var any_next = false;

            if (!self.anchored_start) {
                if (addState(self.instructions, cur_states, visited_states, pending_states, 0, text, pos)) {
                    return true;
                }
            }

            var word_idx: usize = 0;
            while (word_idx < word_count) : (word_idx += 1) {
                var word = cur_states[word_idx];
                while (word != 0) {
                    const tz = @ctz(word);
                    const pc: u16 = @intCast(word_idx * 64 + tz);
                    word &= word - 1;

                    if (pc >= self.instructions.len) continue;
                    const inst = self.instructions[pc];
                    var matched_char = false;

                    switch (inst.op) {
                        .char => {
                            const cmp_c = if (inst.arg2 != 0) std.ascii.toLower(c) else c;
                            if (cmp_c == inst.arg1) {
                                matched_char = true;
                            }
                        },
                        .any => {
                            matched_char = true;
                        },
                        .class => {
                            if (inst.arg1 < self.classes.len and self.classes[inst.arg1].isSet(c)) {
                                matched_char = true;
                            }
                        },
                        else => {},
                    }

                    if (matched_char) {
                        any_next = true;
                        if (addState(self.instructions, next_states, visited_states, pending_states, pc + 1, text, pos + 1)) {
                            return true;
                        }
                    }
                }
            }

            if (self.anchored_start and !any_next) return false;
            @memcpy(cur_states, next_states);
        }

        if (!self.anchored_start) {
            if (addState(self.instructions, cur_states, visited_states, pending_states, 0, text, text.len)) {
                return true;
            }
        }

        return false;
    }
};

pub fn compileRegex(allocator: std.mem.Allocator, pattern: []const u8) !Regex {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();

    var parser = RegexParser{
        .input = pattern,
        .pos = 0,
        .arena = arena.allocator(),
        .classes = std.ArrayList(CharSet).empty,
    };
    defer parser.classes.deinit(arena.allocator());

    const root = try parseAlt(&parser);
    if (parser.pos != parser.input.len) return error.UnmatchedParen;
    const anchored = isAstStartAnchored(root);

    var insts = std.ArrayList(RegexInst).empty;
    defer insts.deinit(arena.allocator());

    var emit_steps: usize = 0;
    try emitNode(root, &insts, arena.allocator(), &emit_steps);
    if (insts.items.len >= MAX_REGEX_INSTS) return error.RegexTooComplex;
    try insts.append(arena.allocator(), .{ .op = .match });

    const owned_insts = try allocator.dupe(RegexInst, insts.items);
    errdefer allocator.free(owned_insts);

    const owned_classes = try allocator.dupe(CharSet, parser.classes.items);
    errdefer allocator.free(owned_classes);

    return Regex{
        .instructions = owned_insts,
        .classes = owned_classes,
        .anchored_start = anchored,
        .allocator = allocator,
    };
}

pub const RegexRule = struct {
    rule_id: RuleId,
    regex: Regex,
};

const KEYWORD_ALPHABET_SIZE: usize = 40;
const KEYWORD_FLAT_SLOTS: usize = KEYWORD_ALPHABET_SIZE * KEYWORD_ALPHABET_SIZE;

const KEYWORD_CHAR_MAP: [256]u8 = blk: {
    var map: [256]u8 = @splat(0);
    var c: u8 = 'a';
    while (c <= 'z') : (c += 1) {
        map[c] = (c - 'a') + 1;
    }
    c = '0';
    while (c <= '9') : (c += 1) {
        map[c] = (c - '0') + 27;
    }
    map['-'] = 37;
    map['.'] = 38;
    map['_'] = 39;
    break :blk map;
};

const PatternSpan = struct {
    off: u32,
    len: u32,
};

const DomainKind = enum(u2) {
    exact = 0,
    suffix = 1,
    subdomain_only = 2,
};

const INVALID_RULE_ID: u32 = 0x3FFF_FFFF;
const DOMAIN_KIND_MULTI: u32 = 3;

const MultiDomainSlot = struct {
    exact: u32 = INVALID_RULE_ID,
    suffix: u32 = INVALID_RULE_ID,
    subdomain_only: u32 = INVALID_RULE_ID,
};

pub const DnlMatcher = struct {
    allocator: std.mem.Allocator,
    hash_seed: u64,
    store_patterns: bool = true,
    rules: std.ArrayList(u8),
    pattern_slab: std.ArrayList(u8),
    pattern_spans: std.ArrayList(PatternSpan),
    domain_map: std.HashMapUnmanaged(u64, u32, IdentityU64Context, std.hash_map.default_max_load_percentage) = .empty,
    multi_slots: std.ArrayListUnmanaged(MultiDomainSlot) = .empty,
    has_suffix_rules: bool = false,
    has_subdomain_rules: bool = false,
    provider_wildcards: std.ArrayList(ProviderWildcardRule),
    wildcard_buckets: std.HashMap(u64, std.ArrayList(usize), IdentityU64Context, std.hash_map.default_max_load_percentage),
    wildcard_fallback: std.ArrayList(usize),
    classical_wildcards: std.ArrayList(ClassicalGlobRule),
    keywords: if (enable_aho_corasick) std.ArrayList(KeywordRule) else void,
    keyword_flat_table: if (enable_aho_corasick) ?[]u16 else void = if (enable_aho_corasick) null else {},
    keyword_bucket_lists: if (enable_aho_corasick) std.ArrayList(std.ArrayList(KeywordBucketEntry)) else void,
    single_char_keywords: if (enable_aho_corasick) [256]?RuleId else void = if (enable_aho_corasick) @splat(null) else {},
    has_single_char: bool = false,
    min_keyword_len: usize = std.math.maxInt(usize),
    regex_rules: if (enable_regex) std.ArrayList(RegexRule) else void,

    pub fn init(allocator: std.mem.Allocator) !DnlMatcher {
        return initWithSeed(allocator, generateHashSeed());
    }

    pub fn initWithSeed(allocator: std.mem.Allocator, seed: u64) !DnlMatcher {
        return .{
            .allocator = allocator,
            .hash_seed = seed,
            .store_patterns = true,
            .rules = std.ArrayList(u8).empty,
            .pattern_slab = std.ArrayList(u8).empty,
            .pattern_spans = std.ArrayList(PatternSpan).empty,
            .domain_map = .empty,
            .multi_slots = .empty,
            .has_suffix_rules = false,
            .has_subdomain_rules = false,
            .provider_wildcards = std.ArrayList(ProviderWildcardRule).empty,
            .wildcard_buckets = std.HashMap(u64, std.ArrayList(usize), IdentityU64Context, std.hash_map.default_max_load_percentage).init(allocator),
            .wildcard_fallback = std.ArrayList(usize).empty,
            .classical_wildcards = std.ArrayList(ClassicalGlobRule).empty,
            .keywords = if (enable_aho_corasick) std.ArrayList(KeywordRule).empty else {},
            .keyword_flat_table = if (enable_aho_corasick) null else {},
            .keyword_bucket_lists = if (enable_aho_corasick) std.ArrayList(std.ArrayList(KeywordBucketEntry)).empty else {},
            .single_char_keywords = if (enable_aho_corasick) @splat(null) else {},
            .has_single_char = false,
            .min_keyword_len = std.math.maxInt(usize),
            .regex_rules = if (enable_regex) std.ArrayList(RegexRule).empty else {},
        };
    }

    pub fn setStorePatterns(self: *DnlMatcher, enabled: bool) void {
        self.store_patterns = enabled;
    }

    pub fn deinit(self: *DnlMatcher) void {
        self.pattern_slab.deinit(self.allocator);
        self.pattern_spans.deinit(self.allocator);
        self.rules.deinit(self.allocator);
        self.domain_map.deinit(self.allocator);
        self.multi_slots.deinit(self.allocator);

        for (self.provider_wildcards.items) |pw| {
            self.allocator.free(pw.pattern);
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

        if (comptime enable_aho_corasick) {
            for (self.keywords.items) |kw| {
                self.allocator.free(kw.needle);
            }
            self.keywords.deinit(self.allocator);

            for (self.keyword_bucket_lists.items) |*bucket| {
                bucket.deinit(self.allocator);
            }
            self.keyword_bucket_lists.deinit(self.allocator);
            if (self.keyword_flat_table) |tbl| {
                self.allocator.free(tbl);
                self.keyword_flat_table = null;
            }
        }

        if (comptime enable_regex) {
            for (self.regex_rules.items) |*rr| {
                rr.regex.deinit();
            }
            self.regex_rules.deinit(self.allocator);
        }
    }

    pub fn count(self: *const DnlMatcher) usize {
        return self.rules.items.len;
    }

    pub fn ensureCapacityForBytes(self: *DnlMatcher, byte_size: u64) !void {
        if (byte_size == 0) return;
        const est_rules: u32 = @intCast(@min(byte_size / 24 + 64, 1_500_000));
        try self.rules.ensureUnusedCapacity(self.allocator, est_rules);
        try self.domain_map.ensureUnusedCapacity(self.allocator, est_rules);
    }

    pub fn compact(self: *DnlMatcher) void {
        self.rules.shrinkAndFree(self.allocator, self.rules.items.len);
        self.pattern_slab.shrinkAndFree(self.allocator, self.pattern_slab.items.len);
        self.pattern_spans.shrinkAndFree(self.allocator, self.pattern_spans.items.len);
        self.multi_slots.shrinkAndFree(self.allocator, self.multi_slots.items.len);
        self.provider_wildcards.shrinkAndFree(self.allocator, self.provider_wildcards.items.len);
        self.wildcard_fallback.shrinkAndFree(self.allocator, self.wildcard_fallback.items.len);
        self.classical_wildcards.shrinkAndFree(self.allocator, self.classical_wildcards.items.len);
        if (comptime enable_aho_corasick) {
            self.keywords.shrinkAndFree(self.allocator, self.keywords.items.len);
            for (self.keyword_bucket_lists.items) |*bucket| {
                bucket.shrinkAndFree(self.allocator, bucket.items.len);
            }
            self.keyword_bucket_lists.shrinkAndFree(self.allocator, self.keyword_bucket_lists.items.len);
        }
        if (comptime enable_regex) {
            self.regex_rules.shrinkAndFree(self.allocator, self.regex_rules.items.len);
        }

        var wb_it = self.wildcard_buckets.iterator();
        while (wb_it.next()) |entry| {
            entry.value_ptr.shrinkAndFree(self.allocator, entry.value_ptr.items.len);
        }
    }

    fn pushRule(self: *DnlMatcher, tag: Tag, pattern: []const u8) !RuleId {
        const id: RuleId = @intCast(self.rules.items.len);
        try self.rules.append(self.allocator, tag.int());
        errdefer _ = self.rules.pop();
        if (self.store_patterns) {
            const old_slab_len = self.pattern_slab.items.len;
            const off: u32 = std.math.cast(u32, old_slab_len) orelse return error.PatternSlabOverflow;
            const len: u32 = std.math.cast(u32, pattern.len) orelse return error.PatternSlabOverflow;
            try self.pattern_slab.appendSlice(self.allocator, pattern);
            errdefer self.pattern_slab.shrinkRetainingCapacity(old_slab_len);
            try self.pattern_spans.append(self.allocator, .{ .off = off, .len = len });
        }
        return id;
    }

    fn popLastRule(self: *DnlMatcher) void {
        _ = self.rules.pop();
        if (self.store_patterns) {
            if (self.pattern_spans.pop()) |sp| {
                self.pattern_slab.shrinkRetainingCapacity(sp.off);
            }
        }
    }

    fn addDomainRule(self: *DnlMatcher, domain: []const u8, kind: DomainKind, tag: Tag, pattern: []const u8) !void {
        var lower_buf: [256]u8 = undefined;
        const norm = normalizeDomain(domain, &lower_buf) orelse return;
        const hash = std.hash.Wyhash.hash(self.hash_seed, norm);

        const gop = try self.domain_map.getOrPut(self.allocator, hash);
        if (!gop.found_existing) {
            errdefer _ = self.domain_map.remove(hash);
            const rid = try self.pushRule(tag, pattern);
            if (rid >= INVALID_RULE_ID) {
                self.popLastRule();
                return error.PatternSlabOverflow;
            }
            gop.value_ptr.* = (@as(u32, @backingInt(kind)) << 30) | rid;
        } else {
            const val = gop.value_ptr.*;
            const tag_bits = val >> 30;
            if (tag_bits == DOMAIN_KIND_MULTI) {
                const slot = &self.multi_slots.items[val & 0x3FFF_FFFF];
                const slot_ptr = switch (kind) {
                    .exact => &slot.exact,
                    .suffix => &slot.suffix,
                    .subdomain_only => &slot.subdomain_only,
                };
                if (slot_ptr.* == INVALID_RULE_ID) {
                    const rid = try self.pushRule(tag, pattern);
                    if (rid >= INVALID_RULE_ID) {
                        self.popLastRule();
                        return error.PatternSlabOverflow;
                    }
                    slot_ptr.* = rid;
                }
            } else if (tag_bits != @backingInt(kind)) {
                try self.multi_slots.ensureUnusedCapacity(self.allocator, 1);
                const rid = try self.pushRule(tag, pattern);
                if (rid >= INVALID_RULE_ID) {
                    self.popLastRule();
                    return error.PatternSlabOverflow;
                }
                var slot = MultiDomainSlot{};
                const old_rid = val & 0x3FFF_FFFF;
                switch (@as(DomainKind, @fromBackingInt(@intCast(tag_bits)))) {
                    .exact => slot.exact = old_rid,
                    .suffix => slot.suffix = old_rid,
                    .subdomain_only => slot.subdomain_only = old_rid,
                }
                switch (kind) {
                    .exact => slot.exact = rid,
                    .suffix => slot.suffix = rid,
                    .subdomain_only => slot.subdomain_only = rid,
                }
                const slot_idx: u32 = @intCast(self.multi_slots.items.len);
                self.multi_slots.appendAssumeCapacity(slot);
                gop.value_ptr.* = (DOMAIN_KIND_MULTI << 30) | slot_idx;
            }
        }
        switch (kind) {
            .suffix => self.has_suffix_rules = true,
            .subdomain_only => self.has_subdomain_rules = true,
            .exact => {},
        }
    }

    pub fn addExact(self: *DnlMatcher, domain: []const u8, tag: Tag, pattern: []const u8) !void {
        try self.addDomainRule(domain, .exact, tag, pattern);
    }

    pub fn addSuffix(self: *DnlMatcher, domain: []const u8, tag: Tag, pattern: []const u8) !void {
        try self.addDomainRule(domain, .suffix, tag, pattern);
    }

    pub fn addSubdomainOnly(self: *DnlMatcher, domain: []const u8, tag: Tag, pattern: []const u8) !void {
        try self.addDomainRule(domain, .subdomain_only, tag, pattern);
    }

    pub fn addKeyword(self: *DnlMatcher, keyword: []const u8, tag: Tag, pattern: []const u8) !void {
        if (comptime !enable_aho_corasick) return;
        var lower_buf: [256]u8 = undefined;
        const norm = normalizeWord(keyword, &lower_buf) orelse return;

        try self.keywords.ensureUnusedCapacity(self.allocator, 1);

        const rule_id = try self.pushRule(tag, pattern);
        errdefer self.popLastRule();
        const owned_needle = try self.allocator.dupe(u8, norm);
        errdefer self.allocator.free(owned_needle);

        const kw_idx: u32 = @intCast(self.keywords.items.len);

        if (norm.len >= 2) {
            if (self.keyword_flat_table == null) {
                const tbl = try self.allocator.alloc(u16, KEYWORD_FLAT_SLOTS);
                @memset(tbl, 0);
                self.keyword_flat_table = tbl;
            }
            const tbl = self.keyword_flat_table.?;
            const slot_idx = @as(usize, KEYWORD_CHAR_MAP[norm[0]]) * KEYWORD_ALPHABET_SIZE + @as(usize, KEYWORD_CHAR_MAP[norm[1]]);
            const bucket_entry = KeywordBucketEntry{
                .rule_id = rule_id,
                .keyword_idx = kw_idx,
                .len = @intCast(norm.len),
                .char2 = if (norm.len > 2) norm[2] else 0,
            };
            if (tbl[slot_idx] == 0) {
                const new_idx = self.keyword_bucket_lists.items.len;
                var list = std.ArrayList(KeywordBucketEntry).empty;
                errdefer list.deinit(self.allocator);
                try list.append(self.allocator, bucket_entry);
                try self.keyword_bucket_lists.append(self.allocator, list);
                tbl[slot_idx] = @intCast(new_idx + 1);
            } else {
                try self.keyword_bucket_lists.items[tbl[slot_idx] - 1].append(self.allocator, bucket_entry);
            }
        } else if (norm.len == 1) {
            const c = norm[0];
            if (self.single_char_keywords[c] == null or rule_id < self.single_char_keywords[c].?) {
                self.single_char_keywords[c] = rule_id;
            }
            self.has_single_char = true;
        }

        self.keywords.appendAssumeCapacity(.{
            .rule_id = rule_id,
            .needle = owned_needle,
        });
        self.min_keyword_len = @min(self.min_keyword_len, norm.len);
    }

    pub fn addClassicalWildcard(self: *DnlMatcher, pattern: []const u8, tag: Tag) !void {
        var lower_buf: [256]u8 = undefined;
        const norm = normalizePattern(pattern, &lower_buf) orelse return;

        const rule_id = try self.pushRule(tag, pattern);
        errdefer self.popLastRule();
        const owned_pattern = try self.allocator.dupe(u8, norm);
        errdefer self.allocator.free(owned_pattern);

        try self.classical_wildcards.append(self.allocator, .{
            .rule_id = rule_id,
            .pattern = owned_pattern,
        });
    }

    pub fn addProviderWildcard(self: *DnlMatcher, pattern: []const u8, tag: Tag) !void {
        var lower_buf: [256]u8 = undefined;
        const norm = normalizePattern(pattern, &lower_buf) orelse return;

        if (!containsWildcard(norm)) {
            try self.addExact(norm, tag, pattern);
            return;
        }

        const rule_id = try self.pushRule(tag, pattern);
        errdefer self.popLastRule();

        const owned_pattern = try self.allocator.dupe(u8, norm);
        var pw_appended = false;
        errdefer {
            if (pw_appended) _ = self.provider_wildcards.pop();
            self.allocator.free(owned_pattern);
        }

        const wildcard_idx = self.provider_wildcards.items.len;
        try self.provider_wildcards.append(self.allocator, .{
            .rule_id = rule_id,
            .pattern = owned_pattern,
        });
        pw_appended = true;

        // Fixed suffix for bucketing (e.g. for `*.twitter.com` -> `twitter.com`)
        if (getFixedSuffix(norm)) |suffix| {
            const hash = std.hash.Wyhash.hash(self.hash_seed, suffix);
            const gop = try self.wildcard_buckets.getOrPut(hash);
            if (!gop.found_existing) {
                gop.value_ptr.* = std.ArrayList(usize).empty;
            }
            errdefer if (!gop.found_existing) {
                _ = self.wildcard_buckets.remove(hash);
            };
            try gop.value_ptr.append(self.allocator, wildcard_idx);
        } else {
            try self.wildcard_fallback.append(self.allocator, wildcard_idx);
        }
    }

    pub fn addRegex(self: *DnlMatcher, pattern: []const u8, tag: Tag, raw_rule: []const u8) !void {
        if (comptime !enable_regex) return;
        var clean_pat = std.mem.trim(u8, pattern, " \t\r\n");
        if (clean_pat.len >= 2 and ((clean_pat[0] == '\'' and clean_pat[clean_pat.len - 1] == '\'') or
            (clean_pat[0] == '"' and clean_pat[clean_pat.len - 1] == '"')))
        {
            clean_pat = clean_pat[1 .. clean_pat.len - 1];
        }
        if (std.mem.startsWith(u8, clean_pat, "(?i)")) {
            clean_pat = clean_pat[4..];
        }
        if (clean_pat.len == 0) return;

        var compiled = try compileRegex(self.allocator, clean_pat);
        errdefer compiled.deinit();

        const rule_id = try self.pushRule(tag, raw_rule);
        errdefer self.popLastRule();
        try self.regex_rules.append(self.allocator, .{
            .rule_id = rule_id,
            .regex = compiled,
        });
    }

    pub fn match(self: *const DnlMatcher, domain_raw: []const u8) ?MatchResult {
        var lower_buf: [256]u8 = undefined;
        const norm = normalizeDomain(domain_raw, &lower_buf) orelse return null;
        return self.matchNormalized(norm);
    }

    /// Zero-alloc hot lookup using a caller-supplied pre-normalized lowercase domain (without trailing dot).
    pub fn matchNormalized(self: *const DnlMatcher, norm: []const u8) ?MatchResult {
        if (norm.len == 0 or norm.len > DNS_NAME_MAXLEN) return null;

        var best: ?RuleId = null;

        // 1-3. Unified single-pass suffix walk for Exact, Suffix, Subdomain-only, and Provider Wildcard buckets
        const has_domain_rules = self.domain_map.count() > 0;
        const has_w_buckets = self.wildcard_buckets.count() > 0;

        if (has_domain_rules or has_w_buckets) {
            var cur = norm;
            var is_strict_sub = false;
            while (true) {
                const s_hash = std.hash.Wyhash.hash(self.hash_seed, cur);
                if (has_domain_rules) {
                    if (self.domain_map.get(s_hash)) |val| {
                        const tag_bits = val >> 30;
                        const payload = val & 0x3FFF_FFFF;
                        switch (tag_bits) {
                            0 => { // exact
                                if (!is_strict_sub) {
                                    if (best == null or payload < best.?) {
                                        best = payload;
                                        if (best == 0) return self.makeResult(0);
                                    }
                                }
                            },
                            1 => { // suffix
                                if (best == null or payload < best.?) {
                                    best = payload;
                                    if (best == 0) return self.makeResult(0);
                                }
                            },
                            2 => { // subdomain_only
                                if (is_strict_sub) {
                                    if (best == null or payload < best.?) {
                                        best = payload;
                                        if (best == 0) return self.makeResult(0);
                                    }
                                }
                            },
                            else => { // multi
                                const slot = &self.multi_slots.items[payload];
                                if (!is_strict_sub and slot.exact < INVALID_RULE_ID) {
                                    if (best == null or slot.exact < best.?) {
                                        best = slot.exact;
                                        if (best == 0) return self.makeResult(0);
                                    }
                                }
                                if (slot.suffix < INVALID_RULE_ID) {
                                    if (best == null or slot.suffix < best.?) {
                                        best = slot.suffix;
                                        if (best == 0) return self.makeResult(0);
                                    }
                                }
                                if (is_strict_sub and slot.subdomain_only < INVALID_RULE_ID) {
                                    if (best == null or slot.subdomain_only < best.?) {
                                        best = slot.subdomain_only;
                                        if (best == 0) return self.makeResult(0);
                                    }
                                }
                            },
                        }
                    }
                }
                if (is_strict_sub and has_w_buckets) {
                    if (self.wildcard_buckets.get(s_hash)) |bucket| {
                        for (bucket.items) |idx| {
                            const rule = &self.provider_wildcards.items[idx];
                            if (best != null and rule.rule_id >= best.?) break;
                            if (providerWildcardMatches(rule, norm)) {
                                best = rule.rule_id;
                                if (best == 0) return self.makeResult(0);
                                break;
                            }
                        }
                    }
                }
                if (!self.has_suffix_rules and !self.has_subdomain_rules and !has_w_buckets) break;
                const dot_pos = std.mem.indexOfScalar(u8, cur, '.') orelse break;
                cur = cur[dot_pos + 1 ..];
                is_strict_sub = true;
            }
        }

        // 4. Provider wildcard fallback matches (e.g. `*` or wildcard in TLD)
        for (self.wildcard_fallback.items) |idx| {
            const rule = &self.provider_wildcards.items[idx];
            if (best != null and rule.rule_id >= best.?) break;
            if (providerWildcardMatches(rule, norm)) {
                best = rule.rule_id;
                if (best == 0) return self.makeResult(0);
                break;
            }
        }

        // 5. Classical glob wildcards
        for (self.classical_wildcards.items) |*rule| {
            if (best != null and rule.rule_id >= best.?) break;
            if (globMatch(rule.pattern, norm)) {
                best = rule.rule_id;
                if (best == 0) return self.makeResult(0);
                break;
            }
        }

        // 6. Substring keywords (optimized prefix-bucketed multi-pattern search)
        if (comptime enable_aho_corasick) {
            if (self.keywords.items.len > 0 and norm.len >= self.min_keyword_len) {
                // Check single-character keywords if any exist
                if (self.has_single_char) {
                    for (norm) |c| {
                        if (self.single_char_keywords[c]) |rid| {
                            if (best == null or rid < best.?) {
                                best = rid;
                                if (best == 0) return self.makeResult(0);
                            }
                        }
                    }
                }

                // Check multi-character keywords (length >= 2) via flat 2-byte prefix table
                if (norm.len >= 2) {
                    if (self.keyword_flat_table) |tbl| {
                        var j: usize = 0;
                        while (j + 1 < norm.len) : (j += 1) {
                            const code0 = KEYWORD_CHAR_MAP[norm[j]];
                            const code1 = KEYWORD_CHAR_MAP[norm[j + 1]];
                            const slot = tbl[@as(usize, code0) * KEYWORD_ALPHABET_SIZE + @as(usize, code1)];
                            if (slot != 0) {
                                const bucket = &self.keyword_bucket_lists.items[slot - 1];
                                const rem = norm.len - j;
                                for (bucket.items) |entry| {
                                    if (best) |b| {
                                        if (entry.rule_id >= b) break;
                                    }
                                    if (rem < entry.len) continue;
                                    if (entry.len > 2 and norm[j + 2] != entry.char2) continue;

                                    if (code0 == 0 or code1 == 0) {
                                        const rule = &self.keywords.items[entry.keyword_idx];
                                        if (rule.needle[0] != norm[j] or rule.needle[1] != norm[j + 1]) continue;
                                    }

                                    if (entry.len <= 3) {
                                        best = entry.rule_id;
                                        if (best == 0) return self.makeResult(0);
                                        break;
                                    } else {
                                        const rule = &self.keywords.items[entry.keyword_idx];
                                        if (std.mem.eql(u8, norm[j + 3 .. j + entry.len], rule.needle[3..])) {
                                            best = entry.rule_id;
                                            if (best == 0) return self.makeResult(0);
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 7. Regex rules
        if (comptime enable_regex) {
            if (self.regex_rules.items.len > 0) {
                for (self.regex_rules.items) |*rr| {
                    if (best) |b| {
                        if (rr.rule_id >= b) break;
                    }
                    if (rr.regex.matches(norm)) {
                        best = rr.rule_id;
                        if (best == 0) return self.makeResult(0);
                        break;
                    }
                }
            }
        }

        if (best) |rid| {
            return self.makeResult(rid);
        }
        return null;
    }

    fn makeResult(self: *const DnlMatcher, rule_id: RuleId) MatchResult {
        const pat: []const u8 = if (self.store_patterns and rule_id < self.pattern_spans.items.len) blk: {
            const sp = self.pattern_spans.items[rule_id];
            break :blk self.pattern_slab.items[sp.off .. sp.off + sp.len];
        } else "";
        return .{
            .rule_id = rule_id,
            .tag = Tag.fromInt(self.rules.items[rule_id]),
            .pattern = pat,
        };
    }
};

pub const DNS_NAME_MAXLEN: usize = 253;
pub const DNS_NAME_LABEL_MAXLEN: usize = 63;

pub fn normalizeDomain(domain: []const u8, out_buf: []u8) ?[]const u8 {
    var trimmed = std.mem.trim(u8, domain, " \t\r\n");
    if (trimmed.len > 1 and trimmed[trimmed.len - 1] == '.') {
        trimmed = trimmed[0 .. trimmed.len - 1];
    }
    if (trimmed.len == 0 or trimmed.len > DNS_NAME_MAXLEN or trimmed.len > out_buf.len) return null;

    var it = std.mem.splitScalar(u8, trimmed, '.');
    while (it.next()) |label| {
        if (label.len == 0 or label.len > DNS_NAME_LABEL_MAXLEN) return null;
    }

    for (trimmed, 0..) |c, i| {
        out_buf[i] = std.ascii.toLower(c);
    }
    return out_buf[0..trimmed.len];
}

pub fn normalizePattern(pattern: []const u8, out_buf: []u8) ?[]const u8 {
    var trimmed = std.mem.trim(u8, pattern, " \t\r\n");
    if (trimmed.len == 0 or trimmed[0] == '#') return null;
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
    if (enable_aho_corasick) try matcher.addKeyword("badword", .adblock, "DOMAIN-KEYWORD,badword");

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
    if (enable_aho_corasick) try std.testing.expectEqual(Tag.adblock, matcher.match("my-badword-site.cn").?.tag);
}

test "dnl matcher keyword optimization and rule precedence" {
    if (!enable_aho_corasick) return;
    const allocator = std.testing.allocator;
    var matcher = try DnlMatcher.init(allocator);
    defer matcher.deinit();

    // Register overlapping keywords in specific precedence order
    // Rule 0: "track" -> .adblock
    try matcher.addKeyword("track", .adblock, "DOMAIN-KEYWORD,track");
    // Rule 1: "tracker" -> .direct
    try matcher.addKeyword("tracker", .direct, "DOMAIN-KEYWORD,tracker");
    // Rule 2: "fast" -> .proxy
    try matcher.addKeyword("fast", .proxy, "DOMAIN-KEYWORD,fast");
    // Rule 3: "ad" -> .adblock
    try matcher.addKeyword("ad", .adblock, "DOMAIN-KEYWORD,ad");
    // Rule 4: "adservice" -> .direct
    try matcher.addKeyword("adservice", .direct, "DOMAIN-KEYWORD,adservice");
    // Rule 5: 1-char keyword "x" -> .proxy
    try matcher.addKeyword("x", .proxy, "DOMAIN-KEYWORD,x");

    // 1. Domain with overlapping keywords where earlier defined rule must win
    // "fast-tracker.com" contains "fast" (rule 2), "track" (rule 0), "tracker" (rule 1)
    // "fast" appears first in the string at index 0, but "track" has rule_id 0 < 2
    // Therefore rule 0 (.adblock) MUST win!
    const res1 = matcher.match("fast-tracker.com").?;
    try std.testing.expectEqual(Tag.adblock, res1.tag);
    try std.testing.expectEqual(@as(RuleId, 0), res1.rule_id);

    // 2. Domain matching "ad" (rule 3) and "adservice" (rule 4)
    // Both start at index 0, rule 3 must win over rule 4
    const res2 = matcher.match("adservice.example.com").?;
    try std.testing.expectEqual(Tag.adblock, res2.tag);
    try std.testing.expectEqual(@as(RuleId, 3), res2.rule_id);

    // 3. 2-character keyword matching at various positions
    const res3 = matcher.match("my-ad-network.net").?;
    try std.testing.expectEqual(Tag.adblock, res3.tag);
    try std.testing.expectEqual(@as(RuleId, 3), res3.rule_id);

    // 4. 1-character keyword matching
    const res4 = matcher.match("example-box.org").?;
    try std.testing.expectEqual(Tag.proxy, res4.tag);
    try std.testing.expectEqual(@as(RuleId, 5), res4.rule_id);

    // 5. Non-matching domain
    try std.testing.expect(matcher.match("normal-domain.org") == null);
}

test "dnl matcher keyword precedence with reversed definition order" {
    if (!enable_aho_corasick) return;
    const allocator = std.testing.allocator;
    var matcher = try DnlMatcher.init(allocator);
    defer matcher.deinit();

    // Longer keyword defined before shorter prefix keyword
    // Rule 0: "adservice" -> .direct
    try matcher.addKeyword("adservice", .direct, "DOMAIN-KEYWORD,adservice");
    // Rule 1: "ad" -> .adblock
    try matcher.addKeyword("ad", .adblock, "DOMAIN-KEYWORD,ad");

    // For "adservice.com", Rule 0 must win because rule_id 0 < 1
    const res1 = matcher.match("adservice.com").?;
    try std.testing.expectEqual(Tag.direct, res1.tag);
    try std.testing.expectEqual(@as(RuleId, 0), res1.rule_id);

    // For "advertisement.com", Rule 0 does NOT match, but Rule 1 ("ad") does
    const res2 = matcher.match("advertisement.com").?;
    try std.testing.expectEqual(Tag.adblock, res2.tag);
    try std.testing.expectEqual(@as(RuleId, 1), res2.rule_id);
}

test "dnl matcher regex rules and store_patterns" {
    if (!enable_regex) return;
    const allocator = std.testing.allocator;
    var matcher = try DnlMatcher.init(allocator);
    defer matcher.deinit();

    try matcher.addRegex("^abc.*xyz\\.com$", .proxy, "DOMAIN-REGEX,^abc.*xyz\\.com$");
    try matcher.addRegex("^abc#123.*\\.xyz$", .proxy, "DOMAIN-REGEX,^abc#123.*\\.xyz$");
    try matcher.addRegex("track\\d+\\.example\\.com", .adblock, "DOMAIN-REGEX,track\\d+\\.example\\.com");
    try matcher.addRegex("^(foo|bar)\\.com$", .direct, "DOMAIN-REGEX,^(foo|bar)\\.com$");
    try matcher.addRegex("^a{1,3}\\.test$", .proxy, "DOMAIN-REGEX,^a{1,3}\\.test$");

    // Test 1: anchored regex with .*
    try std.testing.expect(matcher.match("abc123xyz.com") != null);
    try std.testing.expectEqual(Tag.proxy, matcher.match("abc123xyz.com").?.tag);
    try std.testing.expect(matcher.match("abxyz.com") == null);
    try std.testing.expect(matcher.match("sub.abc123xyz.com") == null);

    // Test 2: regex with #
    try std.testing.expect(matcher.match("abc#123xyz.xyz") != null);
    try std.testing.expectEqual(Tag.proxy, matcher.match("abc#123xyz.xyz").?.tag);

    // Test 3: unanchored regex with \d+
    try std.testing.expect(matcher.match("sub.track42.example.com") != null);
    try std.testing.expectEqual(Tag.adblock, matcher.match("sub.track42.example.com").?.tag);
    try std.testing.expect(matcher.match("sub.track.example.com") == null);

    // Test 4: alternation (foo|bar)
    try std.testing.expect(matcher.match("foo.com") != null);
    try std.testing.expectEqual(Tag.direct, matcher.match("foo.com").?.tag);
    try std.testing.expect(matcher.match("bar.com") != null);
    try std.testing.expectEqual(Tag.direct, matcher.match("bar.com").?.tag);
    try std.testing.expect(matcher.match("baz.com") == null);

    // Test 5: repeat {1,3}
    try std.testing.expect(matcher.match("a.test") != null);
    try std.testing.expect(matcher.match("aa.test") != null);
    try std.testing.expect(matcher.match("aaa.test") != null);
    try std.testing.expect(matcher.match("aaaa.test") == null);
}

test "dnl matcher store_patterns false avoids heap duplicating patterns" {
    const allocator = std.testing.allocator;
    var matcher = try DnlMatcher.init(allocator);
    defer matcher.deinit();

    matcher.setStorePatterns(false);
    try matcher.addExact("example.com", .direct, "example.com");
    try matcher.addSuffix("google.com", .proxy, "+.google.com");

    const res = matcher.match("example.com").?;
    try std.testing.expectEqual(Tag.direct, res.tag);
    try std.testing.expectEqualStrings("", res.pattern);
}

test "dnl matcher SuffixTrie >32 labels and normalizeDomain validation" {
    const allocator = std.testing.allocator;
    var matcher = try DnlMatcher.init(allocator);
    defer matcher.deinit();

    // 40 single-char labels (length 79 <= 253)
    const domain_40 = "a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.q.r.s.t.u.v.w.x.y.z.0.1.2.3.4.5.6.7.8.9.a.b.c.com";
    // Add subdomain-only rule before broader suffix rule so first-rule-wins gives .direct for deep.l1.*
    try matcher.addSubdomainOnly("l1." ++ domain_40, .direct, "sub40");
    try matcher.addSuffix(domain_40, .proxy, domain_40);
    const hit = matcher.match("sub." ++ domain_40).?;
    try std.testing.expectEqual(Tag.proxy, hit.tag);

    try std.testing.expect(matcher.match("l1." ++ domain_40).?.tag.eql(.proxy));
    try std.testing.expect(matcher.match("deep.l1." ++ domain_40).?.tag.eql(.direct));

    // normalizeDomain validation
    var buf: [300]u8 = undefined;
    try std.testing.expect(normalizeDomain(".", &buf) == null);
    try std.testing.expect(normalizeDomain("a..b.com", &buf) == null);
    const label_64 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ++ ".com";
    try std.testing.expect(normalizeDomain(label_64, &buf) == null);
    const label_63 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ++ ".com";
    try std.testing.expect(normalizeDomain(label_63, &buf) != null);
    var long_buf: [260]u8 = undefined;
    for (0..long_buf.len) |i| {
        long_buf[i] = if ((i + 1) % 10 == 0) '.' else 'a';
    }
    try std.testing.expect(normalizeDomain(long_buf[0..254], &buf) == null);
}

test "dnl regex (?i), lazy quantifiers, \\b/\\B, [\\D\\W\\S], hex escapes, unmatched paren, >512 insts" {
    if (comptime !enable_regex) return;
    const allocator = std.testing.allocator;

    // 1. Unmatched ')' rejected
    try std.testing.expectError(error.UnmatchedParen, compileRegex(allocator, "abc)def"));
    try std.testing.expectError(error.UnmatchedParen, compileRegex(allocator, "(abc"));

    // 2. (?i) and (?-i) and anchoring
    var r_ci = try compileRegex(allocator, "(?i)^AbC\\.com$");
    defer r_ci.deinit();
    try std.testing.expect(r_ci.anchored_start);
    try std.testing.expect(r_ci.matches("abc.com"));
    try std.testing.expect(r_ci.matches("ABC.COM"));
    try std.testing.expect(!r_ci.matches("sub.abc.com"));

    var r_cs = try compileRegex(allocator, "(?-i)^AbC$");
    defer r_cs.deinit();
    try std.testing.expect(r_cs.matches("AbC"));
    try std.testing.expect(!r_cs.matches("abc"));

    // 3. Lazy quantifiers (must not treat trailing '?' as making '+' optional!)
    var r_lazy = try compileRegex(allocator, "^a+?b.*?c??$");
    defer r_lazy.deinit();
    try std.testing.expect(r_lazy.matches("ab"));
    try std.testing.expect(r_lazy.matches("aaabxxc"));
    try std.testing.expect(!r_lazy.matches("b"));

    // 4. Word boundaries \b and \B
    var r_wb = try compileRegex(allocator, "\\bfoo\\b");
    defer r_wb.deinit();
    try std.testing.expect(r_wb.matches("sub.foo.com"));
    try std.testing.expect(r_wb.matches("foo"));
    try std.testing.expect(!r_wb.matches("foobar.com"));

    var r_nwb = try compileRegex(allocator, "\\Bfoo\\B");
    defer r_nwb.deinit();
    try std.testing.expect(r_nwb.matches("afoob"));
    try std.testing.expect(!r_nwb.matches("foo"));

    // 5. \D \W \S inside [...]
    var r_d = try compileRegex(allocator, "^[\\D]+$");
    defer r_d.deinit();
    try std.testing.expect(r_d.matches("abc.def"));
    try std.testing.expect(!r_d.matches("abc1def"));

    var r_w = try compileRegex(allocator, "^[\\W]+$");
    defer r_w.deinit();
    try std.testing.expect(r_w.matches(".-!"));
    try std.testing.expect(!r_w.matches(".a."));

    var r_s = try compileRegex(allocator, "^[\\S]+$");
    defer r_s.deinit();
    try std.testing.expect(r_s.matches("abc.def"));
    try std.testing.expect(!r_s.matches("abc.d ef"));

    // 6. Hex escapes \xHH inside and outside [...]
    var r_hex = try compileRegex(allocator, "^\\x61[\\x62-\\x64]\\x65$");
    defer r_hex.deinit();
    try std.testing.expect(r_hex.matches("ace"));
    try std.testing.expect(!r_hex.matches("afe"));
    try std.testing.expectError(error.InvalidEscape, compileRegex(allocator, "\\xZZ"));

    // 7. >512 instructions via {m,n} expansion
    var r_big = try compileRegex(allocator, "^(?:abcdefghij){55}$");
    defer r_big.deinit();
    try std.testing.expect(r_big.instructions.len > 512);
    const big_input = try allocator.alloc(u8, 550);
    defer allocator.free(big_input);
    for (0..55) |i| {
        @memcpy(big_input[i * 10 .. (i + 1) * 10], "abcdefghij");
    }
    try std.testing.expect(r_big.matches(big_input));
    big_input[549] = 'x';
    try std.testing.expect(!r_big.matches(big_input));
}

test "dnl matcher deduplicates duplicate exact, suffix, and subdomain_only rules" {
    const allocator = std.testing.allocator;
    var matcher = try DnlMatcher.init(allocator);
    defer matcher.deinit();

    try matcher.addExact("dup.com", .direct, "dup.com");
    try matcher.addExact("DUP.COM", .proxy, "DUP.COM");
    try std.testing.expectEqual(@as(usize, 1), matcher.count());
    try std.testing.expectEqual(Tag.direct, matcher.match("dup.com").?.tag);

    try matcher.addSuffix("suf.com", .direct, "+.suf.com");
    try matcher.addSuffix("SUF.COM", .proxy, "+.SUF.COM");
    try std.testing.expectEqual(@as(usize, 2), matcher.count());
    try std.testing.expectEqual(Tag.direct, matcher.match("a.suf.com").?.tag);

    try matcher.addSubdomainOnly("subonly.com", .direct, ".subonly.com");
    try matcher.addSubdomainOnly("SUBONLY.COM", .proxy, ".SUBONLY.COM");
    try std.testing.expectEqual(@as(usize, 3), matcher.count());
    try std.testing.expectEqual(Tag.direct, matcher.match("a.subonly.com").?.tag);
}

test "dnl regex iterative addState >2000 insts and mid-string zero-width match" {
    if (comptime !enable_regex) return;
    const allocator = std.testing.allocator;

    // 1. Mid-string zero-width match (\B matches between two dots at pos=2 in "a..b")
    var r_nwb = try compileRegex(allocator, "\\B");
    defer r_nwb.deinit();
    try std.testing.expect(r_nwb.matches("a..b"));
    try std.testing.expect(!r_nwb.matches("a"));

    // 2. >2000 instructions deep epsilon/split chain without stack overflow or heap alloc
    const chunk = "(?:a?){64}";
    const deep_pat = comptime blk: {
        var out: [1 + chunk.len * 17 + 2]u8 = undefined;
        out[0] = '^';
        for (0..17) |i| {
            @memcpy(out[1 + i * chunk.len ..][0..chunk.len], chunk);
        }
        out[out.len - 2] = 'b';
        out[out.len - 1] = '$';
        break :blk out;
    };
    var r_deep = try compileRegex(allocator, &deep_pat);
    defer r_deep.deinit();
    try std.testing.expect(r_deep.instructions.len > 2000);
    try std.testing.expect(r_deep.matches("b"));
    try std.testing.expect(r_deep.matches("aaaaab"));
    try std.testing.expect(!r_deep.matches("aaaaac"));
}

test "dnl matcher flat keyword table handles non-DNS chars cleanly" {
    if (!enable_aho_corasick) return;
    const allocator = std.testing.allocator;
    var matcher = try DnlMatcher.init(allocator);
    defer matcher.deinit();

    try matcher.addKeyword("$ad", .adblock, "DOMAIN-KEYWORD,$ad");
    try matcher.addKeyword("%tr", .proxy, "DOMAIN-KEYWORD,%tr");
    matcher.compact();

    try std.testing.expectEqual(Tag.adblock, matcher.match("sub.$ad.com").?.tag);
    try std.testing.expectEqual(Tag.proxy, matcher.match("sub.%tr.com").?.tag);
    try std.testing.expect(matcher.match("sub.$xx.com") == null);
}

test "dnl regex rejects invalid char-class range escapes and stacked quantifiers" {
    if (comptime !enable_regex) return;
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.InvalidEscape, compileRegex(allocator, "[a-\\d]"));
    try std.testing.expectError(error.InvalidEscape, compileRegex(allocator, "[a-\\s]"));
    try std.testing.expectError(error.InvalidEscape, compileRegex(allocator, "[a-\\W]"));

    try std.testing.expectError(error.InvalidRepeat, compileRegex(allocator, "a**"));
    try std.testing.expectError(error.InvalidRepeat, compileRegex(allocator, "a+*"));
    try std.testing.expectError(error.InvalidRepeat, compileRegex(allocator, "a+?+"));
    try std.testing.expectError(error.InvalidRepeat, compileRegex(allocator, "a*{2}"));
    try std.testing.expectError(error.InvalidRepeat, compileRegex(allocator, "a{1,2}{3}"));
    try std.testing.expectError(error.InvalidRepeat, compileRegex(allocator, "*abc"));

    // Lazy quantifiers remain valid
    var r_lazy = try compileRegex(allocator, "^a{1,3}?b+?$");
    defer r_lazy.deinit();
    try std.testing.expect(r_lazy.matches("aabbb"));
}

test "dnl matcher matchNormalized and pattern_slab packing" {
    const allocator = std.testing.allocator;
    var matcher = try DnlMatcher.init(allocator);
    defer matcher.deinit();

    try matcher.addExact("exact.example.com", .direct, "exact.example.com");
    try matcher.addSuffix("suf.example.com", .proxy, "+.suf.example.com");
    try matcher.addSubdomainOnly("sub.example.com", .adblock, ".sub.example.com");
    matcher.compact();

    const m1 = matcher.matchNormalized("exact.example.com").?;
    try std.testing.expectEqual(Tag.direct, m1.tag);
    try std.testing.expectEqualStrings("exact.example.com", m1.pattern);

    const m2 = matcher.matchNormalized("a.suf.example.com").?;
    try std.testing.expectEqual(Tag.proxy, m2.tag);
    try std.testing.expectEqualStrings("+.suf.example.com", m2.pattern);

    const m3 = matcher.matchNormalized("x.sub.example.com").?;
    try std.testing.expectEqual(Tag.adblock, m3.tag);
    try std.testing.expectEqualStrings(".sub.example.com", m3.pattern);

    try std.testing.expect(matcher.matchNormalized("") == null);
    var too_long: [254]u8 = @splat('a');
    try std.testing.expect(matcher.matchNormalized(&too_long) == null);
}
