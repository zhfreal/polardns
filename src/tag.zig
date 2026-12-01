const std = @import("std");

pub const TAG_DIRECT: u8 = 0;
pub const TAG_PROXY: u8 = 1;
pub const TAG_USER: u8 = 2;
pub const TAG_MAX: u8 = 251;
pub const TAG_HOSTS: u8 = 252;
pub const TAG_ADBLOCK: u8 = 255;

pub const MAX_CUSTOM_TAGS = TAG_MAX - TAG_USER + 1; // 250
pub const MAX_TAG_NAME_LEN = 64;

const CustomTagEntry = struct {
    len: u8,
    buf: [MAX_TAG_NAME_LEN]u8,

    pub fn slice(self: *const CustomTagEntry) []const u8 {
        const l = @min(@atomicLoad(u8, &self.len, .acquire), MAX_TAG_NAME_LEN);
        return self.buf[0..l];
    }
};

var custom_tags: [MAX_CUSTOM_TAGS]CustomTagEntry = undefined;
var custom_tags_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0);
var tag_mutex: std.atomic.Mutex = .unlocked;

const USER_FALLBACK_NAMES: [256][]const u8 = blk: {
    @setEvalBranchQuota(100000);
    var arr: [256][]const u8 = undefined;
    for (0..256) |i| {
        arr[i] = std.fmt.comptimePrint("<user-{d}>", .{i});
    }
    break :blk arr;
};

fn lockTagMutex() void {
    const SPIN_LIMIT: usize = 64;
    var spins: usize = 0;
    while (!tag_mutex.tryLock()) {
        spins += 1;
        if (spins >= SPIN_LIMIT) {
            std.Thread.yield() catch {};
            spins = 0;
        } else {
            std.atomic.spinLoopHint();
        }
    }
}

pub const Tag = union(enum) {
    direct,
    proxy,
    hosts,
    adblock,
    custom: u8,

    pub const Direct: Tag = .direct;
    pub const Proxy: Tag = .proxy;
    pub const Hosts: Tag = .hosts;
    pub const Adblock: Tag = .adblock;

    pub fn Custom(v: u8) Tag {
        return .{ .custom = v };
    }

    pub inline fn int(self: Tag) u8 {
        return switch (self) {
            .direct => TAG_DIRECT,
            .proxy => TAG_PROXY,
            .hosts => TAG_HOSTS,
            .adblock => TAG_ADBLOCK,
            .custom => |v| v,
        };
    }

    pub fn name(self: Tag) []const u8 {
        return switch (self) {
            .direct => "direct",
            .proxy => "proxy",
            .hosts => "hosts",
            .adblock => "adblock",
            .custom => |v| {
                const count = custom_tags_count.load(.acquire);
                if (v >= TAG_USER and v <= TAG_MAX) {
                    const idx = v - TAG_USER;
                    if (idx < count) {
                        return custom_tags[idx].slice();
                    }
                }
                return USER_FALLBACK_NAMES[v];
            },
        };
    }

    /// Format tag name into caller-provided buffer (safe against concurrent resetCustomTags).
    pub fn formatName(self: Tag, buf: []u8) []const u8 {
        const s: []const u8 = switch (self) {
            .direct => "direct",
            .proxy => "proxy",
            .hosts => "hosts",
            .adblock => "adblock",
            .custom => |v| {
                lockTagMutex();
                defer tag_mutex.unlock();
                const count = custom_tags_count.load(.monotonic);
                const src = if (v >= TAG_USER and v <= TAG_MAX and (v - TAG_USER) < count)
                    custom_tags[v - TAG_USER].slice()
                else
                    USER_FALLBACK_NAMES[v];
                const n = @min(src.len, buf.len);
                @memcpy(buf[0..n], src[0..n]);
                return buf[0..n];
            },
        };
        const n = @min(s.len, buf.len);
        @memcpy(buf[0..n], s[0..n]);
        return buf[0..n];
    }

    pub inline fn fromInt(v: u8) Tag {
        return switch (v) {
            TAG_DIRECT => .direct,
            TAG_PROXY => .proxy,
            TAG_HOSTS => .hosts,
            TAG_ADBLOCK => .adblock,
            TAG_USER...TAG_MAX => .{ .custom = v },
            else => .direct,
        };
    }

    pub fn fromName(s: []const u8) ?Tag {
        if (std.mem.eql(u8, s, "direct") or std.mem.eql(u8, s, "polar") or std.mem.eql(u8, s, "chn")) {
            return .direct;
        }
        if (std.mem.eql(u8, s, "proxy") or std.mem.eql(u8, s, "gfw") or std.mem.eql(u8, s, "trust")) {
            return .proxy;
        }
        if (std.mem.eql(u8, s, "hosts")) {
            return .hosts;
        }
        if (std.mem.eql(u8, s, "adblock") or std.mem.eql(u8, s, "block")) {
            return .adblock;
        }

        lockTagMutex();
        defer tag_mutex.unlock();
        const count = custom_tags_count.load(.monotonic);
        var i: usize = 0;
        while (i < count) : (i += 1) {
            if (std.mem.eql(u8, custom_tags[i].slice(), s)) {
                return Tag{ .custom = @intCast(TAG_USER + i) };
            }
        }
        return null;
    }

    /// Case-insensitive tag lookup (lock-free for built-in aliases; synchronized for custom tags).
    pub fn fromNameIgnoreCase(s: []const u8) ?Tag {
        if (std.ascii.eqlIgnoreCase(s, "direct") or std.ascii.eqlIgnoreCase(s, "polar") or std.ascii.eqlIgnoreCase(s, "chn")) {
            return .direct;
        }
        if (std.ascii.eqlIgnoreCase(s, "proxy") or std.ascii.eqlIgnoreCase(s, "gfw") or std.ascii.eqlIgnoreCase(s, "trust")) {
            return .proxy;
        }
        if (std.ascii.eqlIgnoreCase(s, "hosts")) {
            return .hosts;
        }
        if (std.ascii.eqlIgnoreCase(s, "adblock") or std.ascii.eqlIgnoreCase(s, "block")) {
            return .adblock;
        }

        lockTagMutex();
        defer tag_mutex.unlock();
        const count = custom_tags_count.load(.monotonic);
        var i: usize = 0;
        while (i < count) : (i += 1) {
            if (std.ascii.eqlIgnoreCase(custom_tags[i].slice(), s)) {
                return Tag{ .custom = @intCast(TAG_USER + i) };
            }
        }
        return null;
    }

    /// Case-insensitive check whether `self` matches `s` (lock-free for built-in aliases; synchronized for custom tags).
    pub fn eqlNameIgnoreCase(self: Tag, s: []const u8) bool {
        return switch (self) {
            .direct => std.ascii.eqlIgnoreCase(s, "direct") or std.ascii.eqlIgnoreCase(s, "polar") or std.ascii.eqlIgnoreCase(s, "chn"),
            .proxy => std.ascii.eqlIgnoreCase(s, "proxy") or std.ascii.eqlIgnoreCase(s, "gfw") or std.ascii.eqlIgnoreCase(s, "trust"),
            .hosts => std.ascii.eqlIgnoreCase(s, "hosts"),
            .adblock => std.ascii.eqlIgnoreCase(s, "adblock") or std.ascii.eqlIgnoreCase(s, "block"),
            .custom => |v| {
                lockTagMutex();
                defer tag_mutex.unlock();
                const count = custom_tags_count.load(.monotonic);
                if (v >= TAG_USER and v <= TAG_MAX) {
                    const idx = v - TAG_USER;
                    if (idx < count) {
                        return std.ascii.eqlIgnoreCase(custom_tags[idx].slice(), s);
                    }
                }
                return std.ascii.eqlIgnoreCase(USER_FALLBACK_NAMES[v], s);
            },
        };
    }

    /// Register a user-defined tag.
    /// If already registered or matches a static alias, the same Tag is returned.
    /// Returns error.OutOfTags if tag space (2..251) is full, or error.NameTooLong if > 64 chars.
    pub fn register(s: []const u8) !Tag {
        if (s.len == 0) {
            return error.InvalidTagName;
        }
        if (fromName(s)) |t| {
            return t;
        }

        if (s.len > MAX_TAG_NAME_LEN) {
            return error.NameTooLong;
        }

        lockTagMutex();
        defer tag_mutex.unlock();

        // Double check under lock
        const count = custom_tags_count.load(.monotonic);
        var i: usize = 0;
        while (i < count) : (i += 1) {
            if (std.mem.eql(u8, custom_tags[i].slice(), s)) {
                return Tag{ .custom = @intCast(TAG_USER + i) };
            }
        }

        if (count >= MAX_CUSTOM_TAGS) {
            return error.OutOfTags;
        }

        const new_id: u8 = @intCast(TAG_USER + count);
        var entry = &custom_tags[count];
        @memcpy(entry.buf[0..s.len], s);
        @atomicStore(u8, &entry.len, @intCast(s.len), .release);
        custom_tags_count.store(count + 1, .release);

        return Tag{ .custom = new_id };
    }

    pub inline fn eql(self: Tag, other: Tag) bool {
        return self.int() == other.int();
    }
};

pub fn resetCustomTags() void {
    lockTagMutex();
    defer tag_mutex.unlock();
    custom_tags_count.store(0, .release);
}

test "tag to_name" {
    try std.testing.expectEqualStrings("direct", Tag.Direct.name());
    try std.testing.expectEqualStrings("proxy", Tag.Proxy.name());
    try std.testing.expectEqualStrings("hosts", Tag.Hosts.name());
    try std.testing.expectEqualStrings("adblock", Tag.Adblock.name());
}

test "tag from_name aliases" {
    try std.testing.expect(Tag.fromName("direct").?.eql(Tag.Direct));
    try std.testing.expect(Tag.fromName("polar").?.eql(Tag.Direct));
    try std.testing.expect(Tag.fromName("chn").?.eql(Tag.Direct));

    try std.testing.expect(Tag.fromName("proxy").?.eql(Tag.Proxy));
    try std.testing.expect(Tag.fromName("gfw").?.eql(Tag.Proxy));
    try std.testing.expect(Tag.fromName("trust").?.eql(Tag.Proxy));

    try std.testing.expect(Tag.fromName("hosts").?.eql(Tag.Hosts));

    try std.testing.expect(Tag.fromName("adblock").?.eql(Tag.Adblock));
    try std.testing.expect(Tag.fromName("block").?.eql(Tag.Adblock));

    try std.testing.expect(Tag.fromName("nonexistent") == null);
}

test "tag from_int and int" {
    try std.testing.expect(Tag.fromInt(0).eql(Tag.Direct));
    try std.testing.expect(Tag.fromInt(1).eql(Tag.Proxy));
    try std.testing.expect(Tag.fromInt(252).eql(Tag.Hosts));
    try std.testing.expect(Tag.fromInt(255).eql(Tag.Adblock));
    try std.testing.expectEqual(@as(u8, 0), Tag.Direct.int());
    try std.testing.expectEqual(@as(u8, 1), Tag.Proxy.int());
    try std.testing.expectEqual(@as(u8, 252), Tag.Hosts.int());
    try std.testing.expectEqual(@as(u8, 255), Tag.Adblock.int());
}

test "tag custom registration and lookup" {
    resetCustomTags();
    defer resetCustomTags();

    const c1 = try Tag.register("custom1");
    try std.testing.expect(c1.int() >= TAG_USER and c1.int() <= TAG_MAX);
    try std.testing.expectEqualStrings("custom1", c1.name());

    const c1_lookup = Tag.fromName("custom1");
    try std.testing.expect(c1_lookup != null);
    try std.testing.expect(c1_lookup.?.eql(c1));

    // Registering again returns same tag
    const c1_again = try Tag.register("custom1");
    try std.testing.expect(c1_again.eql(c1));

    const c2 = try Tag.register("netflix");
    try std.testing.expect(!c2.eql(c1));
    try std.testing.expectEqualStrings("netflix", c2.name());
}

test "tag custom overflow and reset" {
    resetCustomTags();
    defer resetCustomTags();

    var i: usize = 0;
    var name_buf: [32]u8 = undefined;
    while (i < MAX_CUSTOM_TAGS) : (i += 1) {
        const s = try std.fmt.bufPrint(&name_buf, "tag_{d}", .{i});
        _ = try Tag.register(s);
    }

    // Next registration should fail
    try std.testing.expectError(error.OutOfTags, Tag.register("overflow_tag"));

    // After reset, can register again
    resetCustomTags();
    const c = try Tag.register("fresh_tag");
    try std.testing.expectEqual(@as(u8, TAG_USER), c.int());
}

test "tag unregistered custom name does not alias across calls" {
    resetCustomTags();
    defer resetCustomTags();

    const a = Tag.Custom(200).name();
    const b = Tag.Custom(201).name();
    try std.testing.expectEqualStrings("<user-200>", a);
    try std.testing.expectEqualStrings("<user-201>", b);

    var buf: [32]u8 = undefined;
    try std.testing.expectEqualStrings("<user-200>", Tag.Custom(200).formatName(&buf));
}

test "tag case-insensitive helpers" {
    resetCustomTags();
    defer resetCustomTags();

    const netflix = try Tag.register("Netflix");
    try std.testing.expect(Tag.fromNameIgnoreCase("DIRECT").?.eql(Tag.Direct));
    try std.testing.expect(Tag.fromNameIgnoreCase("GFW").?.eql(Tag.Proxy));
    try std.testing.expect(Tag.fromNameIgnoreCase("netflix").?.eql(netflix));
    try std.testing.expect(netflix.eqlNameIgnoreCase("NETFLIX"));
    try std.testing.expect(Tag.Direct.eqlNameIgnoreCase("CHN"));
    try std.testing.expect(!Tag.Direct.eqlNameIgnoreCase("netflix"));
}

test "tag rejects empty tag registration" {
    try std.testing.expectError(error.InvalidTagName, Tag.register(""));
}
