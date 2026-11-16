const std = @import("std");
const tag_mod = @import("../tag.zig");

test "tag test" {
    const t = tag_mod.Tag.Direct;
    try std.testing.expectEqual(@as(u8, 0), t.int());
}
