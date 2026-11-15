//! Re-export ipset module.

pub const ipset = @import("ipset/ipset.zig");

pub const SetTarget = ipset.SetTarget;
pub const SetType = ipset.SetType;
pub const IpFamily = ipset.IpFamily;
pub const IpsetAddCtx = ipset.IpsetAddCtx;
pub const disableBlacklist = ipset.disableBlacklist;
pub const enableBlacklist = ipset.enableBlacklist;
pub const isBlacklisted = ipset.isBlacklisted;
pub const isAfnosupportErr = ipset.isAfnosupportErr;
pub const detectSetFamily = ipset.detectSetFamily;
pub const FAMILY_FAIL_V4 = ipset.FAMILY_FAIL_V4;
pub const FAMILY_FAIL_V6 = ipset.FAMILY_FAIL_V6;

test {
    @import("std").testing.refAllDecls(ipset);
}
