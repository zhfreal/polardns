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
pub const detectSetFamily = ipset.detectIpsetFamily;
pub const FAMILY_FAIL_V4 = ipset.FAMILY_FAIL_V4;
pub const FAMILY_FAIL_V6 = ipset.FAMILY_FAIL_V6;
pub const addIpViaNetlink = ipset.addIpViaNetlink;
pub const addNftViaNetlink = ipset.addNftViaNetlink;
pub const addNftBatchViaNetlink = ipset.addNftBatchViaNetlink;
pub const addIpSync = ipset.addIpSync;
pub const addSync = ipset.addSync;
pub const deinitWorker = ipset.deinitWorker;
pub const deinitNetlinkSocket = ipset.deinitNetlinkSocket;

test {
    @import("std").testing.refAllDecls(ipset);
}
