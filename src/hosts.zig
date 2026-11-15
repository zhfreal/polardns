pub const hosts = @import("hosts/hosts.zig");
pub const Hosts = hosts.Hosts;
pub const IpAddr = hosts.IpAddr;
pub const getGlobalHosts = hosts.getGlobalHosts;
pub const deinitGlobalHosts = hosts.deinitGlobalHosts;

test {
    @import("std").testing.refAllDecls(hosts);
}
