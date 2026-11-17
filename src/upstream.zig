//! PolarDNS Upstream Resolution and Connection Management Subsystem.

pub const pool = @import("upstream/pool.zig");
pub const rtt = @import("upstream/rtt.zig");
pub const udp_mux = @import("upstream/udp_mux.zig");
pub const connection_pool = @import("upstream/connection_pool.zig");
pub const transport = @import("upstream/transport.zig");
pub const tls = @import("upstream/tls.zig");
pub const quic_client = @import("upstream/quic_client.zig");

// Re-export common types
pub const UpstreamPoolManager = pool.UpstreamPoolManager;
pub const UpstreamGroup = pool.UpstreamGroup;
pub const PoolOptions = pool.PoolOptions;

pub const UpstreamProtocol = transport.UpstreamProtocol;
pub const UpstreamOptions = transport.UpstreamOptions;
pub const parseUpstream = transport.parseUpstream;
pub const resolveViaUdp = transport.resolveViaUdp;
pub const resolveViaTcp = transport.resolveViaTcp;

pub const RttTracker = rtt.RttTracker;
pub const UdpMultiplexer = udp_mux.UdpMultiplexer;
pub const ConnectionPool = connection_pool.ConnectionPool;
pub const TcpConnection = connection_pool.TcpConnection;
pub const H3ResourceLimits = quic_client.H3ResourceLimits;
pub const QuicClientPool = quic_client.QuicClientPool;

test {
    _ = pool;
    _ = rtt;
    _ = udp_mux;
    _ = connection_pool;
    _ = transport;
    _ = tls;
    _ = quic_client;
}
