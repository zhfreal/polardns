//! Re-export listener module.

pub const manager = @import("listener/manager.zig");
pub const udp = @import("listener/udp.zig");
pub const tcp = @import("listener/tcp.zig");
pub const unix = @import("listener/unix.zig");
pub const tls_server = @import("listener/tls_server.zig");
pub const quic_server = @import("listener/quic_server.zig");

pub const ListenerManager = manager.ListenerManager;
pub const SocketKey = manager.SocketKey;
pub const ProtocolKind = manager.ProtocolKind;
pub const ListenerState = manager.ListenerState;
pub const TargetEntry = manager.TargetEntry;

pub const UdpServer = udp.UdpServer;
pub const QueryHandlerFn = udp.QueryHandlerFn;

pub const TcpServer = tcp.TcpServer;
pub const TcpClient = tcp.TcpClient;

pub const UnixStreamServer = unix.UnixStreamServer;
pub const UnixDatagramServer = unix.UnixDatagramServer;

pub const TlsServerConfig = tls_server.TlsServerConfig;
pub const DotServer = tls_server.DotServer;
pub const DohServer = tls_server.DohServer;

pub const QuicServer = quic_server.QuicServer;
pub const QuicAlpnMode = quic_server.QuicAlpnMode;

test {
    _ = manager;
    _ = udp;
    _ = tcp;
    _ = unix;
    _ = tls_server;
    _ = quic_server;
}
