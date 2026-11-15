//! Re-export listener module.

pub const manager = @import("listener/manager.zig");
pub const udp = @import("listener/udp.zig");
pub const tcp = @import("listener/tcp.zig");
pub const unix = @import("listener/unix.zig");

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

test {
    _ = manager;
    _ = udp;
    _ = tcp;
    _ = unix;
}
