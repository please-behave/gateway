use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Refuses every connection. Nothing listens on this privileged port, and unlike a port that a
/// test has just freed, the system never assigns it to a stand-in that runs in parallel.
pub const UNREACHABLE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
