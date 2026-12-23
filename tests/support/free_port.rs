use std::net::{SocketAddr, TcpListener};

/// An address for a gateway under test to listen on.
pub fn unused_address() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve a local port");
    listener.local_addr().expect("read reserved address")
}
