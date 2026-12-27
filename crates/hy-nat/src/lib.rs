//! NAT traversal building blocks.
//!
//! * [`stun`]: RFC 5389 binding requests to discover the public UDP address
//!   of a socket.
//! * [`punch`]: the Hysteria Realms punch packet format (hello / ack,
//!   nonce-bound and obfuscated), byte-compatible with the official Go
//!   implementation in `extras/realm`.
//! * [`candidates`]: candidate selection including the symmetric-NAT port
//!   prediction heuristic of the official implementation.
//! * [`MuxSocket`]: one UDP socket shared by STUN, punching and QUIC. It
//!   implements [`quinn::AsyncUdpSocket`], so the very socket that opened the
//!   NAT mapping is handed to QUIC, and a server can keep punching for new
//!   clients while QUIC serves existing ones.
//!
//! Nothing here depends on Hysteria's proxy protocol or on any application
//! protocol.

pub mod candidates;
pub mod engine;
pub mod mux;
pub mod punch;
pub mod stun;

pub use candidates::Family;
pub use engine::{punch, PunchConfig, PunchResult};
pub use mux::{MuxSocket, MuxSocketConfig};
pub use punch::{PunchMetadata, PunchPacketType};

use std::net::{IpAddr, SocketAddr};

#[derive(Debug, thiserror::Error)]
pub enum NatError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid punch packet: {0}")]
    InvalidPunch(&'static str),
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("STUN discovery failed: {0}")]
    Stun(String),
    #[error("punch timed out")]
    PunchTimeout,
    #[error("cancelled")]
    Cancelled,
}

/// Bind an endpoint socket with room for QUIC bursts. Kernels may silently
/// clamp either request; leave larger defaults and caller-owned sockets alone.
pub fn bind_udp(addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    const TARGET: usize = 8 * 1024 * 1024;
    let io = std::net::UdpSocket::bind(addr)?;
    let sock = socket2::SockRef::from(&io);
    if sock.recv_buffer_size().is_ok_and(|n| n < TARGET) {
        if let Err(error) = sock.set_recv_buffer_size(TARGET) {
            tracing::debug!(%error, "cannot enlarge UDP receive buffer");
        }
    }
    if sock.send_buffer_size().is_ok_and(|n| n < TARGET) {
        if let Err(error) = sock.set_send_buffer_size(TARGET) {
            tracing::debug!(%error, "cannot enlarge UDP send buffer");
        }
    }
    tracing::debug!(recv = ?sock.recv_buffer_size(), send = ?sock.send_buffer_size(), "UDP buffers in bytes");
    Ok(io)
}

/// Turn an IPv4-mapped IPv6 address into a plain IPv4 address.
pub fn unmap(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        v4 => v4,
    }
}
