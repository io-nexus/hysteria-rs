//! Hysteria 2 client and server built on [quinn].
//!
//! The client and server speak the official Hysteria 2 protocol: HTTP/3
//! authentication (`POST /auth`, status 233), TCP proxying over QUIC
//! streams (`0x401` TCPRequest) and UDP relay over QUIC datagrams. Both take
//! any [`quinn::AsyncUdpSocket`], so they can run on a socket that was just
//! hole-punched (see the `hy-nat` crate).

mod bbr;
pub mod client;
pub mod congestion;
pub mod h3;
pub mod qpack;
mod qpack_static;
pub mod server;
pub mod stream;
pub mod tls;
pub mod udp;

pub use client::{Client, ClientConfig, HandshakeInfo};
pub use quinn::ConnectionStats;
pub use server::{AllowAll, Authenticator, ConnectPolicy, Server, ServerConfig};
pub use stream::ProxyStream;
pub use tls::ServerVerify;

use std::time::Duration;

/// HTTP/3 error codes used when closing connections.
pub const CLOSE_OK: u32 = 0x100;
pub const CLOSE_PROTOCOL_ERROR: u32 = 0x101;

/// The stage a connection attempt failed in. Applications use this to
/// decide whether a fallback is allowed (network) or not (trust, auth).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Quic,
    Tls,
    Auth,
    Dial,
    Closed,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("QUIC connection failed: {0}")]
    Connect(String),
    #[error("TLS verification failed: {0}")]
    Tls(String),
    #[error("authentication rejected (HTTP status {0})")]
    Auth(u16),
    #[error("server could not reach target: {0}")]
    Dial(String),
    #[error("connection closed: {0}")]
    Closed(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

impl Error {
    pub fn stage(&self) -> Stage {
        match self {
            Error::Connect(_) | Error::Io(_) => Stage::Quic,
            Error::Tls(_) => Stage::Tls,
            Error::Auth(_) | Error::Protocol(_) => Stage::Auth,
            Error::Dial(_) => Stage::Dial,
            Error::Closed(_) => Stage::Closed,
        }
    }

    pub(crate) fn from_connection(e: quinn::ConnectionError) -> Error {
        use quinn::ConnectionError as C;
        match &e {
            C::TransportError(t) if t.code.to_string().contains("crypto") || format!("{t}").contains("certificate") => Error::Tls(e.to_string()),
            C::ConnectionClosed(c) if format!("{c}").contains("certificate") || format!("{c}").contains("crypto") => Error::Tls(e.to_string()),
            _ => Error::Connect(e.to_string()),
        }
    }
}

/// QUIC tuning shared by client and server.
#[derive(Debug, Clone)]
pub struct QuicConfig {
    /// Batch outbound UDP segments when supported. Some tunnel drivers silently drop batches.
    pub enable_gso: bool,
    pub max_idle_timeout: Duration,
    pub keep_alive: Option<Duration>,
    pub stream_receive_window: u32,
    pub receive_window: u32,
    /// Unacknowledged stream data per connection; None uses Quinn's default.
    pub send_window: Option<u32>,
    pub datagram_buffer: Option<usize>,
    pub max_incoming_streams: u32,
}

impl Default for QuicConfig {
    fn default() -> Self {
        // Mirrors the official defaults.
        QuicConfig {
            enable_gso: true,
            max_idle_timeout: Duration::from_secs(30),
            keep_alive: Some(Duration::from_secs(10)),
            stream_receive_window: 8 * 1024 * 1024,
            receive_window: 20 * 1024 * 1024,
            send_window: None,
            datagram_buffer: None,
            max_incoming_streams: 1024,
        }
    }
}

impl QuicConfig {
    pub(crate) fn transport(&self, cc: congestion::CongestionHandle) -> quinn::TransportConfig {
        let mut t = quinn::TransportConfig::default();
        t.enable_segmentation_offload(self.enable_gso);
        t.max_idle_timeout(Some(self.max_idle_timeout.try_into().expect("idle timeout")));
        t.keep_alive_interval(self.keep_alive);
        t.stream_receive_window(self.stream_receive_window.into());
        t.receive_window(self.receive_window.into());
        t.max_concurrent_bidi_streams(self.max_incoming_streams.into());
        t.max_concurrent_uni_streams(self.max_incoming_streams.min(16).into());
        if let Some(bytes) = self.send_window {
            t.send_window(bytes.into());
        }
        t.datagram_receive_buffer_size(Some(self.datagram_buffer.unwrap_or(4 * 1024 * 1024)));
        if let Some(bytes) = self.datagram_buffer {
            t.datagram_send_buffer_size(bytes);
        }
        t.congestion_controller_factory(congestion::Factory::new(cc));
        t
    }
}
