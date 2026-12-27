//! Hysteria 2 wire formats.
//!
//! Everything here follows `PROTOCOL.md` of the official Hysteria repository
//! byte for byte, so the Rust client and server interoperate with the
//! official Go implementation.

pub mod auth;
pub mod padding;
pub mod salamander;
pub mod tcp;
pub mod udp;
pub mod varint;

/// Errors raised while decoding a Hysteria 2 message.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProtoError {
    #[error("unexpected end of message")]
    UnexpectedEof,
    #[error("protocol error: {0}")]
    Invalid(&'static str),
    #[error("varint value does not fit in 62 bits")]
    VarintOverflow,
}

/// HTTP/3 frame type used by the TCPRequest message.
pub const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;
pub const MAX_ADDRESS_LENGTH: usize = 2048;
pub const MAX_MESSAGE_LENGTH: usize = 2048;
pub const MAX_PADDING_LENGTH: usize = 4096;
/// Maximum QUIC datagram frame size advertised by Hysteria.
pub const MAX_DATAGRAM_FRAME_SIZE: u64 = 1200;
pub const MAX_UDP_SIZE: usize = 4096;
