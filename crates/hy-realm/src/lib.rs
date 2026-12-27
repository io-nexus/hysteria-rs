//! Hysteria Realms: rendezvous client and punch orchestration.
//!
//! The rendezvous only introduces peers; it never relays traffic. A realm
//! name tells the rendezvous *which* registration to introduce you to; it
//! does not prove who is behind it. Trust comes from the TLS certificate
//! pin and Hysteria authentication that follow the punch.

pub mod addr;
pub mod client;
pub mod connect;
pub mod runtime;

pub use addr::RealmAddr;
pub use client::{RendezvousClient, StatusError};
pub use connect::{connect, ConnectError, ConnectOutcome, RealmConnectConfig};
pub use runtime::{RealmServer, RealmServerConfig, RealmStatus};

pub const DEFAULT_STUN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);
