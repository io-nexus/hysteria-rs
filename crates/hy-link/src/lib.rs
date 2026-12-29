//! High-level API for applications (remote desktop, file transfer, port
//! forwarding): serve a device and connect to a paired device.
//!
//! Three entry points share one implementation:
//!
//! | Route | Needs | Module |
//! |---|---|---|
//! | Direct | a reachable UDP address | [`client`] |
//! | Realms | pairing data and a reachable rendezvous + STUN | [`client`], [`server`] |
//! | Existing connection | an authenticated channel the app already has | [`signaling`] |
//!
//! Only network failures move on to another route. A certificate that does
//! not match the pin, a rejected credential or a cancellation ends the
//! attempt at once.

pub mod auth;
pub mod bootstrap;
pub mod client;
pub mod server;
pub mod signaling;

pub use client::{connect, connect_until, Connected, LinkError, RouteKind, RouteMode, Target};
pub use server::{serve, RunningServer, ServeOptions};
