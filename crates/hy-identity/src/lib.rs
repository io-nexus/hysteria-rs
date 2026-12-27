//! Persistent identity for hysteria-rs devices.
//!
//! Three questions are kept apart, as in the design:
//!
//! | Question | Answered by | Lifetime |
//! |---|---|---|
//! | Which device am I talking to? | [`ServerIdentity`] (device ID bound to a TLS certificate fingerprint) and the client's [`PairingRecord`] | kept across restarts, rotated only on purpose |
//! | Where is it now? | the persisted random realm name; addresses are discovered fresh every time | name persisted, addresses refreshed |
//! | May I use it? | [`DeviceRegistry`] (one revocable credential per client) or a shared password | revocable per device, checked on every new connection |
//!
//! State lives in a private directory (`0700`), files are written
//! atomically, and an exclusive lock serialises initialisation so two
//! processes starting at once cannot create two identities. Existing state
//! that cannot be read is an error: it is never silently replaced.

pub mod devices;
pub mod fsutil;
pub mod invite;
pub mod pairing;
pub mod secrets;
pub mod server;

pub use devices::{DeviceRecord, DeviceRegistry, NewDevice};
pub use invite::Invite;
pub use pairing::{PairingRecord, PairingStore};
pub use secrets::{FileSecretStore, SecretRef};
pub use server::{InitOptions, RealmSettings, ServerIdentity};

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("io error on {path}: {source}")]
    Io { path: String, source: std::io::Error },
    #[error("state at {path} exists but cannot be used: {reason}. Refusing to overwrite it; fix or reset it explicitly")]
    Corrupt { path: String, reason: String },
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("certificate generation failed: {0}")]
    Cert(String),
    #[error("invite cannot be opened: wrong passphrase or damaged data")]
    InviteDecrypt,
    #[error("not found: {0}")]
    NotFound(String),
    #[error("the server certificate changed (pinned {pinned}, presented {presented}); refusing to trust it until the pairing is updated through a trusted channel")]
    CertificateMismatch { pinned: String, presented: String },
}

pub(crate) fn io_err(path: &std::path::Path) -> impl FnOnce(std::io::Error) -> IdentityError + '_ {
    move |source| IdentityError::Io { path: path.display().to_string(), source }
}

/// Random hex string of `bytes` random bytes.
pub fn random_hex(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut b);
    hex::encode(b)
}

/// Realm names accepted by the official rendezvous server's default
/// pattern and by the public service (6 to 64 characters, letters, digits,
/// `-` and `_`, starting with a letter or digit).
pub fn validate_realm_name(name: &str) -> Result<(), IdentityError> {
    let ok = (6..=64).contains(&name.len())
        && name.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        Err(IdentityError::Invalid("realm name must be 6-64 characters of letters, digits, '-' or '_', starting with a letter or digit".into()))
    }
}

/// A fresh realm name: 24 random bytes as 48 hex characters. It carries no
/// personal information and cannot be guessed.
pub fn generate_realm_name() -> String {
    random_hex(24)
}

/// The default per-user state directory for a role ("server" or "client").
pub fn default_state_dir(role: &str) -> Option<std::path::PathBuf> {
    directories::ProjectDirs::from("io", "io-nexus", "hysteria-rs").map(|p| p.data_local_dir().join(role))
}
