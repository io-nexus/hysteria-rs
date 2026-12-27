//! Pairing invites: everything a client needs, produced on the server.
//!
//! An invite is sealed with a passphrase (Argon2id key derivation,
//! ChaCha20-Poly1305). The sealed text and the passphrase are meant to
//! travel separately; never store both in the same unprotected file. The
//! server's private key is never part of an invite.

use crate::IdentityError;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};

const PREFIX: &str = "hyinv1.";
const AAD: &[u8] = b"hysteria-rs invite v1";
const PASSPHRASE_ALPHABET: &[u8] = b"23456789abcdefghjkmnpqrstuvwxyz";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteRealm {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub name: String,
    pub token: String,
}

/// The plaintext of an invite. Debug output hides the secrets.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invite {
    pub v: u32,
    pub server_device_id: String,
    /// Label for the user, chosen by the operator.
    pub server_label: String,
    pub cert_sha256: String,
    #[serde(default)]
    pub realm: Option<InviteRealm>,
    /// Known-reachable UDP addresses for direct connections.
    #[serde(default)]
    pub direct: Vec<String>,
    /// The Hysteria `auth` string for this client.
    pub auth: String,
    /// The client's own device ID in device mode.
    #[serde(default)]
    pub client_device_id: Option<String>,
    #[serde(default)]
    pub stun: Vec<String>,
    #[serde(default)]
    pub salamander: Option<String>,
}

impl std::fmt::Debug for Invite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Invite")
            .field("server_device_id", &self.server_device_id)
            .field("server_label", &self.server_label)
            .field("cert_sha256", &self.cert_sha256)
            .field("realm", &self.realm.as_ref().map(|r| format!("{}://{}:{}/<name>", r.scheme, r.host, r.port)))
            .field("direct", &self.direct)
            .field("client_device_id", &self.client_device_id)
            .finish_non_exhaustive()
    }
}

/// A random passphrase of 25 characters (about 124 bits) in groups of 5.
pub fn generate_passphrase() -> String {
    let mut rng = rand::thread_rng();
    let chars: Vec<char> = (0..25).map(|_| PASSPHRASE_ALPHABET[rng.gen_range(0..PASSPHRASE_ALPHABET.len())] as char).collect();
    chars.chunks(5).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join("-")
}

fn derive_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32], IdentityError> {
    let params = argon2::Params::new(19 * 1024, 2, 1, Some(32)).map_err(|e| IdentityError::Invalid(e.to_string()))?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = [0u8; 32];
    a.hash_password_into(passphrase.trim().as_bytes(), salt, &mut key).map_err(|e| IdentityError::Invalid(e.to_string()))?;
    Ok(key)
}

impl Invite {
    pub fn seal(&self, passphrase: &str) -> Result<String, IdentityError> {
        if passphrase.trim().len() < 12 {
            return Err(IdentityError::Invalid("passphrase must be at least 12 characters".into()));
        }
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut salt);
        rand::thread_rng().fill_bytes(&mut nonce);
        let key = derive_key(passphrase, &salt)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let pt = serde_json::to_vec(self).expect("serialize invite");
        let ct = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: &pt, aad: AAD }).map_err(|_| IdentityError::Invalid("encryption failed".into()))?;
        let mut blob = Vec::with_capacity(28 + ct.len());
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ct);
        Ok(format!("{PREFIX}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(blob)))
    }

    pub fn open(sealed: &str, passphrase: &str) -> Result<Invite, IdentityError> {
        let body = sealed.trim().strip_prefix(PREFIX).ok_or_else(|| IdentityError::Invalid("not a hysteria-rs invite".into()))?;
        let blob = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(body).map_err(|_| IdentityError::InviteDecrypt)?;
        if blob.len() < 28 + 16 {
            return Err(IdentityError::InviteDecrypt);
        }
        let key = derive_key(passphrase, &blob[..16])?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let pt = cipher.decrypt(Nonce::from_slice(&blob[16..28]), Payload { msg: &blob[28..], aad: AAD }).map_err(|_| IdentityError::InviteDecrypt)?;
        let inv: Invite = serde_json::from_slice(&pt).map_err(|_| IdentityError::InviteDecrypt)?;
        if inv.v != 1 {
            return Err(IdentityError::Invalid(format!("unsupported invite version {}", inv.v)));
        }
        Ok(inv)
    }
}
