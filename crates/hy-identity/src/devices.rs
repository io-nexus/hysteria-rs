//! Per-device client credentials kept by the server.
//!
//! Each client gets an ID and a 256-bit secret. The client authenticates
//! with `<id>:<secret>`, which is exactly the official Hysteria `userpass`
//! format, so official clients work unchanged. The server stores only the
//! SHA-256 of the secret (it has 256 bits of entropy, so a slow hash adds
//! nothing). Revoking a device blocks its new connections and leaves the
//! others alone.

use crate::fsutil::{now_unix, read_optional, write_private_atomic, DirLock};
use crate::{random_hex, IdentityError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceRecord {
    pub id: String,
    /// Free-form label chosen by the operator, never sent anywhere.
    pub name: String,
    pub secret_sha256: String,
    pub created_at: u64,
    #[serde(default)]
    pub revoked_at: Option<u64>,
    /// Targets this device may reach through the server ("host:port",
    /// "*:port", "host:*" or "*"). Empty means nothing.
    #[serde(default)]
    pub allow: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct DevicesFile {
    version: u32,
    devices: Vec<DeviceRecord>,
}

/// Credential for a newly added device. `auth` is the string the client
/// sends; show it once and hand it over through a trusted channel.
pub struct NewDevice {
    pub id: String,
    pub auth: String,
}

impl std::fmt::Debug for NewDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewDevice").field("id", &self.id).field("auth", &"<redacted>").finish()
    }
}

/// The device list, reloaded from disk when the file changes so that a
/// running server picks up revocations immediately.
pub struct DeviceRegistry {
    path: PathBuf,
    cache: Mutex<(Option<SystemTime>, u64, Vec<DeviceRecord>)>,
}

fn hash(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Does `pattern` allow `target` ("host:port")?
pub fn target_allowed(patterns: &[String], target: &str) -> bool {
    let Some((host, port)) = target.rsplit_once(':') else { return false };
    let host = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    patterns.iter().any(|p| {
        if p == "*" {
            return true;
        }
        let Some((ph, pp)) = p.rsplit_once(':') else { return false };
        let ph = ph.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
        (ph == "*" || ph == host) && (pp == "*" || pp == port)
    })
}

impl DeviceRegistry {
    pub fn open(path: impl Into<PathBuf>) -> Self {
        DeviceRegistry { path: path.into(), cache: Mutex::new((None, 0, Vec::new())) }
    }

    fn lock_dir(&self) -> Result<DirLock, IdentityError> {
        DirLock::acquire(self.path.parent().unwrap_or(Path::new(".")))
    }

    fn read(&self) -> Result<DevicesFile, IdentityError> {
        match read_optional(&self.path)? {
            None => Ok(DevicesFile { version: 1, devices: Vec::new() }),
            Some(b) => serde_json::from_slice(&b).map_err(|e| IdentityError::Corrupt { path: self.path.display().to_string(), reason: e.to_string() }),
        }
    }

    fn write(&self, f: &DevicesFile) -> Result<(), IdentityError> {
        write_private_atomic(&self.path, &serde_json::to_vec_pretty(f).expect("serialize devices"))
    }

    /// Add a device and return its credential.
    pub fn add(&self, name: &str, allow: Vec<String>) -> Result<NewDevice, IdentityError> {
        let _l = self.lock_dir()?;
        let mut f = self.read()?;
        let id = format!("c-{}", random_hex(8));
        let secret = random_hex(32);
        f.devices.push(DeviceRecord { id: id.clone(), name: name.into(), secret_sha256: hash(&secret), created_at: now_unix(), revoked_at: None, allow });
        self.write(&f)?;
        Ok(NewDevice { auth: format!("{id}:{secret}"), id })
    }

    /// Revoke a device. Its existing connections are not cut by this call;
    /// new connections are refused.
    pub fn revoke(&self, id: &str) -> Result<(), IdentityError> {
        let _l = self.lock_dir()?;
        let mut f = self.read()?;
        let d = f.devices.iter_mut().find(|d| d.id == id).ok_or_else(|| IdentityError::NotFound(format!("device {id}")))?;
        if d.revoked_at.is_none() {
            d.revoked_at = Some(now_unix());
        }
        self.write(&f)
    }

    pub fn set_allow(&self, id: &str, allow: Vec<String>) -> Result<(), IdentityError> {
        let _l = self.lock_dir()?;
        let mut f = self.read()?;
        let d = f.devices.iter_mut().find(|d| d.id == id).ok_or_else(|| IdentityError::NotFound(format!("device {id}")))?;
        d.allow = allow;
        self.write(&f)
    }

    pub fn list(&self) -> Result<Vec<DeviceRecord>, IdentityError> {
        Ok(self.read()?.devices)
    }

    fn current(&self) -> Vec<DeviceRecord> {
        let meta = std::fs::metadata(&self.path).ok();
        let mtime = meta.as_ref().and_then(|m| m.modified().ok());
        let len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let mut c = self.cache.lock().unwrap();
        if c.0 != mtime || c.1 != len || mtime.is_none() {
            match self.read() {
                Ok(f) => *c = (mtime, len, f.devices),
                Err(e) => {
                    // Fail closed: an unreadable list authorises nobody.
                    tracing::error!(error = %e, "device list unreadable; refusing all device logins");
                    *c = (mtime, len, Vec::new());
                }
            }
        }
        c.2.clone()
    }

    /// Check a `<id>:<secret>` auth string. Returns the device ID.
    pub fn verify(&self, auth: &str) -> Option<String> {
        let (id, secret) = auth.split_once(':')?;
        let id = id.to_ascii_lowercase();
        let want = hash(secret);
        self.current().into_iter().find(|d| d.id == id && d.revoked_at.is_none() && ct_eq(d.secret_sha256.as_bytes(), want.as_bytes())).map(|d| d.id)
    }

    /// Is `id` a known device that has not been revoked?
    pub fn is_active(&self, id: &str) -> bool {
        self.current().iter().any(|d| d.id == id && d.revoked_at.is_none())
    }

    /// May device `id` reach `target`?
    pub fn allows(&self, id: &str, target: &str) -> bool {
        self.current().iter().any(|d| d.id == id && d.revoked_at.is_none() && target_allowed(&d.allow, target))
    }
}
