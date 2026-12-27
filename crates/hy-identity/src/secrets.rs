//! A local secret store.
//!
//! Records on disk hold a [`SecretRef`] instead of the secret. The reference
//! only resolves on the machine (and user account) that stored the secret,
//! so copying a pairing record to another machine does not copy the
//! credential. The file backend keeps each secret in its own owner-only
//! file; an OS keychain backend can implement the same interface later.

use crate::fsutil::{read_optional, write_private_atomic};
use crate::IdentityError;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Opaque reference to a stored secret, e.g. `file:3f9a...`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Hash)]
#[serde(transparent)]
pub struct SecretRef(pub String);

impl std::fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretRef({})", self.0)
    }
}

/// Secret bytes that are wiped from Debug output.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(pub String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

pub trait SecretStore {
    fn put(&self, value: &str) -> Result<SecretRef, IdentityError>;
    fn get(&self, r: &SecretRef) -> Result<Secret, IdentityError>;
    fn delete(&self, r: &SecretRef) -> Result<(), IdentityError>;
}

#[derive(Debug, Clone)]
pub struct FileSecretStore {
    dir: PathBuf,
}

impl FileSecretStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        FileSecretStore { dir: dir.into() }
    }

    fn path(&self, r: &SecretRef) -> Result<PathBuf, IdentityError> {
        let id = r.0.strip_prefix("file:").ok_or_else(|| IdentityError::Invalid(format!("not a file secret reference: {}", r.0)))?;
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(IdentityError::Invalid("malformed secret reference".into()));
        }
        Ok(self.dir.join(format!("{id}.secret")))
    }
}

impl SecretStore for FileSecretStore {
    fn put(&self, value: &str) -> Result<SecretRef, IdentityError> {
        let r = SecretRef(format!("file:{}", crate::random_hex(16)));
        write_private_atomic(&self.path(&r)?, value.as_bytes())?;
        Ok(r)
    }

    fn get(&self, r: &SecretRef) -> Result<Secret, IdentityError> {
        let p = self.path(r)?;
        let b = read_optional(&p)?.ok_or_else(|| IdentityError::NotFound(format!("secret {} is not stored on this machine", r.0)))?;
        String::from_utf8(b).map(Secret).map_err(|_| IdentityError::Corrupt { path: p.display().to_string(), reason: "secret is not UTF-8".into() })
    }

    fn delete(&self, r: &SecretRef) -> Result<(), IdentityError> {
        let p = self.path(r)?;
        match std::fs::remove_file(&p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(IdentityError::Io { path: p.display().to_string(), source: e }),
        }
    }
}
