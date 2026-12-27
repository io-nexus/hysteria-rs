//! The client's pairing records: one per server it has paired with.

use crate::fsutil::{read_optional, write_private_atomic, DirLock};
use crate::invite::Invite;
use crate::secrets::{FileSecretStore, Secret, SecretRef, SecretStore};
use crate::IdentityError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Discovery {
    /// "realms"
    pub kind: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub name: String,
    pub token_ref: SecretRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trust {
    pub certificate_sha256: String,
}

/// A pairing record as stored on the client. It holds references to
/// secrets in the local store, never the secrets themselves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingRecord {
    pub version: u32,
    /// The server's device ID.
    pub device_id: String,
    pub label: String,
    #[serde(default)]
    pub discovery: Option<Discovery>,
    #[serde(default)]
    pub direct: Vec<String>,
    pub trust: Trust,
    pub auth_ref: SecretRef,
    #[serde(default)]
    pub client_device_id: Option<String>,
    #[serde(default)]
    pub stun: Vec<String>,
    #[serde(default)]
    pub salamander_ref: Option<SecretRef>,
}

pub struct PairingStore {
    dir: PathBuf,
}

/// How an import relates to an existing record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportOutcome {
    New,
    /// Same server and certificate; discovery or credentials refreshed.
    Updated,
    /// Certificate changed and `allow_cert_change` was set.
    CertificateReplaced,
}

impl PairingStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        PairingStore { dir: dir.into() }
    }

    pub fn secrets(&self) -> FileSecretStore {
        FileSecretStore::new(self.dir.join("secrets"))
    }

    fn record_path(&self, device_id: &str) -> Result<PathBuf, IdentityError> {
        if device_id.is_empty() || !device_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(IdentityError::Invalid("invalid device id".into()));
        }
        Ok(self.dir.join("peers").join(format!("{device_id}.json")))
    }

    pub fn get(&self, device_id: &str) -> Result<PairingRecord, IdentityError> {
        let p = self.record_path(device_id)?;
        let b = read_optional(&p)?.ok_or_else(|| IdentityError::NotFound(format!("no pairing for {device_id}")))?;
        serde_json::from_slice(&b).map_err(|e| IdentityError::Corrupt { path: p.display().to_string(), reason: e.to_string() })
    }

    pub fn list(&self) -> Result<Vec<PairingRecord>, IdentityError> {
        let dir = self.dir.join("peers");
        let mut out = Vec::new();
        let Ok(rd) = std::fs::read_dir(&dir) else { return Ok(out) };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(id) = name.strip_suffix(".json") {
                out.push(self.get(id)?);
            }
        }
        out.sort_by(|a, b| a.label.cmp(&b.label));
        Ok(out)
    }

    /// Store the secrets of an opened invite locally and write the record.
    /// A changed certificate fingerprint is refused unless
    /// `allow_cert_change` is set by an explicit, trusted update.
    pub fn import(&self, inv: &Invite, allow_cert_change: bool) -> Result<(PairingRecord, ImportOutcome), IdentityError> {
        let _l = DirLock::acquire(&self.dir)?;
        let existing = match self.get(&inv.server_device_id) {
            Ok(r) => Some(r),
            Err(IdentityError::NotFound(_)) => None,
            Err(e) => return Err(e),
        };
        let mut outcome = ImportOutcome::New;
        if let Some(old) = &existing {
            if old.trust.certificate_sha256 != inv.cert_sha256 {
                if !allow_cert_change {
                    return Err(IdentityError::CertificateMismatch { pinned: old.trust.certificate_sha256.clone(), presented: inv.cert_sha256.clone() });
                }
                outcome = ImportOutcome::CertificateReplaced;
            } else {
                outcome = ImportOutcome::Updated;
            }
        }
        let s = self.secrets();
        let discovery = match &inv.realm {
            Some(r) => Some(Discovery { kind: "realms".into(), scheme: r.scheme.clone(), host: r.host.clone(), port: r.port, name: r.name.clone(), token_ref: s.put(&r.token)? }),
            None => None,
        };
        let rec = PairingRecord {
            version: 1,
            device_id: inv.server_device_id.clone(),
            label: inv.server_label.clone(),
            discovery,
            direct: inv.direct.clone(),
            trust: Trust { certificate_sha256: inv.cert_sha256.clone() },
            auth_ref: s.put(&inv.auth)?,
            client_device_id: inv.client_device_id.clone(),
            stun: inv.stun.clone(),
            salamander_ref: inv.salamander.as_deref().map(|v| s.put(v)).transpose()?,
        };
        write_private_atomic(&self.record_path(&rec.device_id)?, &serde_json::to_vec_pretty(&rec).expect("serialize pairing"))?;
        if let Some(old) = existing {
            Self::delete_secrets(&s, &old);
        }
        Ok((rec, outcome))
    }

    fn delete_secrets(s: &FileSecretStore, r: &PairingRecord) {
        let _ = s.delete(&r.auth_ref);
        if let Some(d) = &r.discovery {
            let _ = s.delete(&d.token_ref);
        }
        if let Some(o) = &r.salamander_ref {
            let _ = s.delete(o);
        }
    }

    pub fn remove(&self, device_id: &str) -> Result<(), IdentityError> {
        let _l = DirLock::acquire(&self.dir)?;
        let rec = self.get(device_id)?;
        Self::delete_secrets(&self.secrets(), &rec);
        let p = self.record_path(device_id)?;
        std::fs::remove_file(&p).map_err(crate::io_err(&p))
    }

    pub fn resolve(&self, r: &SecretRef) -> Result<Secret, IdentityError> {
        self.secrets().get(r)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}
