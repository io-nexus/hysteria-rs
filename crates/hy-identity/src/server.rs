//! The server's persistent identity.

use crate::fsutil::{back_up, ensure_private_dir, now_unix, read_optional, write_private_atomic, DirLock};
use crate::secrets::{FileSecretStore, Secret, SecretRef, SecretStore};
use crate::{generate_realm_name, random_hex, validate_realm_name, IdentityError};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const VERSION: u32 = 1;

/// How clients authenticate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    /// One credential per client device (`<device-id>:<secret>`, the
    /// official `userpass` format). Devices can be revoked one by one.
    #[default]
    Devices,
    /// One shared password (official `password` format). Revoking it locks
    /// out every client at once; it is not device-level authentication.
    Password,
}

/// Where the rendezvous server is. The token itself is kept in the secret
/// store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmSettings {
    /// "realm" (HTTPS) or "realm+http" (development only).
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub name: String,
    pub token_ref: SecretRef,
}

#[derive(Debug, Clone, Default)]
pub struct InitOptions {
    /// DNS names / IPs put into the self-signed certificate. Clients pin the
    /// fingerprint, so these only matter for SNI.
    pub cert_names: Vec<String>,
    /// Rendezvous to use: (scheme, host, port, token). `None` = direct mode
    /// only, a realm can be configured later.
    pub realm_server: Option<(String, String, u16, String)>,
    /// A fixed realm name instead of a random one.
    pub realm_name: Option<String>,
    pub auth_mode: AuthMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IdentityFile {
    version: u32,
    device_id: String,
    created_at: u64,
    cert_sha256: String,
    #[serde(default)]
    previous_cert_sha256: Vec<String>,
    realm_name: String,
    #[serde(default)]
    realm: Option<RealmSettings>,
    auth_mode: AuthMode,
    #[serde(default)]
    password_ref: Option<SecretRef>,
}

/// A loaded server identity.
#[derive(Debug, Clone)]
pub struct ServerIdentity {
    dir: PathBuf,
    file: IdentityFile,
    cert_pem: String,
    key_pem: Secret,
    /// True when this call created the identity.
    pub created: bool,
}

fn pem_body(pem: &str, label: &str) -> Option<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem.find(&begin)? + begin.len();
    let stop = pem[start..].find(&end)? + start;
    let b64: String = pem[start..stop].chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD.decode(b64).ok()
}

/// SHA-256 of the first certificate in a PEM string.
pub fn cert_pem_sha256(cert_pem: &str) -> Option<[u8; 32]> {
    Some(Sha256::digest(pem_body(cert_pem, "CERTIFICATE")?).into())
}

fn generate_cert(names: &[String]) -> Result<(String, String), IdentityError> {
    let names = if names.is_empty() { vec!["hysteria".to_string()] } else { names.to_vec() };
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| IdentityError::Cert(e.to_string()))?;
    let mut params = rcgen::CertificateParams::new(names).map_err(|e| IdentityError::Cert(e.to_string()))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    params.not_after = rcgen::date_time_ymd(2124, 1, 1);
    let cert = params.self_signed(&key).map_err(|e| IdentityError::Cert(e.to_string()))?;
    Ok((cert.pem(), key.serialize_pem()))
}

fn check_key_matches(cert_pem: &str, key_pem: &str) -> Result<(), String> {
    let key = rcgen::KeyPair::from_pem(key_pem).map_err(|e| format!("private key unreadable: {e}"))?;
    let cert = pem_body(cert_pem, "CERTIFICATE").ok_or("certificate unreadable")?;
    let spki = key.public_key_der();
    if cert.windows(spki.len()).any(|w| w == spki.as_slice()) {
        Ok(())
    } else {
        Err("private key does not belong to the certificate".into())
    }
}

impl ServerIdentity {
    fn identity_path(dir: &Path) -> PathBuf {
        dir.join("identity.json")
    }
    fn cert_path(dir: &Path) -> PathBuf {
        dir.join("tls").join("cert.pem")
    }
    fn key_path(dir: &Path) -> PathBuf {
        dir.join("tls").join("key.pem")
    }

    pub fn secrets(&self) -> FileSecretStore {
        FileSecretStore::new(self.dir.join("secrets"))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Load the identity in `dir`, creating it on first use. Concurrent
    /// callers are serialised by a lock file; all of them see the same
    /// identity.
    pub fn load_or_create(dir: &Path, opts: &InitOptions) -> Result<ServerIdentity, IdentityError> {
        let _lock = DirLock::acquire(dir)?;
        if Self::identity_path(dir).exists() {
            return Self::load_locked(dir);
        }
        Self::create_locked(dir, opts)
    }

    /// Load an existing identity; fails if there is none.
    pub fn load(dir: &Path) -> Result<ServerIdentity, IdentityError> {
        let _lock = DirLock::acquire(dir)?;
        Self::load_locked(dir)
    }

    fn load_locked(dir: &Path) -> Result<ServerIdentity, IdentityError> {
        let ip = Self::identity_path(dir);
        let raw = read_optional(&ip)?.ok_or_else(|| IdentityError::NotFound(format!("no identity in {}", dir.display())))?;
        let corrupt = |reason: String| IdentityError::Corrupt { path: ip.display().to_string(), reason };
        let file: IdentityFile = serde_json::from_slice(&raw).map_err(|e| corrupt(format!("invalid JSON: {e}")))?;
        if file.version != VERSION {
            return Err(corrupt(format!("unsupported version {}", file.version)));
        }
        let cp = Self::cert_path(dir);
        let kp = Self::key_path(dir);
        let cert_pem = read_optional(&cp)?.ok_or_else(|| IdentityError::Corrupt { path: cp.display().to_string(), reason: "certificate missing".into() })?;
        let key_pem = read_optional(&kp)?.ok_or_else(|| IdentityError::Corrupt { path: kp.display().to_string(), reason: "private key missing".into() })?;
        let cert_pem = String::from_utf8(cert_pem).map_err(|_| IdentityError::Corrupt { path: cp.display().to_string(), reason: "not UTF-8".into() })?;
        let key_pem = String::from_utf8(key_pem).map_err(|_| IdentityError::Corrupt { path: kp.display().to_string(), reason: "not UTF-8".into() })?;
        let fp = cert_pem_sha256(&cert_pem).ok_or_else(|| IdentityError::Corrupt { path: cp.display().to_string(), reason: "certificate unreadable".into() })?;
        if hex::encode(fp) != file.cert_sha256 {
            return Err(IdentityError::Corrupt { path: cp.display().to_string(), reason: "certificate does not match the recorded fingerprint".into() });
        }
        check_key_matches(&cert_pem, &key_pem).map_err(|reason| IdentityError::Corrupt { path: kp.display().to_string(), reason })?;
        Ok(ServerIdentity { dir: dir.to_path_buf(), file, cert_pem, key_pem: Secret(key_pem), created: false })
    }

    fn create_locked(dir: &Path, opts: &InitOptions) -> Result<ServerIdentity, IdentityError> {
        ensure_private_dir(dir)?;
        let realm_name = match &opts.realm_name {
            Some(n) => {
                validate_realm_name(n)?;
                n.clone()
            }
            None => generate_realm_name(),
        };
        let secrets = FileSecretStore::new(dir.join("secrets"));
        let realm = match &opts.realm_server {
            Some((scheme, host, port, token)) => {
                if scheme != "realm" && scheme != "realm+http" {
                    return Err(IdentityError::Invalid("realm scheme must be realm or realm+http".into()));
                }
                Some(RealmSettings { scheme: scheme.clone(), host: host.clone(), port: *port, name: realm_name.clone(), token_ref: secrets.put(token)? })
            }
            None => None,
        };
        let password_ref = match opts.auth_mode {
            AuthMode::Password => Some(secrets.put(&random_hex(32))?),
            AuthMode::Devices => None,
        };
        let (cert_pem, key_pem) = generate_cert(&opts.cert_names)?;
        let fp = cert_pem_sha256(&cert_pem).ok_or_else(|| IdentityError::Cert("generated certificate unreadable".into()))?;
        // Key and certificate first, identity.json last: an interrupted
        // first run leaves no identity.json and simply starts over.
        write_private_atomic(&Self::key_path(dir), key_pem.as_bytes())?;
        write_private_atomic(&Self::cert_path(dir), cert_pem.as_bytes())?;
        let file = IdentityFile {
            version: VERSION,
            device_id: format!("s-{}", random_hex(8)),
            created_at: now_unix(),
            cert_sha256: hex::encode(fp),
            previous_cert_sha256: Vec::new(),
            realm_name,
            realm,
            auth_mode: opts.auth_mode,
            password_ref,
        };
        Self::save_file(dir, &file)?;
        tracing::info!(device_id = %file.device_id, "created new server identity");
        Ok(ServerIdentity { dir: dir.to_path_buf(), file, cert_pem, key_pem: Secret(key_pem), created: true })
    }

    fn save_file(dir: &Path, file: &IdentityFile) -> Result<(), IdentityError> {
        let data = serde_json::to_vec_pretty(file).expect("serialize identity");
        write_private_atomic(&Self::identity_path(dir), &data)
    }

    /// Throw the identity away and create a new one. The old files are kept
    /// as backups. Every paired client must be paired again.
    pub fn reset(dir: &Path, opts: &InitOptions) -> Result<ServerIdentity, IdentityError> {
        let _lock = DirLock::acquire(dir)?;
        for p in [Self::identity_path(dir), dir.join("tls"), dir.join("devices.json"), dir.join("runtime.json")] {
            back_up(&p)?;
        }
        Self::create_locked(dir, opts)
    }

    /// Replace the TLS certificate, keeping the device ID, realm and
    /// credentials. Paired clients reject the new certificate until they
    /// receive the new fingerprint through a trusted channel.
    pub fn rotate_certificate(&mut self, names: &[String]) -> Result<(), IdentityError> {
        let _lock = DirLock::acquire(&self.dir)?;
        let (cert_pem, key_pem) = generate_cert(names)?;
        let fp = hex::encode(cert_pem_sha256(&cert_pem).ok_or_else(|| IdentityError::Cert("generated certificate unreadable".into()))?);
        back_up(&self.dir.join("tls"))?;
        write_private_atomic(&Self::key_path(&self.dir), key_pem.as_bytes())?;
        write_private_atomic(&Self::cert_path(&self.dir), cert_pem.as_bytes())?;
        let old = std::mem::replace(&mut self.file.cert_sha256, fp);
        self.file.previous_cert_sha256.push(old);
        Self::save_file(&self.dir, &self.file)?;
        self.cert_pem = cert_pem;
        self.key_pem = Secret(key_pem);
        Ok(())
    }

    /// Point the identity at a (new) rendezvous server. The realm name
    /// stays the same.
    pub fn set_realm_server(&mut self, scheme: &str, host: &str, port: u16, token: &str) -> Result<(), IdentityError> {
        if scheme != "realm" && scheme != "realm+http" {
            return Err(IdentityError::Invalid("realm scheme must be realm or realm+http".into()));
        }
        let _lock = DirLock::acquire(&self.dir)?;
        let secrets = self.secrets();
        if let Some(old) = &self.file.realm {
            secrets.delete(&old.token_ref)?;
        }
        self.file.realm = Some(RealmSettings { scheme: scheme.into(), host: host.into(), port, name: self.file.realm_name.clone(), token_ref: secrets.put(token)? });
        Self::save_file(&self.dir, &self.file)
    }

    pub fn device_id(&self) -> &str {
        &self.file.device_id
    }
    pub fn realm_name(&self) -> &str {
        &self.file.realm_name
    }
    pub fn realm(&self) -> Option<&RealmSettings> {
        self.file.realm.as_ref()
    }
    pub fn realm_token(&self) -> Result<Option<Secret>, IdentityError> {
        self.file.realm.as_ref().map(|r| self.secrets().get(&r.token_ref)).transpose()
    }
    pub fn auth_mode(&self) -> AuthMode {
        self.file.auth_mode
    }
    /// The shared password in [`AuthMode::Password`].
    pub fn shared_password(&self) -> Result<Option<Secret>, IdentityError> {
        self.file.password_ref.as_ref().map(|r| self.secrets().get(r)).transpose()
    }
    pub fn cert_sha256_hex(&self) -> &str {
        &self.file.cert_sha256
    }
    pub fn cert_sha256(&self) -> [u8; 32] {
        hex::decode(&self.file.cert_sha256).ok().and_then(|v| v.try_into().ok()).unwrap_or([0; 32])
    }
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }
    /// The private key PEM. Never log it or export it.
    pub fn key_pem(&self) -> &Secret {
        &self.key_pem
    }
    pub fn devices_path(&self) -> PathBuf {
        self.dir.join("devices.json")
    }
    /// Small runtime state (for example the rendezvous session) that may
    /// change on every start.
    pub fn runtime_path(&self) -> PathBuf {
        self.dir.join("runtime.json")
    }
}
