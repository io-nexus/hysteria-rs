//! Serve a device: one UDP socket for direct clients, Realms punching and
//! QUIC.

use crate::auth::{DeviceAuth, SharedPolicy};
use hy2::server::PasswordAuth;
use hy_identity::server::AuthMode;
use hy_identity::secrets::SecretStore;
use hy_identity::{DeviceRegistry, ServerIdentity};
use hy_nat::{Family, MuxSocket, MuxSocketConfig, PunchConfig};
use hy_realm::{RealmServer, RealmServerConfig, RendezvousClient};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct ServeOptions {
    /// Local UDP address. Port 0 picks a random port (normal for Realms).
    pub listen: SocketAddr,
    /// Register on the rendezvous configured in the identity.
    pub realm: bool,
    pub stun_servers: Vec<String>,
    pub punch_timeout: Duration,
    pub family: Family,
    pub host_candidates: bool,
    pub salamander: Option<String>,
    /// Allowed targets in shared-password mode.
    pub shared_allow: Vec<String>,
    pub quic: hy2::QuicConfig,
    pub max_connections: Option<usize>,
    pub disable_udp: bool,
    pub heartbeat_interval: Option<Duration>,
}

impl Default for ServeOptions {
    fn default() -> Self {
        ServeOptions {
            listen: "0.0.0.0:0".parse().unwrap(),
            realm: true,
            stun_servers: hy_nat::stun::DEFAULT_SERVERS.iter().map(|s| s.to_string()).collect(),
            punch_timeout: Duration::from_secs(10),
            family: Family::Any,
            host_candidates: true,
            salamander: None,
            shared_allow: Vec::new(),
            quic: hy2::QuicConfig::default(),
            max_connections: None,
            disable_udp: false,
            heartbeat_interval: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("identity: {0}")]
    Identity(#[from] hy_identity::IdentityError),
    #[error("socket: {0}")]
    Io(#[from] std::io::Error),
    #[error("server: {0}")]
    Hy2(#[from] hy2::Error),
    #[error("configuration: {0}")]
    Config(String),
}

#[derive(Default, Serialize, Deserialize)]
struct RuntimeFile {
    #[serde(default)]
    realm_session_ref: Option<hy_identity::SecretRef>,
}

pub struct RunningServer {
    pub mux: Arc<MuxSocket>,
    pub server: Arc<hy2::Server>,
    pub realm: Option<RealmServer>,
    pub devices: Option<Arc<DeviceRegistry>>,
    task: tokio::task::JoinHandle<()>,
}

impl RunningServer {
    /// A responder for hole punching over the application's own channel,
    /// on this server's socket.
    pub fn signal_responder(&self, device_id: &str, stun_servers: Vec<String>) -> crate::signaling::Responder {
        crate::signaling::Responder::new(self.mux.clone(), device_id, stun_servers)
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.mux.local_addr()
    }

    /// Deregister from the rendezvous and stop.
    pub async fn shutdown(self) {
        if let Some(r) = self.realm {
            r.shutdown().await;
        }
        self.server.close();
        self.task.abort();
        let _ = self.task.await;
    }
}

fn load_runtime(id: &ServerIdentity) -> Option<String> {
    let raw = std::fs::read(id.runtime_path()).ok()?;
    let rt: RuntimeFile = serde_json::from_slice(&raw).ok()?;
    id.secrets().get(rt.realm_session_ref.as_ref()?).ok().map(|s| s.expose().to_string())
}

fn store_runtime(id: &ServerIdentity, session: Option<&str>) {
    let secrets = id.secrets();
    let old: RuntimeFile = std::fs::read(id.runtime_path()).ok().and_then(|r| serde_json::from_slice(&r).ok()).unwrap_or_default();
    if let Some(r) = &old.realm_session_ref {
        let _ = secrets.delete(r);
    }
    let rt = RuntimeFile { realm_session_ref: session.and_then(|s| secrets.put(s).ok()) };
    if let Err(e) = hy_identity::fsutil::write_private_atomic(&id.runtime_path(), &serde_json::to_vec(&rt).unwrap()) {
        tracing::warn!(error = %e, "could not persist realm session");
    }
}

/// Start serving with a persistent identity.
pub async fn serve(
    identity: &ServerIdentity,
    opts: ServeOptions,
) -> Result<RunningServer, ServeError> {
    serve_with_proxy(identity, opts, None).await
}

/// Add an independent password proxy on the device's UDP socket, without
/// registering a second realm or sharing device credentials with the proxy.
pub async fn serve_with_proxy(
    identity: &ServerIdentity,
    opts: ServeOptions,
    proxy: Option<hy2::ServerConfig>,
) -> Result<RunningServer, ServeError> {
    if proxy.is_some()
        && (identity.auth_mode() != AuthMode::Devices
            || opts.salamander.is_some()
            || !opts.shared_allow.is_empty())
    {
        return Err(ServeError::Config(
            "a shared proxy requires device authentication without obfs or shared allow rules"
                .into(),
        ));
    }
    let salamander = opts
        .salamander
        .as_deref()
        .map(hy2_proto::salamander::Salamander::new)
        .transpose()
        .map_err(|e| ServeError::Config(e.to_string()))?;
    let mux = MuxSocket::bind(
        opts.listen,
        MuxSocketConfig {
            salamander,
            ..Default::default()
        },
    )
    .await?;
    let chain = vec![CertificateDer::from(
        pem_der(identity.cert_pem(), "CERTIFICATE")
            .ok_or_else(|| ServeError::Config("certificate unreadable".into()))?,
    )];
    let key = PrivateKeyDer::try_from(
        pem_der(identity.key_pem().expose(), "PRIVATE KEY")
            .ok_or_else(|| ServeError::Config("key unreadable".into()))?,
    )
    .map_err(|e| ServeError::Config(e.to_string()))?;

    let (authenticator, policy, devices): (Arc<dyn hy2::Authenticator>, Arc<dyn hy2::ConnectPolicy>, _) = match identity.auth_mode() {
        AuthMode::Devices => {
            let reg = Arc::new(DeviceRegistry::open(identity.devices_path()));
            let a = DeviceAuth(reg.clone());
            (Arc::new(a.clone()), Arc::new(a), Some(reg))
        }
        AuthMode::Password => {
            let pw = identity.shared_password()?.ok_or_else(|| ServeError::Config("password mode without a stored password".into()))?;
            (Arc::new(PasswordAuth(pw.expose().to_string())), Arc::new(SharedPolicy(opts.shared_allow.clone())), None)
        }
    };
    let mut cfg = hy2::ServerConfig::new(chain, key, authenticator);
    cfg.policy = policy;
    cfg.quic = opts.quic.clone();
    cfg.max_connections = opts.max_connections;
    cfg.disable_udp = opts.disable_udp;
    let server = Arc::new(hy2::Server::with_socket_and_proxy(
        cfg,
        mux.quic_socket(),
        proxy,
    )?);

    let realm = match (opts.realm, identity.realm()) {
        (true, Some(r)) => {
            let token = identity.realm_token()?.ok_or_else(|| ServeError::Config("realm token missing".into()))?;
            let http = if r.scheme == "realm+http" { "http" } else { "https" };
            let host = if r.host.contains(':') { format!("[{}]", r.host) } else { r.host.clone() };
            let rv = RendezvousClient::with_base(format!("{http}://{host}:{}", r.port), token.expose()).map_err(|e| ServeError::Config(e.to_string()))?;
            let rcfg = RealmServerConfig {
                stun_servers: opts.stun_servers.clone(),
                punch: PunchConfig { timeout: opts.punch_timeout, family: opts.family, ..Default::default() },
                host_candidates: opts.host_candidates,
                previous_session: load_runtime(identity),
                heartbeat_interval: opts.heartbeat_interval,
                ..Default::default()
            };
            let id2 = identity.clone();
            Some(RealmServer::start(mux.clone(), rv, r.name.clone(), rcfg, move |s| store_runtime(&id2, s)))
        }
        (true, None) => {
            tracing::info!("no Realms rendezvous configured");
            None
        }
        _ => None,
    };
    let (s, registry) = (server.clone(), devices.clone());
    let task = tokio::spawn(async move {
        let Some(reg) = registry else { return s.serve().await };
        let sessions = s.sessions();
        let mut t = tokio::time::interval(Duration::from_secs(1));
        // Keep the revocation watcher scoped to the accept loop.
        let watch = async {
            loop {
                t.tick().await;
                for id in sessions.identities() {
                    if !reg.is_active(&id) {
                        let n = sessions.disconnect(&id);
                        tracing::info!(device = %id, connections = n, "device revoked; closed its connections");
                    }
                }
            }
        };
        tokio::select! { _ = s.serve() => {}, _ = watch => {} }
    });
    Ok(RunningServer { mux, server, realm, devices, task })
}

pub(crate) fn pem_der(pem: &str, label: &str) -> Option<Vec<u8>> {
    use rustls_pki_types::pem::PemObject;
    match label {
        "CERTIFICATE" => CertificateDer::from_pem_slice(pem.as_bytes()).ok().map(|c| c.to_vec()),
        _ => PrivateKeyDer::from_pem_slice(pem.as_bytes()).ok().map(|k| k.secret_der().to_vec()),
    }
}
