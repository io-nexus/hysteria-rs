//! Connect to a paired device.

use hy2::{Client, ClientConfig, ServerVerify, Stage};
use hy_identity::{invite::InviteRealm, Invite, PairingRecord, PairingStore};
use hy_nat::{Family, MuxSocket, MuxSocketConfig, PunchConfig};
use hy_realm::{RealmConnectConfig, RendezvousClient};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteKind {
    Direct,
    Realms,
    Signaling,
}

impl std::fmt::Display for RouteKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            RouteKind::Direct => "direct",
            RouteKind::Realms => "realms",
            RouteKind::Signaling => "signaling",
        })
    }
}

/// Which routes to try.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteMode {
    /// Try every configured route in parallel, first success wins; fall
    /// back only on network failures.
    Auto,
    /// Only direct addresses.
    Direct,
    /// Only Realms; never falls back.
    Realms,
}

/// Realm discovery details, with the token resolved.
#[derive(Clone)]
pub struct RealmTarget {
    pub base_url: String,
    pub token: String,
    pub name: String,
}

impl std::fmt::Debug for RealmTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealmTarget").field("base_url", &self.base_url).finish_non_exhaustive()
    }
}

/// Everything needed to reach and verify one server.
#[derive(Clone)]
pub struct Target {
    pub device_id: String,
    pub cert_sha256: [u8; 32],
    pub auth: String,
    pub sni: String,
    pub direct: Vec<String>,
    pub realm: Option<RealmTarget>,
    pub stun_servers: Vec<String>,
    pub salamander: Option<String>,
    pub punch_timeout: Duration,
    pub family: Family,
    pub host_candidates: bool,
    /// Bind the local UDP socket to this port (0 = random).
    pub local_port: u16,
    pub quic: hy2::QuicConfig,
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target").field("device_id", &self.device_id).field("direct", &self.direct).field("realm", &self.realm).finish_non_exhaustive()
    }
}

impl Target {
    /// Resolve a stored pairing (secrets come from the local store).
    pub fn from_pairing(store: &PairingStore, rec: &PairingRecord) -> Result<Target, hy_identity::IdentityError> {
        let realm = if let Some(d) = &rec.discovery {
            Some(InviteRealm { scheme: d.scheme.clone(), host: d.host.clone(), port: d.port, token: store.resolve(&d.token_ref)?.0, name: d.name.clone() })
        } else { None };
        Self::from_invite(&Invite {
            v: 1, server_device_id: rec.device_id.clone(), server_label: rec.label.clone(),
            cert_sha256: rec.trust.certificate_sha256.clone(), realm, direct: rec.direct.clone(),
            auth: store.resolve(&rec.auth_ref)?.0, client_device_id: rec.client_device_id.clone(), stun: rec.stun.clone(),
            salamander: rec.salamander_ref.as_ref().map(|r| store.resolve(r).map(|s| s.0)).transpose()?,
        })
    }

    /// Construct an ephemeral target without writing client credentials to disk.
    pub fn from_invite(inv: &Invite) -> Result<Target, hy_identity::IdentityError> {
        let pin: [u8; 32] = hex::decode(&inv.cert_sha256).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| hy_identity::IdentityError::Invalid("bad certificate fingerprint in pairing".into()))?;
        let realm = inv.realm.as_ref().map(|d| {
            let http = if d.scheme == "realm+http" { "http" } else { "https" };
            let host = if d.host.contains(':') { format!("[{}]", d.host) } else { d.host.clone() };
            RealmTarget { base_url: format!("{http}://{host}:{}", d.port), token: d.token.clone(), name: d.name.clone() }
        });
        Ok(Target {
            device_id: inv.server_device_id.clone(),
            cert_sha256: pin,
            auth: inv.auth.clone(),
            sni: hy2::tls::DEVICE_SNI.into(),
            direct: inv.direct.clone(),
            realm,
            stun_servers: if inv.stun.is_empty() { hy_nat::stun::DEFAULT_SERVERS.iter().map(|s| s.to_string()).collect() } else { inv.stun.clone() },
            salamander: inv.salamander.clone(),
            punch_timeout: Duration::from_secs(10),
            family: Family::Any,
            host_candidates: true,
            local_port: 0,
            quic: hy2::QuicConfig::default(),
        })
    }

    fn client_config(&self) -> ClientConfig {
        let mut c = ClientConfig::new(self.sni.clone(), ServerVerify::Pin(self.cert_sha256), self.auth.clone());
        c.quic = self.quic.clone();
        c
    }
}

/// A route attempt that failed.
#[derive(Debug, Clone)]
pub struct Attempt {
    pub route: RouteKind,
    /// "stun", "rendezvous", "punch", "quic", "tls", "auth"...
    pub stage: String,
    pub error: String,
}

#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    /// The server presented a certificate other than the pinned one. Never
    /// retried on another route.
    #[error("server certificate does not match the pairing: {0}")]
    Trust(String),
    /// The server rejected our credential (revoked or wrong). Never
    /// retried on another route.
    #[error("server rejected our credential: {0}")]
    Unauthorized(String),
    #[error("no route worked: {}", describe(.0))]
    Network(Vec<Attempt>),
    #[error("no route configured for this pairing in the requested mode")]
    NoRoute,
    #[error("cancelled")]
    Cancelled,
    #[error("configuration: {0}")]
    Config(String),
}

fn describe(a: &[Attempt]) -> String {
    a.iter().map(|x| format!("{} failed at {}: {}", x.route, x.stage, x.error)).collect::<Vec<_>>().join("; ")
}

/// What a successful connection used.
#[derive(Debug, Clone)]
pub struct RouteInfo {
    pub kind: RouteKind,
    pub peer: SocketAddr,
    pub elapsed: Duration,
    /// Routes that failed (network-level) before this one won.
    pub failed: Vec<Attempt>,
    /// For Realms: the hole-punch evidence.
    pub punch: Option<PunchEvidence>,
}

#[derive(Debug, Clone)]
pub struct PunchEvidence {
    pub local_candidates: Vec<SocketAddr>,
    pub peer_candidates: Vec<SocketAddr>,
    pub first_packet: String,
    pub stun_ms: u128,
    pub rendezvous_ms: u128,
    pub punch_ms: u128,
}

pub struct Connected {
    pub client: Client,
    pub route: RouteInfo,
    /// The socket the session runs on.
    pub mux: Arc<MuxSocket>,
}

pub(crate) enum Fail {
    Fatal(LinkError),
    Net(Attempt),
}

fn classify(route: RouteKind, e: hy2::Error) -> Fail {
    match e.stage() {
        Stage::Tls => Fail::Fatal(LinkError::Trust(e.to_string())),
        Stage::Auth => Fail::Fatal(LinkError::Unauthorized(e.to_string())),
        s => Fail::Net(Attempt { route, stage: format!("{s:?}").to_lowercase(), error: e.to_string() }),
    }
}

async fn new_mux(t: &Target, v6: bool) -> Result<Arc<MuxSocket>, Fail> {
    let salamander = t.salamander.as_deref().map(hy2_proto::salamander::Salamander::new).transpose().map_err(|e| Fail::Fatal(LinkError::Config(e.to_string())))?;
    let bind: SocketAddr = if v6 { format!("[::]:{}", t.local_port) } else { format!("0.0.0.0:{}", t.local_port) }.parse().unwrap();
    MuxSocket::bind(bind, MuxSocketConfig { salamander, ..Default::default() }).await.map_err(|e| Fail::Net(Attempt { route: RouteKind::Direct, stage: "socket".into(), error: e.to_string() }))
}

async fn try_direct(t: &Target, addr: String) -> Result<Connected, Fail> {
    let start = Instant::now();
    let peer = tokio::net::lookup_host(addr.as_str()).await.ok().and_then(|mut i| i.next()).ok_or_else(|| Fail::Net(Attempt { route: RouteKind::Direct, stage: "resolve".into(), error: format!("cannot resolve {addr}") }))?;
    let mux = new_mux(t, peer.is_ipv6()).await?;
    let client = Client::connect_with_socket(mux.quic_socket(), peer, &t.client_config()).await.map_err(|e| classify(RouteKind::Direct, e))?;
    Ok(Connected { client, route: RouteInfo { kind: RouteKind::Direct, peer, elapsed: start.elapsed(), failed: vec![], punch: None }, mux })
}

async fn try_realm(t: &Target, r: &RealmTarget) -> Result<Connected, Fail> {
    let start = Instant::now();
    let net = |stage: &str, e: String| Fail::Net(Attempt { route: RouteKind::Realms, stage: stage.into(), error: e });
    let mux = new_mux(t, t.family == Family::V6).await?;
    let rv = RendezvousClient::with_base(r.base_url.clone(), &r.token).map_err(|e| net("rendezvous", e.to_string()))?;
    let cfg = RealmConnectConfig { stun_servers: t.stun_servers.clone(), punch: PunchConfig { timeout: t.punch_timeout, family: t.family, ..Default::default() }, host_candidates: t.host_candidates, ..Default::default() };
    let out = hy_realm::connect(&mux, &rv, &r.name, &cfg).await.map_err(|e| {
        let stage = match e {
            hy_realm::ConnectError::Stun(_) => "stun",
            hy_realm::ConnectError::Rendezvous(_) | hy_realm::ConnectError::NoPeerAddresses => "rendezvous",
            hy_realm::ConnectError::Punch(_) => "punch",
        };
        net(stage, e.to_string())
    })?;
    let client = Client::connect_with_socket(mux.quic_socket(), out.peer, &t.client_config()).await.map_err(|e| classify(RouteKind::Realms, e))?;
    let punch = PunchEvidence {
        local_candidates: out.local_addrs,
        peer_candidates: out.peer_addrs,
        first_packet: format!("{:?}", out.packet_type),
        stun_ms: out.stun_time.as_millis(),
        rendezvous_ms: out.rendezvous_time.as_millis(),
        punch_ms: out.punch_time.as_millis(),
    };
    Ok(Connected { client, route: RouteInfo { kind: RouteKind::Realms, peer: out.peer, elapsed: start.elapsed(), failed: vec![], punch: Some(punch) }, mux })
}

/// Connect using the routes allowed by `mode`.
pub async fn connect(t: &Target, mode: RouteMode) -> Result<Connected, LinkError> {
    type Fut<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Result<Connected, Fail>> + Send + 'a>>;
    let mut futs: Vec<Fut> = Vec::new();
    if matches!(mode, RouteMode::Auto | RouteMode::Direct) {
        for a in &t.direct {
            futs.push(Box::pin(try_direct(t, a.clone())));
        }
    }
    if matches!(mode, RouteMode::Auto | RouteMode::Realms) {
        if let Some(r) = &t.realm {
            futs.push(Box::pin(try_realm(t, r)));
        }
    }
    if futs.is_empty() {
        return Err(LinkError::NoRoute);
    }
    race(futs).await
}

/// Like [`connect`], but stops as soon as `cancel` completes (for example
/// when the user presses Cancel). All sockets of the attempt are released.
pub async fn connect_until(t: &Target, mode: RouteMode, cancel: impl std::future::Future<Output = ()>) -> Result<Connected, LinkError> {
    tokio::select! {
        r = connect(t, mode) => r,
        _ = cancel => Err(LinkError::Cancelled),
    }
}

/// Run route attempts in parallel. First success wins; a trust or
/// authorization failure stops everything; network failures are collected.
pub(crate) async fn race(mut futs: Vec<std::pin::Pin<Box<dyn std::future::Future<Output = Result<Connected, Fail>> + Send + '_>>>) -> Result<Connected, LinkError> {
    let mut failed = Vec::new();
    while !futs.is_empty() {
        let (res, _idx, rest) = select_all(futs).await;
        futs = rest;
        match res {
            Ok(mut c) => {
                c.route.failed = failed;
                return Ok(c);
            }
            Err(Fail::Fatal(e)) => return Err(e),
            Err(Fail::Net(a)) => {
                tracing::debug!(route = %a.route, stage = %a.stage, error = %a.error, "route failed");
                failed.push(a);
            }
        }
    }
    Err(LinkError::Network(failed))
}

async fn select_all<F: std::future::Future + Unpin>(futs: Vec<F>) -> (F::Output, usize, Vec<F>) {
    struct SelectAll<F> {
        inner: Option<Vec<F>>,
    }
    impl<F: std::future::Future + Unpin> std::future::Future for SelectAll<F> {
        type Output = (F::Output, usize, Vec<F>);
        fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Self::Output> {
            let v = self.inner.as_mut().expect("polled after completion");
            for i in 0..v.len() {
                if let std::task::Poll::Ready(out) = std::pin::Pin::new(&mut v[i]).poll(cx) {
                    let mut v = self.inner.take().unwrap();
                    drop(v.remove(i));
                    return std::task::Poll::Ready((out, i, v));
                }
            }
            std::task::Poll::Pending
        }
    }
    SelectAll { inner: Some(futs) }.await
}

pub(crate) fn fail_net(route: RouteKind, stage: &str, error: String) -> Fail {
    Fail::Net(Attempt { route, stage: stage.into(), error })
}

pub(crate) use Fail as RouteFail;


pub(crate) fn classify_hy2(route: RouteKind, e: hy2::Error) -> Fail {
    classify(route, e)
}

pub(crate) async fn new_socket(t: &Target) -> Result<Arc<MuxSocket>, Fail> {
    new_mux(t, t.family == Family::V6).await
}
