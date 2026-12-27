//! Hole punching over a channel the application already has.
//!
//! ByteFerry, a remote desktop tool or any other application often already
//! has an authenticated connection between the two devices, or to a common
//! server (HTTPS, WebSocket, ...). This module uses that channel instead of
//! a Realms rendezvous: the two sides exchange candidate addresses and the
//! per-attempt punch secret as small JSON messages over it, then punch and
//! run Hysteria 2 (TLS pin + device credential) on the punched socket.
//!
//! This is an extension of the Realms model, not the Realms protocol: no
//! rendezvous server is involved and official Hysteria peers do not speak
//! it.
//!
//! Every exchange is bound to one attempt: the offer names the sender and
//! the intended receiver, carries a random session ID and a timestamp, and
//! the answer must echo the session ID. The responder refuses offers for
//! another device, stale offers and offers it has already seen, so an old
//! or replayed request cannot trigger a punch, and two attempts cannot be
//! mixed up. The application channel is only borrowed: a failed attempt
//! leaves it open and usable.

use crate::client::{classify_hy2, fail_net, new_socket, race, Connected, LinkError, PunchEvidence, RouteFail, RouteInfo, RouteKind, Target};
use hy_nat::{punch, MuxSocket, PunchConfig, PunchMetadata};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Maximum clock difference / age accepted for an offer.
pub const MAX_OFFER_AGE: Duration = Duration::from_secs(60);

/// A message channel the application already has. Implement it over your
/// authenticated HTTPS long-poll, WebSocket, QUIC stream, ...
pub trait SignalChannel: Send + Sync {
    fn send(&self, msg: Vec<u8>) -> impl Future<Output = Result<(), SignalError>> + Send;
    fn recv(&self) -> impl Future<Output = Result<Vec<u8>, SignalError>> + Send;
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum SignalError {
    #[error("signal channel: {0}")]
    Channel(String),
    #[error("invalid signal message: {0}")]
    Invalid(String),
    #[error("offer is addressed to another device")]
    WrongDevice,
    #[error("offer is too old or from the future")]
    Stale,
    #[error("offer was already used")]
    Replay,
    #[error("answer does not belong to this attempt")]
    Mismatch,
    #[error("timed out waiting for the answer")]
    Timeout,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Offer {
    pub v: u32,
    pub kind: String,
    pub session: String,
    pub from_device: String,
    pub to_device: String,
    pub issued_at_ms: u64,
    pub addresses: Vec<String>,
    pub nonce: String,
    pub obfs: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Answer {
    pub v: u32,
    pub kind: String,
    pub session: String,
    pub from_device: String,
    pub to_device: String,
    pub addresses: Vec<String>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// The responder half, run by the side that serves (it owns the server's
/// shared socket).
pub struct Responder {
    sock: Arc<MuxSocket>,
    device_id: String,
    stun_servers: Vec<String>,
    stun_timeout: Duration,
    punch: PunchConfig,
    host_candidates: bool,
    seen: Mutex<HashMap<String, Instant>>,
}

impl Responder {
    pub fn new(sock: Arc<MuxSocket>, device_id: impl Into<String>, stun_servers: Vec<String>) -> Self {
        Responder { sock, device_id: device_id.into(), stun_servers, stun_timeout: Duration::from_secs(4), punch: PunchConfig::default(), host_candidates: true, seen: Mutex::new(HashMap::new()) }
    }

    pub fn with_punch_config(mut self, p: PunchConfig) -> Self {
        self.punch = p;
        self
    }

    pub fn with_host_candidates(mut self, on: bool) -> Self {
        self.host_candidates = on;
        self
    }

    /// Validate an offer received over the application channel and return
    /// the answer to send back. The punch runs in the background on the
    /// server socket; QUIC on that socket then accepts the client.
    pub async fn handle_offer(&self, raw: &[u8]) -> Result<Vec<u8>, SignalError> {
        let offer: Offer = serde_json::from_slice(raw).map_err(|e| SignalError::Invalid(e.to_string()))?;
        if offer.v != 1 || offer.kind != "offer" || offer.session.len() < 16 {
            return Err(SignalError::Invalid("not an offer".into()));
        }
        if offer.to_device != self.device_id {
            return Err(SignalError::WrongDevice);
        }
        let now = now_ms();
        if offer.issued_at_ms + (MAX_OFFER_AGE.as_millis() as u64) < now || offer.issued_at_ms > now + MAX_OFFER_AGE.as_millis() as u64 {
            return Err(SignalError::Stale);
        }
        {
            let mut seen = self.seen.lock().unwrap();
            seen.retain(|_, t| t.elapsed() < MAX_OFFER_AGE * 3);
            if seen.insert(offer.session.clone(), Instant::now()).is_some() {
                return Err(SignalError::Replay);
            }
        }
        let meta = PunchMetadata { nonce: offer.nonce.clone(), obfs: offer.obfs.clone() };
        meta.decode().map_err(|e| SignalError::Invalid(e.to_string()))?;
        let peers: Vec<SocketAddr> = offer.addresses.iter().filter_map(|a| a.parse().ok()).collect();
        if peers.is_empty() {
            return Err(SignalError::Invalid("offer has no usable addresses".into()));
        }
        let local = gather(&self.sock, &self.stun_servers, self.stun_timeout, self.punch.family, self.host_candidates).await.unwrap_or_default();
        if local.is_empty() {
            return Err(SignalError::Channel("STUN discovery failed on the server socket".into()));
        }
        let (sock, cfg, attempt) = (self.sock.clone(), self.punch.clone(), meta.short_id());
        let local2 = local.clone();
        tokio::spawn(async move {
            match punch(&sock, &local2, &peers, &meta, &cfg).await {
                Ok(r) => tracing::info!(%attempt, peer = %r.peer, "signaling punch succeeded"),
                Err(e) => tracing::warn!(%attempt, error = %e, "signaling punch failed"),
            }
        });
        let answer = Answer { v: 1, kind: "answer".into(), session: offer.session, from_device: self.device_id.clone(), to_device: offer.from_device, addresses: local.iter().map(|a| a.to_string()).collect() };
        Ok(serde_json::to_vec(&answer).expect("serialize answer"))
    }
}

async fn gather(sock: &MuxSocket, servers: &[String], timeout: Duration, family: hy_nat::Family, host: bool) -> Result<Vec<SocketAddr>, hy_nat::NatError> {
    let mut addrs = sock.stun_discover(servers, timeout, family).await?;
    if host {
        if let Some(first) = addrs.first().copied() {
            if let Some(h) = hy_realm::connect::host_candidate(sock, first) {
                if !addrs.contains(&h) {
                    addrs.push(h);
                }
            }
        }
    }
    addrs.truncate(8);
    Ok(addrs)
}

/// Options for the initiating side.
#[derive(Debug, Clone)]
pub struct SignalConnect {
    /// Our own device ID, as the responder knows it.
    pub my_device_id: String,
    pub answer_timeout: Duration,
}

/// Connect to `target` by exchanging candidates over `channel`. No
/// rendezvous is contacted. On failure the channel is left as it was.
pub async fn connect_via<C: SignalChannel>(target: &Target, channel: &C, opts: &SignalConnect) -> Result<Connected, LinkError> {
    race(vec![Box::pin(attempt(target, channel, opts))]).await
}

/// Try the existing-connection route alongside the routes of `mode`; the
/// first that works wins, and only network failures move on.
pub async fn connect_auto<C: SignalChannel>(target: &Target, channel: &C, opts: &SignalConnect, mode: crate::RouteMode) -> Result<Connected, LinkError> {
    let other = async {
        match crate::connect(target, mode).await {
            Ok(c) => Ok(c),
            Err(LinkError::Trust(e)) => Err(RouteFail::Fatal(LinkError::Trust(e))),
            Err(LinkError::Unauthorized(e)) => Err(RouteFail::Fatal(LinkError::Unauthorized(e))),
            Err(LinkError::Network(mut a)) => Err(RouteFail::Net(a.pop().unwrap_or(crate::client::Attempt { route: RouteKind::Realms, stage: "unknown".into(), error: "failed".into() }))),
            Err(e) => Err(RouteFail::Net(crate::client::Attempt { route: RouteKind::Direct, stage: "config".into(), error: e.to_string() })),
        }
    };
    race(vec![Box::pin(attempt(target, channel, opts)), Box::pin(other)]).await
}

async fn attempt<C: SignalChannel>(t: &Target, channel: &C, opts: &SignalConnect) -> Result<Connected, RouteFail> {
    let start = Instant::now();
    let r = RouteKind::Signaling;
    let mux = new_socket(t).await?;
    let t0 = Instant::now();
    let local = gather(&mux, &t.stun_servers, Duration::from_secs(4), t.family, t.host_candidates).await.map_err(|e| fail_net(r, "stun", e.to_string()))?;
    let stun_ms = t0.elapsed().as_millis();
    let meta = PunchMetadata::generate();
    let session = hy_identity::random_hex(16);
    let offer = Offer {
        v: 1,
        kind: "offer".into(),
        session: session.clone(),
        from_device: opts.my_device_id.clone(),
        to_device: t.device_id.clone(),
        issued_at_ms: now_ms(),
        addresses: local.iter().map(|a| a.to_string()).collect(),
        nonce: meta.nonce.clone(),
        obfs: meta.obfs.clone(),
    };
    let t1 = Instant::now();
    channel.send(serde_json::to_vec(&offer).expect("serialize offer")).await.map_err(|e| fail_net(r, "signal", e.to_string()))?;
    let answer = tokio::time::timeout(opts.answer_timeout, async {
        loop {
            let raw = channel.recv().await?;
            let Ok(a) = serde_json::from_slice::<Answer>(&raw) else { continue };
            // Ignore answers to other attempts instead of failing on them.
            if a.session != session {
                tracing::debug!("ignoring an answer for another attempt");
                continue;
            }
            if a.kind != "answer" || a.from_device != t.device_id || a.to_device != opts.my_device_id {
                return Err(SignalError::Mismatch);
            }
            return Ok(a);
        }
    })
    .await
    .map_err(|_| fail_net(r, "signal", SignalError::Timeout.to_string()))?
    .map_err(|e| fail_net(r, "signal", e.to_string()))?;
    let signal_ms = t1.elapsed().as_millis();
    let peers: Vec<SocketAddr> = answer.addresses.iter().filter_map(|a| a.parse().ok()).collect();
    if peers.is_empty() {
        return Err(fail_net(r, "signal", "answer has no usable addresses".into()));
    }
    let t2 = Instant::now();
    let p = punch(&mux, &local, &peers, &meta, &PunchConfig { timeout: t.punch_timeout, family: t.family, ..Default::default() }).await.map_err(|e| fail_net(r, "punch", e.to_string()))?;
    let punch_ms = t2.elapsed().as_millis();
    let mut cfg = hy2::ClientConfig::new(t.sni.clone(), hy2::ServerVerify::Pin(t.cert_sha256), t.auth.clone());
    cfg.quic = t.quic.clone();
    let client = hy2::Client::connect_with_socket(mux.quic_socket(), p.peer, &cfg).await.map_err(|e| classify_hy2(r, e))?;
    let evidence = PunchEvidence { local_candidates: local, peer_candidates: peers, first_packet: format!("{:?}", p.packet_type), stun_ms, rendezvous_ms: signal_ms, punch_ms };
    Ok(Connected { client, route: RouteInfo { kind: r, peer: p.peer, elapsed: start.elapsed(), failed: vec![], punch: Some(evidence) }, mux })
}

/// An in-memory channel pair, for tests and examples.
pub fn memory_pair() -> (MemoryChannel, MemoryChannel) {
    let (a_tx, a_rx) = tokio::sync::mpsc::channel(16);
    let (b_tx, b_rx) = tokio::sync::mpsc::channel(16);
    (MemoryChannel { tx: a_tx, rx: tokio::sync::Mutex::new(b_rx) }, MemoryChannel { tx: b_tx, rx: tokio::sync::Mutex::new(a_rx) })
}

pub struct MemoryChannel {
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
}

impl SignalChannel for MemoryChannel {
    async fn send(&self, msg: Vec<u8>) -> Result<(), SignalError> {
        self.tx.send(msg).await.map_err(|_| SignalError::Channel("closed".into()))
    }
    async fn recv(&self) -> Result<Vec<u8>, SignalError> {
        self.rx.lock().await.recv().await.ok_or_else(|| SignalError::Channel("closed".into()))
    }
}
