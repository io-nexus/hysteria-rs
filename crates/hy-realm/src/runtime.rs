//! Server side: keep a realm registered and answer punch requests.

use crate::client::{Event, PunchEvent, RendezvousClient, RendezvousError};
use crate::connect::gather;
use hy_nat::{engine::punch_with_timeout_start, MuxSocket, PunchConfig};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const STUN_CACHE: Duration = Duration::from_secs(10);

#[cfg(test)]
mod tests;

#[derive(Debug, Clone)]
pub struct RealmServerConfig {
    pub stun_servers: Vec<String>,
    pub stun_timeout: Duration,
    pub punch: PunchConfig,
    /// Fixed heartbeat interval; `None` = half the TTL the rendezvous gives.
    pub heartbeat_interval: Option<Duration>,
    pub host_candidates: bool,
    /// Session ID left over from a previous run. If the rendezvous still
    /// holds the realm for it, it is released before registering again,
    /// so a restart does not have to wait for the old session to expire.
    pub previous_session: Option<String>,
}

impl Default for RealmServerConfig {
    fn default() -> Self {
        RealmServerConfig {
            stun_servers: hy_nat::stun::DEFAULT_SERVERS.iter().map(|s| s.to_string()).collect(),
            stun_timeout: crate::DEFAULT_STUN_TIMEOUT,
            punch: PunchConfig::default(),
            heartbeat_interval: None,
            host_candidates: true,
            previous_session: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RealmStatus {
    Starting,
    /// Registered and reachable through the rendezvous.
    Registered { addresses: Vec<SocketAddr> },
    /// Temporarily not registered; retrying.
    Retrying { reason: String },
    /// Gave up (bad token, invalid name). Needs configuration changes.
    Failed { reason: String },
    Stopped,
}

#[derive(Debug, Default)]
pub struct Counters {
    pub punch_events: AtomicU64,
    pub punch_ok: AtomicU64,
    pub punch_failed: AtomicU64,
    pub registrations: AtomicU64,
}

type SessionHook = Arc<dyn Fn(Option<&str>) + Send + Sync>;

pub struct RealmServer {
    status: watch::Receiver<RealmStatus>,
    task: JoinHandle<()>,
    inner: Arc<Inner>,
}

struct Inner {
    sock: Arc<MuxSocket>,
    rv: RendezvousClient,
    realm: String,
    cfg: RealmServerConfig,
    status: watch::Sender<RealmStatus>,
    session: Mutex<Option<String>>,
    addrs: Mutex<(Option<Instant>, Vec<SocketAddr>)>,
    hook: SessionHook,
    counters: Counters,
    /// Asks the event loop to drop its stream and reconnect.
    reconnect: tokio::sync::Notify,
    /// Asks the session loop to start a fresh session.
    refresh: tokio::sync::Notify,
    /// Last time anything arrived on the event stream.
    last_event: Mutex<Instant>,
}

enum SessionEnd {
    Invalid,
    Lost,
    /// Start a fresh session (after a network change). The rendezvous
    /// cannot tell that our old event stream died; releasing the session
    /// makes it drop that stream so no punch request is sent into it.
    Refresh,
}

fn fatal(e: &RendezvousError) -> bool {
    matches!(e.status(), Some(400) | Some(401))
}

impl RealmServer {
    /// Start registering `realm` for the socket. `on_session` is called with
    /// each new session ID (to persist it) and with `None` once released.
    pub fn start(sock: Arc<MuxSocket>, rv: RendezvousClient, realm: String, cfg: RealmServerConfig, on_session: impl Fn(Option<&str>) + Send + Sync + 'static) -> RealmServer {
        let (tx, rx) = watch::channel(RealmStatus::Starting);
        let inner = Arc::new(Inner { sock, rv, realm, cfg, status: tx, session: Mutex::new(None), addrs: Mutex::new((None, Vec::new())), hook: Arc::new(on_session), counters: Counters::default(), reconnect: tokio::sync::Notify::new(), refresh: tokio::sync::Notify::new(), last_event: Mutex::new(Instant::now()) });
        let task = tokio::spawn(inner.clone().run());
        RealmServer { status: rx, task, inner }
    }

    pub fn status(&self) -> watch::Receiver<RealmStatus> {
        self.status.clone()
    }

    pub fn counters(&self) -> &Counters {
        &self.inner.counters
    }

    /// Wait until registered (or failed).
    pub async fn wait_registered(&self, timeout: Duration) -> Result<Vec<SocketAddr>, String> {
        let mut rx = self.status.clone();
        let fut = async {
            loop {
                match rx.borrow_and_update().clone() {
                    RealmStatus::Registered { addresses } => return Ok(addresses),
                    RealmStatus::Failed { reason } => return Err(reason),
                    _ => {}
                }
                if rx.changed().await.is_err() {
                    return Err("stopped".to_string());
                }
            }
        };
        tokio::time::timeout(timeout, fut).await.unwrap_or_else(|_| Err("timed out waiting for registration".into()))
    }

    /// Stop and release the realm on the rendezvous.
    pub async fn shutdown(self) {
        self.task.abort();
        let sess = self.inner.session.lock().unwrap().take();
        if let Some(s) = sess {
            match self.inner.rv.deregister(&self.inner.realm, &s).await {
                Ok(()) => tracing::info!("realm deregistered"),
                Err(e) => tracing::warn!(error = %e, "realm deregister failed"),
            }
            (self.inner.hook)(None);
        }
        let _ = self.inner.status.send(RealmStatus::Stopped);
    }
}

impl Inner {
    async fn run(self: Arc<Self>) {
        let mut backoff = Duration::from_secs(1);
        let mut previous = self.cfg.previous_session.clone();
        loop {
            let addrs = match self.refresh_addrs().await {
                Ok(a) => a,
                Err(e) => {
                    self.set(RealmStatus::Retrying { reason: format!("STUN failed: {e}") });
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            };
            let strs: Vec<String> = addrs.iter().map(|a| a.to_string()).collect();
            match self.rv.register(&self.realm, &strs).await {
                Ok(r) => {
                    backoff = Duration::from_secs(1);
                    self.counters.registrations.fetch_add(1, Ordering::Relaxed);
                    *self.session.lock().unwrap() = Some(r.session_id.clone());
                    (self.hook)(Some(&r.session_id));
                    tracing::info!(addresses = ?addrs, ttl = r.ttl, "realm registered");
                    self.set(RealmStatus::Registered { addresses: addrs.clone() });
                    let end = self.clone().run_session(r.session_id.clone(), r.ttl, addrs).await;
                    *self.session.lock().unwrap() = None;
                    match end {
                        SessionEnd::Invalid => tracing::warn!("realm session no longer valid; registering again"),
                        SessionEnd::Lost => tracing::warn!("realm session lost; registering again"),
                        SessionEnd::Refresh => {
                            tracing::info!("network changed; starting a fresh realm session");
                            if let Err(e) = self.rv.deregister(&self.realm, &r.session_id).await {
                                tracing::debug!(error = %e, "deregister before refresh failed");
                                previous = Some(r.session_id.clone());
                            }
                            (self.hook)(None);
                            continue;
                        }
                    }
                    self.set(RealmStatus::Retrying { reason: "session lost".into() });
                }
                Err(e) if e.status() == Some(409) => {
                    if let Some(prev) = previous.take() {
                        match self.rv.deregister(&self.realm, &prev).await {
                            Ok(()) => {
                                tracing::info!("released the realm held by the previous run");
                                continue;
                            }
                            Err(e) => tracing::debug!(error = %e, "previous session could not be released"),
                        }
                    }
                    tracing::warn!("realm is still held by an earlier session; waiting for it to expire");
                    self.set(RealmStatus::Retrying { reason: "realm still held by an earlier session".into() });
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                Err(e) if fatal(&e) => {
                    tracing::error!(error = %e, "realm registration rejected");
                    self.set(RealmStatus::Failed { reason: e.to_string() });
                    return;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "realm registration failed; retrying");
                    self.set(RealmStatus::Retrying { reason: e.to_string() });
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        }
    }

    fn set(&self, s: RealmStatus) {
        self.status.send_if_modified(|cur| {
            if *cur != s {
                *cur = s;
                true
            } else {
                false
            }
        });
    }

    async fn refresh_addrs(&self) -> Result<Vec<SocketAddr>, hy_nat::NatError> {
        let a = gather(&self.sock, &self.cfg.stun_servers, self.cfg.stun_timeout, self.cfg.punch.family, self.cfg.host_candidates).await?;
        *self.addrs.lock().unwrap() = (Some(Instant::now()), a.clone());
        Ok(a)
    }

    async fn fresh_addrs(&self) -> Vec<SocketAddr> {
        {
            let c = self.addrs.lock().unwrap();
            if c.0.is_some_and(|t| t.elapsed() < STUN_CACHE) {
                return c.1.clone();
            }
        }
        match self.refresh_addrs().await {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(error = %e, "STUN refresh failed; using last known addresses");
                self.addrs.lock().unwrap().1.clone()
            }
        }
    }

    async fn run_session(self: Arc<Self>, session: String, ttl: u64, mut published: Vec<SocketAddr>) -> SessionEnd {
        let ttl = Duration::from_secs(ttl.max(2));
        let interval = self.cfg.heartbeat_interval.unwrap_or(ttl / 2);
        let events = tokio::spawn(self.clone().events_loop(session.clone(), ttl));
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
        let mut last_ok = Instant::now();
        let end = loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = self.refresh.notified() => break SessionEnd::Refresh,
            }
            if events.is_finished() {
                break SessionEnd::Invalid;
            }
            // Re-discover so a new public address is published promptly.
            let current = match self.refresh_addrs().await {
                Ok(a) => a,
                Err(_) => published.clone(),
            };
            let changed = current != published;
            if changed {
                tracing::info!(old = ?published, new = ?current, "public address changed");
                break SessionEnd::Refresh;
            }
            let strs: Vec<String> = current.iter().map(|a| a.to_string()).collect();
            let sent_at = Instant::now();
            match self.rv.heartbeat(&self.realm, &session, changed.then_some(&strs[..])).await {
                Ok(_) => {
                    last_ok = Instant::now();
                    if changed {
                        tracing::info!(addresses = ?current, "published new realm addresses");
                        published = current.clone();
                        self.set(RealmStatus::Registered { addresses: current });
                        // A new public address usually means our TCP
                        // connections died silently; reopen the stream.
                        self.reconnect.notify_one();
                    } else {
                        // The rendezvous echoes every heartbeat on the event
                        // stream. No echo means the stream is dead.
                        let me = self.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_secs(3)).await;
                            if *me.last_event.lock().unwrap() < sent_at {
                                tracing::warn!("realm event stream silent after heartbeat; starting a fresh session");
                                me.refresh.notify_one();
                            }
                        });
                    }
                }
                Err(e) if e.status() == Some(401) => break SessionEnd::Invalid,
                Err(e) => {
                    tracing::warn!(error = %e, "realm heartbeat failed");
                    if last_ok.elapsed() > ttl {
                        break SessionEnd::Lost;
                    }
                }
            }
        };
        events.abort();
        end
    }

    async fn events_loop(self: Arc<Self>, session: String, ttl: Duration) {
        let mut backoff = Duration::from_secs(1);
        let mut last_ok = Instant::now();
        loop {
            match self.rv.events(&self.realm, &session).await {
                Ok(mut stream) => {
                    backoff = Duration::from_secs(1);
                    last_ok = Instant::now();
                    *self.last_event.lock().unwrap() = Instant::now();
                    loop {
                        let ev = tokio::select! {
                            ev = stream.next_event() => ev,
                            _ = self.reconnect.notified() => {
                                tracing::debug!("reopening realm event stream");
                                break;
                            }
                        };
                        match ev {
                            Ok(Some(ev)) => {
                                last_ok = Instant::now();
                                *self.last_event.lock().unwrap() = Instant::now();
                                if let Event::Punch(p) = ev {
                                    tokio::spawn(self.clone().respond(session.clone(), p));
                                }
                            }
                            Ok(None) => break,
                            Err(e) => {
                                tracing::debug!(error = %e, "realm event stream dropped");
                                break;
                            }
                        }
                    }
                    // Reconnect promptly after a requested or clean end.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
                Err(e) if e.status() == Some(401) => return,
                Err(e) => {
                    tracing::warn!(error = %e, "realm event stream failed");
                    if last_ok.elapsed() > ttl {
                        return;
                    }
                }
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }

    async fn respond(self: Arc<Self>, session: String, ev: PunchEvent) {
        self.counters.punch_events.fetch_add(1, Ordering::Relaxed);
        let attempt = ev.meta.short_id();
        let peers: Vec<SocketAddr> = ev.addresses.iter().filter_map(|a| a.parse().ok()).collect();
        if peers.is_empty() {
            tracing::warn!(%attempt, "punch request without usable addresses");
            return;
        }
        let started = Instant::now();
        let local = self.fresh_addrs().await;
        let gathered = started.elapsed();
        // The rendezvous releases the client before its HTTP 204 reaches us.
        // Keep the bounded POST alive even if a valid UDP packet arrives first.
        let receipt = tokio::sync::Notify::new();
        let post = async {
            if !local.is_empty() {
                let strs: Vec<String> = local.iter().map(|a| a.to_string()).collect();
                if let Err(e) = self
                    .rv
                    .connect_response(&self.realm, &session, &ev.meta.nonce, &strs)
                    .await
                {
                    tracing::debug!(%attempt, error = %e, "connect-response post failed");
                }
            }
            receipt.notify_one();
            started.elapsed()
        };
        let probe = punch_with_timeout_start(
            &self.sock,
            &local,
            &peers,
            &ev.meta,
            &self.cfg.punch,
            receipt.notified(),
        );
        let (posted, result) = tokio::join!(post, probe);
        match result {
            Ok(r) => {
                self.counters.punch_ok.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(gather_us = gathered.as_micros() as u64, post_us = (posted - gathered).as_micros() as u64, punch_us = r.elapsed.as_micros() as u64, packet = ?r.packet_type, concurrent = true, "realm response timing");
                tracing::info!(%attempt, peer = %r.peer, elapsed_ms = r.elapsed.as_millis() as u64, "realm punch succeeded");
            }
            Err(e) => {
                self.counters.punch_failed.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(%attempt, error = %e, "realm punch failed");
            }
        }
    }
}
