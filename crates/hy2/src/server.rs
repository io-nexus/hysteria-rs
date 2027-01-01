//! Hysteria 2 server.

use crate::congestion::CongestionHandle;
use crate::stream::ProxyStream;
use crate::{h3, udp, Error, QuicConfig, CLOSE_OK};
use hy2_proto::auth::{AuthRequest, AuthResponse, STATUS_AUTH_OK, URL_HOST, URL_PATH};
use hy2_proto::udp::{Defragger, UdpMessage};
use hy2_proto::{tcp, FRAME_TYPE_TCP_REQUEST};
use quinn::AsyncUdpSocket;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// Decides who may use the server. Returns the authenticated identity.
pub trait Authenticator: Send + Sync + 'static {
    fn authenticate(&self, remote: SocketAddr, auth: &str, client_rx: u64) -> Option<String>;
}

/// A single shared password (official `auth.type: password`). Every client
/// gets the identity "user"; individual devices cannot be told apart or
/// revoked one by one.
pub struct PasswordAuth(pub String);

impl Authenticator for PasswordAuth {
    fn authenticate(&self, _: SocketAddr, auth: &str, _: u64) -> Option<String> {
        constant_time_eq(auth.as_bytes(), self.0.as_bytes()).then(|| "user".to_string())
    }
}

/// `user:pass` credentials (official `auth.type: userpass`). User names are
/// case-insensitive like the official implementation.
pub struct UserPassAuth(pub HashMap<String, String>);

impl Authenticator for UserPassAuth {
    fn authenticate(&self, _: SocketAddr, auth: &str, _: u64) -> Option<String> {
        let (u, p) = auth.split_once(':')?;
        let u = u.to_ascii_lowercase();
        let want = self.0.iter().find(|(k, _)| k.to_ascii_lowercase() == u)?.1;
        constant_time_eq(p.as_bytes(), want.as_bytes()).then_some(u)
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Decides which targets an authenticated identity may reach.
pub trait ConnectPolicy: Send + Sync + 'static {
    fn allow_tcp(&self, id: &str, addr: &str) -> bool;
    fn allow_udp(&self, id: &str, addr: &str) -> bool;
    /// Additional check on the actual dial address, including DNS answers.
    fn allow_ip(&self, _id: &str, _ip: std::net::IpAddr) -> bool {
        true
    }
}

pub struct AllowAll;

impl ConnectPolicy for AllowAll {
    fn allow_tcp(&self, _: &str, _: &str) -> bool {
        true
    }
    fn allow_udp(&self, _: &str, _: &str) -> bool {
        true
    }
}

#[derive(Clone)]
pub struct ServerConfig {
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub key: Arc<PrivateKeyDer<'static>>,
    pub authenticator: Arc<dyn Authenticator>,
    pub policy: Arc<dyn ConnectPolicy>,
    /// Require the ClientHello DNS name to match the configured certificate.
    pub strict_sni: bool,
    pub quic: QuicConfig,
    pub max_connections: Option<usize>,
    pub disable_udp: bool,
    /// Server receive limit in bytes/s announced to clients (0 = unlimited).
    pub rx_bps: u64,
    /// Server send limit in bytes/s (0 = unlimited).
    pub tx_bps: u64,
    /// Ignore client bandwidth hints and always use BBR.
    pub ignore_client_bandwidth: bool,
    pub udp_idle_timeout: Duration,
    pub dial_timeout: Duration,
}

impl ServerConfig {
    pub fn new(cert_chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>, authenticator: Arc<dyn Authenticator>) -> Self {
        ServerConfig {
            cert_chain,
            key: Arc::new(key),
            authenticator,
            policy: Arc::new(AllowAll),
            strict_sni: false,
            quic: QuicConfig::default(),
            max_connections: None,
            disable_udp: false,
            rx_bps: 0,
            tx_bps: 0,
            ignore_client_bandwidth: false,
            udp_idle_timeout: Duration::from_secs(60),
            dial_timeout: Duration::from_secs(10),
        }
    }
}

/// Authenticated connections by identity, so that an identity can be cut
/// off (for example after its credential is revoked).
#[derive(Default)]
pub struct Sessions {
    // None is the secondary password listener. Count it for idle exit and
    // stats, but never treat its users as individually revocable devices.
    by_id: Mutex<HashMap<Option<String>, Vec<quinn::Connection>>>,
    changed: tokio::sync::Notify,
}

impl Sessions {
    fn add(&self, id: Option<&str>, c: quinn::Connection) {
        let mut m = self.by_id.lock().unwrap();
        let v = m.entry(id.map(str::to_owned)).or_default();
        v.retain(|c| c.close_reason().is_none());
        v.push(c);
        self.changed.notify_one();
    }

    pub fn authenticated_count(&self) -> usize {
        self.by_id.lock().unwrap().values().flatten().filter(|c| c.close_reason().is_none()).count()
    }

    /// Single lifecycle observer. Even a short authenticated session resets the timer.
    pub async fn wait_idle(&self, duration: Duration) {
        loop {
            if self.authenticated_count() != 0 {
                self.changed.notified().await;
            } else if tokio::time::timeout(duration, self.changed.notified()).await.is_err() && self.authenticated_count() == 0 {
                return;
            }
        }
    }

    /// Primary identities with at least one open connection.
    pub fn identities(&self) -> Vec<String> {
        let mut m = self.by_id.lock().unwrap();
        m.retain(|_, v| {
            v.retain(|c| c.close_reason().is_none());
            !v.is_empty()
        });
        m.keys().flatten().cloned().collect()
    }

    /// Per-connection transport counters for live, authenticated sessions.
    /// The snapshot carries neither credentials nor peer addresses. Order is
    /// unspecified and may change between calls as sessions join and leave.
    pub fn stats(&self) -> Vec<quinn::ConnectionStats> {
        let active: Vec<_> = self.by_id.lock().unwrap().values().flatten().cloned().collect();
        active.iter().filter(|c| c.close_reason().is_none()).map(|c| c.stats()).collect()
    }

    /// Close every connection of `id`. Returns how many were closed.
    pub fn disconnect(&self, id: &str) -> usize {
        let v = self
            .by_id
            .lock()
            .unwrap()
            .remove(&Some(id.to_owned()))
            .unwrap_or_default();
        let n = v.iter().filter(|c| c.close_reason().is_none()).count();
        for c in v {
            c.close(0x107u32.into(), b"");
        }
        n
    }
}

pub struct Server {
    endpoint: quinn::Endpoint,
    crypto: Arc<quinn::crypto::rustls::QuicServerConfig>,
    cfg: Arc<ServerConfig>,
    proxy: Option<Arc<ServerConfig>>,
    sessions: Arc<Sessions>,
}

impl Server {
    pub async fn bind(cfg: ServerConfig, addr: SocketAddr) -> Result<Server, Error> {
        let sock = hy_nat::bind_udp(addr)?;
        let runtime = quinn::default_runtime().ok_or_else(|| Error::Connect("no async runtime".into()))?;
        Self::with_socket(cfg, runtime.wrap_udp_socket(sock)?)
    }

    pub fn with_socket(
        cfg: ServerConfig,
        socket: Arc<dyn AsyncUdpSocket>,
    ) -> Result<Server, Error> {
        Self::with_socket_and_proxy(cfg, socket, None)
    }

    /// One QUIC endpoint and resource budget. The optional second TLS identity
    /// has its own authentication, ACL, bandwidth and UDP relay settings.
    pub fn with_socket_and_proxy(
        cfg: ServerConfig,
        socket: Arc<dyn AsyncUdpSocket>,
        proxy: Option<ServerConfig>,
    ) -> Result<Server, Error> {
        let mut tls = crate::tls::server_config(cfg.cert_chain.clone(), cfg.key.clone_key())
            .map_err(|e| Error::Tls(e.to_string()))?;
        if cfg.strict_sni {
            crate::tls::require_sni(&mut tls);
        }
        if let Some(other) = &proxy {
            crate::tls::share_proxy(&mut tls, other).map_err(|e| Error::Tls(e.to_string()))?;
        }
        let random = tls.crypto_provider().secure_random;
        let crypto = Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls)
                .map_err(|e| Error::Tls(e.to_string()))?,
        );
        let mut base = quinn::ServerConfig::with_crypto(crypto.clone());
        if let Some(limit) = cfg.max_connections {
            base.max_incoming(limit);
        }
        base.transport_config(Arc::new(cfg.quic.transport(CongestionHandle::default())));
        let runtime =
            quinn::default_runtime().ok_or_else(|| Error::Connect("no async runtime".into()))?;
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(base),
            socket,
            runtime,
        )?;
        // AWS-LC's first entropy collection can take seconds on ARM routers.
        // Overlap it with registration, off the async workers. Never cache or
        // reuse the sample: every handshake still calls the provider itself.
        tokio::task::spawn_blocking(move || {
            let start = Instant::now();
            match random.fill(&mut [0; 1]) {
                Ok(()) => tracing::debug!(
                    elapsed_ms = start.elapsed().as_millis() as u64,
                    "TLS random source ready"
                ),
                Err(_) => tracing::warn!("TLS random source warm-up failed"),
            }
        });
        Ok(Server {
            endpoint,
            crypto,
            cfg: Arc::new(cfg),
            proxy: proxy.map(Arc::new),
            sessions: Default::default(),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub fn sessions(&self) -> &Arc<Sessions> {
        &self.sessions
    }

    pub fn open_connections(&self) -> usize {
        self.endpoint.open_connections()
    }

    /// Accept and serve connections until the endpoint closes.
    pub async fn serve(&self) {
        while let Some(incoming) = self.endpoint.accept().await {
            // accept_with registers the connection synchronously, before spawning
            // the handshake. Count handshaking, authenticated and draining peers.
            if self.cfg.max_connections.is_some_and(|limit| self.open_connections() >= limit) {
                incoming.refuse();
                continue;
            }
            let cc = CongestionHandle::default();
            let mut sc = quinn::ServerConfig::with_crypto(self.crypto.clone());
            sc.transport_config(Arc::new(self.cfg.quic.transport(cc.clone())));
            let cfg = self.cfg.clone();
            let proxy = self.proxy.clone();
            let sessions = self.sessions.clone();
            match incoming.accept_with(Arc::new(sc)) {
                Ok(connecting) => {
                    tokio::spawn(async move {
                        match connecting.await {
                            Ok(conn) => handle_conn(conn, cfg, proxy, cc, sessions).await,
                            Err(e) => tracing::debug!(error = %e, "handshake failed"),
                        }
                    });
                }
                Err(e) => tracing::debug!(error = %e, "incoming connection refused"),
            }
        }
    }

    pub fn close(&self) {
        self.endpoint.close(CLOSE_OK.into(), b"");
    }
}

struct ConnState {
    conn: quinn::Connection,
    sessions: Arc<Sessions>,
    cfg: Arc<ServerConfig>,
    is_proxy: bool,
    cc: CongestionHandle,
    id: OnceLock<String>,
    auth_lock: tokio::sync::Mutex<()>,
}

async fn handle_conn(
    conn: quinn::Connection,
    cfg: Arc<ServerConfig>,
    proxy: Option<Arc<ServerConfig>>,
    cc: CongestionHandle,
    sessions: Arc<Sessions>,
) {
    // Bind the entire connection to the same SNI used for TLS. Never try the
    // other authenticator on a rejection or on a second HTTP/3 auth stream.
    let (cfg, is_proxy) = if let Some(other) = proxy {
        let name = conn
            .handshake_data()
            .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
            .and_then(|data| data.server_name);
        let Some(name) = name else {
            conn.close(crate::CLOSE_PROTOCOL_ERROR.into(), b"missing SNI");
            return;
        };
        if name.eq_ignore_ascii_case(crate::tls::DEVICE_SNI) {
            (cfg, false)
        } else {
            (other, true)
        }
    } else {
        (cfg, false)
    };
    let remote = conn.remote_address();
    tracing::debug!(%remote, "QUIC connection established");
    let st = Arc::new(ConnState {
        conn: conn.clone(),
        sessions,
        cfg,
        is_proxy,
        cc,
        id: OnceLock::new(),
        auth_lock: Default::default(),
    });

    // Our control stream; it must stay open for the life of the connection.
    let control = async {
        let mut s = conn.open_uni().await.ok()?;
        s.write_all(&h3::control_stream_preface()).await.ok()?;
        Some(s)
    }
    .await;

    let uni = {
        let conn = conn.clone();
        tokio::spawn(async move {
            while let Ok(mut r) = conn.accept_uni().await {
                tokio::spawn(async move {
                    match h3::read_varint_opt(&mut r).await {
                        Ok(Some(h3::STREAM_CONTROL | h3::STREAM_QPACK_ENCODER | h3::STREAM_QPACK_DECODER)) => h3::drain_uni(r).await,
                        _ => {
                            let _ = r.stop(0x103u32.into());
                        }
                    }
                });
            }
        })
    };

    loop {
        match conn.accept_bi().await {
            Ok((send, recv)) => {
                let st = st.clone();
                tokio::spawn(async move { handle_bi(st, send, recv).await });
            }
            Err(e) => {
                let _guard = st.auth_lock.lock().await;
                if let Some(id) = st.id.get() {
                    st.sessions.changed.notify_one();
                    tracing::info!(%remote, id = %id, reason = %e, "client disconnected");
                }
                break;
            }
        }
    }
    uni.abort();
    drop(control);
}

async fn handle_bi(st: Arc<ConnState>, mut send: quinn::SendStream, mut recv: quinn::RecvStream) {
    let ty = match h3::read_varint_opt(&mut recv).await {
        Ok(Some(t)) => t,
        _ => return,
    };
    match ty {
        FRAME_TYPE_TCP_REQUEST => {
            let Some(id) = st.id.get().cloned() else {
                let _ = send.reset(0x101u32.into());
                return;
            };
            handle_tcp(&st, id, send, recv).await;
        }
        h3::FRAME_HEADERS => {
            let headers = match h3::read_headers_payload(&mut recv).await {
                Ok(h) => h,
                Err(_) => {
                    let _ = send.reset(0x101u32.into());
                    return;
                }
            };
            handle_http(&st, &headers, send).await;
        }
        _ => {
            let _ = send.reset(0x101u32.into());
        }
    }
}

async fn handle_http(st: &Arc<ConnState>, headers: &[(String, String)], mut send: quinn::SendStream) {
    let get = |n| h3::header(headers, n);
    let authority = get(":authority").or_else(|| get("host")).unwrap_or("");
    let is_auth = get(":method") == Some("POST") && authority == URL_HOST && get(":path") == Some(URL_PATH);
    if is_auth {
        let _guard = st.auth_lock.lock().await;
        let ok = if st.id.get().is_some() {
            true
        } else {
            let req = AuthRequest::from_headers(|n| h3::header(headers, n));
            match st.cfg.authenticator.authenticate(st.conn.remote_address(), &req.auth, req.rx) {
                Some(id) => {
                    let mut tx = req.rx;
                    if st.cfg.ignore_client_bandwidth {
                        tx = 0;
                    } else if st.cfg.tx_bps > 0 && tx > st.cfg.tx_bps {
                        tx = st.cfg.tx_bps;
                    }
                    st.cc.set_brutal(tx);
                    crate::congestion::perf::watch(&st.conn, "server");
                    tracing::info!(remote = %st.conn.remote_address(), id = %id, tx_bps = tx, "client authenticated");
                    st.sessions
                        .add((!st.is_proxy).then_some(id.as_str()), st.conn.clone());
                    let _ = st.id.set(id);
                    if !st.cfg.disable_udp {
                        tokio::spawn(serve_udp(st.clone()));
                    }
                    true
                }
                None => {
                    tracing::info!(remote = %st.conn.remote_address(), "authentication failed");
                    false
                }
            }
        };
        if ok {
            let resp = AuthResponse { udp_enabled: !st.cfg.disable_udp, rx: st.cfg.rx_bps, rx_auto: st.cfg.ignore_client_bandwidth };
            let status = STATUS_AUTH_OK.to_string();
            let extra = resp.to_headers();
            let mut h: Vec<(&str, &str)> = vec![(":status", status.as_str())];
            h.extend(extra.iter().map(|(k, v)| (k.as_str(), v.as_str())));
            let _ = send.write_all(&h3::headers_frame(&h)).await;
            let _ = send.finish();
            return;
        }
    }
    // Behave like an ordinary web server that has nothing at this path.
    let body = b"404 page not found\n";
    let len = body.len().to_string();
    let mut out = h3::headers_frame(&[(":status", "404"), ("content-type", "text/plain; charset=utf-8"), ("x-content-type-options", "nosniff"), ("content-length", len.as_str())]);
    hy2_proto::varint::put(&mut out, h3::FRAME_DATA);
    hy2_proto::varint::put(&mut out, body.len() as u64);
    out.extend_from_slice(body);
    let _ = send.write_all(&out).await;
    let _ = send.finish();
}

async fn handle_tcp(st: &Arc<ConnState>, id: String, mut send: quinn::SendStream, mut recv: quinn::RecvStream) {
    let addr = match tcp::io::read_request_body(&mut recv).await {
        Ok(a) => a,
        Err(_) => {
            let _ = send.reset(0x101u32.into());
            return;
        }
    };
    if !st.cfg.policy.allow_tcp(&id, &addr) {
        tracing::warn!(id = %id, target = %addr, "TCP target not allowed for this identity");
        let _ = send.write_all(&tcp::encode_response(false, "target not allowed")).await;
        let _ = send.finish();
        return;
    }
    let dial = tokio::time::timeout(st.cfg.dial_timeout, async {
        // Never resolve a checked hostname a second time at connect().
        let allowed: Vec<_> = tokio::net::lookup_host(addr.as_str())
            .await?
            .filter(|a| st.cfg.policy.allow_ip(&id, a.ip().to_canonical()))
            .collect();
        if allowed.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "target not allowed",
            ));
        }
        tokio::net::TcpStream::connect(allowed.as_slice()).await
    })
    .await;
    let mut target = match dial {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            tracing::debug!(id = %id, target = %addr, error = %e, "TCP dial failed");
            let _ = send.write_all(&tcp::encode_response(false, &e.to_string())).await;
            let _ = send.finish();
            return;
        }
        Err(_) => {
            let _ = send.write_all(&tcp::encode_response(false, "dial timeout")).await;
            let _ = send.finish();
            return;
        }
    };
    if send.write_all(&tcp::encode_response(true, "Connected")).await.is_err() {
        return;
    }
    tracing::debug!(id = %id, target = %addr, "TCP proxy established");
    let mut stream = ProxyStream::new(send, recv);
    if let Err(e) = stream.relay_tcp(&mut target).await {
        tracing::debug!(error = %e, "TCP relay ended");
    }
}

struct UdpSess {
    sock: Arc<UdpSocket>,
    ipv6: bool,
    defrag: Defragger,
    last: Arc<AtomicU64>,
}

async fn send_udp(sock: &UdpSocket, ipv6: bool, dst: SocketAddr, data: &[u8]) {
    let dst = match (ipv6, dst) {
        (true, SocketAddr::V4(v4)) => SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port()),
        (_, d) => d,
    };
    if matches!(sock.try_send_to(data, dst), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock) {
        let _ = sock.send_to(data, dst).await;
    }
}

async fn serve_udp(st: Arc<ConnState>) {
    let id = st.id.get().cloned().unwrap_or_default();
    let sessions: Arc<Mutex<HashMap<u32, UdpSess>>> = Default::default();
    let dns = Arc::new(tokio::sync::Semaphore::new(64));
    let epoch = Instant::now();
    while let Ok(d) = st.conn.read_datagram().await {
        let Ok(m) = UdpMessage::decode(&d) else { continue };
        let sid = m.session_id;
        let (existing, m) = {
            let mut s = sessions.lock().unwrap();
            match s.get_mut(&sid) {
                Some(sess) => {
                    let Some(msg) = sess.defrag.feed(m) else {
                        continue;
                    };
                    (Some((sess.sock.clone(), sess.ipv6, sess.last.clone())), msg)
                }
                None => (None, m),
            }
        };
        let (msg, sock, ipv6, last) = match existing {
            Some((sock, ipv6, last)) => (m, sock, ipv6, last),
            None => {
                let (sock, ipv6) = match UdpSocket::bind("[::]:0").await {
                    Ok(s) => (s, true),
                    Err(_) => match UdpSocket::bind("0.0.0.0:0").await {
                        Ok(s) => (s, false),
                        Err(_) => continue,
                    },
                };
                let sock = Arc::new(sock);
                let last = Arc::new(AtomicU64::new(epoch.elapsed().as_secs()));
                let mut defrag = Defragger::default();
                let first = defrag.feed(m);
                sessions.lock().unwrap().insert(
                    sid,
                    UdpSess {
                        sock: sock.clone(),
                        ipv6,
                        defrag,
                        last: last.clone(),
                    },
                );
                let receiver = udp_receive_loop(st.clone(), sid, sock.clone(), last.clone(), epoch);
                let conn = st.conn.clone();
                let sessions = sessions.clone();
                tokio::spawn(async move {
                    tokio::select! { _ = conn.closed() => {}, _ = receiver => {} }
                    sessions.lock().unwrap().remove(&sid);
                });
                match first {
                    Some(msg) => (msg, sock, ipv6, last),
                    None => continue,
                }
            }
        };
        if !st.cfg.policy.allow_udp(&id, &msg.addr) {
            tracing::warn!(id = %id, target = %msg.addr, "UDP target not allowed for this identity");
            continue;
        }
        // Numeric destinations need neither a lookup nor a task per packet.
        if let Ok(dst) = msg.addr.parse::<SocketAddr>() {
            if st.cfg.policy.allow_ip(&id, dst.ip().to_canonical()) {
                last.store(epoch.elapsed().as_secs(), Ordering::Relaxed);
                send_udp(&sock, ipv6, dst, &msg.data).await;
            }
            continue;
        }
        // A slow resolver must not stall unrelated sessions or grow an
        // unbounded queue of DNS tasks on the same QUIC connection.
        let Ok(permit) = dns.clone().try_acquire_owned() else {
            continue;
        };
        let st = st.clone();
        let id = id.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let lookup = tokio::net::lookup_host(msg.addr.as_str());
            let Ok(Ok(mut addrs)) = tokio::time::timeout(st.cfg.dial_timeout, lookup).await else {
                return;
            };
            if st.conn.close_reason().is_some() {
                return;
            }
            if let Some(dst) = addrs.find(|a| st.cfg.policy.allow_ip(&id, a.ip().to_canonical())) {
                last.store(epoch.elapsed().as_secs(), Ordering::Relaxed);
                send_udp(&sock, ipv6, dst, &msg.data).await;
            }
        });
    }
    sessions.lock().unwrap().clear();
}

async fn udp_receive_loop(
    st: Arc<ConnState>,
    sid: u32,
    sock: Arc<UdpSocket>,
    last: Arc<AtomicU64>,
    epoch: Instant,
) {
    let idle = st.cfg.udp_idle_timeout;
    let mut pid = 0u16;
    let mut buf = vec![0u8; hy2_proto::MAX_UDP_SIZE];
    loop {
        match tokio::time::timeout(idle, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                last.store(epoch.elapsed().as_secs(), Ordering::Relaxed);
                let from = match from {
                    SocketAddr::V6(v6) => v6.ip().to_ipv4_mapped().map(|v4| SocketAddr::new(v4.into(), v6.port())).unwrap_or(from),
                    f => f,
                };
                let msg = UdpMessage {
                    session_id: sid,
                    packet_id: pid,
                    frag_id: 0,
                    frag_count: 1,
                    addr: from.to_string(),
                    data: buf[..n].to_vec(),
                };
                pid = pid.wrapping_add(1);
                if let Err(Error::Closed(_)) = udp::send_message(&st.conn, msg) {
                    break;
                }
            }
            Ok(Err(_)) => break,
            Err(_) => {
                if epoch.elapsed().as_secs().saturating_sub(last.load(Ordering::Relaxed)) >= idle.as_secs() {
                    break;
                }
            }
        }
    }
}
