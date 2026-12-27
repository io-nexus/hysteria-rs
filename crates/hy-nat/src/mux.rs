//! A UDP socket shared by STUN, hole punching and QUIC.

use crate::punch::{self, DecodedMetadata, PunchPacketType};
use crate::{stun, unmap, NatError};
use hy2_proto::salamander::Salamander;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use std::collections::HashMap;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{SocketAddr, SocketAddrV6};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// A punch packet received for a registered attempt.
#[derive(Debug, Clone)]
pub struct PunchEvent {
    pub from: SocketAddr,
    pub packet_type: PunchPacketType,
}

#[derive(Debug, Clone, Default)]
pub struct MuxSocketConfig {
    /// Optional Salamander obfuscation applied to QUIC packets only. Punch
    /// and STUN packets are never obfuscated with it (punch packets carry
    /// their own per-attempt obfuscation).
    pub salamander: Option<Salamander>,
    /// Queue length for packets waiting for QUIC.
    pub quic_queue: usize,
}

struct Attempt {
    meta: DecodedMetadata,
    tx: mpsc::Sender<PunchEvent>,
}

#[derive(Default)]
struct Shared {
    attempts: HashMap<u64, Attempt>,
    stun: HashMap<stun::TransactionId, mpsc::Sender<SocketAddr>>,
}

/// Shared UDP socket. Clone the `Arc` freely; QUIC gets one through
/// [`MuxSocket::quic_socket`].
pub struct MuxSocket {
    io: Arc<UdpSocket>,
    v6: bool,
    salamander: Option<Salamander>,
    shared: Arc<Mutex<Shared>>,
    quic_rx: Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    next_id: std::sync::atomic::AtomicU64,
    reader: JoinHandle<()>,
}

impl fmt::Debug for MuxSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuxSocket").field("local", &self.io.local_addr().ok()).finish()
    }
}

impl Drop for MuxSocket {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

/// Handle for a registered punch attempt. Dropping it unregisters.
pub struct AttemptHandle {
    id: u64,
    shared: Arc<Mutex<Shared>>,
    pub events: mpsc::Receiver<PunchEvent>,
}

impl Drop for AttemptHandle {
    fn drop(&mut self) {
        self.shared.lock().unwrap().attempts.remove(&self.id);
    }
}

impl MuxSocket {
    /// Bind a new UDP socket.
    pub async fn bind(addr: SocketAddr, config: MuxSocketConfig) -> io::Result<Arc<Self>> {
        let sock = UdpSocket::bind(addr).await?;
        Ok(Self::from_tokio(sock, config))
    }

    /// Wrap an existing socket. Must be called inside a Tokio runtime.
    pub fn from_tokio(sock: UdpSocket, config: MuxSocketConfig) -> Arc<Self> {
        let io = Arc::new(sock);
        let v6 = io.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
        let (qtx, qrx) = mpsc::channel(if config.quic_queue == 0 { 4096 } else { config.quic_queue });
        let shared = Arc::new(Mutex::new(Shared::default()));
        let reader = tokio::spawn(read_loop(io.clone(), shared.clone(), qtx));
        Arc::new(MuxSocket {
            io,
            v6,
            salamander: config.salamander,
            shared,
            quic_rx: Mutex::new(qrx),
            next_id: Default::default(),
            reader,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn map_dst(&self, dst: SocketAddr) -> SocketAddr {
        match (self.v6, dst) {
            (true, SocketAddr::V4(v4)) => SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0)),
            _ => dst,
        }
    }

    /// Send a raw datagram (not obfuscated with Salamander).
    pub async fn send_raw(&self, buf: &[u8], dst: SocketAddr) -> io::Result<usize> {
        self.io.send_to(buf, self.map_dst(dst)).await
    }

    /// Register a punch attempt. Packets that decode with its metadata are
    /// delivered to the returned handle and never reach QUIC.
    pub fn register_attempt(&self, meta: &crate::PunchMetadata) -> Result<AttemptHandle, NatError> {
        let decoded = meta.decode()?;
        let id = self.next_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(16);
        self.shared.lock().unwrap().attempts.insert(id, Attempt { meta: decoded, tx });
        Ok(AttemptHandle { id, shared: self.shared.clone(), events: rx })
    }

    /// Discover the public addresses of this socket via STUN. Waits up to
    /// `timeout` for every server and returns whatever answered.
    pub async fn stun_discover(&self, servers: &[String], timeout: Duration, family: crate::Family) -> Result<Vec<SocketAddr>, NatError> {
        if servers.is_empty() {
            return Err(NatError::Config("at least one STUN server is required".into()));
        }
        let deadline = tokio::time::Instant::now() + timeout;
        let family = family.effective(self.local_addr()?);
        let mut targets = Vec::new();
        for s in servers {
            let (host, port) = stun::split_server(s)?;
            let lookup = tokio::time::timeout_at(deadline, tokio::net::lookup_host((host.as_str(), port))).await;
            let Ok(Ok(addrs)) = lookup else {
                tracing::debug!(server = %s, "STUN server lookup failed");
                continue;
            };
            for a in addrs {
                let a = unmap(a);
                if family.allows(&a.ip()) && !targets.contains(&a) {
                    targets.push(a);
                }
            }
        }
        if targets.is_empty() {
            return Err(NatError::Stun("no STUN server address matches the local socket family".into()));
        }
        let (tx, mut rx) = mpsc::channel(targets.len());
        let mut txids = Vec::new();
        for t in &targets {
            let (txid, req) = stun::binding_request();
            self.shared.lock().unwrap().stun.insert(txid, tx.clone());
            txids.push(txid);
            if let Err(e) = self.send_raw(&req, *t).await {
                tracing::debug!(server = %t, error = %e, "STUN send failed");
            }
        }
        drop(tx);
        let mut out = Vec::new();
        while out.len() < targets.len() {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(a)) => out.push(a),
                _ => break,
            }
        }
        {
            let mut s = self.shared.lock().unwrap();
            for t in txids {
                s.stun.remove(&t);
            }
        }
        if out.is_empty() {
            return Err(NatError::Stun("no STUN responses received".into()));
        }
        out.sort_by_key(|a| a.to_string());
        out.dedup();
        Ok(out)
    }

    /// The `AsyncUdpSocket` to give to a quinn endpoint.
    pub fn quic_socket(self: &Arc<Self>) -> Arc<dyn AsyncUdpSocket> {
        Arc::new(QuicSide(self.clone()))
    }
}

async fn read_loop(io: Arc<UdpSocket>, shared: Arc<Mutex<Shared>>, qtx: mpsc::Sender<(Vec<u8>, SocketAddr)>) {
    let mut buf = vec![0u8; 65536];
    loop {
        let (n, from) = match io.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                // ICMP port unreachable etc. surface as errors on some
                // platforms; keep reading.
                tracing::trace!(error = %e, "udp recv error");
                if matches!(e.kind(), io::ErrorKind::NotConnected | io::ErrorKind::InvalidInput) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
                continue;
            }
        };
        let from = unmap(from);
        let pkt = &buf[..n];
        if stun::is_message(pkt) {
            if let Some((txid, addr)) = stun::parse_binding_success(pkt) {
                let tx = shared.lock().unwrap().stun.get(&txid).cloned();
                if let Some(tx) = tx {
                    let _ = tx.try_send(addr);
                    continue;
                }
            }
            // A STUN-looking packet nobody waits for: fall through to QUIC,
            // which drops what it can't parse.
        }
        if n >= punch::MIN_WIRE_LEN && n <= punch::MAX_WIRE_LEN {
            let hit = {
                let s = shared.lock().unwrap();
                s.attempts.values().find_map(|a| punch::decode(pkt, &a.meta).map(|t| (t, a.tx.clone())))
            };
            if let Some((packet_type, tx)) = hit {
                let _ = tx.try_send(PunchEvent { from, packet_type });
                continue;
            }
        }
        if qtx.try_send((pkt.to_vec(), from)).is_err() && qtx.is_closed() {
            return;
        }
    }
}

#[derive(Debug)]
struct QuicSide(Arc<MuxSocket>);

#[derive(Debug)]
struct Poller(Arc<UdpSocket>);

impl UdpPoller for Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for QuicSide {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller(self.0.io.clone()))
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        let dst = self.0.map_dst(t.destination);
        let res = match &self.0.salamander {
            Some(s) => self.0.io.try_send_to(&s.obfuscate(t.contents), dst),
            None => self.0.io.try_send_to(t.contents, dst),
        };
        match res {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
            // Treat other send errors (unreachable networks while roaming,
            // etc.) as packet loss rather than fatal endpoint errors.
            Err(e) => {
                tracing::trace!(error = %e, "udp send error");
                Ok(())
            }
        }
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let mut rx = self.0.quic_rx.lock().unwrap();
        let mut count = 0;
        while count < bufs.len().min(meta.len()) {
            match rx.poll_recv(cx) {
                Poll::Ready(Some((pkt, from))) => {
                    let len = match &self.0.salamander {
                        Some(s) => match s.deobfuscate(&pkt, &mut bufs[count]) {
                            Some(n) => n,
                            None => continue,
                        },
                        None => {
                            if pkt.len() > bufs[count].len() {
                                continue;
                            }
                            bufs[count][..pkt.len()].copy_from_slice(&pkt);
                            pkt.len()
                        }
                    };
                    let mut m = RecvMeta::default();
                    m.addr = from;
                    m.len = len;
                    m.stride = len;
                    meta[count] = m;
                    count += 1;
                }
                Poll::Ready(None) => {
                    if count > 0 {
                        break;
                    }
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "mux socket closed")));
                }
                Poll::Pending => break,
            }
        }
        if count > 0 {
            Poll::Ready(Ok(count))
        } else {
            Poll::Pending
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        true
    }
}
