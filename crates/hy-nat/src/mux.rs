//! A UDP socket shared by STUN, hole punching and QUIC.

use crate::punch::{self, DecodedMetadata, PunchPacketType};
use crate::{stun, unmap, NatError};
use hy2_proto::salamander::Salamander;
use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use std::collections::HashMap;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{SocketAddr, SocketAddrV6};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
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
    native: Option<Arc<UdpSocketState>>,
    v6: bool,
    salamander: Option<Salamander>,
    shared: Arc<Mutex<Shared>>,
    quic_rx: Mutex<mpsc::Receiver<(Vec<u8>, RecvMeta)>>,
    endpoints: watch::Sender<usize>,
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
        let mut sock = crate::bind_udp(addr)?;
        // Salamander frames must be transformed one datagram at a time.
        let native = if config.salamander.is_none() {
            match UdpSocketState::new((&sock).into()) {
                Ok(state) => Some(Arc::new(state)),
                Err(error) => {
                    // A partially configured socket might have GRO enabled.
                    // Never pass it to recv_from, which cannot recover strides.
                    tracing::debug!(%error, "falling back to ordinary UDP");
                    drop(sock);
                    sock = crate::bind_udp(addr)?;
                    None
                }
            }
        } else { None };
        sock.set_nonblocking(true)?;
        Ok(Self::start(UdpSocket::from_std(sock)?, config, native))
    }

    /// Wrap an existing socket. Must be called inside a Tokio runtime.
    pub fn from_tokio(sock: UdpSocket, config: MuxSocketConfig) -> Arc<Self> {
        Self::start(sock, config, None)
    }

    fn start(sock: UdpSocket, config: MuxSocketConfig, native: Option<Arc<UdpSocketState>>) -> Arc<Self> {
        let io = Arc::new(sock);
        let v6 = io.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
        let (qtx, qrx) = mpsc::channel(if config.quic_queue == 0 { 4096 } else { config.quic_queue });
        let shared = Arc::new(Mutex::new(Shared::default()));
        let (endpoints, active) = watch::channel(0);
        let reader = tokio::spawn(read_loop(io.clone(), native.clone(), shared.clone(), qtx, active));
        Arc::new(MuxSocket {
            io,
            native,
            v6,
            salamander: config.salamander,
            shared,
            quic_rx: Mutex::new(qrx),
            endpoints,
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

    /// Discover the public addresses of this socket via STUN. On a single
    /// address family, two agreeing mappings allow a short grace period for
    /// stragglers. Conflicting mappings retain the full discovery budget.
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
        let single_family = targets.iter().all(|t| t.is_ipv4() == targets[0].is_ipv4());
        let mut until = deadline;
        while out.len() < targets.len() {
            let Ok(Some(a)) = tokio::time::timeout_at(until, rx.recv()).await else { break };
            out.push(a);
            // Keep collecting for symmetric NAT port prediction or dual stack.
            if a != out[0] {
                until = deadline;
            } else if single_family && out.len() == 2 {
                until = deadline.min(tokio::time::Instant::now() + Duration::from_millis(250));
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
        Arc::new(QuicSide(self.clone(), Default::default()))
    }
}

async fn receive(io: &UdpSocket, native: Option<&UdpSocketState>, buf: &mut [u8]) -> io::Result<RecvMeta> {
    let mut meta = RecvMeta::default();
    if let Some(state) = native {
        io.async_io(Interest::READABLE, || {
            state.recv(io.into(), &mut [IoSliceMut::new(buf)], std::slice::from_mut(&mut meta))
        }).await?;
    } else {
        (meta.len, meta.addr) = io.recv_from(buf).await?;
        meta.stride = meta.len;
    }
    Ok(meta)
}

async fn read_loop(
    io: Arc<UdpSocket>,
    native: Option<Arc<UdpSocketState>>,
    shared: Arc<Mutex<Shared>>,
    qtx: mpsc::Sender<(Vec<u8>, RecvMeta)>,
    mut active: watch::Receiver<usize>,
) {
    let mut buf = vec![0u8; 65536];
    loop {
        // Before QUIC attaches (and after it leaves), STUN and punching need
        // their own driver. Hand off to Quinn as soon as it polls the socket.
        let idle = *active.borrow_and_update() == 0;
        let packet = tokio::select! {
            biased;
            changed = active.changed() => {
                if changed.is_err() { return; }
                continue;
            }
            result = receive(&io, native.as_deref(), &mut buf), if idle => result,
        };
        let mut meta = match packet {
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
        meta.addr = unmap(meta.addr);
        for pkt in buf[..meta.len].chunks(meta.stride.max(1)) {
            if dispatch(&shared, meta.addr, pkt) { continue; }
            meta.len = pkt.len();
            meta.stride = pkt.len();
            if qtx.try_send((pkt.to_vec(), meta)).is_err() && qtx.is_closed() {
                return;
            }
        }
    }
}

fn dispatch(shared: &Mutex<Shared>, from: SocketAddr, pkt: &[u8]) -> bool {
    if let Some((txid, addr)) = stun::parse_binding_success(pkt) {
        // One observation per destination, even if a reply is duplicated.
        if let Some(tx) = shared.lock().unwrap().stun.remove(&txid) {
            let _ = tx.try_send(addr);
            return true;
        }
    }
    if (punch::MIN_WIRE_LEN..=punch::MAX_WIRE_LEN).contains(&pkt.len()) {
        let s = shared.lock().unwrap();
        for attempt in s.attempts.values() {
            if let Some(packet_type) = punch::decode(pkt, &attempt.meta) {
                let _ = attempt.tx.try_send(PunchEvent { from, packet_type });
                return true;
            }
        }
    }
    false
}

// A GRO batch may include control traffic and a shorter last segment. Remove
// control datagrams in place, retaining the stride and metadata for Quinn.
fn filter_batch(shared: &Mutex<Shared>, buf: &mut [u8], meta: &mut RecvMeta) {
    meta.addr = unmap(meta.addr);
    let mut kept = 0;
    for start in (0..meta.len).step_by(meta.stride.max(1)) {
        let end = (start + meta.stride).min(meta.len);
        if dispatch(shared, meta.addr, &buf[start..end]) { continue; }
        if kept != start { buf.copy_within(start..end, kept); }
        kept += end - start;
    }
    meta.len = kept;
    meta.stride = meta.stride.min(kept);
}

#[derive(Debug)]
struct QuicSide(Arc<MuxSocket>, std::sync::OnceLock<()>);

impl Drop for QuicSide {
    fn drop(&mut self) {
        if self.1.get().is_some() {
            self.0.endpoints.send_modify(|count| *count -= 1);
        }
    }
}

impl QuicSide {
    fn recv_batch(&self, state: &UdpSocketState, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        // Limit control-only work per poll so unrelated tasks still run.
        for _ in 0..8 {
            std::task::ready!(self.0.io.poll_recv_ready(cx))?;
            let count = match self.0.io.try_io(Interest::READABLE, || {
                state.recv((&*self.0.io).into(), bufs, meta)
            }) {
                Ok(n) => n,
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused) => continue,
                Err(e) => return Poll::Ready(Err(e)),
            };
            let mut kept = 0;
            for i in 0..count {
                filter_batch(&self.0.shared, &mut bufs[i], &mut meta[i]);
                if meta[i].len != 0 {
                    if i != kept {
                        bufs.swap(i, kept);
                        meta.swap(i, kept);
                    }
                    kept += 1;
                }
            }
            if kept != 0 { return Poll::Ready(Ok(kept)); }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn send_batch(&self, state: &UdpSocketState, t: &Transmit, destination: SocketAddr) -> io::Result<()> {
        self.0.io.try_io(Interest::WRITABLE, || {
            state.send((&*self.0.io).into(), &Transmit { destination, ..*t })
        })
    }
}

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
        if let Some(state) = &self.0.native {
            return self.send_batch(state, t, dst);
        }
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
        if self.0.native.is_some() {
            self.1.get_or_init(|| self.0.endpoints.send_modify(|count| *count += 1));
        }
        // Drain datagrams captured before attachment, including any last batch
        // that raced the handoff, before reading directly into Quinn's buffers.
        let mut rx = self.0.quic_rx.lock().unwrap();
        let mut count = 0;
        while count < bufs.len().min(meta.len()) {
            match rx.poll_recv(cx) {
                Poll::Ready(Some((pkt, mut m))) => {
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
                    m.len = len;
                    m.stride = len;
                    meta[count] = m;
                    count += 1;
                }
                // The reader stopped (runtime shutting down); behave like an
                // idle socket instead of failing the endpoint loudly.
                Poll::Ready(None) => break,
                Poll::Pending => break,
            }
        }
        drop(rx);
        if count > 0 {
            Poll::Ready(Ok(count))
        } else if let Some(state) = &self.0.native {
            let size = bufs.len().min(meta.len());
            self.recv_batch(state, cx, &mut bufs[..size], &mut meta[..size])
        } else {
            Poll::Pending
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.io.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.0.native.as_ref().map_or(1, |s| s.max_gso_segments())
    }

    fn max_receive_segments(&self) -> usize {
        self.0.native.as_ref().map_or(1, |s| s.gro_segments())
    }

    fn may_fragment(&self) -> bool {
        self.0.native.as_ref().is_none_or(|s| s.may_fragment())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gro_batch_keeps_data_around_control_and_short_tail() {
        let shared = Mutex::new(Shared::default());
        let addr = "127.0.0.1:42".parse().unwrap();
        let (id, _) = stun::binding_request();
        let control = stun::binding_success(&id, addr);
        let (tx, mut rx) = mpsc::channel(1);
        shared.lock().unwrap().stun.insert(id, tx);
        let data = vec![0xab; control.len()];
        let tail = [0xcd; 3];
        let mut buf = [data.as_slice(), &control, &tail].concat();
        let mut meta = RecvMeta::default();
        meta.len = buf.len();
        meta.stride = data.len();
        filter_batch(&shared, &mut buf, &mut meta);
        assert_eq!(rx.try_recv().unwrap(), addr);
        assert_eq!(meta.stride, data.len());
        assert_eq!(&buf[..meta.len], [data.as_slice(), &tail].concat());
    }
}
