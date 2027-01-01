//! The punch loop shared by both sides.
//!
//! Both peers send hello packets to every candidate at a fixed interval.
//! The first valid packet (hello or ack) from the peer proves a working path;
//! a hello is answered with an ack so the other side also learns the path.

use crate::candidates::{candidates, Family};
use crate::mux::MuxSocket;
use crate::punch::{self, PunchMetadata, PunchPacketType};
use crate::NatError;
use std::net::SocketAddr;
use std::time::Duration;

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Default)]
pub struct PunchConfig {
    /// Zero means [`DEFAULT_TIMEOUT`].
    pub timeout: Duration,
    /// Zero means [`DEFAULT_INTERVAL`].
    pub interval: Duration,
    pub family: Family,
}

#[derive(Debug, Clone)]
pub struct PunchResult {
    pub peer: SocketAddr,
    pub packet_type: PunchPacketType,
    /// Number of candidates tried.
    pub candidates: usize,
    pub elapsed: Duration,
}

/// Run one punch attempt on `sock`. Cancel by dropping the future.
pub async fn punch(sock: &MuxSocket, local: &[SocketAddr], peer: &[SocketAddr], meta: &PunchMetadata, config: &PunchConfig) -> Result<PunchResult, NatError> {
    punch_with_timeout_start(sock, local, peer, meta, config, std::future::ready(())).await
}

/// Start probing immediately, but give the peer its full retry window once
/// signaling completes. The caller must bound the signaling wait separately.
pub async fn punch_with_timeout_start(
    sock: &MuxSocket,
    local: &[SocketAddr],
    peer: &[SocketAddr],
    meta: &PunchMetadata,
    config: &PunchConfig,
    start_timeout: impl std::future::Future<Output = ()>,
) -> Result<PunchResult, NatError> {
    let decoded = meta.decode()?;
    let family = config.family.effective(sock.local_addr()?);
    let cands = candidates(local, peer, family);
    if cands.is_empty() {
        return Err(NatError::Config("no compatible peer addresses".into()));
    }
    let timeout = if config.timeout.is_zero() { DEFAULT_TIMEOUT } else { config.timeout };
    let interval = if config.interval.is_zero() { DEFAULT_INTERVAL } else { config.interval };
    let mut attempt = sock.register_attempt(meta)?;
    let start = tokio::time::Instant::now();
    let deadline = async {
        start_timeout.await;
        tokio::time::sleep(timeout).await;
    };
    tokio::pin!(deadline);
    let mut ticker = tokio::time::interval_at(start + interval, interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        // Like the Go puncher, send the first flight before an inbound hello
        // can win the select and leave the peer with just our ACK.
        for c in &cands {
            let _ = sock
                .send_raw(&punch::encode(PunchPacketType::Hello, &decoded), *c)
                .await;
        }
        tokio::select! {
            _ = &mut deadline => return Err(NatError::PunchTimeout),
            _ = ticker.tick() => {}
            ev = attempt.events.recv() => {
                let Some(ev) = ev else { return Err(NatError::Cancelled) };
                if ev.packet_type == PunchPacketType::Hello {
                    let _ = sock.send_raw(&punch::encode(PunchPacketType::Ack, &decoded), ev.from).await;
                }
                return Ok(PunchResult { peer: ev.from, packet_type: ev.packet_type, candidates: cands.len(), elapsed: start.elapsed() });
            }
        }
    }
}
