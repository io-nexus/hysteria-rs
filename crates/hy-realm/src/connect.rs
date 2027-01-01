//! Client side of a Realms introduction: STUN, rendezvous connect, punch.

use crate::client::{RendezvousClient, RendezvousError};
use hy_nat::{punch, MuxSocket, NatError, PunchConfig, PunchMetadata, PunchPacketType};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct RealmConnectConfig {
    pub stun_servers: Vec<String>,
    pub stun_timeout: Duration,
    pub punch: PunchConfig,
    /// Also advertise this host's own interface address (helps two peers
    /// behind the same NAT when it does not support hairpinning). The
    /// rendezvous sees it, so it can be turned off.
    pub host_candidates: bool,
}

impl Default for RealmConnectConfig {
    fn default() -> Self {
        RealmConnectConfig { stun_servers: hy_nat::stun::DEFAULT_SERVERS.iter().map(|s| s.to_string()).collect(), stun_timeout: crate::DEFAULT_STUN_TIMEOUT, punch: PunchConfig::default(), host_candidates: true }
    }
}

#[derive(Debug, Clone)]
pub struct ConnectOutcome {
    pub peer: SocketAddr,
    pub local_addrs: Vec<SocketAddr>,
    pub peer_addrs: Vec<SocketAddr>,
    pub packet_type: PunchPacketType,
    pub stun_time: Duration,
    pub rendezvous_time: Duration,
    pub punch_time: Duration,
}

/// Which step of the introduction failed.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("STUN discovery failed: {0}")]
    Stun(NatError),
    #[error("rendezvous: {0}")]
    Rendezvous(RendezvousError),
    #[error("rendezvous returned no usable peer address")]
    NoPeerAddresses,
    #[error("hole punch failed: {0}")]
    Punch(NatError),
}

impl ConnectError {
    /// True for errors that another route might avoid (everything here is
    /// a network-level failure; trust failures happen later, in TLS).
    pub fn is_network(&self) -> bool {
        true
    }
}

/// The listener's actual address, or the route to `probe` for a wildcard bind.
pub fn host_candidate(sock: &MuxSocket, probe: SocketAddr) -> Option<SocketAddr> {
    candidate_for(hy_nat::unmap(sock.local_addr().ok()?), hy_nat::unmap(probe))
}

fn candidate_for(local: SocketAddr, probe: SocketAddr) -> Option<SocketAddr> {
    if !hy_nat::Family::Any.effective(local).allows(&probe.ip()) {
        return None;
    }
    // A fresh socket can pick a different interface or the primary IP rather
    // than the alias on which this QUIC endpoint accepts packets.
    let ip = if local.ip().is_unspecified() {
        let bind = if probe.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let s = std::net::UdpSocket::bind(bind).ok()?;
        s.connect(probe).ok()?;
        s.local_addr().ok()?.ip()
    } else {
        local.ip()
    };
    if ip.is_unspecified() || ip.is_loopback() && !probe.ip().is_loopback() {
        return None;
    }
    Some(SocketAddr::new(ip, local.port()))
}

pub(crate) async fn gather(sock: &MuxSocket, servers: &[String], timeout: Duration, family: hy_nat::Family, host: bool) -> Result<Vec<SocketAddr>, NatError> {
    let mut addrs = sock.stun_discover(servers, timeout, family).await?;
    if host {
        if let Some(first) = addrs.first().copied() {
            if let Some(h) = host_candidate(sock, first) {
                if !addrs.contains(&h) {
                    addrs.push(h);
                }
            }
        }
    }
    addrs.truncate(8); // the official rendezvous accepts at most 8
    Ok(addrs)
}

/// Run the full introduction. On success the peer is reachable from `sock`
/// and QUIC can be started on it.
pub async fn connect(sock: &MuxSocket, rv: &RendezvousClient, realm: &str, cfg: &RealmConnectConfig) -> Result<ConnectOutcome, ConnectError> {
    let t0 = Instant::now();
    let local = gather(sock, &cfg.stun_servers, cfg.stun_timeout, cfg.punch.family, cfg.host_candidates).await.map_err(ConnectError::Stun)?;
    let stun_time = t0.elapsed();
    let meta = PunchMetadata::generate();
    let attempt = meta.short_id();
    tracing::debug!(%attempt, local = ?local, "realm connect request");
    let t1 = Instant::now();
    let local_s: Vec<String> = local.iter().map(|a| a.to_string()).collect();
    let resp = rv.connect(realm, &local_s, &meta).await.map_err(ConnectError::Rendezvous)?;
    let rendezvous_time = t1.elapsed();
    let peer_addrs: Vec<SocketAddr> = resp.addresses.iter().filter_map(|a| a.parse().ok()).collect();
    if peer_addrs.is_empty() {
        return Err(ConnectError::NoPeerAddresses);
    }
    // Like the official client, use the metadata echoed by the rendezvous.
    let meta = if resp.meta.nonce.is_empty() { meta } else { resp.meta };
    tracing::debug!(%attempt, peers = ?peer_addrs, "realm punch started");
    let t2 = Instant::now();
    let r = punch(sock, &local, &peer_addrs, &meta, &cfg.punch).await.map_err(ConnectError::Punch)?;
    Ok(ConnectOutcome { peer: r.peer, local_addrs: local, peer_addrs, packet_type: r.packet_type, stun_time, rendezvous_time, punch_time: t2.elapsed() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_candidate_keeps_the_listening_alias() {
        let alias = "192.0.2.180:443".parse().unwrap();
        let public = "198.51.100.2:55443".parse().unwrap();
        let loopback = "127.0.0.1:443".parse().unwrap();
        assert_eq!(candidate_for(alias, public), Some(alias));
        assert_eq!(candidate_for(alias, "[::1]:443".parse().unwrap()), None);
        assert_eq!(candidate_for(loopback, public), None);
        assert_eq!(
            candidate_for("0.0.0.0:443".parse().unwrap(), loopback),
            Some(loopback)
        );
    }
}
