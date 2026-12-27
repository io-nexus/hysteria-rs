//! Peer candidate selection, ported from `punch_engine.go`.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};

const SYMMETRIC_NAT_PORT_GAP: u16 = 4;
const SYMMETRIC_NAT_EXTRA_PORTS: u32 = 4;
const SYMMETRIC_NAT_MAX_PORTS_PER_HOST: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Family {
    #[default]
    Any,
    V4,
    V6,
}

impl Family {
    pub fn allows(&self, ip: &IpAddr) -> bool {
        match self {
            Family::Any => true,
            Family::V4 => ip.is_ipv4(),
            Family::V6 => ip.is_ipv6(),
        }
    }

    /// The family a socket bound to `local` can actually use.
    pub fn effective(self, local: SocketAddr) -> Family {
        match self {
            Family::Any => match local.ip() {
                IpAddr::V4(_) => Family::V4,
                IpAddr::V6(v6) if v6.is_unspecified() => Family::Any,
                IpAddr::V6(_) => Family::V6,
            },
            f => f,
        }
    }
}

struct FamilySet {
    v4: bool,
    v6: bool,
}

fn families(local: &[SocketAddr], family: Family) -> FamilySet {
    match family {
        Family::V4 => FamilySet { v4: true, v6: false },
        Family::V6 => FamilySet { v4: false, v6: true },
        Family::Any => {
            let mut s = FamilySet { v4: false, v6: false };
            for a in local {
                if a.is_ipv4() {
                    s.v4 = true
                } else {
                    s.v6 = true
                }
            }
            if !s.v4 && !s.v6 {
                s.v4 = true;
                s.v6 = true;
            }
            s
        }
    }
}

/// Filter and expand the peer's advertised addresses into the set of
/// destinations that hello packets are sent to.
pub fn candidates(local: &[SocketAddr], peer: &[SocketAddr], family: Family) -> Vec<SocketAddr> {
    let fams = families(local, family);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for a in peer.iter().map(|a| crate::unmap(*a)) {
        if a.port() == 0 || a.ip().is_unspecified() {
            continue;
        }
        if (a.is_ipv4() && !fams.v4) || (a.is_ipv6() && !fams.v6) {
            continue;
        }
        if seen.insert(a) {
            out.push(a);
        }
    }
    expand_symmetric(&mut out, &mut seen);
    out.sort_by_key(|a| a.to_string());
    out
}

fn expand_symmetric(out: &mut Vec<SocketAddr>, seen: &mut HashSet<SocketAddr>) {
    let mut by_ip: BTreeMap<IpAddr, Vec<u16>> = BTreeMap::new();
    for a in out.iter() {
        if a.is_ipv4() {
            by_ip.entry(a.ip()).or_default().push(a.port());
        }
    }
    for (ip, mut ports) in by_ip {
        ports.sort_unstable();
        ports.dedup();
        if ports.len() < 2 || ports.windows(2).any(|w| w[1] - w[0] > SYMMETRIC_NAT_PORT_GAP) {
            continue;
        }
        let start = ports[0] as u32;
        let end = (*ports.last().unwrap() as u32 + SYMMETRIC_NAT_EXTRA_PORTS).min(65535);
        let mut added = 0;
        for p in start..=end {
            if added >= SYMMETRIC_NAT_MAX_PORTS_PER_HOST {
                break;
            }
            let a = SocketAddr::new(ip, p as u16);
            if seen.insert(a) {
                out.push(a);
                added += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn filters_family_and_dupes() {
        let c = candidates(&[sa("1.1.1.1:1")], &[sa("2.2.2.2:5"), sa("2.2.2.2:5"), sa("[::1]:5"), sa("3.3.3.3:0")], Family::Any);
        assert_eq!(c, vec![sa("2.2.2.2:5")]);
    }

    #[test]
    fn predicts_symmetric_ports() {
        let c = candidates(&[], &[sa("9.9.9.9:1000"), sa("9.9.9.9:1002")], Family::V4);
        // 1000..=1006
        assert_eq!(c.len(), 7);
        assert!(c.contains(&sa("9.9.9.9:1006")));
    }

    #[test]
    fn no_prediction_for_spread_ports() {
        let c = candidates(&[], &[sa("9.9.9.9:1000"), sa("9.9.9.9:2000")], Family::V4);
        assert_eq!(c.len(), 2);
    }
}
