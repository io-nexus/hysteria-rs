//! Minimal STUN (RFC 5389) binding client.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const MAGIC_COOKIE: u32 = 0x2112_A442;
pub const BINDING_REQUEST: u16 = 0x0001;
pub const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const DEFAULT_PORT: u16 = 3478;

/// Default STUN servers, the same list the official implementation uses.
pub const DEFAULT_SERVERS: &[&str] = &[
    "stun.nextcloud.com:3478",
    "stun.sip.us:3478",
    "global.stun.twilio.com:3478",
];

pub type TransactionId = [u8; 12];

/// Build a binding request with a random transaction ID.
pub fn binding_request() -> (TransactionId, Vec<u8>) {
    let txid: TransactionId = rand::random();
    let mut out = Vec::with_capacity(20);
    out.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(&txid);
    (txid, out)
}

/// Cheap check that a packet looks like a STUN message (same test as
/// pion/stun's `IsMessage`).
pub fn is_message(b: &[u8]) -> bool {
    b.len() >= 20 && b[0] & 0xc0 == 0 && u32::from_be_bytes([b[4], b[5], b[6], b[7]]) == MAGIC_COOKIE
}

/// Parse a binding success response, returning its transaction ID and the
/// mapped address.
pub fn parse_binding_success(b: &[u8]) -> Option<(TransactionId, SocketAddr)> {
    if !is_message(b) {
        return None;
    }
    let ty = u16::from_be_bytes([b[0], b[1]]);
    let len = u16::from_be_bytes([b[2], b[3]]) as usize;
    if ty != BINDING_SUCCESS || b.len() < 20 + len {
        return None;
    }
    let txid: TransactionId = b[8..20].try_into().ok()?;
    let mut attrs = &b[20..20 + len];
    let mut mapped = None;
    let mut xor_mapped = None;
    while attrs.len() >= 4 {
        let at = u16::from_be_bytes([attrs[0], attrs[1]]);
        let al = u16::from_be_bytes([attrs[2], attrs[3]]) as usize;
        if attrs.len() < 4 + al {
            break;
        }
        let v = &attrs[4..4 + al];
        match at {
            ATTR_XOR_MAPPED_ADDRESS => xor_mapped = parse_address(v, Some(&b[4..20])),
            ATTR_MAPPED_ADDRESS => mapped = parse_address(v, None),
            _ => {}
        }
        let padded = (al + 3) & !3;
        if attrs.len() < 4 + padded {
            break;
        }
        attrs = &attrs[4 + padded..];
    }
    xor_mapped.or(mapped).map(|a| (txid, a))
}

fn parse_address(v: &[u8], xor: Option<&[u8]>) -> Option<SocketAddr> {
    if v.len() < 4 {
        return None;
    }
    let family = v[1];
    let mut port = u16::from_be_bytes([v[2], v[3]]);
    if xor.is_some() {
        port ^= (MAGIC_COOKIE >> 16) as u16;
    }
    let ip = match family {
        0x01 if v.len() >= 8 => {
            let mut o: [u8; 4] = v[4..8].try_into().ok()?;
            if let Some(k) = xor {
                for i in 0..4 {
                    o[i] ^= k[i];
                }
            }
            IpAddr::V4(Ipv4Addr::from(o))
        }
        0x02 if v.len() >= 20 => {
            let mut o: [u8; 16] = v[4..20].try_into().ok()?;
            if let Some(k) = xor {
                for i in 0..16 {
                    o[i] ^= k[i];
                }
            }
            IpAddr::V6(Ipv6Addr::from(o))
        }
        _ => return None,
    };
    if port == 0 {
        return None;
    }
    Some(crate::unmap(SocketAddr::new(ip, port)))
}

/// Encode a binding success response (used by tests and the local STUN
/// responder).
pub fn binding_success(txid: &TransactionId, addr: SocketAddr) -> Vec<u8> {
    let mut attr = Vec::new();
    let key: Vec<u8> = MAGIC_COOKIE.to_be_bytes().iter().chain(txid.iter()).copied().collect();
    let port = addr.port() ^ (MAGIC_COOKIE >> 16) as u16;
    match addr.ip() {
        IpAddr::V4(ip) => {
            attr.extend_from_slice(&[0, 1]);
            attr.extend_from_slice(&port.to_be_bytes());
            for (i, o) in ip.octets().iter().enumerate() {
                attr.push(o ^ key[i]);
            }
        }
        IpAddr::V6(ip) => {
            attr.extend_from_slice(&[0, 2]);
            attr.extend_from_slice(&port.to_be_bytes());
            for (i, o) in ip.octets().iter().enumerate() {
                attr.push(o ^ key[i]);
            }
        }
    }
    let mut out = Vec::new();
    out.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    out.extend_from_slice(&((4 + attr.len()) as u16).to_be_bytes());
    out.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(txid);
    out.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    out.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    out.extend_from_slice(&attr);
    out
}

/// Split "host[:port]" into host and port, defaulting the port to 3478.
pub fn split_server(server: &str) -> Result<(String, u16), crate::NatError> {
    let bad = || crate::NatError::Config(format!("invalid STUN server address {server:?}"));
    if server.is_empty() {
        return Err(bad());
    }
    if let Ok(sa) = server.parse::<SocketAddr>() {
        return Ok((sa.ip().to_string(), sa.port()));
    }
    if server.parse::<IpAddr>().is_ok() {
        return Ok((server.to_string(), DEFAULT_PORT));
    }
    match server.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && !h.contains(':') => {
            let port: u16 = p.parse().map_err(|_| bad())?;
            if port == 0 {
                return Err(bad());
            }
            Ok((h.to_string(), port))
        }
        Some(_) => Err(bad()),
        None => Ok((server.to_string(), DEFAULT_PORT)),
    }
}

/// A tiny STUN responder, useful for tests and for self-hosted setups where
/// both peers can reach one host.
pub async fn serve(socket: tokio::net::UdpSocket) -> std::io::Result<()> {
    let mut buf = [0u8; 1500];
    loop {
        let (n, from) = socket.recv_from(&mut buf).await?;
        let b = &buf[..n];
        if is_message(b) && u16::from_be_bytes([b[0], b[1]]) == BINDING_REQUEST {
            let txid: TransactionId = b[8..20].try_into().unwrap();
            let _ = socket.send_to(&binding_success(&txid, crate::unmap(from)), from).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_roundtrip() {
        let (txid, req) = binding_request();
        assert!(is_message(&req));
        for addr in ["203.0.113.5:40000", "[2001:db8::1]:5555"] {
            let a: SocketAddr = addr.parse().unwrap();
            let resp = binding_success(&txid, a);
            assert_eq!(parse_binding_success(&resp), Some((txid, a)));
        }
    }

    #[test]
    fn split() {
        assert_eq!(split_server("stun.example.com").unwrap(), ("stun.example.com".into(), 3478));
        assert_eq!(split_server("stun.example.com:19302").unwrap(), ("stun.example.com".into(), 19302));
        assert_eq!(split_server("1.2.3.4:9").unwrap(), ("1.2.3.4".into(), 9));
        assert_eq!(split_server("2001:db8::1").unwrap(), ("2001:db8::1".into(), 3478));
        assert_eq!(split_server("[2001:db8::1]:7").unwrap(), ("2001:db8::1".into(), 7));
        assert!(split_server("").is_err());
        assert!(split_server("h:0").is_err());
    }
}
