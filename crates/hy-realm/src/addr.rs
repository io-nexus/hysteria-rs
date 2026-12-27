//! `realm://token@host[:port]/name` addresses.

use std::fmt;

#[derive(Clone, PartialEq, Eq)]
pub struct RealmAddr {
    /// "realm" (HTTPS) or "realm+http".
    pub scheme: String,
    pub token: String,
    pub host: String,
    pub port: u16,
    pub name: String,
    /// `stun=` query parameters.
    pub stun: Vec<String>,
    /// `lport=` query parameter.
    pub local_port: Option<u16>,
}

#[derive(Debug, thiserror::Error)]
#[error("invalid realm address: {0}")]
pub struct AddrError(pub String);

impl RealmAddr {
    pub fn parse(s: &str) -> Result<RealmAddr, AddrError> {
        let u = url::Url::parse(s).map_err(|e| AddrError(e.to_string()))?;
        let (http, default_port) = match u.scheme() {
            "realm" => ("https", 443),
            "realm+http" => ("http", 80),
            _ => return Err(AddrError("scheme must be realm or realm+http".into())),
        };
        let _ = http;
        let host = u.host_str().filter(|h| !h.is_empty()).ok_or_else(|| AddrError("rendezvous host is required".into()))?;
        let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
        let token = percent_decode(u.username());
        if token.is_empty() {
            return Err(AddrError("realm token is required".into()));
        }
        if u.fragment().is_some() {
            return Err(AddrError("fragment is not supported".into()));
        }
        let path = u.path().trim_start_matches('/');
        if path.is_empty() || path.contains('/') {
            return Err(AddrError("realm id must be a single path segment".into()));
        }
        let name = percent_decode(path);
        let mut stun = Vec::new();
        let mut local_port = None;
        for (k, v) in u.query_pairs() {
            match &*k {
                "stun" => stun.push(v.into_owned()),
                "lport" => {
                    if local_port.is_some() {
                        return Err(AddrError("lport must be specified at most once".into()));
                    }
                    let p: u16 = v.parse().map_err(|_| AddrError("lport must be an integer in 1-65535".into()))?;
                    if p == 0 {
                        return Err(AddrError("lport must be an integer in 1-65535".into()));
                    }
                    local_port = Some(p);
                }
                _ => {}
            }
        }
        Ok(RealmAddr { scheme: u.scheme().to_string(), token, host, port: u.port().unwrap_or(default_port), name, stun, local_port })
    }

    /// Base URL of the rendezvous HTTP API.
    pub fn base_url(&self) -> String {
        let http = if self.scheme == "realm+http" { "http" } else { "https" };
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        format!("{http}://{host}:{}", self.port)
    }

    /// Full URI including the token. Secret: never log it.
    pub fn to_uri_secret(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        let mut s = format!("{}://{}@{}:{}/{}", self.scheme, percent_encode(&self.token), host, self.port, percent_encode(&self.name));
        let mut q = Vec::new();
        for st in &self.stun {
            q.push(format!("stun={}", percent_encode(st)));
        }
        if let Some(p) = self.local_port {
            q.push(format!("lport={p}"));
        }
        if !q.is_empty() {
            s.push('?');
            s.push_str(&q.join("&"));
        }
        s
    }

    /// Short label safe for logs: rendezvous host and the first characters
    /// of the realm name, no token.
    pub fn redacted(&self) -> String {
        let short: String = self.name.chars().take(6).collect();
        format!("{}://{}:{}/{}…", self.scheme, self.host, self.port, short)
    }
}

impl fmt::Debug for RealmAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted())
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode(s: &str) -> String {
    s.bytes()
        .map(|c| if c.is_ascii_alphanumeric() || b"-_.~".contains(&c) { (c as char).to_string() } else { format!("%{c:02X}") })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_examples() {
        let a = RealmAddr::parse("realm://mytoken@rendezvous.example.com/my-server").unwrap();
        assert_eq!((a.host.as_str(), a.port, a.name.as_str(), a.token.as_str()), ("rendezvous.example.com", 443, "my-server", "mytoken"));
        assert_eq!(a.base_url(), "https://rendezvous.example.com:443");
        let b = RealmAddr::parse("realm+http://t%40x@127.0.0.1:8080/abc123?stun=1.2.3.4:3478&stun=s2:19302&lport=5000").unwrap();
        assert_eq!(b.token, "t@x");
        assert_eq!(b.stun, vec!["1.2.3.4:3478", "s2:19302"]);
        assert_eq!(b.local_port, Some(5000));
        assert_eq!(b.base_url(), "http://127.0.0.1:8080");
        assert_eq!(RealmAddr::parse(&b.to_uri_secret()).unwrap(), b);
        assert!(!format!("{b:?}").contains("t@x"));
        for bad in ["http://t@h/x", "realm://h/x", "realm://t@h/", "realm://t@h/a/b", "realm://t@h/x?lport=0", "realm://t@h/x#f"] {
            assert!(RealmAddr::parse(bad).is_err(), "{bad}");
        }
    }
}
