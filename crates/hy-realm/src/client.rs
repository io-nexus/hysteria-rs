//! HTTP client for the rendezvous API (`/v1/{realm}/...`).

use crate::addr::RealmAddr;
use futures_util::StreamExt;
use hy_nat::PunchMetadata;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ErrorBody {
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub message: String,
}

/// A non-success HTTP status from the rendezvous.
#[derive(Debug, Clone, thiserror::Error)]
#[error("rendezvous returned {status}: {} {}", body.error, body.message)]
pub struct StatusError {
    pub status: u16,
    pub body: ErrorBody,
}

#[derive(Debug, thiserror::Error)]
pub enum RendezvousError {
    #[error(transparent)]
    Status(#[from] StatusError),
    #[error("rendezvous request failed: {0}")]
    Transport(String),
    #[error("invalid rendezvous response: {0}")]
    Decode(String),
}

impl RendezvousError {
    pub fn status(&self) -> Option<u16> {
        match self {
            RendezvousError::Status(s) => Some(s.status),
            _ => None,
        }
    }
    pub fn code(&self) -> Option<&str> {
        match self {
            RendezvousError::Status(s) => Some(s.body.error.as_str()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct RegisterResponse {
    pub session_id: String,
    pub ttl: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HeartbeatResponse {
    pub ttl: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PunchEvent {
    pub addresses: Vec<String>,
    #[serde(flatten)]
    pub meta: PunchMetadata,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ConnectResponse {
    pub addresses: Vec<String>,
    #[serde(flatten)]
    pub meta: PunchMetadata,
}

#[derive(Clone)]
pub struct RendezvousClient {
    base: String,
    token: Arc<str>,
    http: reqwest::Client,
}

impl std::fmt::Debug for RendezvousClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RendezvousClient").field("base", &self.base).finish_non_exhaustive()
    }
}

fn tls_config() -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().expect("tls versions").with_root_certificates(roots).with_no_client_auth()
}

impl RendezvousClient {
    pub fn new(addr: &RealmAddr) -> Result<Self, RendezvousError> {
        Self::with_base(addr.base_url(), &addr.token)
    }

    pub fn with_base(base: String, token: &str) -> Result<Self, RendezvousError> {
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls_config())
            .connect_timeout(Duration::from_secs(10))
            // Requests are rare; a pooled connection may be dead after a
            // network change, so always open a fresh one.
            .pool_max_idle_per_host(0)
            .build()
            .map_err(|e| RendezvousError::Transport(e.to_string()))?;
        Ok(RendezvousClient { base: base.trim_end_matches('/').to_string(), token: token.into(), http })
    }

    fn url(&self, realm: &str, sub: &str) -> Result<String, RendezvousError> {
        if realm.is_empty() || realm.contains('/') {
            return Err(RendezvousError::Decode("realm id must be a single path segment".into()));
        }
        let enc: String = realm.bytes().map(|c| if c.is_ascii_alphanumeric() || b"-_.~".contains(&c) { (c as char).to_string() } else { format!("%{c:02X}") }).collect();
        Ok(if sub.is_empty() { format!("{}/v1/{enc}", self.base) } else { format!("{}/v1/{enc}/{sub}", self.base) })
    }

    async fn send(&self, rb: reqwest::RequestBuilder, bearer: &str, expect: u16, timeout: Duration) -> Result<reqwest::Response, RendezvousError> {
        // without_url(): the URL contains the realm name, keep it out of
        // error messages and logs.
        let resp = rb.bearer_auth(bearer).timeout(timeout).send().await.map_err(|e| RendezvousError::Transport(describe(&e.without_url())))?;
        let status = resp.status().as_u16();
        if status != expect {
            let body = resp.bytes().await.ok().and_then(|b| serde_json::from_slice::<ErrorBody>(&b[..b.len().min(64 * 1024)]).ok()).unwrap_or_default();
            return Err(StatusError { status, body }.into());
        }
        Ok(resp)
    }

    async fn json<T: for<'de> Deserialize<'de>>(resp: reqwest::Response) -> Result<T, RendezvousError> {
        let b = resp.bytes().await.map_err(|e| RendezvousError::Transport(describe(&e.without_url())))?;
        serde_json::from_slice(&b).map_err(|e| RendezvousError::Decode(e.to_string()))
    }

    pub async fn register(&self, realm: &str, addresses: &[String]) -> Result<RegisterResponse, RendezvousError> {
        let rb = self.http.post(self.url(realm, "")?).json(&serde_json::json!({ "addresses": addresses }));
        Self::json(self.send(rb, &self.token, 200, Duration::from_secs(10)).await?).await
    }

    pub async fn deregister(&self, realm: &str, session: &str) -> Result<(), RendezvousError> {
        self.send(self.http.delete(self.url(realm, "")?), session, 204, Duration::from_secs(5)).await.map(|_| ())
    }

    pub async fn heartbeat(&self, realm: &str, session: &str, addresses: Option<&[String]>) -> Result<HeartbeatResponse, RendezvousError> {
        let body = match addresses {
            Some(a) => serde_json::json!({ "addresses": a }),
            None => serde_json::json!({}),
        };
        let rb = self.http.post(self.url(realm, "heartbeat")?).json(&body);
        Self::json(self.send(rb, session, 200, Duration::from_secs(10)).await?).await
    }

    /// Ask the rendezvous to introduce us. Blocks until the server answers
    /// with fresh addresses or the rendezvous times out (10 s).
    pub async fn connect(&self, realm: &str, addresses: &[String], meta: &PunchMetadata) -> Result<ConnectResponse, RendezvousError> {
        let rb = self.http.post(self.url(realm, "connect")?).json(&serde_json::json!({ "addresses": addresses, "nonce": meta.nonce, "obfs": meta.obfs }));
        Self::json(self.send(rb, &self.token, 200, Duration::from_secs(20)).await?).await
    }

    pub async fn connect_response(&self, realm: &str, session: &str, nonce: &str, addresses: &[String]) -> Result<(), RendezvousError> {
        let rb = self.http.post(self.url(realm, &format!("connects/{nonce}"))?).json(&serde_json::json!({ "addresses": addresses }));
        self.send(rb, session, 204, Duration::from_secs(4)).await.map(|_| ())
    }

    /// Open the server-sent event stream of punch requests.
    pub async fn events(&self, realm: &str, session: &str) -> Result<EventStream, RendezvousError> {
        let rb = self.http.get(self.url(realm, "events")?);
        let resp = self.send(rb, session, 200, Duration::from_secs(365 * 24 * 3600)).await?;
        Ok(EventStream { inner: Box::pin(resp.bytes_stream()), buf: Vec::new() })
    }
}

fn describe(e: &reqwest::Error) -> String {
    use std::error::Error;
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(x) = src {
        s.push_str(": ");
        s.push_str(&x.to_string());
        src = x.source();
    }
    s
}

pub struct EventStream {
    inner: std::pin::Pin<Box<dyn futures_util::Stream<Item = reqwest::Result<bytes::Bytes>> + Send>>,
    buf: Vec<u8>,
}

/// An event from the rendezvous.
#[derive(Debug, Clone)]
pub enum Event {
    Punch(PunchEvent),
    /// Echo of a successful heartbeat; proves the stream is alive.
    HeartbeatAck,
    Other(String),
}

impl EventStream {
    /// The next event. Returns `Ok(None)` when the stream ends.
    pub async fn next_event(&mut self) -> Result<Option<Event>, RendezvousError> {
        loop {
            if let Some(end) = find_event_end(&self.buf) {
                let raw: Vec<u8> = self.buf.drain(..end.0 + end.1).collect();
                let (name, data) = split_event(&raw[..end.0]);
                match name.as_str() {
                    "" if data.is_empty() => continue,
                    "punch" => return serde_json::from_str(&data).map(|e| Some(Event::Punch(e))).map_err(|e| RendezvousError::Decode(e.to_string())),
                    "heartbeat_ack" => return Ok(Some(Event::HeartbeatAck)),
                    _ => return Ok(Some(Event::Other(name))),
                }
            }
            match self.inner.next().await {
                Some(Ok(chunk)) => {
                    self.buf.extend_from_slice(&chunk);
                    if self.buf.len() > 1 << 20 {
                        return Err(RendezvousError::Decode("event too large".into()));
                    }
                }
                Some(Err(e)) => return Err(RendezvousError::Transport(describe(&e.without_url()))),
                None => return Ok(None),
            }
        }
    }
}

impl EventStream {
    /// The next `punch` event, skipping other event types.
    pub async fn next(&mut self) -> Result<Option<PunchEvent>, RendezvousError> {
        loop {
            match self.next_event().await? {
                Some(Event::Punch(p)) => return Ok(Some(p)),
                Some(_) => continue,
                None => return Ok(None),
            }
        }
    }
}

/// Position and separator length of the first blank line.
fn find_event_end(b: &[u8]) -> Option<(usize, usize)> {
    for i in 0..b.len() {
        if b[i..].starts_with(b"\n\n") {
            return Some((i, 2));
        }
        if b[i..].starts_with(b"\r\n\r\n") {
            return Some((i, 4));
        }
    }
    None
}

#[cfg(test)]
fn parse_event(raw: &[u8]) -> Result<Option<PunchEvent>, RendezvousError> {
    let (name, data) = split_event(raw);
    if name != "punch" {
        return Ok(None);
    }
    serde_json::from_str(&data).map(Some).map_err(|e| RendezvousError::Decode(e.to_string()))
}

fn split_event(raw: &[u8]) -> (String, String) {
    let text = String::from_utf8_lossy(raw);
    let mut name = String::new();
    let mut data = String::new();
    for line in text.lines() {
        if line.starts_with(':') {
            continue;
        }
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => name = value.to_string(),
            "data" => {
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(value);
            }
            _ => {}
        }
    }
    (name, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_parsing() {
        assert!(parse_event(b"event: heartbeat_ack\ndata: {\"ttl\":60}").unwrap().is_none());
        let ev = parse_event(b"event: punch\ndata: {\"addresses\":[\"1.2.3.4:5\"],\"nonce\":\"aa\",\"obfs\":\"bb\"}").unwrap().unwrap();
        assert_eq!(ev.addresses, vec!["1.2.3.4:5"]);
        assert_eq!(ev.meta.nonce, "aa");
        assert_eq!(find_event_end(b"a\n\nb"), Some((1, 2)));
    }
}
