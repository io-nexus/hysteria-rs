//! Hysteria 2 client.

use crate::congestion::CongestionHandle;
use crate::stream::ProxyStream;
use crate::tls::ServerVerify;
use crate::udp::{ClientUdp, UdpSession};
use crate::{h3, Error, QuicConfig, CLOSE_OK, CLOSE_PROTOCOL_ERROR};
use hy2_proto::auth::{AuthRequest, AuthResponse, STATUS_AUTH_OK, URL_HOST, URL_PATH};
use hy2_proto::tcp;
use quinn::AsyncUdpSocket;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone)]
pub struct ClientConfig {
    /// TLS server name (SNI). For pinned certificates any name works.
    pub server_name: String,
    pub verify: ServerVerify,
    /// The Hysteria `auth` string. Kept out of Debug output.
    pub auth: String,
    /// Our receive rate in bytes/s (0 = unknown, server uses its own CC).
    pub rx_bps: u64,
    /// Our maximum send rate in bytes/s (0 = unlimited / BBR).
    pub tx_bps: u64,
    pub quic: QuicConfig,
    pub handshake_timeout: Duration,
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig").field("server_name", &self.server_name).field("verify", &self.verify).field("auth", &"<redacted>").finish()
    }
}

impl ClientConfig {
    pub fn new(server_name: impl Into<String>, verify: ServerVerify, auth: impl Into<String>) -> Self {
        ClientConfig {
            server_name: server_name.into(),
            verify,
            auth: auth.into(),
            rx_bps: 0,
            tx_bps: 0,
            quic: QuicConfig::default(),
            handshake_timeout: Duration::from_secs(10),
        }
    }
}

#[derive(Debug, Clone)]
pub struct HandshakeInfo {
    pub udp_enabled: bool,
    /// Negotiated Brutal send rate, 0 when BBR is used.
    pub tx_bps: u64,
    pub server_addr: SocketAddr,
}

pub struct Client {
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    _control: quinn::SendStream,
    udp: Option<Arc<ClientUdp>>,
    info: HandshakeInfo,
}

impl Client {
    /// Bind a new UDP socket and connect.
    pub async fn connect(server: SocketAddr, cfg: &ClientConfig) -> Result<Client, Error> {
        let bind: SocketAddr = if server.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
        let sock = hy_nat::bind_udp(bind)?;
        let runtime = quinn::default_runtime().ok_or_else(|| Error::Connect("no async runtime".into()))?;
        let sock = runtime.wrap_udp_socket(sock)?;
        Self::connect_with_socket(sock, server, cfg).await
    }

    /// Connect over an existing socket, for example a hole-punched
    /// [`hy_nat::MuxSocket`](https://docs.rs/hy-nat).
    pub async fn connect_with_socket(socket: Arc<dyn AsyncUdpSocket>, server: SocketAddr, cfg: &ClientConfig) -> Result<Client, Error> {
        let runtime = quinn::default_runtime().ok_or_else(|| Error::Connect("no async runtime".into()))?;
        let endpoint = quinn::Endpoint::new_with_abstract_socket(quinn::EndpointConfig::default(), None, socket, runtime)?;
        match tokio::time::timeout(cfg.handshake_timeout, Self::handshake(&endpoint, server, cfg)).await {
            Ok(Ok((conn, control, info))) => {
                let udp = info.udp_enabled.then(|| ClientUdp::start(conn.clone()));
                Ok(Client { endpoint, conn, _control: control, udp, info })
            }
            Ok(Err(e)) => {
                endpoint.close(CLOSE_PROTOCOL_ERROR.into(), b"");
                Err(e)
            }
            Err(_) => {
                endpoint.close(CLOSE_PROTOCOL_ERROR.into(), b"");
                Err(Error::Connect("handshake timed out".into()))
            }
        }
    }

    async fn handshake(endpoint: &quinn::Endpoint, server: SocketAddr, cfg: &ClientConfig) -> Result<(quinn::Connection, quinn::SendStream, HandshakeInfo), Error> {
        let cc = CongestionHandle::default();
        let tls = crate::tls::client_config(&cfg.verify).map_err(|e| Error::Tls(e.to_string()))?;
        let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| Error::Tls(e.to_string()))?;
        let mut qc = quinn::ClientConfig::new(Arc::new(quic_tls));
        qc.transport_config(Arc::new(cfg.quic.transport(cc.clone())));
        let connecting = endpoint.connect_with(qc, server, &cfg.server_name).map_err(|e| Error::Connect(e.to_string()))?;
        let conn = connecting.await.map_err(Error::from_connection)?;

        let mut control = conn.open_uni().await.map_err(Error::from_connection)?;
        control.write_all(&h3::control_stream_preface()).await.map_err(|e| Error::Connect(e.to_string()))?;

        let (mut send, mut recv) = conn.open_bi().await.map_err(Error::from_connection)?;
        let req = AuthRequest { auth: cfg.auth.clone(), rx: cfg.rx_bps };
        let extra = req.to_headers();
        let mut headers: Vec<(&str, &str)> = vec![(":method", "POST"), (":scheme", "https"), (":authority", URL_HOST), (":path", URL_PATH)];
        headers.extend(extra.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        send.write_all(&h3::headers_frame(&headers)).await.map_err(|e| Error::Connect(e.to_string()))?;
        let _ = send.finish();
        let resp = h3::read_headers(&mut recv).await.map_err(|e| match conn.close_reason() {
            Some(r) => Error::from_connection(r),
            None => Error::Protocol(e.to_string()),
        })?;
        let status: u16 = h3::header(&resp, ":status").and_then(|s| s.parse().ok()).unwrap_or(0);
        if status != STATUS_AUTH_OK {
            conn.close(CLOSE_PROTOCOL_ERROR.into(), b"");
            return Err(Error::Auth(status));
        }
        let auth = AuthResponse::from_headers(|n| h3::header(&resp, n));
        let tx = if auth.rx_auto {
            0
        } else {
            let mut tx = auth.rx;
            if tx == 0 || (cfg.tx_bps > 0 && tx > cfg.tx_bps) {
                tx = cfg.tx_bps;
            }
            tx
        };
        cc.set_brutal(tx);
        crate::congestion::perf::watch(&conn, "client");
        Ok((conn, control, HandshakeInfo { udp_enabled: auth.udp_enabled, tx_bps: tx, server_addr: server }))
    }

    pub fn info(&self) -> &HandshakeInfo {
        &self.info
    }

    pub fn connection(&self) -> &quinn::Connection {
        &self.conn
    }

    /// Open a proxied TCP connection to `addr` ("host:port").
    pub async fn tcp(&self, addr: &str) -> Result<ProxyStream, Error> {
        self.tcp_with_prefix(addr, &[]).await
    }

    /// Pipeline a small client-first payload (e.g. TLS ClientHello) behind the
    /// TCP request on an already authenticated connection. We still consume
    /// the dial response before returning. Never replay the prefix on error.
    pub async fn tcp_with_prefix(&self, addr: &str, prefix: &[u8]) -> Result<ProxyStream, Error> {
        if prefix.len() > 4096 {
            return Err(Error::Protocol("TCP prefix exceeds 4096 bytes".into()));
        }
        let (mut send, mut recv) = self.conn.open_bi().await.map_err(|e| Error::Closed(e.to_string()))?;
        let mut request = tcp::encode_request(addr);
        request.extend_from_slice(prefix);
        send.write_all(&request).await.map_err(|e| Error::Closed(e.to_string()))?;
        let (ok, msg) = tcp::io::read_response(&mut recv).await.map_err(|e| Error::Closed(e.to_string()))?;
        if !ok {
            return Err(Error::Dial(msg));
        }
        Ok(ProxyStream::new(send, recv))
    }

    /// Start a UDP session.
    pub fn udp(&self) -> Result<UdpSession, Error> {
        self.udp.as_ref().map(|u| u.new_session()).ok_or_else(|| Error::Dial("UDP not enabled by server".into()))
    }

    /// Resolves when the connection closes.
    pub async fn closed(&self) -> quinn::ConnectionError {
        self.conn.closed().await
    }

    pub fn close(&self) {
        self.conn.close(CLOSE_OK.into(), b"");
        self.endpoint.close(CLOSE_OK.into(), b"");
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.conn.close(CLOSE_OK.into(), b"");
    }
}
