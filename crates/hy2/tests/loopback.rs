use hy2::server::{PasswordAuth, UserPassAuth};
use hy2::{Client, ClientConfig, Server, ServerConfig, ServerVerify, Stage};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn cert() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, [u8; 32]) {
    let ss = hy2::tls::generate_self_signed(&["hysteria-rs.test".into()]).unwrap();
    let pin = hy2::tls::cert_sha256(&ss.cert_der);
    (vec![CertificateDer::from(ss.cert_der)], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ss.key_der)), pin)
}

async fn start(auth: Arc<dyn hy2::Authenticator>) -> (Arc<Server>, SocketAddr, [u8; 32]) {
    let (chain, key, pin) = cert();
    let srv = Arc::new(Server::bind(ServerConfig::new(chain, key, auth), "127.0.0.1:0".parse().unwrap()).await.unwrap());
    let addr = srv.local_addr().unwrap();
    let s = srv.clone();
    tokio::spawn(async move { s.serve().await });
    (srv, addr, pin)
}

async fn echo_tcp() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    a
}

async fn echo_udp() -> SocketAddr {
    let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 65536];
        loop {
            let (n, from) = s.recv_from(&mut buf).await.unwrap();
            s.send_to(&buf[..n], from).await.unwrap();
        }
    });
    a
}

#[tokio::test]
async fn stalled_handshake_counts_toward_limit_but_not_idle_liveness() {
    use std::time::Duration;
    use tokio::time::timeout;
    let (chain, key, pin) = cert();
    let mut config = ServerConfig::new(chain, key, Arc::new(PasswordAuth("pw".into())));
    config.max_connections = Some(1);
    let server = Arc::new(Server::bind(config, "127.0.0.1:0".parse().unwrap()).await.unwrap());
    let addr = server.local_addr().unwrap();
    let s = server.clone();
    let task = tokio::spawn(async move { s.serve().await });

    // Relay the initial flight (the ClientHello may span several datagrams).
    // Hold the response so the handshake cannot finish.
    let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let via = relay.local_addr().unwrap();
    let client = move || ClientConfig::new("anything", ServerVerify::Pin(pin), "pw");
    let pending = tokio::spawn(async move { Client::connect(via, &client()).await });
    let mut buf = [0; 65536];
    let limit = Duration::from_secs(3);
    timeout(limit, async {
        loop {
            let (n, from) = relay.recv_from(&mut buf).await.unwrap();
            if from == addr { break; }
            relay.send_to(&buf[..n], addr).await.unwrap();
        }
    }).await.unwrap();
    assert_eq!(server.open_connections(), 1);
    assert_eq!(server.sessions().authenticated_count(), 0);
    assert!(timeout(limit, Client::connect(addr, &client())).await.unwrap().is_err());
    timeout(limit, server.sessions().wait_idle(Duration::from_millis(50))).await.unwrap();
    pending.abort();
    server.close();
    task.await.unwrap();
}

#[tokio::test]
async fn tcp_and_udp_roundtrip() {
    let (_srv, addr, pin) = start(Arc::new(PasswordAuth("pw".into()))).await;
    let echo = echo_tcp().await;
    let uecho = echo_udp().await;
    let client = Client::connect(addr, &ClientConfig::new("anything", ServerVerify::Pin(pin), "pw")).await.unwrap();
    assert!(client.info().udp_enabled);

    let mut s = client.tcp(&echo.to_string()).await.unwrap();
    let data: Vec<u8> = (0..200_000u32).map(|i| (i * 7) as u8).collect();
    s.write_all(&data).await.unwrap();
    let mut back = vec![0u8; data.len()];
    s.read_exact(&mut back).await.unwrap();
    assert_eq!(back, data);

    let mut u = client.udp().unwrap();
    for size in [10usize, 1000, 3000] {
        let payload = vec![size as u8; size];
        u.send(&payload, &uecho.to_string()).unwrap();
        let (got, from) = tokio::time::timeout(std::time::Duration::from_secs(5), u.recv()).await.unwrap().unwrap();
        assert_eq!(got, payload);
        assert_eq!(from, uecho.to_string());
    }
}

#[tokio::test]
async fn relay_keeps_reverse_direction_open_after_fin() {
    let (_srv, addr, pin) = start(Arc::new(PasswordAuth("pw".into()))).await;
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = Client::connect(addr, &ClientConfig::new("x", ServerVerify::Pin(pin), "pw")).await.unwrap();
    let mut stream = client.tcp(&target.local_addr().unwrap().to_string()).await.unwrap();
    let (mut peer, _) = target.accept().await.unwrap();
    let local = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut src = tokio::net::TcpStream::connect(local.local_addr().unwrap()).await.unwrap();
    let (mut socket, _) = local.accept().await.unwrap();
    let payload: Vec<_> = (0..(1024 * 1024 + 73)).map(|i| (i % 251) as u8).collect();
    let request = async {
        src.write_all(&payload[..3]).await.unwrap();
        src.write_all(&payload[3..]).await.unwrap();
        src.shutdown().await.unwrap();
        let mut reply = Vec::new();
        src.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"ok");
    };
    let response = async {
        let mut got = Vec::new();
        peer.read_to_end(&mut got).await.unwrap();
        assert!(got == payload);
        peer.write_all(b"ok").await.unwrap();
        peer.shutdown().await.unwrap();
    };
    let (_, _, result) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(request, response, stream.relay_tcp(&mut socket))
    }).await.unwrap();
    assert_eq!(result.unwrap(), (payload.len() as u64, 2));
    assert!(socket.nodelay().unwrap());
}

#[tokio::test]
async fn pipelined_prefix_arrives_once_and_dial_errors_still_surface() {
    let (_srv, addr, pin) = start(Arc::new(PasswordAuth("pw".into()))).await;
    let client = Client::connect(addr, &ClientConfig::new("x", ServerVerify::Pin(pin), "pw")).await.unwrap();
    let target = echo_tcp().await.to_string();
    let prefix = [0x24; 4096];
    let mut stream = client.tcp_with_prefix(&target, &prefix).await.unwrap();
    stream.write_all(b"tail").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut received = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut received)).await.unwrap().unwrap();
    assert_eq!(received, [prefix.as_slice(), b"tail"].concat());
    assert!(matches!(client.tcp_with_prefix(&target, &[0; 4097]).await, Err(hy2::Error::Protocol(_))));
    let err = client.tcp_with_prefix("127.0.0.1:1", b"hello").await.err().unwrap();
    assert_eq!(err.stage(), Stage::Dial);
}

#[tokio::test]
async fn wrong_password_is_rejected_like_a_web_server() {
    let (_srv, addr, pin) = start(Arc::new(PasswordAuth("pw".into()))).await;
    let err = Client::connect(addr, &ClientConfig::new("x", ServerVerify::Pin(pin), "nope")).await.err().unwrap();
    assert!(matches!(err, hy2::Error::Auth(404)), "{err}");
    assert_eq!(err.stage(), Stage::Auth);
}

#[tokio::test]
async fn wrong_certificate_pin_is_rejected() {
    let (_srv, addr, _pin) = start(Arc::new(PasswordAuth("pw".into()))).await;
    let err = Client::connect(addr, &ClientConfig::new("x", ServerVerify::Pin([7u8; 32]), "pw")).await.err().unwrap();
    assert_eq!(err.stage(), Stage::Tls, "{err}");
}

#[tokio::test]
async fn userpass_identities() {
    let users = HashMap::from([("alice".to_string(), "a1".to_string()), ("bob".to_string(), "b2".to_string())]);
    let (_srv, addr, pin) = start(Arc::new(UserPassAuth(users))).await;
    assert!(Client::connect(addr, &ClientConfig::new("x", ServerVerify::Pin(pin), "Alice:a1")).await.is_ok());
    assert!(Client::connect(addr, &ClientConfig::new("x", ServerVerify::Pin(pin), "bob:a1")).await.is_err());
}

#[tokio::test]
async fn stats_only_cover_authenticated_live_connections() {
    let (server, addr, pin) = start(Arc::new(PasswordAuth("pw".into()))).await;
    let config = |password: &str| ClientConfig::new("x", ServerVerify::Pin(pin), password);
    assert!(Client::connect(addr, &config("wrong")).await.is_err());
    assert!(server.sessions().stats().is_empty());
    let client = Client::connect(addr, &config("pw")).await.unwrap();
    let stats: Vec<hy2::ConnectionStats> = server.sessions().stats();
    assert_eq!(stats.len(), 1);
    assert!(stats[0].udp_tx.bytes > 0 && stats[0].udp_rx.bytes > 0);
    assert_eq!(server.sessions().disconnect("user"), 1);
    assert!(server.sessions().stats().is_empty());
    client.close();
}

#[tokio::test]
async fn dial_failure_is_reported() {
    let (_srv, addr, pin) = start(Arc::new(PasswordAuth("pw".into()))).await;
    let client = Client::connect(addr, &ClientConfig::new("x", ServerVerify::Pin(pin), "pw")).await.unwrap();
    let err = client.tcp("127.0.0.1:1").await.err().unwrap();
    assert_eq!(err.stage(), Stage::Dial, "{err}");
}
