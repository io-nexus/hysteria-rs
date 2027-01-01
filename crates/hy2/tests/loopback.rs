mod common;

use common::{cert, echo_tcp, start};
use hy2::server::{PasswordAuth, UserPassAuth};
use hy2::{Client, ClientConfig, Server, ServerConfig, ServerVerify, Stage};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    })
    .await
    .unwrap();
    assert_eq!(server.open_connections(), 1);
    assert_eq!(server.sessions().authenticated_count(), 0);
    assert!(timeout(limit, Client::connect(addr, &client())).await.unwrap().is_err());
    timeout(limit, server.sessions().wait_idle(Duration::from_millis(50))).await.unwrap();
    pending.abort();
    server.close();
    task.await.unwrap();
}

#[tokio::test]
async fn strict_sni_and_resolved_acl_precede_forwarding() {
    struct RejectLocal;
    impl hy2::ConnectPolicy for RejectLocal {
        fn allow_tcp(&self, _: &str, _: &str) -> bool {
            true
        }
        fn allow_udp(&self, _: &str, _: &str) -> bool {
            true
        }
        fn allow_ip(&self, _: &str, ip: std::net::IpAddr) -> bool {
            !ip.is_loopback()
        }
    }
    let (chain, key, pin) = cert();
    let mut cfg = ServerConfig::new(chain, key, Arc::new(PasswordAuth("pw".into())));
    cfg.strict_sni = true;
    cfg.policy = Arc::new(RejectLocal);
    let server = Arc::new(
        Server::bind(cfg, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap(),
    );
    let addr = server.local_addr().unwrap();
    let server_task = server.clone();
    tokio::spawn(async move { server_task.serve().await });
    let config = |name| ClientConfig::new(name, ServerVerify::Pin(pin), "pw");
    assert!(Client::connect(addr, &config("wrong.test")).await.is_err());
    let c = Client::connect(addr, &config("hysteria-rs.test"))
        .await
        .unwrap();
    let port = echo_tcp().await.port();
    for host in ["localhost", "127.0.0.1", "[::ffff:127.0.0.1]"] {
        let err = c.tcp(&format!("{host}:{port}")).await.err().unwrap();
        assert!(err.to_string().contains("target not allowed"));
    }
    let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp = c.udp().unwrap();
    for host in ["localhost", "127.0.0.1", "[::ffff:127.0.0.1]"] {
        udp.send(
            b"denied",
            &format!("{host}:{}", listener.local_addr().unwrap().port()),
        )
        .unwrap();
    }
    assert!(tokio::time::timeout(
        std::time::Duration::from_millis(300),
        listener.recv(&mut [0; 16])
    )
    .await
    .is_err());
    server.close();
}

#[tokio::test]
async fn udp_hostname_and_literal_share_a_session_released_on_close() {
    use tokio::time::{timeout, Duration};
    struct OnlyV4;
    impl hy2::ConnectPolicy for OnlyV4 {
        fn allow_tcp(&self, _: &str, _: &str) -> bool {
            false
        }
        fn allow_udp(&self, _: &str, _: &str) -> bool {
            true
        }
        fn allow_ip(&self, _: &str, ip: std::net::IpAddr) -> bool {
            ip.is_ipv4() && ip.is_loopback()
        }
    }
    let (chain, key, pin) = cert();
    let mut cfg = ServerConfig::new(chain, key, Arc::new(PasswordAuth("pw".into())));
    cfg.policy = Arc::new(OnlyV4);
    let server = Server::bind(cfg, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(async move { server.serve().await });
    let client = Client::connect(
        addr,
        &ClientConfig::new("test", ServerVerify::Pin(pin), "pw"),
    )
    .await
    .unwrap();
    let udp = client.udp().unwrap();
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut from = None;
    for host in ["localhost", "127.0.0.1", "[::ffff:127.0.0.1]"] {
        udp.send(
            b"packet",
            &format!("{host}:{}", socket.local_addr().unwrap().port()),
        )
        .unwrap();
        let (_, peer) = timeout(Duration::from_secs(3), socket.recv_from(&mut [0; 16]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(*from.get_or_insert(peer), peer);
    }
    client.close();
    // Closing QUIC must release the server relay port before the 60 s UDP timeout.
    let port = from.unwrap().port();
    timeout(Duration::from_secs(3), async {
        while std::net::UdpSocket::bind(("0.0.0.0", port)).is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.unwrap();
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
