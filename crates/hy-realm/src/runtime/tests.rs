use super::*;
use hy_nat::punch::{decode, encode, MAX_WIRE_LEN};
use hy_nat::PunchMetadata;
use hy_nat::PunchPacketType::{Ack, Hello};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

// Read the complete address POST as the rendezvous would, but let the test
// control when its HTTP 204 reaches the server, independently of the peer.
async fn pending_response(listener: TcpListener) -> TcpStream {
    let mut reader = BufReader::new(listener.accept().await.unwrap().0);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("POST /v1/test/connects/"));
    let mut len = None;
    loop {
        line.clear();
        assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
        if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            len = Some(n.trim().parse::<usize>().unwrap());
        }
    }
    let mut body = vec![0; len.unwrap()];
    reader.read_exact(&mut body).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["addresses"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    reader.into_inner()
}

async fn start_response(
    budget: Duration,
) -> (
    Arc<Inner>,
    JoinHandle<()>,
    TcpStream,
    UdpSocket,
    PunchMetadata,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rv =
        RendezvousClient::with_base(format!("http://{}", listener.local_addr().unwrap()), "test")
            .unwrap();
    let sock = MuxSocket::bind("127.0.0.1:0".parse().unwrap(), Default::default())
        .await
        .unwrap();
    let local = sock.local_addr().unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let meta = PunchMetadata::generate();
    let event = PunchEvent {
        addresses: vec![peer.local_addr().unwrap().to_string()],
        meta: meta.clone(),
    };
    let punch = PunchConfig {
        timeout: budget,
        ..Default::default()
    };
    let server = Arc::new(Inner {
        sock,
        rv,
        realm: "test".into(),
        cfg: RealmServerConfig {
            punch,
            ..Default::default()
        },
        status: watch::channel(RealmStatus::Starting).0,
        session: Mutex::new(None),
        addrs: Mutex::new((Some(Instant::now()), vec![local])),
        hook: Arc::new(|_| {}),
        counters: Counters::default(),
        reconnect: Default::default(),
        refresh: Default::default(),
        last_event: Mutex::new(Instant::now()),
    });
    let task = tokio::spawn(server.clone().respond("session".into(), event));
    let http = timeout(Duration::from_secs(1), pending_response(listener))
        .await
        .unwrap();
    (server, task, http, peer, meta)
}

#[tokio::test]
async fn punch_does_not_wait_for_http_receipt() {
    let (server, task, mut http, peer, meta) = start_response(Duration::ZERO).await;
    let local = server.sock.local_addr().unwrap();
    let key = meta.decode().unwrap();
    let mut buf = [0; MAX_WIRE_LEN];
    let exchange = async {
        let (n, addr) = peer.recv_from(&mut buf).await.unwrap();
        assert_eq!(addr, local);
        assert_eq!(decode(&buf[..n], &key), Some(Hello));
        let mut wrong = key.clone();
        wrong.nonce[0] ^= 1;
        peer.send_to(&encode(Hello, &wrong), addr).await.unwrap();
        let n = peer.recv(&mut buf).await.unwrap();
        assert_eq!(decode(&buf[..n], &key), Some(Hello));
        peer.send_to(&encode(Hello, &key), addr).await.unwrap();
        loop {
            let n = peer.recv(&mut buf).await.unwrap();
            if decode(&buf[..n], &key) == Some(Ack) {
                break;
            }
        }
    };
    timeout(Duration::from_secs(1), exchange)
        .await
        .expect("UDP handshake blocked by HTTP 204");
    assert!(!task.is_finished(), "must still finish the address POST");
    http.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
        .await
        .unwrap();
    timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(server.counters.punch_ok.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn late_receipt_preserves_the_punch_budget() {
    let budget = Duration::from_millis(200);
    let (server, task, mut http, _silent_peer, _) = start_response(budget).await;
    tokio::time::sleep(budget + Duration::from_millis(50)).await;
    let sent = Instant::now();
    http.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
        .await
        .unwrap();
    timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap();
    assert!(sent.elapsed() >= budget);
    assert_eq!(server.counters.punch_failed.load(Ordering::Relaxed), 1);
}
