use hy_nat::{punch, Family, MuxSocket, MuxSocketConfig, PunchConfig, PunchMetadata};
use std::net::SocketAddr;
use std::time::Duration;

async fn sock() -> std::sync::Arc<MuxSocket> {
    MuxSocket::bind("127.0.0.1:0".parse().unwrap(), MuxSocketConfig::default()).await.unwrap()
}

#[tokio::test]
async fn stun_then_punch_over_loopback() {
    let stun = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stun_addr = stun.local_addr().unwrap();
    tokio::spawn(hy_nat::stun::serve(stun));

    let a = sock().await;
    let b = sock().await;
    let servers = vec![stun_addr.to_string()];
    let a_addrs = a.stun_discover(&servers, Duration::from_secs(2), Family::Any).await.unwrap();
    let b_addrs = b.stun_discover(&servers, Duration::from_secs(2), Family::Any).await.unwrap();
    assert_eq!(a_addrs, vec![a.local_addr().unwrap()]);

    let meta = PunchMetadata::generate();
    let cfg = PunchConfig { timeout: Duration::from_secs(3), ..Default::default() };
    let (ra, rb) = tokio::join!(punch(&a, &a_addrs, &b_addrs, &meta, &cfg), punch(&b, &b_addrs, &a_addrs, &meta, &cfg));
    assert_eq!(ra.unwrap().peer, b.local_addr().unwrap());
    assert_eq!(rb.unwrap().peer, a.local_addr().unwrap());
}

#[tokio::test]
async fn agreeing_stun_servers_do_not_wait_for_an_offline_peer() {
    let mux = sock().await;
    let quiet = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut servers = vec![quiet.local_addr().unwrap().to_string()];
    for _ in 0..2 {
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        servers.push(s.local_addr().unwrap().to_string());
        tokio::spawn(hy_nat::stun::serve(s));
    }
    let discover = mux.stun_discover(&servers, Duration::from_secs(6), Family::V4);
    let addrs = tokio::time::timeout(Duration::from_secs(2), discover).await.unwrap().unwrap();
    assert_eq!(addrs, [mux.local_addr().unwrap()]);
}

#[tokio::test]
async fn duplicated_stun_reply_does_not_hide_late_symmetric_mapping() {
    let mux = sock().await;
    let mut servers = vec![];
    for (port, delay) in [(40001, 0), (40002, 400), (40003, 420)] {
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        servers.push(s.local_addr().unwrap().to_string());
        tokio::spawn(async move {
            let mut req = [0; 20];
            let (_, from) = s.recv_from(&mut req).await.unwrap();
            let mapped = SocketAddr::new(from.ip(), port);
            let msg = hy_nat::stun::binding_success(req[8..].try_into().unwrap(), mapped);
            tokio::time::sleep(Duration::from_millis(delay)).await;
            s.send_to(&msg, from).await.unwrap();
            if delay == 0 { s.send_to(&msg, from).await.unwrap(); }
        });
    }
    let results = mux.stun_discover(&servers, Duration::from_secs(2), Family::V4).await.unwrap();
    assert_eq!(results.iter().map(SocketAddr::port).collect::<Vec<_>>(), [40001, 40002, 40003]);
}

#[tokio::test]
async fn salamander_and_caller_sockets_keep_datagram_boundaries() {
    let addr = "127.0.0.1:0".parse::<SocketAddr>().unwrap();
    let cfg = MuxSocketConfig {
        salamander: Some(hy2_proto::salamander::Salamander::new("test-only").unwrap()),
        ..Default::default()
    };
    let a = MuxSocket::bind(addr, cfg.clone()).await.unwrap();
    let b = MuxSocket::from_tokio(tokio::net::UdpSocket::bind(addr).await.unwrap(), cfg);
    let (tx, rx) = (a.quic_socket(), b.quic_socket());
    assert_eq!(tx.max_transmit_segments(), 1);
    assert_eq!(rx.max_receive_segments(), 1);
    let mut poller = tx.clone().create_io_poller();
    for size in [1200, 17] {
        let data = vec![42; size];
        std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)).await.unwrap();
        tx.try_send(&quinn::udp::Transmit {
            destination: b.local_addr().unwrap(), contents: &data, segment_size: None, ecn: None, src_ip: None,
        }).unwrap();
        let mut buf = [0u8; 1500];
        let mut meta = [quinn::udp::RecvMeta::default()];
        let received = std::future::poll_fn(|cx| rx.poll_recv(cx, &mut [std::io::IoSliceMut::new(&mut buf)], &mut meta));
        assert_eq!(tokio::time::timeout(Duration::from_secs(2), received).await.unwrap().unwrap(), 1);
        assert_eq!((meta[0].len, meta[0].stride), (size, size));
        assert_eq!(&buf[..size], data.as_slice());
    }
}

#[tokio::test]
async fn punch_sends_initial_hello_without_a_timer_wakeup() {
    use hy_nat::punch::{decode, encode, MAX_WIRE_LEN};
    use hy_nat::PunchPacketType::{Ack, Hello};
    use std::future::{poll_fn, Future};
    use std::task::Poll;

    let mux = sock().await;
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peers = [peer.local_addr().unwrap()];
    let mut buf = [0; MAX_WIRE_LEN];
    // Establish write readiness before polling the attempt exactly once.
    mux.send_raw(b"warm", peers[0]).await.unwrap();
    let (_, from) = peer.recv_from(&mut buf).await.unwrap();
    let meta = PunchMetadata::generate();
    let key = meta.decode().unwrap();
    let cfg = PunchConfig {
        interval: Duration::from_secs(3),
        ..Default::default()
    };
    let mut attempt = std::pin::pin!(punch(&mux, &[], &peers, &meta, &cfg));
    poll_fn(|cx| {
        assert!(attempt.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    // A queued peer hello must not win select! and suppress our own first flight.
    let n = tokio::time::timeout(Duration::from_secs(1), peer.recv(&mut buf))
        .await
        .expect("missing initial hello")
        .unwrap();
    assert_eq!(decode(&buf[..n], &key), Some(Hello));
    peer.send_to(&encode(Hello, &key), from).await.unwrap();
    assert_eq!(attempt.await.unwrap().peer, peers[0]);
    let n = tokio::time::timeout(Duration::from_secs(1), peer.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(decode(&buf[..n], &key), Some(Ack));
}

#[tokio::test]
async fn punch_retries_after_wrong_nonce() {
    use hy_nat::punch::{decode, encode, MAX_WIRE_LEN};
    use hy_nat::PunchPacketType::{Ack, Hello};

    let mux = sock().await;
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peers = [peer.local_addr().unwrap()];
    let meta = PunchMetadata::generate();
    let key = meta.decode().unwrap();
    let mut wrong = key.clone();
    wrong.nonce[0] ^= 1;
    let cfg = PunchConfig {
        timeout: Duration::from_secs(2),
        ..Default::default()
    };
    let reply = async {
        let mut buf = [0; MAX_WIRE_LEN];
        for response in [&wrong, &key] {
            let (n, from) = tokio::time::timeout(cfg.timeout, peer.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(decode(&buf[..n], &key), Some(Hello));
            peer.send_to(&encode(Ack, response), from).await.unwrap();
        }
    };
    let (result, ()) = tokio::join!(punch(&mux, &[], &peers, &meta, &cfg), reply);
    assert_eq!(result.unwrap().packet_type, Ack);
}

#[tokio::test]
async fn punch_times_out_without_peer() {
    let a = sock().await;
    let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let cfg = PunchConfig { timeout: Duration::from_millis(300), ..Default::default() };
    let err = punch(&a, &[], &[dead], &PunchMetadata::generate(), &cfg).await.unwrap_err();
    assert!(matches!(err, hy_nat::NatError::PunchTimeout), "{err:?}");
}

#[tokio::test]
async fn active_endpoint_dispatches_stun_and_drop_resumes_background_reader() {
    let stun = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let servers = [stun.local_addr().unwrap().to_string()];
    tokio::spawn(hy_nat::stun::serve(stun));
    let mux = sock().await;
    let quic = mux.quic_socket();
    let mut buf = [0u8; 1500];
    let mut meta = [quinn::udp::RecvMeta::default()];
    let discover = || mux.stun_discover(&servers, Duration::from_secs(2), Family::Any);
    tokio::select! {
        biased;
        packet = std::future::poll_fn(|cx| quic.poll_recv(cx, &mut [std::io::IoSliceMut::new(&mut buf)], &mut meta)) => {
            panic!("control leaked into QUIC: {packet:?}");
        }
        result = discover() => assert_eq!(result.unwrap(), [mux.local_addr().unwrap()]),
    }
    drop(quic);
    assert_eq!(discover().await.unwrap(), [mux.local_addr().unwrap()]);
}

#[tokio::test]
async fn wrong_nonce_is_not_accepted() {
    let a = sock().await;
    let b = sock().await;
    let cfg = PunchConfig { timeout: Duration::from_millis(500), ..Default::default() };
    let la = a.local_addr().unwrap();
    let lb = b.local_addr().unwrap();
    let (m1, m2) = (PunchMetadata::generate(), PunchMetadata::generate());
    let (sa, sb) = ([la], [lb]);
    let (ra, rb) = tokio::join!(punch(&a, &sa, &sb, &m1, &cfg), punch(&b, &sb, &sa, &m2, &cfg));
    assert!(ra.is_err() && rb.is_err());
}
