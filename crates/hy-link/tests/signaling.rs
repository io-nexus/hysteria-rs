use hy_identity::invite::Invite;
use hy_identity::{DeviceRegistry, InitOptions, PairingStore, ServerIdentity};
use hy_link::signaling::{connect_via, memory_pair, Offer, SignalChannel, SignalConnect, SignalError};
use hy_link::{LinkError, RouteKind, ServeOptions, Target};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Lab {
    _sdir: tempfile::TempDir,
    _cdir: tempfile::TempDir,
    srv: hy_link::RunningServer,
    id: ServerIdentity,
    target: Target,
    client_id: String,
    stun: Vec<String>,
    echo: String,
}

async fn lab() -> Lab {
    let stun_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stun = vec![stun_sock.local_addr().unwrap().to_string()];
    tokio::spawn(hy_nat::stun::serve(stun_sock));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    let sdir = tempfile::tempdir().unwrap();
    let cdir = tempfile::tempdir().unwrap();
    let id = ServerIdentity::load_or_create(sdir.path(), &InitOptions::default()).unwrap();
    let srv = hy_link::serve(&id, ServeOptions { listen: "127.0.0.1:0".parse().unwrap(), realm: false, ..Default::default() }).await.unwrap();
    let dev = DeviceRegistry::open(id.devices_path()).add("a", vec![echo.clone()]).unwrap();
    // No direct address and no realm: only the application channel can
    // bring the two together.
    let inv = Invite { v: 1, server_device_id: id.device_id().into(), server_label: "s".into(), cert_sha256: id.cert_sha256_hex().into(), realm: None, direct: vec![], auth: dev.auth, client_device_id: Some(dev.id.clone()), stun: stun.clone(), salamander: None };
    let store = PairingStore::new(cdir.path());
    let (rec, _) = store.import(&inv, false).unwrap();
    let target = Target::from_pairing(&store, &rec).unwrap();
    Lab { _sdir: sdir, _cdir: cdir, srv, id, target, client_id: dev.id, stun, echo }
}

#[tokio::test]
async fn punch_over_existing_channel_without_rendezvous() {
    let l = lab().await;
    assert!(hy_link::connect(&l.target, hy_link::RouteMode::Auto).await.is_err(), "no other route exists");
    let (client_ch, server_ch) = memory_pair();
    let responder = Arc::new(l.srv.signal_responder(l.id.device_id(), l.stun.clone()));
    let r2 = responder.clone();
    tokio::spawn(async move {
        while let Ok(offer) = server_ch.recv().await {
            match r2.handle_offer(&offer).await {
                Ok(answer) => server_ch.send(answer).await.unwrap(),
                Err(e) => server_ch.send(format!("{{\"error\":\"{e}\"}}").into_bytes()).await.unwrap(),
            }
        }
    });
    let opts = SignalConnect { my_device_id: l.client_id.clone(), answer_timeout: Duration::from_secs(5) };
    let c = connect_via(&l.target, &client_ch, &opts).await.unwrap();
    assert_eq!(c.route.kind, RouteKind::Signaling);
    let mut s = c.client.tcp(&l.echo).await.unwrap();
    s.write_all(b"over-the-punched-path").await.unwrap();
    let mut b = [0u8; 21];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"over-the-punched-path");
    // A second attempt over the same channel works too (fresh session).
    assert!(connect_via(&l.target, &client_ch, &opts).await.is_ok());
}

fn offer_for(l: &Lab, session: &str, age_ms: u64) -> Vec<u8> {
    let meta = hy_nat::PunchMetadata::generate();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    serde_json::to_vec(&Offer {
        v: 1,
        kind: "offer".into(),
        session: session.into(),
        from_device: l.client_id.clone(),
        to_device: l.id.device_id().into(),
        issued_at_ms: now - age_ms,
        addresses: vec!["127.0.0.1:9".into()],
        nonce: meta.nonce,
        obfs: meta.obfs,
    })
    .unwrap()
}

#[tokio::test]
async fn responder_rejects_replays_stale_and_misaddressed_offers() {
    let l = lab().await;
    let r = l.srv.signal_responder(l.id.device_id(), l.stun.clone());
    let o = offer_for(&l, "0123456789abcdef0123456789abcdef", 0);
    assert!(r.handle_offer(&o).await.is_ok());
    assert_eq!(r.handle_offer(&o).await.err(), Some(SignalError::Replay));
    assert_eq!(r.handle_offer(&offer_for(&l, "fedcba9876543210fedcba9876543210", 120_000)).await.err(), Some(SignalError::Stale));
    let other = l.srv.signal_responder("s-someone-else", l.stun.clone());
    assert_eq!(other.handle_offer(&offer_for(&l, "11111111111111112222222222222222", 0)).await.err(), Some(SignalError::WrongDevice));
}

#[tokio::test]
async fn failure_leaves_the_channel_usable_and_ignores_foreign_answers() {
    let l = lab().await;
    let (client_ch, server_ch) = memory_pair();
    let opts = SignalConnect { my_device_id: l.client_id.clone(), answer_timeout: Duration::from_millis(500) };
    // Nobody answers: the attempt times out at the signal stage.
    let e = connect_via(&l.target, &client_ch, &opts).await.err().unwrap();
    assert!(matches!(e, LinkError::Network(ref a) if a[0].stage == "signal"), "{e}");
    // The channel still works both ways.
    let _stale_offer = server_ch.recv().await.unwrap();
    server_ch.send(b"app message".to_vec()).await.unwrap();
    assert_eq!(client_ch.recv().await.unwrap(), b"app message");
    client_ch.send(b"app reply".to_vec()).await.unwrap();
    assert_eq!(server_ch.recv().await.unwrap(), b"app reply");

    // An answer for some other attempt arriving first is ignored.
    let responder = Arc::new(l.srv.signal_responder(l.id.device_id(), l.stun.clone()));
    let r2 = responder.clone();
    let id = l.id.device_id().to_string();
    let cid = l.client_id.clone();
    tokio::spawn(async move {
        let offer = server_ch.recv().await.unwrap();
        let foreign = serde_json::json!({"v":1,"kind":"answer","session":"ffffffffffffffffffffffffffffffff","from_device":id,"to_device":cid,"addresses":["127.0.0.1:1"]});
        server_ch.send(serde_json::to_vec(&foreign).unwrap()).await.unwrap();
        server_ch.send(r2.handle_offer(&offer).await.unwrap()).await.unwrap();
    });
    let opts = SignalConnect { my_device_id: l.client_id.clone(), answer_timeout: Duration::from_secs(5) };
    assert!(connect_via(&l.target, &client_ch, &opts).await.is_ok());
}
