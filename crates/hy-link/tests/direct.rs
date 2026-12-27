use hy_identity::invite::Invite;
use hy_identity::{DeviceRegistry, InitOptions, PairingStore, ServerIdentity};
use hy_link::{LinkError, RouteMode, ServeOptions, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn echo() -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap().to_string();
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

fn pair(id: &ServerIdentity, client_dir: &std::path::Path, name: &str, allow: Vec<String>, direct: String) -> (Target, String) {
    let dev = DeviceRegistry::open(id.devices_path()).add(name, allow).unwrap();
    let inv = Invite {
        v: 1,
        server_device_id: id.device_id().into(),
        server_label: "srv".into(),
        cert_sha256: id.cert_sha256_hex().into(),
        realm: None,
        direct: vec![direct],
        auth: dev.auth,
        client_device_id: Some(dev.id.clone()),
        stun: vec![],
        salamander: None,
    };
    let store = PairingStore::new(client_dir);
    let (rec, _) = store.import(&inv, false).unwrap();
    (Target::from_pairing(&store, &rec).unwrap(), dev.id)
}

#[tokio::test]
async fn paired_direct_connection_revocation_and_allow_list() {
    let sdir = tempfile::tempdir().unwrap();
    let id = ServerIdentity::load_or_create(sdir.path(), &InitOptions::default()).unwrap();
    let srv = hy_link::serve(&id, ServeOptions { listen: "127.0.0.1:0".parse().unwrap(), realm: false, ..Default::default() }).await.unwrap();
    let addr = srv.local_addr().unwrap().to_string();
    let target_ok = echo().await;
    let target_denied = echo().await;

    let (a, a_id) = pair(&id, tempfile::tempdir().unwrap().path(), "a", vec![target_ok.clone()], addr.clone());
    let (b, _) = pair(&id, tempfile::tempdir().unwrap().path(), "b", vec![target_ok.clone()], addr.clone());

    // A and B both work, on separate connections.
    let ca = hy_link::connect(&a, RouteMode::Direct).await.unwrap();
    let cb = hy_link::connect(&b, RouteMode::Direct).await.unwrap();
    for (c, tag) in [(&ca, b"from-a".as_slice()), (&cb, b"from-b".as_slice())] {
        let mut s = c.client.tcp(&target_ok).await.unwrap();
        s.write_all(tag).await.unwrap();
        let mut back = vec![0u8; tag.len()];
        s.read_exact(&mut back).await.unwrap();
        assert_eq!(back, tag);
    }

    // A target outside the allow list is refused by the server.
    let err = ca.client.tcp(&target_denied).await.err().unwrap();
    assert!(matches!(err, hy2::Error::Dial(_)), "{err}");

    // Revoke A: its open connection is closed, its new connections fail as
    // unauthorised, B keeps working.
    DeviceRegistry::open(id.devices_path()).revoke(&a_id).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), ca.client.closed()).await.expect("revoked connection closed");
    let mut s = cb.client.tcp(&target_ok).await.unwrap();
    s.write_all(b"still-b").await.unwrap();
    let e = hy_link::connect(&a, RouteMode::Auto).await.err().unwrap();
    assert!(matches!(e, LinkError::Unauthorized(_)), "{e}");
    assert!(hy_link::connect(&b, RouteMode::Direct).await.is_ok());

    // A wrong certificate pin is a trust failure, not a network failure.
    let mut bad = b.clone();
    bad.cert_sha256 = [9u8; 32];
    let e = hy_link::connect(&bad, RouteMode::Auto).await.err().unwrap();
    assert!(matches!(e, LinkError::Trust(_)), "{e}");
    srv.shutdown().await;
}

#[tokio::test]
async fn unreachable_direct_address_is_a_network_error() {
    let sdir = tempfile::tempdir().unwrap();
    let id = ServerIdentity::load_or_create(sdir.path(), &InitOptions::default()).unwrap();
    let (mut t, _) = pair(&id, tempfile::tempdir().unwrap().path(), "a", vec![], "127.0.0.1:9".into());
    t.quic.max_idle_timeout = std::time::Duration::from_secs(2);
    let start = std::time::Instant::now();
    let e = hy_link::connect(&t, RouteMode::Direct).await.err().unwrap();
    assert!(matches!(e, LinkError::Network(ref v) if v.len() == 1), "{e}");
    assert!(start.elapsed() < std::time::Duration::from_secs(15));
}

#[tokio::test]
async fn cancellation_stops_a_pending_attempt() {
    let sdir = tempfile::tempdir().unwrap();
    let id = ServerIdentity::load_or_create(sdir.path(), &InitOptions::default()).unwrap();
    // 192.0.2.1 (TEST-NET-1) never answers.
    let (t, _) = pair(&id, tempfile::tempdir().unwrap().path(), "a", vec![], "192.0.2.1:443".into());
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let _ = tx.send(());
    });
    let start = std::time::Instant::now();
    let e = hy_link::connect_until(&t, RouteMode::Direct, async { let _ = rx.await; }).await.err().unwrap();
    assert!(matches!(e, LinkError::Cancelled));
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
}
