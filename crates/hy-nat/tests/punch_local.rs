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
async fn punch_times_out_without_peer() {
    let a = sock().await;
    let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let cfg = PunchConfig { timeout: Duration::from_millis(300), ..Default::default() };
    let err = punch(&a, &[], &[dead], &PunchMetadata::generate(), &cfg).await.unwrap_err();
    assert!(matches!(err, hy_nat::NatError::PunchTimeout), "{err:?}");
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
