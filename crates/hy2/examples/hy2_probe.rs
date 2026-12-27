//! Interop probe: connect to a Hysteria 2 server, push random bytes through
//! a TCP echo target and check the SHA-256, then try one UDP round trip.
//!
//! HY2_SERVER=1.2.3.4:443 HY2_PIN=<sha256 hex> HY2_AUTH=<auth> \
//! HY2_TCP_ECHO=127.0.0.1:7 HY2_UDP_ECHO=127.0.0.1:7 cargo run --example hy2_probe
use hy2::{Client, ClientConfig, ServerVerify};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() {
    let server = std::env::var("HY2_SERVER").unwrap().parse().unwrap();
    let pin = hy2::tls::parse_pin(&std::env::var("HY2_PIN").unwrap()).unwrap();
    let auth = std::env::var("HY2_AUTH").unwrap();
    let t0 = std::time::Instant::now();
    let c = Client::connect(server, &ClientConfig::new("hysteria", ServerVerify::Pin(pin), auth)).await.expect("connect");
    println!("connected in {:?}, udp={}", t0.elapsed(), c.info().udp_enabled);
    let mut data = vec![0u8; 1 << 20];
    rand::thread_rng().fill_bytes(&mut data);
    let mut s = c.tcp(&std::env::var("HY2_TCP_ECHO").unwrap()).await.expect("tcp");
    let (mut r, mut w) = tokio::io::split(&mut s);
    let d2 = data.clone();
    let wr = async move { w.write_all(&d2).await.unwrap(); };
    let rd = async { let mut b = vec![0u8; data.len()]; r.read_exact(&mut b).await.unwrap(); b };
    let (_, back) = tokio::join!(wr, rd);
    println!("tcp sha256 sent={} recv={} match={}", hex::encode(Sha256::digest(&data)), hex::encode(Sha256::digest(&back)), back == data);
    if let Ok(ue) = std::env::var("HY2_UDP_ECHO") {
        let mut u = c.udp().expect("udp");
        u.send(b"udp-probe-payload", &ue).unwrap();
        let r = tokio::time::timeout(std::time::Duration::from_secs(3), u.recv()).await;
        println!("udp roundtrip ok={}", matches!(r, Ok(Some((ref d, _))) if d == b"udp-probe-payload"));
    }
}
