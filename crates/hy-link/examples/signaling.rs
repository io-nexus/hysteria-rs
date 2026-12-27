//! Minimal example: hole punching over an application's existing channel.
//!
//! The "existing channel" here is a toy TCP relay that pairs two
//! connections presenting the same room token, standing in for the
//! authenticated HTTPS/WebSocket connection a real application (ByteFerry,
//! a remote desktop tool) already has to its own server. No Realms
//! rendezvous is used.
//!
//! ```text
//! # on a host both sides can reach
//! HYSIG_ROOM=<shared secret> cargo run -p hy-link --example signaling -- relay 0.0.0.0:7000
//! # server side (state from `hysteria-rs --state-dir D server init/add-device`)
//! HYSIG_ROOM=... cargo run -p hy-link --example signaling -- server D/server relay.example:7000 stun.example:3478
//! # client side (state from `hysteria-rs --state-dir D client import`)
//! HYSIG_ROOM=... cargo run -p hy-link --example signaling -- client D/client <server-device-id> relay.example:7000 127.0.0.1:5900
//! ```
use hy_link::signaling::{connect_via, SignalChannel, SignalConnect, SignalError};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

struct TcpChannel {
    r: Mutex<BufReader<OwnedReadHalf>>,
    w: Mutex<OwnedWriteHalf>,
}

impl TcpChannel {
    async fn join(relay: &str, role: &str) -> std::io::Result<Self> {
        let room = std::env::var("HYSIG_ROOM").expect("HYSIG_ROOM");
        let s = TcpStream::connect(relay).await?;
        let (r, mut w) = s.into_split();
        w.write_all(format!("ROOM {room} {role}\n").as_bytes()).await?;
        Ok(TcpChannel { r: Mutex::new(BufReader::new(r)), w: Mutex::new(w) })
    }
}

impl SignalChannel for TcpChannel {
    async fn send(&self, mut msg: Vec<u8>) -> Result<(), SignalError> {
        msg.push(b'\n');
        self.w.lock().await.write_all(&msg).await.map_err(|e| SignalError::Channel(e.to_string()))
    }
    async fn recv(&self) -> Result<Vec<u8>, SignalError> {
        let mut line = String::new();
        let n = self.r.lock().await.read_line(&mut line).await.map_err(|e| SignalError::Channel(e.to_string()))?;
        if n == 0 {
            return Err(SignalError::Channel("closed".into()));
        }
        Ok(line.trim_end().as_bytes().to_vec())
    }
}

async fn relay(listen: &str) {
    let l = tokio::net::TcpListener::bind(listen).await.unwrap();
    eprintln!("relay on {listen}");
    let waiting: Arc<Mutex<HashMap<String, TcpStream>>> = Default::default();
    loop {
        let (s, _) = l.accept().await.unwrap();
        let waiting = waiting.clone();
        tokio::spawn(async move {
            let mut s = s;
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while s.read_exact(&mut b).await.is_ok() && b[0] != b'\n' && head.len() < 256 {
                head.push(b[0]);
            }
            let head = String::from_utf8_lossy(&head).to_string();
            let mut parts = head.split_whitespace();
            let (Some("ROOM"), Some(room), Some(role)) = (parts.next(), parts.next(), parts.next()) else { return };
            if room != std::env::var("HYSIG_ROOM").unwrap_or_default() {
                return; // the toy "authentication"
            }
            let other_role = if role == "server" { "client" } else { "server" };
            let peer = waiting.lock().await.remove(&format!("{room}/{other_role}"));
            match peer {
                Some(mut p) => {
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut p).await;
                }
                None => {
                    waiting.lock().await.insert(format!("{room}/{role}"), s);
                }
            }
        });
    }
}

async fn server(state: &str, relay_addr: &str, stun: &str) {
    let id = hy_identity::ServerIdentity::load(std::path::Path::new(state)).expect("server identity");
    let srv = hy_link::serve(&id, hy_link::ServeOptions { realm: false, ..Default::default() }).await.unwrap();
    eprintln!("serving {} on udp {} (no rendezvous)", id.device_id(), srv.local_addr().unwrap());
    let responder = srv.signal_responder(id.device_id(), vec![stun.to_string()]);
    loop {
        let ch = match TcpChannel::join(relay_addr, "server").await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("relay: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        while let Ok(offer) = ch.recv().await {
            match responder.handle_offer(&offer).await {
                Ok(a) => {
                    eprintln!("answered an offer");
                    let _ = ch.send(a).await;
                }
                Err(e) => eprintln!("rejected an offer: {e}"),
            }
        }
    }
}

async fn client(state: &str, device: &str, relay_addr: &str, remote: &str) {
    let store = hy_identity::PairingStore::new(state);
    let rec = store.get(device).expect("pairing");
    let target = hy_link::Target::from_pairing(&store, &rec).unwrap();
    let ch = TcpChannel::join(relay_addr, "client").await.expect("relay");
    let opts = SignalConnect { my_device_id: rec.client_device_id.clone().unwrap_or_default(), answer_timeout: Duration::from_secs(10) };
    let t0 = Instant::now();
    let c = match connect_via(&target, &ch, &opts).await {
        Ok(c) => c,
        Err(e) => {
            println!("{}", serde_json::json!({ "ok": false, "error": e.to_string() }));
            std::process::exit(1);
        }
    };
    let connect_ms = t0.elapsed().as_millis();
    let mut data = vec![0u8; 4 << 20];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut data);
    let s = c.client.tcp(remote).await.unwrap();
    let (mut r, mut w) = tokio::io::split(s);
    let d2 = data.clone();
    let wt = tokio::spawn(async move { w.write_all(&d2).await.map(|_| w) });
    let mut back = vec![0u8; data.len()];
    r.read_exact(&mut back).await.unwrap();
    drop(wt.await.unwrap().unwrap());
    use sha2::Digest;
    let (a, b) = (hex::encode(sha2::Sha256::digest(&data)), hex::encode(sha2::Sha256::digest(&back)));
    let p = c.route.punch.as_ref().unwrap();
    println!(
        "{}",
        serde_json::json!({ "ok": a == b, "route": c.route.kind.to_string(), "peer": c.route.peer.to_string(), "connect_ms": connect_ms, "sha256_sent": a, "sha256_received": b,
            "local_candidates": p.local_candidates.iter().map(|x| x.to_string()).collect::<Vec<_>>(), "peer_candidates": p.peer_candidates.iter().map(|x| x.to_string()).collect::<Vec<_>>() })
    );
    // The application channel is still ours to use.
    ch.send(b"{\"app\":\"still here\"}".to_vec()).await.unwrap();
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "warn".into())).with_writer(std::io::stderr).init();
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("relay") => relay(&a[2]).await,
        Some("server") => server(&a[2], &a[3], &a[4]).await,
        Some("client") => client(&a[2], &a[3], &a[4], &a[5]).await,
        _ => eprintln!("usage: signaling relay <listen> | server <state> <relay> <stun> | client <state> <device> <relay> <remote>"),
    }
}
