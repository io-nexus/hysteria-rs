//! `cargo run --release -p hy2 --example throughput -- [MiB] [rounds] [direct|mux]`
//! Time a TCP pair bridged over a pinned local HY2 connection. A fresh stream per
//! direction, including both FINs, but excluding dial and handshake. Never a public proxy.
use hy2::{server::PasswordAuth, Client, ClientConfig, Server, ServerConfig, ServerVerify};
use hy_nat::MuxSocket;
use rand::RngCore;
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

async fn transfer(
    client: &Client,
    target: &TcpListener,
    data: &[u8],
    upload: bool,
) -> Result<Duration> {
    let local = TcpListener::bind("127.0.0.1:0").await?;
    let mut proxy = client.tcp(&target.local_addr()?.to_string()).await?;
    let mut a = TcpStream::connect(local.local_addr()?).await?;
    let (mut relay, _) = local.accept().await?;
    let (mut b, _) = target.accept().await?;
    relay.set_nodelay(true)?;
    let (src, dst) = if upload {
        (&mut a, &mut b)
    } else {
        (&mut b, &mut a)
    };
    let mut buf = vec![0u8; 65536];
    let start = Instant::now();
    let send = async {
        src.write_all(data).await?;
        src.shutdown().await?;
        assert_eq!(src.read(&mut [0]).await?, 0);
        std::io::Result::Ok(())
    };
    let receive = async {
        for part in data.chunks(buf.len()) {
            dst.read_exact(&mut buf[..part.len()]).await?;
            assert!(&buf[..part.len()] == part, "corrupt payload");
        }
        assert_eq!(dst.read(&mut [0]).await?, 0);
        dst.shutdown().await
    };
    let bridge = tokio::io::copy_bidirectional_with_sizes(&mut relay, &mut proxy, 65536, 65536);
    let (_, _, (tx, rx)) = tokio::try_join!(send, receive, bridge)?;
    assert_eq!(tx + rx, data.len() as u64);
    Ok(start.elapsed())
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mib = args
        .next()
        .unwrap_or_else(|| "64".into())
        .parse::<usize>()?;
    let rounds = args.next().unwrap_or_else(|| "5".into()).parse::<usize>()?;
    let mode = args.next().unwrap_or_else(|| "direct".into());
    assert!(mib > 0 && rounds > 0 && matches!(mode.as_str(), "direct" | "mux"));
    let bind = "127.0.0.1:0".parse()?;
    let target = TcpListener::bind(bind).await?;
    let cert = hy2::tls::generate_self_signed(&["localhost".into()])?;
    let pin = hy2::tls::cert_sha256(&cert.cert_der);
    let auth = hex::encode(rand::random::<[u8; 32]>());
    let mut sc = ServerConfig::new(
        vec![cert.cert_der.into()],
        PrivatePkcs8KeyDer::from(cert.key_der).into(),
        Arc::new(PasswordAuth(auth.clone())),
    );
    sc.disable_udp = true;
    let cc = ClientConfig::new("localhost", ServerVerify::Pin(pin), auth);
    let server = Arc::new(if mode == "mux" {
        Server::with_socket(
            sc,
            MuxSocket::bind(bind, Default::default())
                .await?
                .quic_socket(),
        )?
    } else {
        Server::bind(sc, bind).await?
    });
    let addr = server.local_addr()?;
    let task = server.clone();
    tokio::spawn(async move { task.serve().await });
    let client = if mode == "mux" {
        let sock = MuxSocket::bind(bind, Default::default()).await?;
        Client::connect_with_socket(sock.quic_socket(), addr, &cc).await?
    } else {
        Client::connect(addr, &cc).await?
    };
    let mut data = vec![0; mib.checked_mul(1 << 20).unwrap()];
    rand::thread_rng().fill_bytes(&mut data);
    for round in 0..=rounds {
        for upload in [round % 2 == 0, round % 2 != 0] {
            let before = client.connection().stats();
            let sample = if round == 0 {
                &data[..131073]
            } else {
                &data[..]
            };
            let elapsed = tokio::time::timeout(
                Duration::from_secs(120),
                transfer(&client, &target, sample, upload),
            )
            .await??;
            if round == 0 {
                continue;
            }
            let after = client.connection().stats();
            println!("{mode} {round} {} {:.2} MiB/s client_tx={} ios={} lost={} cwnd={} rtt_us={} mtu={}",
                if upload { "up" } else { "down" }, mib as f64 / elapsed.as_secs_f64(),
                after.udp_tx.datagrams - before.udp_tx.datagrams, after.udp_tx.ios - before.udp_tx.ios,
                after.path.lost_packets - before.path.lost_packets, after.path.cwnd, after.path.rtt.as_micros(), after.path.current_mtu);
        }
    }
    client.close();
    server.close();
    Ok(())
}
