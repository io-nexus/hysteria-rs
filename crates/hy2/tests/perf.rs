// Keep the process-wide tracing subscriber out of parallel loopback tests.
mod common;

use common::{echo_tcp, start};
use hy2::server::UserPassAuth;
use hy2::{Client, ClientConfig, ServerVerify};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn perf_samples_only_authenticated_senders_without_connection_details() {
    use tokio::sync::mpsc;
    use tokio::time::{timeout, Duration};

    struct Capture(mpsc::UnboundedSender<Vec<u8>>);
    impl std::io::Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let _ = self.0.send(bytes.to_vec());
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let (tx, mut rx) = mpsc::unbounded_channel();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_env_filter("hy2::perf=debug")
        .with_writer(move || Capture(tx.clone()))
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();
    let users = HashMap::from([("private-user".to_owned(), "private-password".to_owned())]);
    let (server, addr, pin) = start(Arc::new(UserPassAuth(users))).await;
    let mut cfg = ClientConfig::new("private.test", ServerVerify::Pin(pin), "wrong");
    assert!(matches!(
        Client::connect(addr, &cfg).await,
        Err(hy2::Error::Auth(404))
    ));
    cfg.auth = "private-user:private-password".into();
    cfg.rx_bps = 1_000_000;
    let client = Client::connect(addr, &cfg).await.unwrap();
    let echo = echo_tcp().await;
    timeout(Duration::from_secs(3), async {
        let mut stream = client.tcp(&echo.to_string()).await.unwrap();
        stream.write_all(b"private-payload").await.unwrap();
        let mut reply = [0; 15];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"private-payload");
    })
    .await
    .unwrap();

    let mut log = String::new();
    timeout(Duration::from_secs(3), async {
        while !log.contains("side=\"client\" closed=false")
            || !log.contains("side=\"server\" closed=false")
        {
            log.push_str(&String::from_utf8(rx.recv().await.unwrap()).unwrap());
            assert!(!log.contains("closed=true"));
        }
        client.close();
        while !log.contains("side=\"client\" closed=true")
            || !log.contains("side=\"server\" closed=true")
        {
            log.push_str(&String::from_utf8(rx.recv().await.unwrap()).unwrap());
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "missing performance samples: client={}, server={}, closed={}",
            log.matches("side=\"client\"").count(),
            log.matches("side=\"server\"").count(),
            log.matches("closed=true").count()
        )
    });
    server.close();
    assert!(log.contains("phase=\"brutal\" brutal_Bps=1000000"));
    assert!(log.contains("brutal_Bps=0"));
    for field in [
        "session=",
        "bbr_Bps=",
        " cwnd=",
        "post_ack_flight=",
        "rtt_us=",
        "lost_packets=",
        "tx_Bps=",
    ] {
        assert!(log.contains(field), "missing {field}");
    }
    assert!(!log.contains("private") && !log.contains("127.0.0.1") && !log.contains("wrong"));
}
