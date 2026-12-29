use hy_identity::{invite::generate_passphrase, Invite};
use hy_link::{bootstrap::{Session, Setup}, signaling::{connect_via, SignalConnect}, Target};
use std::process::Stdio;
use std::time::Duration;
use tokio::{io::{join, AsyncReadExt, AsyncWriteExt}, process::Command, time::timeout};

fn cmd(tmp: &tempfile::TempDir) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hysteria-rs"));
    cmd.arg("--state-dir").arg(tmp.path()).arg("server").kill_on_drop(true);
    cmd
}

fn request() -> Setup {
    Setup { v: 1, name: "test".into(), ssh_port: 22, udp_port: 8443, direct_host: "127.0.0.1".into(), passphrase: generate_passphrase(), rendezvous: None, token: None, stun: vec![] }
}

#[tokio::test]
async fn temporary_punch_acl_and_eof_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let stun = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut req = request();
    req.stun.push(stun.local_addr().unwrap().to_string());
    req.ssh_port = tcp.local_addr().unwrap().port();
    req.udp_port = 0;
    tokio::spawn(hy_nat::stun::serve(stun));
    let mut child = cmd(&dir).args(["setup", "--json", "--temporary"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let session = Session::new(join(child.stdout.take().unwrap(), child.stdin.take().unwrap()));
    let ready = timeout(Duration::from_secs(12), session.setup(&req)).await.unwrap().unwrap();
    let inv = Invite::open(&ready.sealed, &req.passphrase).unwrap();
    let target = Target::from_invite(&inv).unwrap();
    let opts = SignalConnect { my_device_id: inv.client_device_id.unwrap(), answer_timeout: Duration::from_secs(5) };
    let c = connect_via(&target, &session, &opts).await.unwrap();
    assert!(!c.client.info().udp_enabled);
    assert!(c.client.tcp("127.0.0.1:1").await.is_err());
    let mut stream = c.client.tcp(&tcp.local_addr().unwrap().to_string()).await.unwrap();
    tcp.accept().await.unwrap().0.write_all(b"SSH").await.unwrap();
    let mut b = [0; 3];
    stream.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"SSH");
    drop(session);
    assert!(timeout(Duration::from_secs(4), child.wait()).await.unwrap().unwrap().success());
    assert!(!dir.path().join("server").exists());
}

#[tokio::test]
async fn persistent_keeps_identity_and_redacts_status() {
    let dir = tempfile::tempdir().unwrap();
    let mut first = None;
    for _ in 0..2 {
        let mut child = cmd(&dir).args(["setup", "--json"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let session = Session::new(join(child.stdout.take().unwrap(), child.stdin.take().unwrap()));
        let req = request();
        let ready = session.setup(&req).await.unwrap();
        let inv = Invite::open(&ready.sealed, &req.passphrase).unwrap();
        assert!(child.wait().await.unwrap().success());
        assert_eq!(&inv.cert_sha256, first.get_or_insert(inv.cert_sha256.clone()));
        let out = cmd(&dir).args(["status", "--json"]).output().await.unwrap();
        let s = String::from_utf8(out.stdout).unwrap();
        assert!(!s.contains(&inv.auth) && !s.contains(&req.passphrase));
        assert_eq!(serde_json::from_str::<serde_json::Value>(&s).unwrap()["device_id"], inv.server_device_id);
    }
}
