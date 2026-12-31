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
async fn temporary_listen_pins_the_invite_and_releases_the_port() {
    let dir = tempfile::tempdir().unwrap();
    let bind = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let mut req = request();
    req.udp_port = 0;
    let mut child = cmd(&dir).args(["setup", "--json", "--temporary", "--listen", &bind.to_string(), "--no-gso"])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let session = Session::new(join(child.stdout.take().unwrap(), child.stdin.take().unwrap()));
    let ready = timeout(Duration::from_secs(12), session.setup(&req)).await.unwrap().unwrap();
    assert_eq!(ready.udp_port, bind.port());
    let inv = Invite::open(&ready.sealed, &req.passphrase).unwrap();
    assert_eq!(inv.direct, vec![bind.to_string()]);
    assert!(std::net::UdpSocket::bind(bind).is_err());
    let target = Target::from_invite(&inv).unwrap();
    let conn = hy_link::connect(&target, hy_link::RouteMode::Direct).await.unwrap();
    assert_eq!(conn.route.peer, bind);
    assert!(!conn.client.info().udp_enabled);
    conn.client.close();
    drop(session);
    assert!(timeout(Duration::from_secs(4), child.wait()).await.unwrap().unwrap().success());
    std::net::UdpSocket::bind(bind).unwrap();
    assert!(!dir.path().join("server").exists());
}

#[tokio::test]
async fn setup_rejects_socket_options_without_temporary() {
    let dir = tempfile::tempdir().unwrap();
    for option in ["--listen=127.0.0.1:8443", "--no-gso", "--profile=light", "--gso=auto", "--idle-exit-secs=5", "--max-connections=2", "--resource-stats"] {
        let out = cmd(&dir).args(["setup", "--json", option]).output().await.unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("--temporary"));
    }
}

#[tokio::test]
async fn minimal_idle_releases_listener_only_after_last_authenticated_disconnect() {
    let dir = tempfile::tempdir().unwrap();
    let mut req = request();
    req.udp_port = 0;
    let mut child = cmd(&dir).args(["setup", "--json", "--temporary", "--listen", "127.0.0.1:0",
        "--profile", "minimal", "--gso", "off", "--max-connections", "1", "--idle-exit-secs", "2",
        "--resource-stats", "--log", "off"])
        .env("TMPDIR", dir.path()).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let session = Session::new(join(child.stdout.take().unwrap(), child.stdin.take().unwrap()));
    let ready = timeout(Duration::from_secs(12), session.setup(&req)).await.unwrap().unwrap();
    let inv = Invite::open(&ready.sealed, &req.passphrase).unwrap();
    let target = Target::from_invite(&inv).unwrap();
    let conn = hy_link::connect(&target, hy_link::RouteMode::Direct).await.unwrap();
    assert!(hy_link::connect(&target, hy_link::RouteMode::Direct).await.is_err());
    assert!(timeout(Duration::from_millis(2200), child.wait()).await.is_err());
    conn.client.close();
    let out = timeout(Duration::from_secs(5), child.wait_with_output()).await.unwrap().unwrap();
    assert!(out.status.success());
    let stats = String::from_utf8(out.stderr).unwrap();
    assert!(!stats.contains(&req.passphrase) && !stats.contains(&inv.auth) && !stats.contains(&inv.server_device_id));
    let info: serde_json::Value = serde_json::from_str(stats.lines().next().unwrap().strip_prefix("resources ").unwrap()).unwrap();
    assert_eq!(info["profile"], "minimal");
    assert_eq!(info["workers"], 1);
    std::net::UdpSocket::bind(("127.0.0.1", ready.udp_port)).unwrap();
    assert!(dir.path().read_dir().unwrap().next().is_none());
    drop(session); // stdin stayed open through idle exit
}

#[tokio::test]
async fn idle_exits_with_blocked_stdin_and_no_clients() {
    let dir = tempfile::tempdir().unwrap();
    for send_request in [false, true] {
        let mut child = cmd(&dir).args(["setup", "--json", "--temporary", "--profile", "light", "--gso", "auto", "--idle-exit-secs", "1"])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let session = Session::new(join(child.stdout.take().unwrap(), child.stdin.take().unwrap()));
        if send_request {
            let mut req = request();
            req.udp_port = 0;
            timeout(Duration::from_secs(12), session.setup(&req)).await.unwrap().unwrap();
        }
        assert!(timeout(Duration::from_secs(4), child.wait()).await.unwrap().unwrap().success());
        drop(session);
    }
}

#[tokio::test]
async fn persistent_run_accepts_runtime_flags_and_releases_port() {
    let dir = tempfile::tempdir().unwrap();
    assert!(cmd(&dir).arg("init").output().await.unwrap().status.success());
    let addr = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let out = timeout(Duration::from_secs(4), cmd(&dir).args(["run", "--listen", &addr.to_string(), "--tcp-only",
        "--profile", "light", "--no-gso", "--idle-exit-secs", "1", "--max-connections", "1", "--resource-stats"]).output()).await.unwrap().unwrap();
    assert!(out.status.success() && out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("\"workers\":2"));
    std::net::UdpSocket::bind(addr).unwrap();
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

#[cfg(unix)]
#[tokio::test]
async fn persistent_signaling_uses_listener_and_rejects_revoked_devices() {
    use hy_link::signaling::SignalChannel;
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, BufReader};
    let dir = tempfile::tempdir().unwrap();
    let stun = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let mut req = request();
    req.stun.push(stun.local_addr().unwrap().to_string());
    req.ssh_port = tcp.local_addr().unwrap().port();
    req.udp_port = addr.port();
    tokio::spawn(hy_nat::stun::serve(stun));
    let mut setup = cmd(&dir).args(["setup", "--json"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let session = Session::new(join(setup.stdout.take().unwrap(), setup.stdin.take().unwrap()));
    let ready = session.setup(&req).await.unwrap();
    let inv = Invite::open(&ready.sealed, &req.passphrase).unwrap();
    assert!(setup.wait().await.unwrap().success());
    let target = Target::from_invite(&inv).unwrap();
    let opts = SignalConnect { my_device_id: inv.client_device_id.unwrap(), answer_timeout: Duration::from_secs(5) };
    let sock = dir.path().join("server/ssh.sock");
    let run = || {
        cmd(&dir).args(["run", "--log", "off", "--listen", &addr.to_string(), "--tcp-only", "--ssh-signaling", "--stun", &req.stun[0]])
            .stderr(Stdio::piped()).spawn().unwrap()
    };
    std::fs::write(&sock, "not a socket").unwrap();
    assert!(!run().wait().await.unwrap().success());
    assert_eq!(std::fs::read_to_string(&sock).unwrap(), "not a socket");
    std::fs::remove_file(&sock).unwrap();
    drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
    let mut daemon = run();
    let mut log = BufReader::new(daemon.stderr.take().unwrap()).lines();
    assert!(timeout(Duration::from_secs(5), log.next_line()).await.unwrap().unwrap().unwrap().contains("serving device"));
    assert_eq!(std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777, 0o600);
    let status = cmd(&dir).args(["status", "--json"]).output().await.unwrap();
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&status.stdout).unwrap()["ssh_signaling"], true);
    let relay = || {
        let mut child = cmd(&dir).args(["signal", "--json"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let channel = Session::new(join(child.stdout.take().unwrap(), child.stdin.take().unwrap()));
        (child, channel)
    };
    let (mut child, channel) = relay();
    let c = connect_via(&target, &channel, &opts).await.unwrap();
    assert!(child.wait().await.unwrap().success());
    assert_eq!(c.route.peer, addr);
    assert!(c.client.tcp("127.0.0.1:1").await.is_err());
    let _stream = c.client.tcp(&tcp.local_addr().unwrap().to_string()).await.unwrap();
    assert!(cmd(&dir).args(["revoke", &opts.my_device_id]).output().await.unwrap().status.success());
    let (mut child, channel) = relay();
    let offer = serde_json::json!({"kind":"offer", "v":1, "session":"aaaaaaaaaaaaaaaa", "from_device":opts.my_device_id,
        "to_device":inv.server_device_id, "issued_at_ms":0, "addresses":[], "nonce":"", "obfs":""});
    channel.send(serde_json::to_vec(&offer).unwrap()).await.unwrap();
    assert_eq!(channel.recv().await.unwrap(), br#"{"error":"denied"}"#);
    assert!(child.wait().await.unwrap().success());
    daemon.kill().await.unwrap();
}
