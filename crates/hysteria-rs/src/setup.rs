//! Bootstrap an SSH-only pairing. Persistent service lifecycle belongs to
//! the caller's supervisor; temporary service lifetime belongs to stdin.
use super::parse_rendezvous;
use anyhow::{ensure, Context, Result};
use hy_identity::{invite::InviteRealm, server::AuthMode, DeviceRegistry, InitOptions, Invite, ServerIdentity};
use hy_link::bootstrap::{Ready, Setup, MAX_LINE};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::net::SocketAddr;
use std::path::Path;

fn line(input: &mut impl BufRead) -> Result<Option<Vec<u8>>> {
    let mut b = vec![];
    if input.take(MAX_LINE as u64).read_until(b'\n', &mut b)? == 0 {
        return Ok(None);
    }
    ensure!(b.pop() == Some(b'\n'), "incomplete or oversized message");
    Ok(Some(b))
}

fn reply(data: &[u8]) -> Result<()> {
    ensure!(data.len() < MAX_LINE, "oversized reply");
    let mut out = io::stdout().lock();
    out.write_all(data)?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

fn pairing(id: &ServerIdentity, req: &Setup, port: u16) -> Result<()> {
    let realm = if let Some(r) = id.realm() {
        Some(InviteRealm {
            scheme: r.scheme.clone(), host: r.host.clone(), port: r.port, name: r.name.clone(),
            token: id.realm_token()?.context("missing realm token")?.0,
        })
    } else { None };
    let host = &req.direct_host;
    let direct = if host.is_empty() {
        ensure!(realm.is_some(), "no route configured");
        vec![]
    } else if host.contains(':') {
        vec![format!("[{host}]:{port}")]
    } else { vec![format!("{host}:{port}")] };
    let devices = DeviceRegistry::open(id.devices_path());
    let dev = devices.add(&req.name, vec![format!("127.0.0.1:{}", req.ssh_port)])?;
    let invite = Invite {
        v: 1, server_device_id: id.device_id().into(), server_label: req.name.clone(),
        cert_sha256: id.cert_sha256_hex().into(), realm, direct, auth: dev.auth,
        client_device_id: Some(dev.id.clone()), stun: req.stun.clone(), salamander: None,
    };
    let result = (|| {
        let response = Ready { v: 1, version: env!("CARGO_PKG_VERSION").into(), udp_port: port, sealed: invite.seal(&req.passphrase)? };
        reply(&serde_json::to_vec(&response)?)
    })();
    if result.is_err() {
        let _ = devices.revoke(&dev.id);
    }
    result
}

pub async fn run(state: &Path, temporary: bool, existing: bool, listen: Option<SocketAddr>, no_gso: bool) -> Result<()> {
    ensure!(!io::stdin().is_terminal(), "use a private non-PTY application channel");
    let mut input = io::stdin().lock();
    let req: Setup = serde_json::from_slice(&line(&mut input)?.context("missing request")?).map_err(|_| anyhow::anyhow!("invalid setup request"))?;
    ensure!(req.v == 1 && req.ssh_port != 0 && (temporary || req.udp_port != 0), "invalid version or port");
    ensure!((1..=256).contains(&req.name.len()) && req.passphrase.trim().len() >= 12, "invalid name or passphrase");
    let host = &req.direct_host;
    ensure!(host.parse::<std::net::Ipv6Addr>().is_ok() || (host.len() <= 253 && host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))), "invalid direct address");
    let realm_server = match (&req.rendezvous, &req.token) {
        (Some(url), Some(token)) if !existing && !temporary && !token.trim().is_empty() => {
            let (scheme, host, port) = parse_rendezvous(url)?;
            ensure!(scheme == "realm" && !host.is_empty() && port != 0, "setup requires realm://host[:port]");
            Some((scheme, host, port, token.clone()))
        }
        (None, None) => None,
        _ => anyhow::bail!("invalid realm settings for this mode"),
    };
    let tmp = temporary.then(tempfile::tempdir).transpose()?;
    let dir = tmp.as_ref().map_or(state, |d| d.path());
    let id = if existing {
        ServerIdentity::load(dir)?
    } else {
        let id = ServerIdentity::load_or_create(dir, &InitOptions { realm_server, ..Default::default() })?;
        ensure!(id.created || req.rendezvous.is_none(), "use server set-rendezvous to change an existing identity");
        id
    };
    ensure!(id.auth_mode() == AuthMode::Devices, "setup requires per-device authorization");
    if !temporary {
        return pairing(&id, &req, req.udp_port);
    }
    let mut opts = hy_link::ServeOptions {
        listen: listen.unwrap_or_else(|| ([0, 0, 0, 0], req.udp_port).into()),
        realm: false, disable_udp: true, ..Default::default()
    };
    opts.quic.enable_gso = !no_gso;
    if !req.stun.is_empty() { opts.stun_servers.clone_from(&req.stun); }
    let stun = opts.stun_servers.clone();
    let srv = hy_link::serve(&id, opts).await?;
    let responder = srv.signal_responder(id.device_id(), stun);
    pairing(&id, &req, srv.local_addr()?.port())?;
    // The CLI's multi-thread Tokio runtime drives QUIC while the main thread
    // waits for the SSH channel. A failed punch must not kill a direct route.
    while let Some(offer) = line(&mut input)? {
        match responder.handle_offer(&offer).await {
            Ok(answer) => reply(&answer)?,
            Err(_) => reply(br#"{"error":"invalid signaling offer"}"#)?,
        }
    }
    srv.shutdown().await;
    Ok(())
}
