//! hysteria-rs command line tool.
//!
//! Secrets (rendezvous token, invite passphrase, obfuscation key) are never
//! taken from command-line arguments, which other local users can read.
//! They come from environment variables, files or standard input.

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use hy_identity::invite::{generate_passphrase, InviteRealm};
use hy_identity::server::AuthMode;
use hy_identity::{DeviceRegistry, Invite, InitOptions, PairingStore, ServerIdentity};
use hy_link::{RouteKind, RouteMode, ServeOptions, Target};
use sha2::{Digest, Sha256};
use std::io::{BufRead, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod compat;
mod resources;
mod setup;
#[cfg(unix)]
mod ssh_signal;
use resources::Resources;

#[derive(Parser)]
#[command(name = "hysteria-rs", version, about = "Pair once, then reach your device through direct UDP or Hysteria Realms")]
struct Cli {
    /// State directory (default: per-user application data directory).
    #[arg(long, global = true, env = "HYSTERIA_RS_STATE_DIR")]
    state_dir: Option<PathBuf>,
    /// Log filter, e.g. "info" or "hy_realm=debug".
    #[arg(long, global = true, env = "HYSTERIA_RS_LOG", default_value = "info")]
    log: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    #[command(subcommand)]
    Server(ServerCmd),
    #[command(subcommand)]
    Client(ClientCmd),
    /// Run a STUN binding responder (for tests and self-hosting).
    StunServer { #[arg(long, default_value = "0.0.0.0:3478")] listen: SocketAddr },
    /// Run a TCP+UDP echo service (for tests).
    EchoServer { #[arg(long)] listen: SocketAddr },
}

#[derive(Clone, Copy, ValueEnum)]
enum AuthArg {
    Devices,
    Password,
}

#[derive(Subcommand)]
enum ServerCmd {
    /// Serve an existing password/TLS Hysteria 2 YAML configuration, without device state.
    Compat {
        #[arg(short, long)]
        config: PathBuf,
        /// Validate configuration and TLS keys without listening.
        #[arg(long)]
        check: bool,
        /// Override only the bind address, e.g. for a parallel acceptance test.
        #[arg(long)]
        listen: Option<SocketAddr>,
        #[arg(long)]
        no_gso: bool,
    },
    /// Pair over a private application channel; exchange one JSON line each way.
    #[command(group(clap::ArgGroup::new("runtime").multiple(true).requires("temporary")
        .args(["profile", "no_gso", "gso", "idle_exit_secs", "max_connections", "resource_stats"])))]
    Setup {
        #[arg(long, required = true)]
        json: bool,
        /// Run on a fresh identity until stdin EOF, accepting signaling offers.
        #[arg(long, conflicts_with = "existing")]
        temporary: bool,
        /// Override the temporary UDP bind address and port (default: 0.0.0.0:<requested port>).
        #[arg(long, requires = "temporary")]
        listen: Option<SocketAddr>,
        #[command(flatten)]
        resources: Resources,
        /// Only pair to an existing identity. Never initialize a replacement.
        #[arg(long)]
        existing: bool,
    },
    /// Pass one signaling offer to a running server over a private non-PTY channel.
    #[cfg(unix)]
    Signal {
        #[arg(long, required = true)]
        json: bool,
    },
    /// Read identity and pairing status, without exposing credentials.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Create the server identity (no-op if it exists).
    Init {
        /// Rendezvous, e.g. realm://rendezvous.example.com or
        /// realm+http://127.0.0.1:8080. The token comes from
        /// HYSTERIA_RS_REALM_TOKEN or --rendezvous-token-file.
        #[arg(long)]
        rendezvous: Option<String>,
        #[arg(long)]
        rendezvous_token_file: Option<PathBuf>,
        /// Fixed realm name (default: 48 random hex characters).
        #[arg(long)]
        realm_name: Option<String>,
        #[arg(long, value_enum, default_value = "devices")]
        auth: AuthArg,
        #[arg(long = "cert-name")]
        cert_names: Vec<String>,
    },
    /// Change the rendezvous server; the realm name is kept.
    SetRendezvous { rendezvous: String, #[arg(long)] rendezvous_token_file: Option<PathBuf> },
    /// Show the identity (realm name shortened unless --reveal-realm).
    Show { #[arg(long)] reveal_realm: bool },
    /// Serve: direct clients and, if configured, Realms.
    Run {
        #[command(flatten)]
        resources: Resources,
        #[arg(long, default_value = "0.0.0.0:0")]
        listen: SocketAddr,
        /// Share the password proxy's YAML listen address, preserving its TLS, ACL and UDP policy.
        #[arg(long, conflicts_with_all = ["listen", "obfs_file", "allow"])]
        proxy_config: Option<PathBuf>,
        #[arg(long)]
        no_realm: bool,
        /// Disable UDP relay for the primary identity only (proxy YAML uses disableUDP).
        #[arg(long)]
        tcp_only: bool,
        /// Accept SSH signaling via a private local socket (Unix, device authentication only).
        #[arg(long)]
        ssh_signaling: bool,
        #[arg(long = "stun")]
        stun: Vec<String>,
        #[arg(long)]
        no_host_candidates: bool,
        /// File holding a Salamander obfuscation key.
        #[arg(long)]
        obfs_file: Option<PathBuf>,
        /// Allowed targets in password mode ("host:port", "*:port", "*").
        #[arg(long = "allow")]
        allow: Vec<String>,
        /// Rendezvous heartbeat (and public address refresh) interval;
        /// default is half the session TTL the rendezvous announces.
        #[arg(long)]
        heartbeat_secs: Option<u64>,
    },
    /// Authorise a new client device and write a sealed invite for it.
    AddDevice {
        #[arg(long)]
        name: String,
        /// Targets the device may reach ("127.0.0.1:5900", "*:22", "*").
        #[arg(long = "allow", required = true)]
        allow: Vec<String>,
        /// Known-reachable UDP addresses for direct connections.
        #[arg(long = "direct")]
        direct: Vec<String>,
        #[arg(long = "stun")]
        stun: Vec<String>,
        #[arg(long)]
        obfs_file: Option<PathBuf>,
        /// Where to write the sealed invite. The passphrase is printed to
        /// standard output; send the two through different channels.
        #[arg(long)]
        out: PathBuf,
        /// Use HYSTERIA_RS_INVITE_PASSPHRASE instead of a generated one.
        #[arg(long)]
        passphrase_from_env: bool,
        /// Machine-readable receipt; passphrase must be supplied separately.
        #[arg(long, requires = "passphrase_from_env")]
        json: bool,
    },
    /// List client devices.
    Devices,
    /// Revoke a client device.
    Revoke { id: String },
    /// Replace a device's allowed targets.
    Allow { id: String, #[arg(required = true)] targets: Vec<String> },
    /// Write a config for the official Go client (contains secrets; 0600).
    ExportOfficial {
        /// In device mode a new device with this name is added for the
        /// official client.
        #[arg(long, default_value = "official-client")]
        name: String,
        /// Targets the new device may reach.
        #[arg(long = "allow")]
        allow: Vec<String>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long = "tcp-forward")]
        tcp_forward: Vec<String>,
        #[arg(long = "stun")]
        stun: Vec<String>,
    },
    /// Replace the TLS certificate. Paired clients must be updated.
    RotateCert { #[arg(long)] yes: bool },
    /// Delete the identity and create a new one. All pairings break.
    Reset { #[arg(long)] yes: bool },
}

#[derive(Clone, Copy, ValueEnum)]
enum RouteArg {
    Auto,
    Direct,
    Realms,
}

impl From<RouteArg> for RouteMode {
    fn from(r: RouteArg) -> Self {
        match r {
            RouteArg::Auto => RouteMode::Auto,
            RouteArg::Direct => RouteMode::Direct,
            RouteArg::Realms => RouteMode::Realms,
        }
    }
}

#[derive(Subcommand)]
enum ClientCmd {
    /// Import a sealed invite. Passphrase from HYSTERIA_RS_INVITE_PASSPHRASE
    /// or standard input.
    Import {
        #[arg(long)]
        invite: PathBuf,
        /// Accept a changed server certificate (only after confirming the
        /// new invite came through a trusted channel).
        #[arg(long)]
        allow_cert_change: bool,
    },
    /// Pair with an official Hysteria server reached through Realms. The
    /// realm URI comes from HYSTERIA_RS_REALM_URI and the auth string from
    /// HYSTERIA_RS_AUTH (or standard input).
    AddOfficial {
        #[arg(long)]
        label: String,
        /// The server certificate's SHA-256 (hysteria cert prints it).
        #[arg(long)]
        pin: String,
    },
    /// List paired servers.
    List,
    /// Forget a paired server.
    Remove { device: String },
    /// Forward a local TCP port to a target behind the server.
    Forward {
        device: String,
        #[arg(long)]
        local: SocketAddr,
        #[arg(long)]
        remote: String,
        #[arg(long, value_enum, default_value = "auto")]
        route: RouteArg,
    },
    /// Push random bytes through a TCP echo target and check SHA-256.
    Probe {
        device: String,
        #[arg(long)]
        remote: String,
        #[arg(long, default_value = "1048576")]
        bytes: usize,
        #[arg(long, value_enum, default_value = "auto")]
        route: RouteArg,
        #[arg(long = "stun")]
        stun: Vec<String>,
        #[arg(long)]
        punch_timeout_secs: Option<u64>,
        #[arg(long)]
        no_host_candidates: bool,
        /// Print a JSON report.
        #[arg(long)]
        json: bool,
    },
}

fn state_dir(cli: &Cli, role: &str) -> Result<PathBuf> {
    match &cli.state_dir {
        Some(d) => Ok(d.join(role)),
        None => hy_identity::default_state_dir(role).ok_or_else(|| anyhow!("no home directory; pass --state-dir")),
    }
}

fn read_secret(env: &str, file: Option<&Path>, what: &str) -> Result<String> {
    if let Some(f) = file {
        return Ok(std::fs::read_to_string(f).with_context(|| format!("reading {what} file"))?.trim().to_string());
    }
    if let Ok(v) = std::env::var(env) {
        if !v.trim().is_empty() {
            return Ok(v.trim().to_string());
        }
    }
    eprint!("{what}: ");
    std::io::stderr().flush().ok();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let line = line.trim().to_string();
    if line.is_empty() {
        bail!("{what} is required ({env} or standard input)");
    }
    Ok(line)
}

/// Parse realm://host[:port] (no token, no name) into scheme/host/port.
fn parse_rendezvous(s: &str) -> Result<(String, String, u16)> {
    let (scheme, rest) = s.split_once("://").ok_or_else(|| anyhow!("rendezvous must look like realm://host[:port]"))?;
    let default = match scheme {
        "realm" => 443,
        "realm+http" => 80,
        _ => bail!("rendezvous scheme must be realm or realm+http"),
    };
    if rest.contains('@') {
        bail!("do not put the token in the rendezvous address; use HYSTERIA_RS_REALM_TOKEN or --rendezvous-token-file");
    }
    let hostport = rest.trim_end_matches('/');
    let (host, port) = if let Some(h) = hostport.strip_prefix('[') {
        let (h, p) = h.split_once(']').ok_or_else(|| anyhow!("bad IPv6 host"))?;
        (h.to_string(), p.strip_prefix(':').map(|p| p.parse()).transpose()?.unwrap_or(default))
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        (h.to_string(), p.parse()?)
    } else {
        (hostport.to_string(), default)
    };
    Ok((scheme.to_string(), host, port))
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(data)?;
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    if let Cmd::Server(ServerCmd::Setup { resources, .. } | ServerCmd::Run { resources, .. }) = &cli.cmd {
        if let Some(n) = resources.workers() {
            runtime.worker_threads(n);
        }
    }
    let temporary = matches!(&cli.cmd, Cmd::Server(ServerCmd::Setup { temporary: true, .. }));
    let runtime = runtime.enable_all().build()?;
    let result = runtime.block_on(execute(cli));
    if temporary {
        // A cancelled signaling offer may still have a blocking DNS lookup.
        runtime.shutdown_timeout(Duration::from_millis(200));
    }
    result
}

async fn execute(cli: Cli) -> Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::new(&cli.log)).with_writer(std::io::stderr).init();
    match &cli.cmd {
        Cmd::Server(ServerCmd::Compat {
            config,
            check,
            listen,
            no_gso,
        }) => compat::run(config, *check, *listen, *no_gso).await,
        Cmd::Server(c) => server(&cli, c).await,
        Cmd::Client(c) => client(&cli, c).await,
        Cmd::StunServer { listen } => {
            let s = tokio::net::UdpSocket::bind(listen).await?;
            eprintln!("STUN responder on {}", s.local_addr()?);
            hy_nat::stun::serve(s).await?;
            Ok(())
        }
        Cmd::EchoServer { listen } => echo(*listen).await,
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

async fn echo(listen: SocketAddr) -> Result<()> {
    let tcp = tokio::net::TcpListener::bind(listen).await?;
    let udp = tokio::net::UdpSocket::bind(listen).await?;
    eprintln!("echo on {listen} (tcp+udp)");
    tokio::spawn(async move {
        let mut b = vec![0u8; 65536];
        while let Ok((n, f)) = udp.recv_from(&mut b).await {
            let _ = udp.send_to(&b[..n], f).await;
        }
    });
    loop {
        let (mut s, _) = tcp.accept().await?;
        tokio::spawn(async move {
            let (mut r, mut w) = s.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });
    }
}

async fn server(cli: &Cli, c: &ServerCmd) -> Result<()> {
    let dir = state_dir(cli, "server")?;
    match c {
        ServerCmd::Compat { .. } => unreachable!("compat does not use a state directory"),
        ServerCmd::Setup { temporary, existing, listen, resources, .. } => setup::run(&dir, *temporary, *existing, *listen, resources).await,
        #[cfg(unix)]
        ServerCmd::Signal { .. } => ssh_signal::relay(&dir).await,
        ServerCmd::Status { json } => {
            let id = ServerIdentity::load(&dir)?;
            let devices = DeviceRegistry::open(id.devices_path()).list()?.iter().filter(|d| d.revoked_at.is_none()).count();
            if *json {
                #[cfg(unix)]
                let ssh_signaling = ssh_signal::available(&dir);
                #[cfg(not(unix))]
                let ssh_signaling = false;
                println!("{}", serde_json::json!({"v":1, "version": env!("CARGO_PKG_VERSION"), "device_id": id.device_id(), "certificate": id.cert_sha256_hex(), "realm_configured": id.realm().is_some(), "auth_mode": id.auth_mode(), "active_devices": devices, "ssh_signaling": ssh_signaling}));
            } else {
                println!("{}: {} active devices, realm configured: {}", id.device_id(), devices, id.realm().is_some());
            }
            Ok(())
        }
        ServerCmd::Init { rendezvous, rendezvous_token_file, realm_name, auth, cert_names } => {
            let realm_server = match rendezvous {
                Some(r) => {
                    let (scheme, host, port) = parse_rendezvous(r)?;
                    let token = read_secret("HYSTERIA_RS_REALM_TOKEN", rendezvous_token_file.as_deref(), "rendezvous token")?;
                    Some((scheme, host, port, token))
                }
                None => None,
            };
            let opts = InitOptions { cert_names: cert_names.clone(), realm_server, realm_name: realm_name.clone(), auth_mode: match auth { AuthArg::Devices => AuthMode::Devices, AuthArg::Password => AuthMode::Password } };
            let id = ServerIdentity::load_or_create(&dir, &opts)?;
            if id.created {
                println!("created server identity {} (certificate sha256 {})", id.device_id(), id.cert_sha256_hex());
            } else {
                println!("server identity {} already exists; nothing changed", id.device_id());
            }
            Ok(())
        }
        ServerCmd::SetRendezvous { rendezvous, rendezvous_token_file } => {
            let mut id = ServerIdentity::load(&dir)?;
            let (scheme, host, port) = parse_rendezvous(rendezvous)?;
            let token = read_secret("HYSTERIA_RS_REALM_TOKEN", rendezvous_token_file.as_deref(), "rendezvous token")?;
            id.set_realm_server(&scheme, &host, port, &token)?;
            println!("rendezvous set to {scheme}://{host}:{port}; realm name unchanged");
            Ok(())
        }
        ServerCmd::Show { reveal_realm } => {
            let id = ServerIdentity::load(&dir)?;
            println!("device id:        {}", id.device_id());
            println!("certificate sha256: {}", id.cert_sha256_hex());
            println!("auth mode:        {:?}", id.auth_mode());
            let name = if *reveal_realm { id.realm_name().to_string() } else { format!("{}…", &id.realm_name()[..6]) };
            println!("realm name:       {name}");
            match id.realm() {
                Some(r) => println!("rendezvous:       {}://{}:{}", r.scheme, r.host, r.port),
                None => println!("rendezvous:       (none, direct only)"),
            }
            Ok(())
        }
        ServerCmd::Run {
            listen,
            proxy_config,
            no_realm,
            tcp_only,
            ssh_signaling,
            stun,
            no_host_candidates,
            obfs_file,
            allow,
            heartbeat_secs,
            resources,
        } => {
            let id = ServerIdentity::load(&dir)?;
            let mut opts = ServeOptions { listen: *listen, realm: !no_realm, disable_udp: *tcp_only, host_candidates: !no_host_candidates, shared_allow: allow.clone(), heartbeat_interval: heartbeat_secs.map(Duration::from_secs), ..Default::default() };
            let proxy = if let Some(path) = proxy_config {
                let (addr, config) = compat::load(path)?;
                opts.listen = addr;
                Some(config)
            } else {
                None
            };
            if !stun.is_empty() {
                opts.stun_servers = stun.clone();
            }
            if let Some(f) = obfs_file {
                opts.salamander = Some(std::fs::read_to_string(f)?.trim().to_string());
            }
            resources.apply(&mut opts);
            #[cfg(unix)]
            let servers = opts.stun_servers.clone();
            #[cfg(not(unix))]
            if *ssh_signaling { bail!("SSH signaling requires Unix"); }
            let running = hy_link::server::serve_with_proxy(&id, opts, proxy).await?;
            #[cfg(unix)]
            let _bridge = if *ssh_signaling {
                let responder = running.signal_responder(id.device_id(), servers).with_host_candidates(!no_host_candidates);
                Some(ssh_signal::listen(&dir, responder, running.devices.clone().context("SSH signaling requires device authentication")?)?)
            } else { None };
            eprintln!("serving device {} on udp {}", id.device_id(), running.local_addr()?);
            if let Some(r) = &running.realm {
                let mut st = r.status();
                tokio::spawn(async move {
                    loop {
                        let s = st.borrow_and_update().clone();
                        match s {
                            hy_realm::RealmStatus::Registered { addresses } => eprintln!("realm: registered, public candidates {addresses:?}"),
                            other => eprintln!("realm: {other:?}"),
                        }
                        if st.changed().await.is_err() {
                            break;
                        }
                    }
                });
            }
            resources.wait(Some(&running)).await;
            eprintln!("shutting down");
            running.shutdown().await;
            Ok(())
        }
        ServerCmd::AddDevice { name, allow, direct, stun, obfs_file, out, passphrase_from_env, json } => {
            let id = ServerIdentity::load(&dir)?;
            let auth = match id.auth_mode() {
                AuthMode::Devices => DeviceRegistry::open(id.devices_path()).add(name, allow.clone())?,
                AuthMode::Password => {
                    eprintln!("note: password mode; every client shares one password and cannot be revoked individually");
                    hy_identity::NewDevice { id: String::new(), auth: id.shared_password()?.ok_or_else(|| anyhow!("no password"))?.expose().to_string() }
                }
            };
            let realm = match id.realm() {
                Some(r) => Some(InviteRealm { scheme: r.scheme.clone(), host: r.host.clone(), port: r.port, name: r.name.clone(), token: id.realm_token()?.map(|s| s.expose().to_string()).unwrap_or_default() }),
                None => None,
            };
            let inv = Invite {
                v: 1,
                server_device_id: id.device_id().to_string(),
                server_label: name.clone(),
                cert_sha256: id.cert_sha256_hex().to_string(),
                realm,
                direct: direct.clone(),
                auth: auth.auth.clone(),
                client_device_id: (!auth.id.is_empty()).then(|| auth.id.clone()),
                stun: stun.clone(),
                salamander: obfs_file.as_ref().map(|f| std::fs::read_to_string(f).map(|s| s.trim().to_string())).transpose()?,
            };
            let pass = if *passphrase_from_env { std::env::var("HYSTERIA_RS_INVITE_PASSPHRASE").context("HYSTERIA_RS_INVITE_PASSPHRASE not set")? } else { generate_passphrase() };
            write_private(out, inv.seal(&pass)?.as_bytes())?;
            if *json {
                println!("{}", serde_json::json!({"v":1, "device_id":id.device_id(), "client_device_id":inv.client_device_id}));
            }
            if !auth.id.is_empty() {
                eprintln!("added device {} ({name})", auth.id);
            }
            eprintln!("sealed invite written to {}", out.display());
            if !passphrase_from_env {
                eprintln!("invite passphrase (send it separately from the invite file):");
                println!("{pass}");
            }
            Ok(())
        }
        ServerCmd::Devices => {
            let id = ServerIdentity::load(&dir)?;
            for d in DeviceRegistry::open(id.devices_path()).list()? {
                println!("{}  {:<16} {}  allow={}", d.id, d.name, if d.revoked_at.is_some() { "REVOKED" } else { "active " }, d.allow.join(","));
            }
            Ok(())
        }
        ServerCmd::Revoke { id: dev } => {
            let id = ServerIdentity::load(&dir)?;
            DeviceRegistry::open(id.devices_path()).revoke(dev)?;
            println!("revoked {dev}; its new connections will be refused");
            Ok(())
        }
        ServerCmd::Allow { id: dev, targets } => {
            let id = ServerIdentity::load(&dir)?;
            DeviceRegistry::open(id.devices_path()).set_allow(dev, targets.clone())?;
            println!("updated {dev}");
            Ok(())
        }
        ServerCmd::ExportOfficial { name, allow, out, tcp_forward, stun } => {
            let id = ServerIdentity::load(&dir)?;
            let auth = match id.auth_mode() {
                AuthMode::Devices => {
                    let d = DeviceRegistry::open(id.devices_path()).add(name, allow.clone())?;
                    eprintln!("added device {} ({name}) for the official client", d.id);
                    d.auth
                }
                AuthMode::Password => id.shared_password()?.ok_or_else(|| anyhow!("no password"))?.expose().to_string(),
            };
            let r = id.realm().ok_or_else(|| anyhow!("no rendezvous configured"))?;
            let token = id.realm_token()?.ok_or_else(|| anyhow!("no token"))?;
            let host = if r.host.contains(':') { format!("[{}]", r.host) } else { r.host.clone() };
            let mut uri = format!("{}://{}@{}:{}/{}", r.scheme, token.expose(), host, r.port, r.name);
            if !stun.is_empty() {
                uri.push('?');
                uri.push_str(&stun.iter().map(|s| format!("stun={s}")).collect::<Vec<_>>().join("&"));
            }
            let mut y = format!("server: {uri}\nauth: {auth}\ntls:\n  insecure: true\n  pinSHA256: {}\n", id.cert_sha256_hex());
            if !tcp_forward.is_empty() {
                y.push_str("tcpForwarding:\n");
                for f in tcp_forward {
                    let (l, r) = f.split_once('=').ok_or_else(|| anyhow!("--tcp-forward is listen=remote"))?;
                    y.push_str(&format!("  - listen: {l}\n    remote: {r}\n"));
                }
            }
            write_private(out, y.as_bytes())?;
            eprintln!("official client config written to {} (contains secrets)", out.display());
            Ok(())
        }
        ServerCmd::RotateCert { yes } => {
            if !yes {
                bail!("rotating the certificate breaks every pairing until clients import a new invite; rerun with --yes");
            }
            let mut id = ServerIdentity::load(&dir)?;
            id.rotate_certificate(&[])?;
            println!("new certificate sha256 {}", id.cert_sha256_hex());
            Ok(())
        }
        ServerCmd::Reset { yes } => {
            if !yes {
                bail!("reset creates a new identity and breaks every pairing; rerun with --yes");
            }
            let old = ServerIdentity::load(&dir).ok();
            let opts = InitOptions { auth_mode: old.as_ref().map(|o| o.auth_mode()).unwrap_or_default(), ..Default::default() };
            let id = ServerIdentity::reset(&dir, &opts)?;
            println!("new identity {} (old files kept as backups in {})", id.device_id(), dir.display());
            Ok(())
        }
    }
}

fn find_pairing(store: &PairingStore, key: &str) -> Result<hy_identity::PairingRecord> {
    if let Ok(r) = store.get(key) {
        return Ok(r);
    }
    let all = store.list()?;
    let m: Vec<_> = all.into_iter().filter(|r| r.label == key).collect();
    match m.len() {
        1 => Ok(m.into_iter().next().unwrap()),
        0 => bail!("no paired server called {key}"),
        _ => bail!("several paired servers are labelled {key}; use the device ID"),
    }
}

async fn client(cli: &Cli, c: &ClientCmd) -> Result<()> {
    let store = PairingStore::new(state_dir(cli, "client")?);
    match c {
        ClientCmd::Import { invite, allow_cert_change } => {
            let sealed = std::fs::read_to_string(invite)?;
            let pass = read_secret("HYSTERIA_RS_INVITE_PASSPHRASE", None, "invite passphrase")?;
            let inv = Invite::open(&sealed, &pass)?;
            let (rec, outcome) = store.import(&inv, *allow_cert_change)?;
            println!("paired with {} ({}): {:?}", rec.device_id, rec.label, outcome);
            Ok(())
        }
        ClientCmd::AddOfficial { label, pin } => {
            let uri = read_secret("HYSTERIA_RS_REALM_URI", None, "realm URI")?;
            let auth = read_secret("HYSTERIA_RS_AUTH", None, "auth string")?;
            let a = hy_realm::RealmAddr::parse(&uri)?;
            let pin = hy2::tls::parse_pin(pin).ok_or_else(|| anyhow!("pin must be 64 hex characters"))?;
            let inv = Invite {
                v: 1,
                server_device_id: format!("o-{}", &hex::encode(pin)[..16]),
                server_label: label.clone(),
                cert_sha256: hex::encode(pin),
                realm: Some(InviteRealm { scheme: a.scheme.clone(), host: a.host.clone(), port: a.port, name: a.name.clone(), token: a.token.clone() }),
                direct: vec![],
                auth,
                client_device_id: None,
                stun: a.stun.clone(),
                salamander: None,
            };
            let (rec, outcome) = store.import(&inv, false)?;
            println!("paired with {} ({}): {:?}", rec.device_id, rec.label, outcome);
            Ok(())
        }
        ClientCmd::List => {
            for r in store.list()? {
                let disc = r.discovery.as_ref().map(|d| format!("realms via {}:{}", d.host, d.port)).unwrap_or_else(|| "no realm".into());
                println!("{}  {:<16} {}  direct={:?}  cert={}…", r.device_id, r.label, disc, r.direct, &r.trust.certificate_sha256[..16]);
            }
            Ok(())
        }
        ClientCmd::Remove { device } => {
            let r = find_pairing(&store, device)?;
            store.remove(&r.device_id)?;
            println!("removed {}", r.device_id);
            Ok(())
        }
        ClientCmd::Forward { device, local, remote, route } => {
            let rec = find_pairing(&store, device)?;
            let target = Target::from_pairing(&store, &rec)?;
            let listener = tokio::net::TcpListener::bind(local).await?;
            eprintln!("forwarding {local} -> {remote} on {}", rec.device_id);
            let mut conn: Option<std::sync::Arc<hy_link::Connected>> = None;
            loop {
                let (mut s, _) = listener.accept().await?;
                let alive = conn.as_ref().is_some_and(|c| c.client.connection().close_reason().is_none());
                if !alive {
                    match hy_link::connect(&target, (*route).into()).await {
                        Ok(c) => {
                            eprintln!("connected via {} to {} in {:?}", c.route.kind, c.route.peer, c.route.elapsed);
                            conn = Some(std::sync::Arc::new(c));
                        }
                        Err(e) => {
                            eprintln!("connect failed: {e}");
                            continue;
                        }
                    }
                }
                let c = conn.clone().unwrap();
                let remote = remote.clone();
                tokio::spawn(async move {
                    match c.client.tcp(&remote).await {
                        Ok(mut st) => {
                            let _ = st.relay_tcp(&mut s).await;
                        }
                        Err(e) => eprintln!("stream failed: {e}"),
                    }
                });
            }
        }
        ClientCmd::Probe { device, remote, bytes, route, stun, punch_timeout_secs, no_host_candidates, json } => {
            let rec = find_pairing(&store, device)?;
            let mut target = Target::from_pairing(&store, &rec)?;
            if !stun.is_empty() {
                target.stun_servers = stun.clone();
            }
            if let Some(s) = punch_timeout_secs {
                target.punch_timeout = Duration::from_secs(*s);
            }
            target.host_candidates = !no_host_candidates;
            let t0 = Instant::now();
            let conn = match hy_link::connect(&target, (*route).into()).await {
                Ok(c) => c,
                Err(e) => {
                    if *json {
                        println!("{}", serde_json::json!({ "ok": false, "error": e.to_string() }));
                    }
                    bail!("connect failed: {e}");
                }
            };
            let connect_ms = t0.elapsed().as_millis();
            let mut data = vec![0u8; *bytes];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut data);
            let sent = hex::encode(Sha256::digest(&data));
            let t1 = Instant::now();
            let st = conn.client.tcp(remote).await?;
            let (mut r, mut w) = tokio::io::split(st);
            let d2 = data.clone();
            let writer = tokio::spawn(async move { w.write_all(&d2).await.map(|_| w) });
            let mut back = vec![0u8; data.len()];
            r.read_exact(&mut back).await?;
            drop(writer.await??);
            let recv = hex::encode(Sha256::digest(&back));
            let transfer_ms = t1.elapsed().as_millis();
            let ok = sent == recv;
            let report = serde_json::json!({
                "ok": ok,
                "route": conn.route.kind.to_string(),
                "peer": conn.route.peer.to_string(),
                "local_socket": conn.mux.local_addr()?.to_string(),
                "connect_ms": connect_ms,
                "transfer_ms": transfer_ms,
                "bytes": bytes,
                "sha256_sent": sent,
                "sha256_received": recv,
                "fallback_from": conn.route.failed.iter().map(|a| format!("{} at {}: {}", a.route, a.stage, a.error)).collect::<Vec<_>>(),
                "punch": conn.route.punch.as_ref().map(|p| serde_json::json!({
                    "local_candidates": p.local_candidates.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
                    "peer_candidates": p.peer_candidates.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
                    "first_packet": p.first_packet, "stun_ms": p.stun_ms, "rendezvous_ms": p.rendezvous_ms, "punch_ms": p.punch_ms,
                })),
            });
            if *json {
                println!("{report}");
            } else {
                println!("route {} peer {} connect {connect_ms} ms, {bytes} bytes echoed in {transfer_ms} ms, sha256 match: {ok}", conn.route.kind, conn.route.peer);
                if conn.route.kind == RouteKind::Realms {
                    println!("punch evidence: {}", report["punch"]);
                }
            }
            conn.client.close();
            if !ok {
                bail!("SHA-256 mismatch");
            }
            Ok(())
        }
    }
}
