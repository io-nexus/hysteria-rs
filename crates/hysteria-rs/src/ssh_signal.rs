//! One authenticated SSH exec per offer. The daemon owns the UDP socket,
//! replay cache and device registry; the short-lived relay owns none of them.
use super::setup;
use anyhow::{ensure, Context, Result};
use hy_identity::{fsutil::DirLock, DeviceRegistry};
use hy_link::{
    bootstrap::Session,
    signaling::{Offer, Responder, SignalChannel},
};
use std::{
    fs,
    io::{self, IsTerminal},
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{UnixListener, UnixStream},
    time::timeout,
};

const SOCKET: &str = "ssh.sock";
const LIMIT: Duration = Duration::from_secs(7);

pub fn available(dir: &Path) -> bool {
    fs::symlink_metadata(dir.join(SOCKET)).is_ok_and(|m| m.file_type().is_socket())
}

pub async fn relay(dir: &Path) -> Result<()> {
    ensure!(
        !io::stdin().is_terminal(),
        "use a private non-PTY application channel"
    );
    let offer = setup::line(&mut io::stdin().lock())?.context("missing offer")?;
    ensure!(available(dir), "SSH signaling is not enabled");
    let answer = timeout(LIMIT, async {
        let channel = Session::new(UnixStream::connect(dir.join(SOCKET)).await?);
        channel.send(offer).await?;
        Ok::<_, anyhow::Error>(channel.recv().await?)
    })
    .await??;
    setup::reply(&answer)
}

pub struct Bridge {
    path: PathBuf,
    inode: u64,
    worker: tokio::task::JoinHandle<()>,
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.worker.abort();
        if fs::symlink_metadata(&self.path)
            .is_ok_and(|m| m.ino() == self.inode && m.file_type().is_socket())
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub fn listen(dir: &Path, responder: Responder, devices: Arc<DeviceRegistry>) -> Result<Bridge> {
    let _lock = DirLock::acquire(dir)?;
    let path = dir.join(SOCKET);
    // Only reclaim our stale socket after an unclean exit. Never unlink a
    // running peer, symlink, or ordinary file in the identity directory.
    if available(dir) {
        let probe = std::os::unix::net::UnixStream::connect(&path);
        ensure!(
            matches!(probe, Err(e) if e.kind() == io::ErrorKind::ConnectionRefused),
            "SSH signaling socket in use"
        );
        fs::remove_file(&path)?;
    }
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let inode = fs::symlink_metadata(&path)?.ino();
    let worker = tokio::spawn(async move {
        // Serialize STUN on the shared socket and bound stalled local clients.
        while let Ok((stream, _)) = listener.accept().await {
            let _ = timeout(LIMIT, respond(stream, &responder, &devices)).await;
        }
    });
    Ok(Bridge {
        path,
        inode,
        worker,
    })
}

async fn respond(
    stream: UnixStream,
    responder: &Responder,
    devices: &DeviceRegistry,
) -> Result<()> {
    let channel = Session::new(stream);
    let raw = channel.recv().await?;
    let offer: Offer = serde_json::from_slice(&raw)?;
    // This check limits signaling only. QUIC still authenticates the device
    // secret, pins the server certificate and enforces each destination ACL.
    if !devices.is_active(&offer.from_device) {
        channel.send(br#"{"error":"denied"}"#.to_vec()).await?;
        return Ok(());
    }
    ensure!(
        offer.addresses.len() <= 8 && offer.session.len() <= 128,
        "oversized offer"
    );
    channel.send(responder.handle_offer(&raw).await?).await?;
    Ok(())
}
