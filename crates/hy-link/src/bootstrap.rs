//! Machine protocol for `server setup --json`. Use only over a previously
//! authenticated, private, non-PTY channel. One bounded JSON value per line.

use crate::signaling::{SignalChannel, SignalError};
use serde::{Deserialize, Serialize};
use std::io;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

pub const MAX_LINE: usize = 64 * 1024;

// Both secrets are delivered on stdin, never in arguments or diagnostics.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setup {
    pub v: u32,
    pub name: String,
    pub ssh_port: u16,
    pub udp_port: u16,
    pub direct_host: String,
    pub passphrase: String,
    #[serde(default)]
    pub rendezvous: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub stun: Vec<String>,
}

#[derive(Serialize, Deserialize)]
pub struct Ready {
    pub v: u32,
    pub version: String,
    pub udp_port: u16,
    pub sealed: String,
}

/// Also used after the setup reply for SSH signaling. Dropping the underlying
/// stream must deliver EOF to the temporary server.
pub struct Session<S>(Mutex<BufReader<S>>);

impl<S: AsyncRead + AsyncWrite + Unpin> Session<S> {
    pub fn new(stream: S) -> Self {
        Self(Mutex::new(BufReader::new(stream)))
    }

    pub async fn shutdown(&self) -> io::Result<()> {
        self.0.lock().await.shutdown().await
    }

    pub async fn setup(&self, request: &Setup) -> io::Result<Ready> {
        self.write(&serde_json::to_vec(request)?).await?;
        let ready: Ready = serde_json::from_slice(&self.read().await?)?;
        if ready.v != 1 || ready.udp_port == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid setup response"));
        }
        Ok(ready)
    }

    async fn write(&self, line: &[u8]) -> io::Result<()> {
        if line.len() >= MAX_LINE || line.contains(&b'\n') {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut stream = self.0.lock().await;
        stream.write_all(line).await?;
        stream.write_all(b"\n").await?;
        stream.flush().await
    }

    async fn read(&self) -> io::Result<Vec<u8>> {
        let mut line = Vec::new();
        let mut stream = self.0.lock().await;
        (&mut *stream).take(MAX_LINE as u64).read_until(b'\n', &mut line).await?;
        if line.pop() != Some(b'\n') {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "missing or oversized setup reply"));
        }
        Ok(line)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> SignalChannel for Session<S> {
    async fn send(&self, msg: Vec<u8>) -> Result<(), SignalError> {
        self.write(&msg).await.map_err(|e| SignalError::Channel(e.to_string()))
    }

    async fn recv(&self) -> Result<Vec<u8>, SignalError> {
        self.read().await.map_err(|e| SignalError::Channel(e.to_string()))
    }
}
