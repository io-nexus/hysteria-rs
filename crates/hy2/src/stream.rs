//! A proxied TCP connection over one QUIC bidirectional stream.

use bytes::{Bytes, BytesMut};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const BATCH: usize = 32;

pub struct ProxyStream {
    pub send: quinn::SendStream,
    pub recv: quinn::RecvStream,
}

impl ProxyStream {
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        ProxyStream { send, recv }
    }

    /// Relay a local TCP socket, preserving independent half-closes. Returns
    /// the number of bytes sent to QUIC and to TCP, respectively.
    pub async fn relay_tcp(&mut self, tcp: &mut tokio::net::TcpStream) -> io::Result<(u64, u64)> {
        tcp.set_nodelay(true)?;
        let (mut reader, mut writer) = tcp.split();
        let upload = async {
            let mut total = 0;
            let mut queued = 0;
            let mut buf = BytesMut::with_capacity(65536);
            loop {
                // Split off only the initialized bytes. Small reads can share
                // the remaining allocation while Quinn retains data for retries.
                if buf.capacity() == 0 {
                    buf.reserve(65536);
                }
                let n = reader.read_buf(&mut buf).await?;
                if n == 0 {
                    self.send.shutdown().await?;
                    return io::Result::Ok(total);
                }
                self.send.write_chunk(buf.split().freeze()).await?;
                total += n as u64;
                // Give the packet driver a turn before a hot TCP socket fills
                // the entire connection send window on a single-thread runtime.
                queued += n;
                if queued >= 256 * 1024 {
                    queued = 0;
                    tokio::task::yield_now().await;
                }
            }
        };
        let download = async {
            // Drain ordered QUIC chunks under one lock, then let TCP gather
            // them in one write. Never read ahead while TCP is backpressured.
            let mut chunks = [const { Bytes::new() }; BATCH];
            let mut total = 0;
            while let Some(count) = self.recv.read_chunks(&mut chunks).await? {
                total += write_batch(&mut writer, &chunks[..count]).await?;
                chunks[..count].fill(Bytes::new());
            }
            writer.shutdown().await?;
            io::Result::Ok(total)
        };
        tokio::try_join!(upload, download)
    }
}

async fn write_batch(writer: &mut (impl AsyncWrite + Unpin), chunks: &[Bytes]) -> io::Result<u64> {
    let mut slices = [io::IoSlice::new(&[]); BATCH];
    for (slot, chunk) in slices.iter_mut().zip(chunks) {
        *slot = io::IoSlice::new(chunk);
    }
    let mut pending = &mut slices[..chunks.len()];
    let mut total = 0;
    while !pending.is_empty() {
        let n = writer.write_vectored(pending).await?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        total += n as u64;
        io::IoSlice::advance_slices(&mut pending, n);
    }
    Ok(total)
}

impl AsyncRead for ProxyStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for ProxyStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send).poll_write(cx, buf).map_err(io::Error::from)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// Copy both directions until both are done, half-closing as each side
/// finishes.
pub async fn copy_bidirectional<A, B>(a: &mut A, b: &mut B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    tokio::io::copy_bidirectional(a, b).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn batch_handles_short_writes_across_chunks() {
        let (mut tx, mut rx) = tokio::io::duplex(3);
        let parts = [Bytes::from_static(b"ab"), Bytes::from_static(b"cdefgh"), Bytes::from_static(b"i")];
        let mut out = [0; 9];
        let (sent, _) = tokio::try_join!(write_batch(&mut tx, &parts), rx.read_exact(&mut out)).unwrap();
        assert_eq!(sent, 9);
        assert_eq!(&out, b"abcdefghi");
    }
}
