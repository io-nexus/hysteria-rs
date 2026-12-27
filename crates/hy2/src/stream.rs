//! A proxied TCP connection over one QUIC bidirectional stream.

use bytes::BytesMut;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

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
            }
        };
        let download = async {
            let mut buf = vec![0; 65536];
            let mut total = 0;
            while let Some(n) = self.recv.read(&mut buf).await? {
                writer.write_all(&buf[..n]).await?;
                total += n as u64;
            }
            writer.shutdown().await?;
            io::Result::Ok(total)
        };
        tokio::try_join!(upload, download)
    }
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
