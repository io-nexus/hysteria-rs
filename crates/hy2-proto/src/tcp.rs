//! TCPRequest / TCPResponse messages carried on QUIC bidirectional streams.

use crate::{padding, varint, ProtoError, FRAME_TYPE_TCP_REQUEST, MAX_ADDRESS_LENGTH, MAX_MESSAGE_LENGTH, MAX_PADDING_LENGTH};

/// Encode a full TCPRequest including the 0x401 frame type.
pub fn encode_request(addr: &str) -> Vec<u8> {
    let pad = padding::TCP_REQUEST.generate();
    let mut out = Vec::with_capacity(16 + addr.len() + pad.len());
    varint::put(&mut out, FRAME_TYPE_TCP_REQUEST);
    varint::put(&mut out, addr.len() as u64);
    out.extend_from_slice(addr.as_bytes());
    varint::put(&mut out, pad.len() as u64);
    out.extend_from_slice(pad.as_bytes());
    out
}

/// Encode a TCPResponse.
pub fn encode_response(ok: bool, msg: &str) -> Vec<u8> {
    let pad = padding::TCP_RESPONSE.generate();
    let mut out = Vec::with_capacity(16 + msg.len() + pad.len());
    out.push(if ok { 0 } else { 1 });
    varint::put(&mut out, msg.len() as u64);
    out.extend_from_slice(msg.as_bytes());
    varint::put(&mut out, pad.len() as u64);
    out.extend_from_slice(pad.as_bytes());
    out
}

/// Async readers for the stream messages.
pub mod io {
    use super::*;
    use std::io;
    use tokio::io::{AsyncRead, AsyncReadExt};

    fn invalid(msg: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, ProtoError::Invalid(msg))
    }

    pub async fn read_varint<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<u64> {
        let first = r.read_u8().await?;
        let n = varint::len_from_first(first);
        let mut buf = [0u8; 8];
        buf[0] = first;
        r.read_exact(&mut buf[1..n]).await?;
        Ok(varint::parse(&buf[..n]).map_err(|_| invalid("bad varint"))?.0)
    }

    async fn skip<R: AsyncRead + Unpin>(r: &mut R, mut n: u64) -> io::Result<()> {
        let mut buf = [0u8; 512];
        while n > 0 {
            let k = (n as usize).min(buf.len());
            r.read_exact(&mut buf[..k]).await?;
            n -= k as u64;
        }
        Ok(())
    }

    /// Read the body of a TCPRequest, after the frame type was consumed.
    pub async fn read_request_body<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<String> {
        let len = read_varint(r).await?;
        if len == 0 || len as usize > MAX_ADDRESS_LENGTH {
            return Err(invalid("invalid address length"));
        }
        let mut addr = vec![0u8; len as usize];
        r.read_exact(&mut addr).await?;
        let pad = read_varint(r).await?;
        if pad as usize > MAX_PADDING_LENGTH {
            return Err(invalid("invalid padding length"));
        }
        skip(r, pad).await?;
        String::from_utf8(addr).map_err(|_| invalid("address is not utf-8"))
    }

    /// Read a TCPResponse, returning (ok, message).
    pub async fn read_response<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(bool, String)> {
        let status = r.read_u8().await?;
        let len = read_varint(r).await?;
        if len as usize > MAX_MESSAGE_LENGTH {
            return Err(invalid("invalid message length"));
        }
        let mut msg = vec![0u8; len as usize];
        r.read_exact(&mut msg).await?;
        let pad = read_varint(r).await?;
        if pad as usize > MAX_PADDING_LENGTH {
            return Err(invalid("invalid padding length"));
        }
        skip(r, pad).await?;
        Ok((status == 0, String::from_utf8_lossy(&msg).into_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn request_roundtrip() {
        let enc = encode_request("example.com:443");
        let mut r = &enc[..];
        assert_eq!(io::read_varint(&mut r).await.unwrap(), FRAME_TYPE_TCP_REQUEST);
        assert_eq!(io::read_request_body(&mut r).await.unwrap(), "example.com:443");
        assert!(r.is_empty());
    }

    #[tokio::test]
    async fn response_roundtrip() {
        let enc = encode_response(false, "nope");
        let mut r = &enc[..];
        assert_eq!(io::read_response(&mut r).await.unwrap(), (false, "nope".to_string()));
        assert!(r.is_empty());
    }
}
