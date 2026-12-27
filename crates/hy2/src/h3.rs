//! The small part of HTTP/3 (RFC 9114) that Hysteria needs.

use crate::qpack;
use hy2_proto::varint;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

pub const FRAME_DATA: u64 = 0x00;
pub const FRAME_HEADERS: u64 = 0x01;
pub const FRAME_SETTINGS: u64 = 0x04;

pub const STREAM_CONTROL: u64 = 0x00;
pub const STREAM_QPACK_ENCODER: u64 = 0x02;
pub const STREAM_QPACK_DECODER: u64 = 0x03;

const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;

/// Largest HEADERS payload we accept.
pub const MAX_HEADERS_SIZE: u64 = 64 * 1024;

/// Bytes that open our control stream: stream type + SETTINGS frame.
pub fn control_stream_preface() -> Vec<u8> {
    let mut payload = Vec::new();
    varint::put(&mut payload, SETTINGS_QPACK_MAX_TABLE_CAPACITY);
    varint::put(&mut payload, 0);
    varint::put(&mut payload, SETTINGS_QPACK_BLOCKED_STREAMS);
    varint::put(&mut payload, 0);
    let mut out = Vec::new();
    varint::put(&mut out, STREAM_CONTROL);
    varint::put(&mut out, FRAME_SETTINGS);
    varint::put(&mut out, payload.len() as u64);
    out.extend_from_slice(&payload);
    out
}

pub fn headers_frame(headers: &[(&str, &str)]) -> Vec<u8> {
    let block = qpack::encode(headers);
    let mut out = Vec::with_capacity(block.len() + 8);
    varint::put(&mut out, FRAME_HEADERS);
    varint::put(&mut out, block.len() as u64);
    out.extend_from_slice(&block);
    out
}

fn bad(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Read one varint, returning None on a clean end of stream.
pub async fn read_varint_opt<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<u64>> {
    let mut first = [0u8; 1];
    if r.read(&mut first).await? == 0 {
        return Ok(None);
    }
    let n = varint::len_from_first(first[0]);
    let mut buf = [0u8; 8];
    buf[0] = first[0];
    r.read_exact(&mut buf[1..n]).await?;
    Ok(Some(varint::parse(&buf[..n]).map_err(|_| bad("bad varint"))?.0))
}

async fn skip<R: AsyncRead + Unpin>(r: &mut R, n: u64) -> io::Result<()> {
    let copied = tokio::io::copy(&mut r.take(n), &mut tokio::io::sink()).await?;
    if copied != n {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

/// Read the payload of a HEADERS frame whose type was already consumed.
pub async fn read_headers_payload<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Vec<qpack::Header>> {
    let len = read_varint_opt(r).await?.ok_or_else(|| bad("truncated frame"))?;
    if len > MAX_HEADERS_SIZE {
        return Err(bad("header section too large"));
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf).await?;
    qpack::decode(&buf).map_err(|_| bad("invalid QPACK field section"))
}

/// Read frames until a HEADERS frame and return its fields. Unknown and
/// reserved frame types are skipped, as RFC 9114 requires.
pub async fn read_headers<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Vec<qpack::Header>> {
    loop {
        let ty = read_varint_opt(r).await?.ok_or_else(|| bad("stream ended before HEADERS"))?;
        if ty == FRAME_HEADERS {
            return read_headers_payload(r).await;
        }
        if ty == FRAME_DATA {
            return Err(bad("DATA before HEADERS"));
        }
        let len = read_varint_opt(r).await?.ok_or_else(|| bad("truncated frame"))?;
        skip(r, len).await?;
    }
}

/// Drain a peer's unidirectional stream (control or QPACK streams).
pub async fn drain_uni<R: AsyncRead + Unpin>(mut r: R) {
    let _ = tokio::io::copy(&mut r, &mut tokio::io::sink()).await;
}

pub fn header<'a>(h: &'a [qpack::Header], name: &str) -> Option<&'a str> {
    h.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
}
