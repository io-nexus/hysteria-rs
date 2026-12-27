//! A minimal QPACK (RFC 9204) codec without a dynamic table.
//!
//! We advertise `SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0`, so peers may only
//! use the static table and literals. Huffman-coded strings are decoded
//! (the Go implementation always Huffman-codes); we encode plain literals.

use crate::qpack_static::STATIC_TABLE;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum QpackError {
    #[error("truncated field section")]
    Truncated,
    #[error("dynamic table reference not supported")]
    Dynamic,
    #[error("invalid static index {0}")]
    BadIndex(u64),
    #[error("invalid huffman string")]
    Huffman,
    #[error("integer overflow")]
    Overflow,
}

pub type Header = (String, String);

fn put_int(out: &mut Vec<u8>, prefix_bits: u8, flags: u8, mut v: u64) {
    let max = (1u64 << prefix_bits) - 1;
    if v < max {
        out.push(flags | v as u8);
        return;
    }
    out.push(flags | max as u8);
    v -= max;
    while v >= 128 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn get_int(b: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<u64, QpackError> {
    let first = *b.get(*pos).ok_or(QpackError::Truncated)?;
    *pos += 1;
    let max = (1u64 << prefix_bits) - 1;
    let mut v = (first as u64) & max;
    if v < max {
        return Ok(v);
    }
    let mut shift = 0;
    loop {
        let byte = *b.get(*pos).ok_or(QpackError::Truncated)?;
        *pos += 1;
        if shift > 56 {
            return Err(QpackError::Overflow);
        }
        v += ((byte & 0x7f) as u64) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            return Ok(v);
        }
    }
}

fn get_str(b: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<String, QpackError> {
    let huffman = b.get(*pos).ok_or(QpackError::Truncated)? & (1 << prefix_bits) != 0;
    let len = get_int(b, pos, prefix_bits)? as usize;
    let end = pos.checked_add(len).ok_or(QpackError::Truncated)?;
    let raw = b.get(*pos..end).ok_or(QpackError::Truncated)?;
    *pos = end;
    let bytes = if huffman {
        hpack::huffman::HuffmanDecoder::new().decode(raw).map_err(|_| QpackError::Huffman)?
    } else {
        raw.to_vec()
    };
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn static_entry(i: u64) -> Result<(&'static str, &'static str), QpackError> {
    STATIC_TABLE.get(i as usize).copied().ok_or(QpackError::BadIndex(i))
}

/// Encode a field section.
pub fn encode(headers: &[(&str, &str)]) -> Vec<u8> {
    // Required Insert Count = 0, Base = 0.
    let mut out = vec![0, 0];
    for (name, value) in headers {
        if let Some(i) = STATIC_TABLE.iter().position(|(n, v)| n == name && v == value) {
            // Indexed field line, static: 1 T=1 index(6)
            put_int(&mut out, 6, 0xc0, i as u64);
        } else if let Some(i) = STATIC_TABLE.iter().position(|(n, _)| n == name) {
            // Literal with name reference, N=0, T=1: 01 N T index(4)
            put_int(&mut out, 4, 0x50, i as u64);
            put_int(&mut out, 7, 0x00, value.len() as u64);
            out.extend_from_slice(value.as_bytes());
        } else {
            // Literal with literal name: 001 N H len(3)
            put_int(&mut out, 3, 0x20, name.len() as u64);
            out.extend_from_slice(name.as_bytes());
            put_int(&mut out, 7, 0x00, value.len() as u64);
            out.extend_from_slice(value.as_bytes());
        }
    }
    out
}

/// Decode a field section that does not reference the dynamic table.
pub fn decode(b: &[u8]) -> Result<Vec<Header>, QpackError> {
    let mut pos = 0;
    let ric = get_int(b, &mut pos, 8)?;
    let _base = get_int(b, &mut pos, 7)?;
    if ric != 0 {
        return Err(QpackError::Dynamic);
    }
    let mut out = Vec::new();
    while pos < b.len() {
        let first = b[pos];
        if first & 0x80 != 0 {
            // Indexed field line
            if first & 0x40 == 0 {
                return Err(QpackError::Dynamic);
            }
            let i = get_int(b, &mut pos, 6)?;
            let (n, v) = static_entry(i)?;
            out.push((n.to_string(), v.to_string()));
        } else if first & 0x40 != 0 {
            // Literal with name reference
            if first & 0x10 == 0 {
                return Err(QpackError::Dynamic);
            }
            let i = get_int(b, &mut pos, 4)?;
            let (n, _) = static_entry(i)?;
            let v = get_str(b, &mut pos, 7)?;
            out.push((n.to_string(), v));
        } else if first & 0x20 != 0 {
            // Literal with literal name
            let n = get_str(b, &mut pos, 3)?;
            let v = get_str(b, &mut pos, 7)?;
            out.push((n.to_ascii_lowercase(), v));
        } else {
            // Post-base forms only exist with a dynamic table.
            return Err(QpackError::Dynamic);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let h = [(":method", "POST"), (":path", "/auth"), (":status", "233"), ("hysteria-auth", "secret"), ("x-long", &"a".repeat(300))];
        let enc = encode(&h);
        let dec = decode(&enc).unwrap();
        assert_eq!(dec.len(), h.len());
        for ((n, v), (dn, dv)) in h.iter().zip(dec.iter()) {
            assert_eq!((*n, *v), (dn.as_str(), dv.as_str()));
        }
    }

    /// Field section produced by quic-go/qpack (Huffman literals) for
    /// `:status: 233`, `hysteria-udp: true`, `hysteria-cc-rx: auto`.
    #[test]
    fn decodes_go_vector() {
        let raw = hex::decode(include_str!("../testdata/go_qpack.hex").trim()).unwrap();
        let dec = decode(&raw).unwrap();
        assert_eq!(dec, vec![
            (":status".to_string(), "233".to_string()),
            ("hysteria-udp".to_string(), "true".to_string()),
            ("hysteria-cc-rx".to_string(), "auto".to_string()),
        ]);
    }
}
