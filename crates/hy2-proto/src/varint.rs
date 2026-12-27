//! QUIC variable-length integers (RFC 9000 section 16).

use crate::ProtoError;

pub const MAX: u64 = (1 << 62) - 1;

/// Number of bytes needed to encode `v`.
pub fn len(v: u64) -> usize {
    if v <= 63 {
        1
    } else if v <= 16383 {
        2
    } else if v <= 1_073_741_823 {
        4
    } else {
        8
    }
}

/// Append the encoding of `v` to `out`.
pub fn put(out: &mut Vec<u8>, v: u64) {
    assert!(v <= MAX, "varint overflow");
    match len(v) {
        1 => out.push(v as u8),
        2 => out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes()),
        4 => out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// Parse a varint from the start of `b`, returning the value and its length.
pub fn parse(b: &[u8]) -> Result<(u64, usize), ProtoError> {
    let first = *b.first().ok_or(ProtoError::UnexpectedEof)?;
    let n = 1usize << (first >> 6);
    if b.len() < n {
        return Err(ProtoError::UnexpectedEof);
    }
    let mut v = (first & 0x3f) as u64;
    for byte in &b[1..n] {
        v = (v << 8) | *byte as u64;
    }
    Ok((v, n))
}

/// Length of a varint given its first byte.
pub fn len_from_first(first: u8) -> usize {
    1usize << (first >> 6)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        for v in [0u64, 1, 63, 64, 16383, 16384, 1_073_741_823, 1_073_741_824, MAX] {
            let mut out = Vec::new();
            put(&mut out, v);
            assert_eq!(out.len(), len(v));
            assert_eq!(parse(&out).unwrap(), (v, out.len()));
        }
    }

    #[test]
    fn rfc_examples() {
        assert_eq!(parse(&[0x40, 0x25]).unwrap(), (37, 2));
        assert_eq!(parse(&[0x9d, 0x7f, 0x3e, 0x7d]).unwrap(), (494_878_333, 4));
        let mut out = Vec::new();
        put(&mut out, 0x401);
        assert_eq!(out, [0x44, 0x01]);
    }

    #[test]
    fn truncated() {
        assert_eq!(parse(&[]), Err(ProtoError::UnexpectedEof));
        assert_eq!(parse(&[0x40]), Err(ProtoError::UnexpectedEof));
    }
}
