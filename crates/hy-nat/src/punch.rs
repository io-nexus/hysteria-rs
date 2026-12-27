//! Hysteria Realms punch packets.
//!
//! Wire format (identical to `extras/realm/punch.go`):
//!
//! ```text
//! [8]  random salt
//! [..] plain XOR SHA-256(obfs_key || salt), where plain is
//!      [8] magic "HYRLMv1\0" | [1] type | [16] nonce | [0..1024] padding
//! ```

use crate::NatError;
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const NONCE_SIZE: usize = 16;
pub const OBFS_KEY_SIZE: usize = 32;
pub const MAX_PADDING: usize = 1024;
const SALT_LEN: usize = 8;
const HEADER_LEN: usize = 25;
pub const MIN_WIRE_LEN: usize = SALT_LEN + HEADER_LEN;
pub const MAX_WIRE_LEN: usize = MIN_WIRE_LEN + MAX_PADDING;
const MAGIC: [u8; 8] = *b"HYRLMv1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PunchPacketType {
    Hello = 1,
    Ack = 2,
}

/// The per-attempt secret pair exchanged through the rendezvous (hex
/// strings on the wire, as in the official JSON).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PunchMetadata {
    pub nonce: String,
    pub obfs: String,
}

impl std::fmt::Debug for PunchMetadata {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the obfuscation key.
        f.debug_struct("PunchMetadata").field("attempt", &self.short_id()).finish_non_exhaustive()
    }
}

impl PunchMetadata {
    /// Fresh random nonce and key.
    pub fn generate() -> Self {
        let mut nonce = [0u8; NONCE_SIZE];
        let mut obfs = [0u8; OBFS_KEY_SIZE];
        rand::thread_rng().fill_bytes(&mut nonce);
        rand::thread_rng().fill_bytes(&mut obfs);
        PunchMetadata { nonce: hex::encode(nonce), obfs: hex::encode(obfs) }
    }

    /// A short, non-secret label for logs (first 8 hex chars of the nonce).
    pub fn short_id(&self) -> String {
        self.nonce.chars().take(8).collect()
    }

    pub fn decode(&self) -> Result<DecodedMetadata, NatError> {
        let nonce = hex::decode(&self.nonce).map_err(|_| NatError::InvalidPunch("invalid nonce"))?;
        let obfs = hex::decode(&self.obfs).map_err(|_| NatError::InvalidPunch("invalid obfs"))?;
        Ok(DecodedMetadata {
            nonce: nonce.try_into().map_err(|_| NatError::InvalidPunch("invalid nonce length"))?,
            obfs: obfs.try_into().map_err(|_| NatError::InvalidPunch("invalid obfs length"))?,
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct DecodedMetadata {
    pub nonce: [u8; NONCE_SIZE],
    pub obfs: [u8; OBFS_KEY_SIZE],
}

fn xor(buf: &mut [u8], key: &[u8; OBFS_KEY_SIZE], salt: &[u8]) {
    let mut h = Sha256::new();
    h.update(key);
    h.update(salt);
    let mask = h.finalize();
    for (i, b) in buf.iter_mut().enumerate() {
        *b ^= mask[i % 32];
    }
}

pub fn encode(ty: PunchPacketType, meta: &DecodedMetadata) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let pad = rng.gen_range(0..=MAX_PADDING);
    let mut out = vec![0u8; SALT_LEN + HEADER_LEN + pad];
    rng.fill_bytes(&mut out[..SALT_LEN]);
    out[SALT_LEN..SALT_LEN + 8].copy_from_slice(&MAGIC);
    out[SALT_LEN + 8] = ty as u8;
    out[SALT_LEN + 9..SALT_LEN + HEADER_LEN].copy_from_slice(&meta.nonce);
    rng.fill_bytes(&mut out[SALT_LEN + HEADER_LEN..]);
    let (salt, rest) = out.split_at_mut(SALT_LEN);
    xor(rest, &meta.obfs, salt);
    out
}

/// Decode a packet against one attempt's metadata.
pub fn decode(packet: &[u8], meta: &DecodedMetadata) -> Option<PunchPacketType> {
    if packet.len() < MIN_WIRE_LEN || packet.len() > MAX_WIRE_LEN {
        return None;
    }
    // Only the header needs to be unmasked to validate.
    let mut head = [0u8; HEADER_LEN];
    head.copy_from_slice(&packet[SALT_LEN..SALT_LEN + HEADER_LEN]);
    xor(&mut head, &meta.obfs, &packet[..SALT_LEN]);
    if head[..8] != MAGIC || head[9..] != meta.nonce {
        return None;
    }
    match head[8] {
        1 => Some(PunchPacketType::Hello),
        2 => Some(PunchPacketType::Ack),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_wrong_key() {
        let m = PunchMetadata::generate();
        let d = m.decode().unwrap();
        for _ in 0..50 {
            let p = encode(PunchPacketType::Hello, &d);
            assert!(p.len() >= MIN_WIRE_LEN && p.len() <= MAX_WIRE_LEN);
            assert_eq!(decode(&p, &d), Some(PunchPacketType::Hello));
        }
        let other = PunchMetadata::generate().decode().unwrap();
        assert_eq!(decode(&encode(PunchPacketType::Ack, &d), &other), None);
    }

    /// A packet produced by the official Go implementation
    /// (`EncodePunchPacket(PunchPacketAck, meta)` with a short random padding).
    #[test]
    fn decodes_go_vector() {
        let meta = PunchMetadata {
            nonce: "000102030405060708090a0b0c0d0e0f".into(),
            obfs: "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f".into(),
        };
        let d = meta.decode().unwrap();
        let pkt = hex::decode(include_str!("../testdata/go_ack_packet.hex").trim()).unwrap();
        assert_eq!(decode(&pkt, &d), Some(PunchPacketType::Ack));
    }
}
