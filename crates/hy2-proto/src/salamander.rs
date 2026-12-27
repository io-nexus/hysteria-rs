//! "Salamander" packet obfuscation.

use blake2::{digest::consts::U32, Blake2b, Digest};
use rand::RngCore;

pub const SALT_LEN: usize = 8;
pub const MIN_PSK_LEN: usize = 4;

#[derive(Clone)]
pub struct Salamander {
    psk: Vec<u8>,
}

impl std::fmt::Debug for Salamander {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Salamander(..)")
    }
}

impl Salamander {
    pub fn new(psk: impl Into<Vec<u8>>) -> Result<Self, crate::ProtoError> {
        let psk = psk.into();
        if psk.len() < MIN_PSK_LEN {
            return Err(crate::ProtoError::Invalid("salamander psk too short"));
        }
        Ok(Salamander { psk })
    }

    fn mask(&self, salt: &[u8]) -> [u8; 32] {
        let mut h = Blake2b::<U32>::new();
        h.update(&self.psk);
        h.update(salt);
        h.finalize().into()
    }

    /// Obfuscate `payload`, returning salt + obfuscated payload.
    pub fn obfuscate(&self, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; SALT_LEN + payload.len()];
        rand::thread_rng().fill_bytes(&mut out[..SALT_LEN]);
        let mask = self.mask(&out[..SALT_LEN]);
        for (i, b) in payload.iter().enumerate() {
            out[SALT_LEN + i] = b ^ mask[i % 32];
        }
        out
    }

    /// Deobfuscate a packet in place, returning the payload slice length, or
    /// None if the packet is too short.
    pub fn deobfuscate(&self, packet: &[u8], out: &mut [u8]) -> Option<usize> {
        if packet.len() <= SALT_LEN || out.len() < packet.len() - SALT_LEN {
            return None;
        }
        let mask = self.mask(&packet[..SALT_LEN]);
        let payload = &packet[SALT_LEN..];
        for (i, b) in payload.iter().enumerate() {
            out[i] = b ^ mask[i % 32];
        }
        Some(payload.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let s = Salamander::new("cry_me_a_r1ver").unwrap();
        let p = s.obfuscate(b"hello world, this is longer than thirty two bytes!!");
        let mut out = vec![0u8; p.len()];
        let n = s.deobfuscate(&p, &mut out).unwrap();
        assert_eq!(&out[..n], b"hello world, this is longer than thirty two bytes!!");
    }
}
