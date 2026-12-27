//! UDPMessage datagrams and fragmentation.

use crate::{varint, ProtoError, MAX_MESSAGE_LENGTH};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpMessage {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub addr: String,
    pub data: Vec<u8>,
}

impl UdpMessage {
    pub fn header_size(&self) -> usize {
        8 + varint::len(self.addr.len() as u64) + self.addr.len()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.header_size() + self.data.len());
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&self.packet_id.to_be_bytes());
        out.push(self.frag_id);
        out.push(self.frag_count);
        varint::put(&mut out, self.addr.len() as u64);
        out.extend_from_slice(self.addr.as_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, ProtoError> {
        if b.len() < 8 {
            return Err(ProtoError::UnexpectedEof);
        }
        let (alen, n) = varint::parse(&b[8..])?;
        let alen = alen as usize;
        if alen == 0 || alen > MAX_MESSAGE_LENGTH {
            return Err(ProtoError::Invalid("invalid address length"));
        }
        let rest = &b[8 + n..];
        // The official implementation requires a non-empty payload.
        if rest.len() <= alen {
            return Err(ProtoError::Invalid("invalid message length"));
        }
        Ok(UdpMessage {
            session_id: u32::from_be_bytes(b[0..4].try_into().unwrap()),
            packet_id: u16::from_be_bytes(b[4..6].try_into().unwrap()),
            frag_id: b[6],
            frag_count: b[7],
            addr: String::from_utf8(rest[..alen].to_vec()).map_err(|_| ProtoError::Invalid("address is not utf-8"))?,
            data: rest[alen..].to_vec(),
        })
    }

    /// Split into fragments that each fit `max_size` bytes once encoded.
    /// Returns the message unchanged if it already fits. Returns an empty
    /// vector if the header alone does not fit or more than 255 fragments
    /// would be needed.
    pub fn fragment(self, max_size: usize) -> Vec<UdpMessage> {
        let hs = self.header_size();
        if hs + self.data.len() <= max_size {
            return vec![self];
        }
        if hs >= max_size {
            return Vec::new();
        }
        let chunk = max_size - hs;
        let count = self.data.len().div_ceil(chunk);
        if count > 255 {
            return Vec::new();
        }
        self.data
            .chunks(chunk)
            .enumerate()
            .map(|(i, d)| UdpMessage {
                session_id: self.session_id,
                packet_id: self.packet_id,
                frag_id: i as u8,
                frag_count: count as u8,
                addr: self.addr.clone(),
                data: d.to_vec(),
            })
            .collect()
    }
}

/// Reassembles fragmented messages of one session. Like the official
/// implementation, it only tracks the most recent packet ID: fragments of an
/// older packet are dropped once a newer packet starts.
#[derive(Default)]
pub struct Defragger {
    packet_id: u16,
    frags: HashMap<u8, UdpMessage>,
    count: u8,
    size: usize,
}

impl Defragger {
    pub fn feed(&mut self, msg: UdpMessage) -> Option<UdpMessage> {
        if msg.frag_count <= 1 {
            return Some(msg);
        }
        if msg.frag_id >= msg.frag_count {
            return None;
        }
        if msg.packet_id != self.packet_id || msg.frag_count != self.count || self.frags.is_empty() {
            self.packet_id = msg.packet_id;
            self.count = msg.frag_count;
            self.frags.clear();
            self.size = 0;
        }
        if self.frags.contains_key(&msg.frag_id) {
            return None;
        }
        self.size += msg.data.len();
        self.frags.insert(msg.frag_id, msg);
        if self.frags.len() == self.count as usize {
            let mut data = Vec::with_capacity(self.size);
            let mut first = None;
            for i in 0..self.count {
                let f = self.frags.remove(&i)?;
                data.extend_from_slice(&f.data);
                if first.is_none() {
                    first = Some(f);
                }
            }
            let mut out = first?;
            out.data = data;
            out.frag_id = 0;
            out.frag_count = 1;
            self.size = 0;
            return Some(out);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(data: Vec<u8>) -> UdpMessage {
        UdpMessage { session_id: 7, packet_id: 3, frag_id: 0, frag_count: 1, addr: "1.2.3.4:53".into(), data }
    }

    #[test]
    fn encode_decode() {
        let m = msg(b"hello".to_vec());
        let enc = m.encode();
        assert_eq!(&enc[..8], &[0, 0, 0, 7, 0, 3, 0, 1]);
        assert_eq!(UdpMessage::decode(&enc).unwrap(), m);
    }

    #[test]
    fn empty_payload_rejected() {
        let enc = msg(Vec::new()).encode();
        assert!(UdpMessage::decode(&enc).is_err());
    }

    #[test]
    fn fragment_and_reassemble() {
        let data: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
        let frags = msg(data.clone()).fragment(1200);
        assert_eq!(frags.len(), 3);
        for f in &frags {
            assert!(f.encode().len() <= 1200);
        }
        let mut d = Defragger::default();
        let mut out = None;
        for f in frags.into_iter().rev() {
            out = d.feed(f);
        }
        assert_eq!(out.unwrap().data, data);
    }
}
