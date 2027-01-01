//! UDP relay over QUIC datagrams.

use bytes::Bytes;
use hy2_proto::udp::{Defragger, UdpMessage};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// Send `msg` as one or more datagrams, fragmenting to the connection's
/// current maximum datagram size.
pub fn send_message(conn: &quinn::Connection, msg: UdpMessage) -> Result<(), crate::Error> {
    let max = conn
        .max_datagram_size()
        .ok_or_else(|| crate::Error::Protocol("peer does not accept QUIC datagrams".into()))?;
    let send = |f: UdpMessage| match conn.send_datagram(Bytes::from(f.encode())) {
        Ok(()) | Err(quinn::SendDatagramError::TooLarge) => Ok(()),
        Err(quinn::SendDatagramError::ConnectionLost(e)) => {
            Err(crate::Error::Closed(e.to_string()))
        }
        Err(e) => Err(crate::Error::Protocol(e.to_string())),
    };
    if msg.header_size() + msg.data.len() <= max {
        return send(msg);
    }
    msg.fragment(max).into_iter().try_for_each(send)
}

/// Client side: sessions keyed by session ID.
pub(crate) struct ClientUdp {
    conn: quinn::Connection,
    next_id: AtomicU32,
    sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<(Vec<u8>, String)>>>>,
}

impl ClientUdp {
    pub fn start(conn: quinn::Connection) -> Arc<Self> {
        let me = Arc::new(ClientUdp { conn: conn.clone(), next_id: AtomicU32::new(1), sessions: Default::default() });
        let sessions = me.sessions.clone();
        tokio::spawn(async move {
            let mut defrag: HashMap<u32, Defragger> = HashMap::new();
            while let Ok(d) = conn.read_datagram().await {
                let Ok(m) = UdpMessage::decode(&d) else { continue };
                let sid = m.session_id;
                let tx = sessions.lock().unwrap().get(&sid).cloned();
                let Some(tx) = tx else { continue };
                if let Some(full) = defrag.entry(sid).or_default().feed(m) {
                    let _ = tx.try_send((full.data, full.addr));
                }
            }
            sessions.lock().unwrap().clear();
        });
        me
    }

    pub fn new_session(self: &Arc<Self>) -> UdpSession {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(1024);
        self.sessions.lock().unwrap().insert(id, tx);
        UdpSession { id, owner: self.clone(), rx, packet_id: AtomicU16::new(0) }
    }
}

/// One client UDP session (one server-side UDP port).
pub struct UdpSession {
    id: u32,
    owner: Arc<ClientUdp>,
    rx: mpsc::Receiver<(Vec<u8>, String)>,
    packet_id: AtomicU16,
}

impl UdpSession {
    pub fn send(&self, data: &[u8], addr: &str) -> Result<(), crate::Error> {
        let pid = self.packet_id.fetch_add(1, Ordering::Relaxed);
        send_message(&self.owner.conn, UdpMessage { session_id: self.id, packet_id: pid, frag_id: 0, frag_count: 1, addr: addr.to_string(), data: data.to_vec() })
    }

    /// Receive the next packet and its source address.
    pub async fn recv(&mut self) -> Option<(Vec<u8>, String)> {
        self.rx.recv().await
    }
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        self.owner.sessions.lock().unwrap().remove(&self.id);
    }
}
