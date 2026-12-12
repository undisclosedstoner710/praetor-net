//! Per-session keys, replay windows and the small reliable channel used for
//! Welcome and chat/event messages.

use std::collections::BTreeMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};

use crate::flow::FlowControl;
use crate::packet::{RxKey, TxKey, TYPE_REL};
use crate::proto::{self, Reliable, Snapshot};

pub const RELIABLE_RTO_MS: u64 = 250;
pub const RELIABLE_MAX_ATTEMPTS: u32 = 24;
pub const MAX_RELIABLE_BODY: usize = 900;
/// Snapshots kept per delta-capable session. The base is the newest snapshot
/// the client acknowledged, so 16 frames cover about 0.8 s at 20 Hz, more than
/// a WAN round trip plus a lost ack.
pub const SNAPSHOT_HISTORY: usize = 16;

/// A new source address that has not yet answered a path challenge.
pub struct PathCandidate {
    pub addr: SocketAddr,
    pub nonce: [u8; 16],
    pub created_ms: u64,
}

pub struct Session {
    pub conn: u32,
    pub slot: u32,
    pub addr: SocketAddr,
    pub name: String,
    pub player_id: u64,
    pub tx: TxKey,
    pub rx: RxKey,
    pub rel_tx: ReliableTx,
    pub rel_rx: ReliableRx,
    pub confirmed: bool,
    pub joined: bool,
    /// The peer profile (character/model) has been sent to the other clients.
    pub identity_sent: bool,
    pub last_seen_ms: u64,
    pub created_ms: u64,
    pub last_send_ms: u64,
    pub last_input_seq: u32,
    pub frag_msg: u32,
    pub last_welcome_ms: u64,
    pub rtt_ms: u32,
    pub snapshots_sent: u64,
    pub inputs: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub violations: u64,
    pub last_voice_ms: u64,
    pub flow: FlowControl,
    /// The client declared that it can apply delta snapshots.
    pub delta_enabled: bool,
    /// The client declared that it can decompress snapshots.
    pub compress_enabled: bool,
    /// Recent snapshots, newest last. A delta is encoded against the newest
    /// one the client acknowledged, not against the last one sent, so one lost
    /// delta does not break the chain.
    pub snapshot_history: std::collections::VecDeque<Snapshot>,
    /// Snapshot frames sent since the last full keyframe.
    pub snapshot_frames: u32,
    /// The newest snapshot tick the client confirmed.
    pub snapshot_ack_tick: u32,
    /// True after any snapshot ack. Before that, the first frame is a keyframe.
    pub snapshot_acked: bool,
    /// The client could not apply a delta and asked for a keyframe.
    pub force_keyframe: bool,
    /// Pending source-address validation. The old address stays authoritative
    /// until the challenge is answered.
    pub path_candidate: Option<PathCandidate>,
}

impl Session {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        conn: u32,
        slot: u32,
        addr: SocketAddr,
        name: String,
        keys: crate::crypto::SessionKeys,
        now_ms: u64,
        snapshot_hz: u32,
        rekey_records: u32,
    ) -> Self {
        use crate::packet::{DIR_C2S, DIR_S2C};
        Self {
            conn,
            slot,
            addr,
            name,
            player_id: slot as u64 + 1,
            tx: TxKey::with_rekey_after(&keys.s2c, DIR_S2C, rekey_records),
            rx: RxKey::new(&keys.c2s, DIR_C2S),
            rel_tx: ReliableTx::default(),
            rel_rx: ReliableRx::default(),
            confirmed: true,
            joined: false,
            identity_sent: false,
            last_seen_ms: now_ms,
            created_ms: now_ms,
            last_send_ms: now_ms,
            last_input_seq: 0,
            frag_msg: 1,
            last_welcome_ms: 0,
            rtt_ms: 0,
            snapshots_sent: 0,
            inputs: 0,
            bytes_in: 0,
            bytes_out: 0,
            violations: 0,
            last_voice_ms: 0,
            flow: FlowControl::new(snapshot_hz, now_ms),
            delta_enabled: false,
            compress_enabled: false,
            snapshot_history: std::collections::VecDeque::with_capacity(SNAPSHOT_HISTORY),
            snapshot_frames: 0,
            snapshot_ack_tick: 0,
            snapshot_acked: false,
            force_keyframe: false,
            path_candidate: None,
        }
    }
}

impl Session {
    pub fn send_plain(
        &mut self,
        socket: &UdpSocket,
        ty: u8,
        plain: &[u8],
        now_ms: u64,
    ) -> io::Result<usize> {
        let addr = self.addr;
        self.send_plain_to(socket, ty, addr, plain, now_ms)
    }

    /// Send to an explicit address. Used for a path challenge before the new
    /// address becomes authoritative.
    pub fn send_plain_to(
        &mut self,
        socket: &UdpSocket,
        ty: u8,
        addr: SocketAddr,
        plain: &[u8],
        now_ms: u64,
    ) -> io::Result<usize> {
        let seq = self.tx.next_seq();
        let (ack, bits) = self.rx.ack();
        let packet = self
            .tx
            .seal(ty, self.conn, ack, bits, plain)
            .map_err(|error| io::Error::new(io::ErrorKind::Other, error.to_string()))?;
        let n = socket.send_to(packet, addr)?;
        self.bytes_out += n as u64;
        self.flow.on_sent(seq, n, now_ms);
        Ok(n)
    }

    /// Send every reliable frame whose retransmit timer is due.
    pub fn send_due_reliable(&mut self, socket: &UdpSocket, now_ms: u64) -> io::Result<usize> {
        let due = self.rel_tx.due(now_ms);
        let mut total = 0usize;
        for id in due {
            let Some(frame) = self.rel_tx.frame(id).map(|f| f.to_vec()) else {
                continue;
            };
            total += self.send_plain(socket, TYPE_REL, &frame, now_ms)?;
        }
        Ok(total)
    }
}

struct PendingFrame {
    frame: Vec<u8>,
    last_ms: u64,
    attempts: u32,
}

#[derive(Default)]
pub struct ReliableTx {
    next_id: u32,
    pending: BTreeMap<u32, PendingFrame>,
    pub enqueued: u64,
    pub retransmits: u64,
    pub dropped: u64,
}

impl ReliableTx {
    pub fn enqueue(&mut self, kind: u8, body: &[u8], ack: Option<u32>, now_ms: u64) -> u32 {
        let msg_id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let frame = Reliable {
            msg_id,
            ack: ack.unwrap_or(u32::MAX),
            kind,
            body: body.to_vec(),
        }
        .encode();
        self.pending.insert(
            msg_id,
            PendingFrame {
                frame,
                // Due immediately: the first send must not wait one RTO.
                last_ms: now_ms.saturating_sub(RELIABLE_RTO_MS),
                attempts: 0,
            },
        );
        self.enqueued += 1;
        msg_id
    }

    pub fn retake(&mut self, msg_id: u32) -> Option<&[u8]> {
        if let Some(p) = self.pending.get_mut(&msg_id) {
            p.attempts = 0;
            p.last_ms = 0;
            return Some(&p.frame);
        }
        None
    }

    pub fn ack(&mut self, ack_id: u32) -> usize {
        if ack_id == u32::MAX {
            return 0;
        }
        let done: Vec<u32> = self.pending.range(..=ack_id).map(|(id, _)| *id).collect();
        for id in &done {
            self.pending.remove(id);
        }
        done.len()
    }

    pub fn note_sent(&mut self, id: u32, now_ms: u64) {
        if let Some(p) = self.pending.get_mut(&id) {
            p.last_ms = now_ms;
            p.attempts = p.attempts.max(1);
        }
    }

    pub fn due(&mut self, now_ms: u64) -> Vec<u32> {
        let mut out = Vec::new();
        let mut expired = Vec::new();
        for (id, p) in self.pending.iter_mut() {
            if now_ms.saturating_sub(p.last_ms) < RELIABLE_RTO_MS {
                continue;
            }
            if p.attempts >= RELIABLE_MAX_ATTEMPTS {
                expired.push(*id);
                continue;
            }
            p.last_ms = now_ms;
            if p.attempts > 0 {
                self.retransmits += 1;
            }
            p.attempts += 1;
            out.push(*id);
        }
        for id in expired {
            self.pending.remove(&id);
            self.dropped += 1;
        }
        out
    }

    pub fn frame(&self, id: u32) -> Option<&[u8]> {
        self.pending.get(&id).map(|p| p.frame.as_slice())
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }
}

#[derive(Default)]
pub struct ReliableRx {
    next_id: u32,
    buffered: BTreeMap<u32, (u8, Vec<u8>)>,
    pub delivered: u64,
}

impl ReliableRx {
    /// Returns ready messages in order. Duplicates are dropped.
    pub fn receive(&mut self, msg_id: u32, kind: u8, body: Vec<u8>) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        if msg_id < self.next_id || msg_id >= self.next_id.wrapping_add(1024) {
            return out;
        }
        self.buffered.entry(msg_id).or_insert((kind, body));
        while let Some(message) = self.buffered.remove(&self.next_id) {
            self.next_id = self.next_id.wrapping_add(1);
            self.delivered += 1;
            out.push(message);
        }
        out
    }

    pub fn ack(&self) -> Option<u32> {
        if self.next_id == 0 {
            None
        } else {
            Some(self.next_id - 1)
        }
    }
}

/// Encode the small reliable ack body.
pub fn encode_rel_ack(ack: Option<u32>) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    out.push(proto::KIND_REL_ACK);
    out.extend_from_slice(&ack.unwrap_or(u32::MAX).to_le_bytes());
    out
}

pub fn decode_rel_ack(body: &[u8]) -> Option<u32> {
    if body.len() != 5 || body[0] != proto::KIND_REL_ACK {
        return None;
    }
    let ack = u32::from_le_bytes(body[1..5].try_into().ok()?);
    (ack != u32::MAX).then_some(ack)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reliable_is_ordered_and_deduplicated() {
        let mut rx = ReliableRx::default();
        assert!(rx.receive(1, 7, b"two".to_vec()).is_empty());
        let one = rx.receive(0, 7, b"one".to_vec());
        assert_eq!(one.len(), 2);
        assert_eq!(one[0].1, b"one");
        assert_eq!(one[1].1, b"two");
        assert_eq!(rx.ack(), Some(1));
        assert!(rx.receive(1, 7, b"two".to_vec()).is_empty());
    }

    #[test]
    fn reliable_tx_retransmits_then_acks() {
        let mut tx = ReliableTx::default();
        let id = tx.enqueue(proto::KIND_EVENT, b"hi", None, 0);
        let first = tx.due(300);
        assert_eq!(first, vec![id]);
        let second = tx.due(600);
        assert_eq!(second, vec![id]);
        assert!(tx.retransmits >= 1);
        assert_eq!(tx.ack(id), 1);
        assert_eq!(tx.pending(), 0);
        assert!(tx.due(1000).is_empty());
    }

    #[test]
    fn ack_encode_roundtrip() {
        assert_eq!(decode_rel_ack(&encode_rel_ack(Some(9))), Some(9));
        assert_eq!(decode_rel_ack(&encode_rel_ack(None)), None);
    }
}
