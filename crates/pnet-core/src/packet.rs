//! Authenticated datagram records.
//!
//! Cleartext header (17 bytes, used as AEAD associated data):
//!
//! ```text
//! 0   type     0x10 data, 0x11 reliable data, 0x12 reliable ack
//! 1   conn     u32 LE session id
//! 5   seq      u32 LE monotonic per sender
//! 9   ack      u32 LE highest received peer sequence
//! 13  ack_bits u32 LE 1 = ack-1-i was received
//! 17  ciphertext || 16-byte Poly1305 tag
//! ```
//!
//! Nonce = direction (u32 LE) || sequence (u64 LE). A key is unique per
//! direction per session and the sequence never repeats, so a nonce is never
//! reused. There is no nonce or length field on the wire: 33 bytes of total
//! overhead instead of PSEAL's 80 per fixed 1024-byte cell.

use anyhow::{bail, Result};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};

pub const HDR: usize = 17;
pub const TAG: usize = 16;
pub const OVERHEAD: usize = HDR + TAG;
/// Safe datagram payload for a 1500-byte path, with IPv6's 1280 minimum in
/// mind (20-byte IPv6 header + 8-byte UDP = 28).
pub const MAX_DATAGRAM: usize = 1200;
pub const MAX_PLAIN: usize = MAX_DATAGRAM - OVERHEAD;

pub const TYPE_DATA: u8 = 0x10;
pub const TYPE_REL: u8 = 0x11;
pub const TYPE_REL_ACK: u8 = 0x12;

/// Nonce direction domain. A session has one key per direction.
pub const DIR_C2S: u32 = 1;
pub const DIR_S2C: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub ty: u8,
    pub conn: u32,
    pub seq: u32,
    pub ack: u32,
    pub ack_bits: u32,
}

impl Header {
    pub fn encode(&self) -> [u8; HDR] {
        let mut out = [0u8; HDR];
        out[0] = self.ty;
        out[1..5].copy_from_slice(&self.conn.to_le_bytes());
        out[5..9].copy_from_slice(&self.seq.to_le_bytes());
        out[9..13].copy_from_slice(&self.ack.to_le_bytes());
        out[13..17].copy_from_slice(&self.ack_bits.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Option<Header> {
        if buf.len() < HDR {
            return None;
        }
        Some(Header {
            ty: buf[0],
            conn: u32::from_le_bytes(buf[1..5].try_into().ok()?),
            seq: u32::from_le_bytes(buf[5..9].try_into().ok()?),
            ack: u32::from_le_bytes(buf[9..13].try_into().ok()?),
            ack_bits: u32::from_le_bytes(buf[13..17].try_into().ok()?),
        })
    }
}

/// Sending half. Keeps its own reusable buffer so a 20 Hz snapshot send does
/// not allocate for every player.
pub struct TxKey {
    cipher: ChaCha20Poly1305,
    seq: u32,
    dir: u32,
    buf: Vec<u8>,
}

impl TxKey {
    pub fn new(key: &[u8; 32], dir: u32) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new_from_slice(key).expect("32-byte key"),
            seq: 0,
            dir,
            buf: Vec::with_capacity(MAX_DATAGRAM),
        }
    }

    pub fn next_seq(&self) -> u32 {
        self.seq
    }

    /// Encrypt one record. `plain` must fit in [`MAX_PLAIN`].
    pub fn seal(
        &mut self,
        ty: u8,
        conn: u32,
        ack: u32,
        ack_bits: u32,
        plain: &[u8],
    ) -> Result<&[u8]> {
        if plain.len() > MAX_PLAIN {
            bail!("payload {} exceeds {} bytes", plain.len(), MAX_PLAIN);
        }
        // Never wrap the sequence: seq 0 after 2^32 records would reuse the
        // nonce under the same key. The caller must reconnect after this.
        if self.seq == u32::MAX {
            bail!("packet key exhausted; the session must reconnect");
        }
        let header = Header {
            ty,
            conn,
            seq: self.seq,
            ack,
            ack_bits,
        }
        .encode();
        self.buf.clear();
        self.buf.extend_from_slice(&header);
        self.buf.extend_from_slice(plain);
        let tag = self
            .cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce(self.dir, self.seq)),
                &header,
                &mut self.buf[HDR..],
            )
            .map_err(|_| anyhow::anyhow!("AEAD seal failed"))?;
        self.buf.extend_from_slice(&tag);
        self.seq = self.seq.wrapping_add(1);
        Ok(&self.buf)
    }
}

/// Receiving half. Rejects replays and records the ack bitmap for replies.
pub struct RxKey {
    cipher: ChaCha20Poly1305,
    dir: u32,
    highest: u32,
    bits: u32,
    started: bool,
}

impl RxKey {
    pub fn new(key: &[u8; 32], dir: u32) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new_from_slice(key).expect("32-byte key"),
            dir,
            highest: 0,
            bits: 0,
            started: false,
        }
    }

    pub fn ack(&self) -> (u32, u32) {
        if !self.started {
            // No packet has been received yet. MAX means "no ACK" and stops
            // the server from treating a fresh session as having acked seq 0.
            (u32::MAX, 0)
        } else {
            (self.highest, self.bits)
        }
    }

    fn candidate(&self, seq: u32) -> bool {
        if !self.started {
            return true;
        }
        let d = seq.wrapping_sub(self.highest) as i32;
        if d > 0 {
            return true;
        }
        if d == 0 || d <= -32 {
            return false;
        }
        let bit = (-d - 1) as u32;
        self.bits & (1u32 << bit) == 0
    }

    fn commit(&mut self, seq: u32) {
        if !self.started {
            self.started = true;
            self.highest = seq;
            self.bits = 0;
            return;
        }
        let d = seq.wrapping_sub(self.highest) as i32;
        if d > 0 {
            if d >= 32 {
                self.bits = 0;
            } else {
                self.bits <<= d;
                self.bits |= 1 << (d - 1);
            }
            self.highest = seq;
        } else if d < 0 && d > -32 {
            let bit = (-d - 1) as u32;
            self.bits |= 1u32 << bit;
        }
    }

    /// Decrypt a record in place. The header is returned, and `buf[..plain_len]`
    /// holds the plaintext after the call.
    pub fn open(&mut self, buf: &mut [u8]) -> Option<(Header, usize)> {
        if buf.len() < OVERHEAD {
            return None;
        }
        let header = Header::decode(buf)?;
        if !self.candidate(header.seq) {
            return None;
        }
        let mut aad = [0u8; HDR];
        aad.copy_from_slice(&buf[..HDR]);
        let plain_len = buf.len() - OVERHEAD;
        let mut tag_bytes = [0u8; TAG];
        tag_bytes.copy_from_slice(&buf[buf.len() - TAG..]);
        self.cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce(self.dir, header.seq)),
                &aad,
                &mut buf[HDR..HDR + plain_len],
                Tag::from_slice(&tag_bytes),
            )
            .ok()?;
        self.commit(header.seq);
        Some((header, plain_len))
    }
}

fn nonce(dir: u32, seq: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[..4].copy_from_slice(&dir.to_le_bytes());
    out[4..].copy_from_slice(&(seq as u64).to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (TxKey, RxKey) {
        let key = [7u8; 32];
        (TxKey::new(&key, 1), RxKey::new(&key, 1))
    }

    #[test]
    fn roundtrip_and_replay_rejected() {
        let (mut tx, mut rx) = pair();
        let packet = tx.seal(TYPE_DATA, 42, 0, 0, b"hello").unwrap().to_vec();
        let mut buf = packet.clone();
        let (h, len) = rx.open(&mut buf).unwrap();
        assert_eq!(h.conn, 42);
        assert_eq!(&buf[HDR..HDR + len], b"hello");
        let mut again = packet;
        assert!(rx.open(&mut again).is_none());
    }

    #[test]
    fn tamper_is_rejected() {
        let (mut tx, mut rx) = pair();
        let mut packet = tx.seal(TYPE_DATA, 1, 0, 0, b"payload").unwrap().to_vec();
        let last = packet.len() - 1;
        packet[last] ^= 1;
        assert!(rx.open(&mut packet).is_none());
    }

    #[test]
    fn ack_bits_track_out_of_order() {
        let (mut tx, mut rx) = pair();
        for i in 0..4 {
            let mut p = tx.seal(TYPE_DATA, 1, 0, 0, &[i as u8]).unwrap().to_vec();
            if i != 2 {
                assert!(rx.open(&mut p).is_some());
            }
        }
        let (ack, bits) = rx.ack();
        assert_eq!(ack, 3);
        assert_eq!(bits & 0b10, 0b10);
    }

    #[test]
    fn window_is_32_and_never_panics() {
        let (mut tx, mut rx) = pair();
        let mut packets = Vec::new();
        for i in 0..40u32 {
            packets.push(
                tx.seal(TYPE_DATA, 1, 0, 0, &i.to_le_bytes())
                    .unwrap()
                    .to_vec(),
            );
        }
        // Receive everything except 8 and 9. Highest becomes 39.
        for i in (0..40u32).filter(|i| *i != 8 && *i != 9) {
            let mut p = packets[i as usize].clone();
            assert!(rx.open(&mut p).is_some(), "packet {i}");
        }
        // 32 behind is outside the window and must be rejected, not panic.
        let mut behind32 = packets[7].clone();
        assert!(rx.open(&mut behind32).is_none());
        // 31 behind is inside the window and must be accepted once.
        let mut behind31 = packets[8].clone();
        assert!(rx.open(&mut behind31).is_some());
        let mut again = packets[8].clone();
        assert!(rx.open(&mut again).is_none());
        let mut behind9 = packets[9].clone();
        assert!(rx.open(&mut behind9).is_some());
    }

    #[test]
    fn header_is_17_bytes() {
        let h = Header {
            ty: 1,
            conn: 2,
            seq: 3,
            ack: 4,
            ack_bits: 5,
        };
        let bytes = h.encode();
        assert_eq!(bytes.len(), HDR);
        assert_eq!(Header::decode(&bytes), Some(h));
    }
}
