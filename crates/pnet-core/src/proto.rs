//! Compact application messages for the high-scale path.
//!
//! One UDP datagram carries one message. A snapshot is quantised for size:
//! positions are centimetres relative to the receiver (i16), yaw is
//! centidegrees (u16), flags are a u8 gait mask. The receiver's own
//! authoritative position is absolute so the client can check sync.

use anyhow::{bail, Result};

pub const KIND_INPUT: u8 = 0;
pub const KIND_SNAPSHOT: u8 = 1;
pub const KIND_WELCOME: u8 = 2;
pub const KIND_EVENT: u8 = 3;
pub const KIND_HELLO8: u8 = 7;
pub const KIND_PLAYER8: u8 = 8;
pub const KIND_SNAPSHOT8: u8 = 9;
pub const KIND_WELCOME8: u8 = 10;
pub const KIND_REL_ACK: u8 = 11;
pub const KIND_PING: u8 = 5;
pub const KIND_PONG: u8 = 6;
/// One unreliable fragment of a larger message (for example a protocol-8
/// snapshot with names and vehicles). Reassembly is best-effort.
pub const KIND_FRAG: u8 = 12;
/// A protocol-8 `ClientMessage` or `ServerMessage` on the reliable path
/// (chat, world events, pong) or the unreliable path (voice).
pub const KIND_APP8: u8 = 13;

pub const FRAG_HDR: usize = 13;
pub const MAX_FRAGMENTS: u16 = 64;

pub fn encode_frag(
    msg_id: u32,
    index: u16,
    count: u16,
    total_len: u32,
    data: &[u8],
    out: &mut Vec<u8>,
) {
    out.clear();
    out.push(KIND_FRAG);
    out.extend_from_slice(&msg_id.to_le_bytes());
    out.extend_from_slice(&index.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(data);
}

pub fn decode_frag(body: &[u8]) -> Option<(u32, u16, u16, usize, &[u8])> {
    if body.len() < FRAG_HDR + 1 || body[0] != KIND_FRAG {
        return None;
    }
    Some((
        u32::from_le_bytes(body[1..5].try_into().ok()?),
        u16::from_le_bytes(body[5..7].try_into().ok()?),
        u16::from_le_bytes(body[7..9].try_into().ok()?),
        u32::from_le_bytes(body[9..13].try_into().ok()?) as usize,
        &body[FRAG_HDR..],
    ))
}

pub const MAX_ENTITIES: usize = 64;

#[derive(Clone, Copy, Debug, Default)]
pub struct Input {
    pub seq: u32,
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub yaw: f32,
    pub pitch: f32,
    pub flags: u32,
}

impl Input {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(29);
        out.push(KIND_INPUT);
        out.extend_from_slice(&self.seq.to_le_bytes());
        for v in [self.x, self.y, self.z, self.yaw, self.pitch] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&self.flags.to_le_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Option<Input> {
        if data.len() != 29 || data[0] != KIND_INPUT {
            return None;
        }
        let f = |offset: usize| f32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
        Some(Input {
            seq: u32::from_le_bytes(data[1..5].try_into().unwrap()),
            x: f(5),
            y: f(9),
            z: f(13),
            yaw: f(17),
            pitch: f(21),
            flags: u32::from_le_bytes(data[25..29].try_into().unwrap()),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entity {
    pub slot: u16,
    /// Centimetres relative to the receiver.
    pub dx: i16,
    pub dy: i16,
    pub dz: i16,
    /// Centidegrees, 0..36000.
    pub yaw: u16,
    pub flags: u8,
}

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub tick: u32,
    pub server_ms: u64,
    pub self_pos: [f32; 3],
    pub entities: Vec<Entity>,
}

impl Snapshot {
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.push(KIND_SNAPSHOT);
        out.extend_from_slice(&self.tick.to_le_bytes());
        out.extend_from_slice(&self.server_ms.to_le_bytes());
        for v in self.self_pos {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.push(self.entities.len().min(MAX_ENTITIES) as u8);
        for e in self.entities.iter().take(MAX_ENTITIES) {
            out.extend_from_slice(&(e.slot | 0x8000).to_le_bytes());
            out.extend_from_slice(&e.dx.to_le_bytes());
            out.extend_from_slice(&e.dy.to_le_bytes());
            out.extend_from_slice(&e.dz.to_le_bytes());
            out.extend_from_slice(&e.yaw.to_le_bytes());
            out.push(e.flags);
        }
    }

    pub fn decode(data: &[u8]) -> Result<Snapshot> {
        if data.len() < 26 || data[0] != KIND_SNAPSHOT {
            bail!("not a compact snapshot");
        }
        let count = data[25] as usize;
        if count > MAX_ENTITIES || data.len() != 26 + count * 11 {
            bail!("snapshot length does not match entity count");
        }
        let mut out = Snapshot {
            tick: u32::from_le_bytes(data[1..5].try_into().unwrap()),
            server_ms: u64::from_le_bytes(data[5..13].try_into().unwrap()),
            self_pos: [
                f32::from_le_bytes(data[13..17].try_into().unwrap()),
                f32::from_le_bytes(data[17..21].try_into().unwrap()),
                f32::from_le_bytes(data[21..25].try_into().unwrap()),
            ],
            entities: Vec::with_capacity(count),
        };
        for i in 0..count {
            let at = 26 + i * 11;
            out.entities.push(Entity {
                slot: u16::from_le_bytes(data[at..at + 2].try_into().unwrap()) & 0x7fff,
                dx: i16::from_le_bytes(data[at + 2..at + 4].try_into().unwrap()),
                dy: i16::from_le_bytes(data[at + 4..at + 6].try_into().unwrap()),
                dz: i16::from_le_bytes(data[at + 6..at + 8].try_into().unwrap()),
                yaw: u16::from_le_bytes(data[at + 8..at + 10].try_into().unwrap()),
                flags: data[at + 10],
            });
        }
        Ok(out)
    }
}

#[derive(Clone, Debug)]
pub struct Welcome {
    pub player_id: u64,
    pub tick_hz: u16,
    pub snapshot_hz: u16,
    pub server_name: String,
}

impl Welcome {
    pub fn encode(&self) -> Vec<u8> {
        let name = &self.server_name.as_bytes()[..self.server_name.len().min(64)];
        let mut out = Vec::with_capacity(1 + 8 + 2 + 2 + 1 + name.len());
        out.push(KIND_WELCOME);
        out.extend_from_slice(&self.player_id.to_le_bytes());
        out.extend_from_slice(&self.tick_hz.to_le_bytes());
        out.extend_from_slice(&self.snapshot_hz.to_le_bytes());
        out.push(name.len() as u8);
        out.extend_from_slice(name);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Welcome> {
        if data.len() < 14 || data[0] != KIND_WELCOME {
            bail!("not a welcome");
        }
        let name_len = data[13] as usize;
        if data.len() != 14 + name_len {
            bail!("welcome length mismatch");
        }
        Ok(Welcome {
            player_id: u64::from_le_bytes(data[1..9].try_into().unwrap()),
            tick_hz: u16::from_le_bytes(data[9..11].try_into().unwrap()),
            snapshot_hz: u16::from_le_bytes(data[11..13].try_into().unwrap()),
            server_name: String::from_utf8_lossy(&data[14..]).into_owned(),
        })
    }
}

pub fn quantize_cm(delta: f32) -> i16 {
    let cm = (delta * 100.0).round();
    cm.clamp(i16::MIN as f32, i16::MAX as f32) as i16
}

pub fn quantize_yaw(yaw: f32) -> u16 {
    let mut deg = yaw.to_degrees();
    if !deg.is_finite() {
        deg = 0.0;
    }
    let deg = deg.rem_euclid(360.0);
    (deg * 100.0).round() as u16 % 36_000
}

/// Reliable frame. A reliable message must fit in one datagram and is
/// retransmitted until the peer acknowledges it.
#[derive(Clone, Debug)]
pub struct Reliable {
    pub msg_id: u32,
    pub ack: u32,
    pub kind: u8,
    pub body: Vec<u8>,
}

pub const REL_HDR: usize = 1 + 4 + 4 + 1;

impl Reliable {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(REL_HDR + self.body.len());
        out.push(self.kind);
        out.extend_from_slice(&self.msg_id.to_le_bytes());
        out.extend_from_slice(&self.ack.to_le_bytes());
        out.extend_from_slice(&self.body);
        out
    }

    /// `kind` is the first byte.
    pub fn decode(data: &[u8]) -> Result<Reliable> {
        if data.len() < REL_HDR {
            bail!("short reliable frame");
        }
        Ok(Reliable {
            kind: data[0],
            msg_id: u32::from_le_bytes(data[1..5].try_into().unwrap()),
            ack: u32::from_le_bytes(data[5..9].try_into().unwrap()),
            body: data[9..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_roundtrip() {
        let input = Input {
            seq: 9,
            x: 1.5,
            y: -2.0,
            z: 30.25,
            yaw: 1.0,
            pitch: 0.1,
            flags: 512,
        };
        assert_eq!(Input::decode(&input.encode()).unwrap().seq, 9);
        assert_eq!(input.encode().len(), 29);
    }

    #[test]
    fn snapshot_roundtrip_and_size() {
        let snapshot = Snapshot {
            tick: 1,
            server_ms: 99,
            self_pos: [10.0, 20.0, 30.0],
            entities: (0..24)
                .map(|i| Entity {
                    slot: i,
                    dx: 100,
                    dy: -200,
                    dz: 300,
                    yaw: 18_000,
                    flags: 3,
                })
                .collect(),
        };
        let mut bytes = Vec::new();
        snapshot.encode_into(&mut bytes);
        assert_eq!(bytes.len(), 26 + 24 * 11);
        let decoded = Snapshot::decode(&bytes).unwrap();
        assert_eq!(decoded.entities.len(), 24);
        assert_eq!(decoded.entities[3].dy, -200);
        assert_eq!(decoded.self_pos, [10.0, 20.0, 30.0]);
    }

    #[test]
    fn snapshot_rejects_bad_count() {
        let mut bytes = Snapshot::default().encode_into_bytes_for_test();
        bytes[25] = 60;
        assert!(Snapshot::decode(&bytes).is_err());
    }

    impl Snapshot {
        fn encode_into_bytes_for_test(&self) -> Vec<u8> {
            let mut out = Vec::new();
            self.encode_into(&mut out);
            out
        }
    }

    #[test]
    fn fragment_header_roundtrips() {
        let mut out = Vec::new();
        encode_frag(9, 1, 3, 3000, b"data", &mut out);
        let (id, index, count, total, data) = decode_frag(&out).unwrap();
        assert_eq!((id, index, count, total), (9, 1, 3, 3000));
        assert_eq!(data, b"data");
        assert!(decode_frag(&[0u8; 4]).is_none());
    }

    #[test]
    fn welcome_roundtrip() {
        let welcome = Welcome {
            player_id: 7,
            tick_hz: 30,
            snapshot_hz: 20,
            server_name: "Praetor".into(),
        };
        let decoded = Welcome::decode(&welcome.encode()).unwrap();
        assert_eq!(decoded.player_id, 7);
        assert_eq!(decoded.server_name, "Praetor");
    }
}
