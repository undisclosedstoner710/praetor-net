//! Deterministic property tests for the wire parsers and the record layer.
//!
//! These use a small xorshift generator instead of a new dependency. The
//! cases are reproducible: a failure prints the seed and round number in the
//! assertion message.

use pnet_core::crypto;
use pnet_core::join;
use pnet_core::packet::{Header, RxKey, TxKey, DIR_C2S, HDR, MAX_PLAIN, OVERHEAD, TYPE_DATA};
use pnet_core::proto::{
    self, decode_frag, decompress, DeltaSnapshot, Entity, Input, Reliable, Snapshot,
};

const ROUNDS: usize = 200;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        (x >> 11) as u32
    }

    fn below(&mut self, bound: u32) -> u32 {
        self.next() % bound.max(1)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    fn coord(&mut self) -> f32 {
        (self.below(200_001) as f32 - 100_000.0) / 100.0
    }

    fn i16(&mut self) -> i16 {
        self.below(65_536) as u16 as i16
    }
}

fn input(rng: &mut Rng) -> Input {
    Input {
        seq: rng.next(),
        x: rng.coord(),
        y: rng.coord(),
        z: rng.coord(),
        yaw: rng.coord(),
        pitch: rng.coord(),
        flags: rng.next(),
    }
}

fn snapshot(rng: &mut Rng) -> Snapshot {
    let count = rng.below(proto::MAX_ENTITIES as u32 + 1) as usize;
    Snapshot {
        tick: rng.next(),
        server_ms: ((rng.next() as u64) << 32) | rng.next() as u64,
        self_pos: [rng.coord(), rng.coord(), rng.coord()],
        entities: (0..count)
            .map(|index| Entity {
                slot: index as u16,
                dx: rng.i16(),
                dy: rng.i16(),
                dz: rng.i16(),
                yaw: rng.below(36_000) as u16,
                flags: rng.next() as u8,
            })
            .collect(),
    }
}

#[test]
fn compact_input_roundtrips() {
    let mut rng = Rng::new(0x9e37_79b9);
    for round in 0..ROUNDS {
        let original = input(&mut rng);
        let bytes = original.encode();
        assert_eq!(bytes.len(), 29, "round {round}");
        let decoded = Input::decode(&bytes).unwrap_or_else(|| panic!("round {round}"));
        assert_eq!(decoded.seq, original.seq, "round {round}");
        assert_eq!(decoded.x.to_bits(), original.x.to_bits(), "round {round}");
        assert_eq!(decoded.y.to_bits(), original.y.to_bits(), "round {round}");
        assert_eq!(decoded.z.to_bits(), original.z.to_bits(), "round {round}");
        assert_eq!(
            decoded.yaw.to_bits(),
            original.yaw.to_bits(),
            "round {round}"
        );
        assert_eq!(
            decoded.pitch.to_bits(),
            original.pitch.to_bits(),
            "round {round}"
        );
        assert_eq!(decoded.flags, original.flags, "round {round}");
    }
}

#[test]
fn compact_snapshot_roundtrips_with_an_exact_length() {
    let mut rng = Rng::new(0x1234_5678);
    for round in 0..ROUNDS {
        let original = snapshot(&mut rng);
        let mut bytes = Vec::new();
        original.encode_into(&mut bytes);
        assert_eq!(
            bytes.len(),
            26 + original.entities.len() * 11,
            "round {round}"
        );
        let decoded = Snapshot::decode(&bytes).unwrap_or_else(|_| panic!("round {round}"));
        assert_eq!(decoded.tick, original.tick, "round {round}");
        assert_eq!(decoded.server_ms, original.server_ms, "round {round}");
        assert_eq!(
            decoded.self_pos.map(f32::to_bits),
            original.self_pos.map(f32::to_bits),
            "round {round}"
        );
        assert_eq!(
            decoded.entities.len(),
            original.entities.len(),
            "round {round}"
        );
        for (a, b) in decoded.entities.iter().zip(&original.entities) {
            assert_eq!(
                (a.slot, a.dx, a.dy, a.dz, a.yaw, a.flags),
                (b.slot, b.dx, b.dy, b.dz, b.yaw, b.flags)
            );
        }
    }
}

#[test]
fn delta_and_compression_roundtrip() {
    let mut rng = Rng::new(0xdead_beef);
    for round in 0..ROUNDS {
        let base = snapshot(&mut rng);
        let mut current = snapshot(&mut rng);
        current.entities.truncate(60);
        // Keep a shared subset so removals and updates are both exercised.
        // Slots stay unique and inside the 64-entity cap.
        for (index, entity) in base.entities.iter().take(4).enumerate() {
            let mut shared = *entity;
            shared.slot = 1000 + index as u16;
            current.entities.push(shared);
        }
        let mut bytes = Vec::new();
        proto::encode_delta(&base, &current, &mut bytes);
        let delta = DeltaSnapshot::decode(&bytes).unwrap_or_else(|_| panic!("round {round}"));
        assert_eq!(delta.base_tick, base.tick, "round {round}");
        assert_eq!(delta.tick, current.tick, "round {round}");
        let merged = delta.apply(&base);
        assert_eq!(merged.tick, current.tick, "round {round}");
        assert_eq!(
            merged.entities.len(),
            current.entities.len(),
            "round {round}"
        );

        let packed = proto::compress(&bytes);
        assert_eq!(
            decompress(&packed).unwrap_or_else(|_| panic!("round {round}")),
            bytes,
            "round {round}"
        );
    }
}

#[test]
fn records_roundtrip_and_tampering_is_rejected() {
    let mut rng = Rng::new(0x0bad_f00d);
    let key = [3u8; 32];
    let mut tx = TxKey::new(&key, DIR_C2S);
    let mut rx = RxKey::new(&key, DIR_C2S);
    for round in 0..ROUNDS {
        let len = rng.below(MAX_PLAIN as u32 + 1) as usize;
        let payload = rng.bytes(len);
        let packet = tx
            .seal(TYPE_DATA, rng.next(), rng.next(), rng.next(), &payload)
            .unwrap_or_else(|_| panic!("round {round}"))
            .to_vec();
        assert_eq!(packet.len(), payload.len() + OVERHEAD, "round {round}");

        let mut tampered = packet.clone();
        let index = rng.below(tampered.len() as u32) as usize;
        tampered[index] ^= 1 << rng.below(8);
        let mut copy = tampered;
        assert!(
            rx.open(&mut copy).is_none(),
            "round {round}: tamper accepted"
        );

        let mut good = packet;
        let (header, plain_len) = rx
            .open(&mut good)
            .unwrap_or_else(|| panic!("round {round}: good record rejected"));
        assert_eq!(header.ty, TYPE_DATA, "round {round}");
        assert_eq!(plain_len, payload.len(), "round {round}");
        assert_eq!(&good[HDR..HDR + plain_len], &payload[..], "round {round}");
    }
}

#[test]
fn records_survive_the_rekey_boundary() {
    let mut rng = Rng::new(0xfeed_face);
    let key = [9u8; 32];
    let mut tx = TxKey::with_rekey_after(&key, DIR_C2S, 3);
    let mut rx = RxKey::new(&key, DIR_C2S);
    for round in 0..60u32 {
        let len = 1 + rng.below(32) as usize;
        let payload = rng.bytes(len);
        let packet = tx.seal(TYPE_DATA, 1, 0, 0, &payload).unwrap().to_vec();
        assert_eq!(
            Header::decode(&packet).unwrap().epoch,
            round / 3,
            "round {round}"
        );
        let mut buf = packet;
        let (_, len) = rx.open(&mut buf).unwrap_or_else(|| panic!("round {round}"));
        assert_eq!(&buf[HDR..HDR + len], &payload[..], "round {round}");
    }
    assert_eq!(rx.epoch(), tx.epoch());
}

#[test]
fn reliable_frames_roundtrip() {
    let mut rng = Rng::new(0xabcd_1234);
    for round in 0..ROUNDS {
        let body_len = rng.below(128) as usize;
        let frame = Reliable {
            msg_id: rng.next(),
            ack: rng.next(),
            kind: rng.next() as u8,
            body: rng.bytes(body_len),
        };
        let bytes = frame.encode();
        let decoded = Reliable::decode(&bytes).unwrap_or_else(|_| panic!("round {round}"));
        assert_eq!(decoded.msg_id, frame.msg_id, "round {round}");
        assert_eq!(decoded.ack, frame.ack, "round {round}");
        assert_eq!(decoded.kind, frame.kind, "round {round}");
        assert_eq!(decoded.body, frame.body, "round {round}");
    }
}

#[test]
fn arbitrary_bytes_never_panic_a_decoder() {
    let mut rng = Rng::new(0x5eed_5eed);
    let (_, join_key) = join::generate_keypair().unwrap();
    for round in 0..ROUNDS {
        let len = rng.below(4096) as usize;
        let data = rng.bytes(len);
        assert!(
            Input::decode(&data).is_none() || data.len() == 29,
            "round {round}"
        );
        let _ = Snapshot::decode(&data);
        let _ = DeltaSnapshot::decode(&data);
        let _ = decompress(&data);
        let _ = decode_frag(&data);
        let _ = Reliable::decode(&data);
        let _ = crypto::init_meta(&data);
        let _ = join::verify(&data, &join_key, Some("fuzz"), 1_700_000_000);
        let text = String::from_utf8_lossy(&data);
        let _ = join::decode(&text);
    }
}

#[test]
fn corrupted_valid_frames_are_rejected_or_decoded_without_a_panic() {
    let mut rng = Rng::new(0xc0ff_ee00);
    for _round in 0..ROUNDS {
        let mut bytes = encode_snapshot(&snapshot(&mut rng));
        let index = rng.below(bytes.len() as u32) as usize;
        bytes[index] ^= 1 << rng.below(8);
        let _ = Snapshot::decode(&bytes);

        let mut frame = Reliable {
            msg_id: rng.next(),
            ack: rng.next(),
            kind: rng.next() as u8,
            body: rng.bytes(16),
        }
        .encode();
        let index = rng.below(frame.len() as u32) as usize;
        frame[index] ^= 0xff;
        let _ = Reliable::decode(&frame);
    }
}

fn encode_snapshot(snapshot: &Snapshot) -> Vec<u8> {
    let mut out = Vec::new();
    snapshot.encode_into(&mut out);
    out
}
