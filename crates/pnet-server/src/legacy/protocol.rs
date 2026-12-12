//! Versioned wire protocol shared by the server and the game-side client.
//!
//! The protocol is intentionally transport-agnostic. The GNS adapter is in
//! `main.rs`; the server core and tests use these types directly.

use serde::{Deserialize, Serialize};

/// Version 7: the welcome says whether the server marks this player as an
/// admin, so only those players can open the Eagle Eye (F4) and Kerosene (F5)
/// menus. Version 6 added the shared NPC population (`NpcClaim`/`NpcStates`/
/// `NpcGone`, relayed in `NpcSnapshot`, handed over in `NpcOwner`). Version 5
/// added 64-bit vehicle model keys, 16 seats, vehicle claims for any game
/// vehicle, enter rejections and vehicle removal events.
pub const PROTOCOL_VERSION: u16 = 8;
pub const MAX_PLAYERS: usize = 2048;
pub const MAX_VEHICLES: usize = 1_000;
/// Network seat 0 is the driver/pilot; 1.. are passengers in the title's
/// own seat order (title seat index + 1).
pub const MAX_VEHICLE_SEATS: usize = 16;

/// Player movement/state flags carried in `PlayerInput::flags`.
#[allow(dead_code)]
pub const FLAG_ON_FOOT: u32 = 1;
#[allow(dead_code)]
pub const FLAG_AIMING: u32 = 2;
#[allow(dead_code)]
pub const FLAG_SHOOTING: u32 = 4;
#[allow(dead_code)]
pub const FLAG_RELOADING: u32 = 8;
#[allow(dead_code)]
pub const FLAG_DEAD: u32 = 16;
#[allow(dead_code)]
pub const FLAG_IN_VEHICLE: u32 = 32;
#[allow(dead_code)]
pub const FLAG_ENTERING_VEHICLE: u32 = 64;
#[allow(dead_code)]
pub const FLAG_EXITING_VEHICLE: u32 = 128;
#[allow(dead_code)]
pub const FLAG_WALKING: u32 = 256;
#[allow(dead_code)]
pub const FLAG_RUNNING: u32 = 512;
#[allow(dead_code)]
pub const FLAG_SPRINTING: u32 = 1024;
#[allow(dead_code)]
pub const FLAG_JUMPING: u32 = 2048;
#[allow(dead_code)]
pub const FLAG_FALLING: u32 = 4096;
#[allow(dead_code)]
pub const FLAG_CLIMBING: u32 = 8192;
#[allow(dead_code)]
pub const FLAG_SWIMMING: u32 = 16384;
#[allow(dead_code)]
pub const FLAG_RAGDOLL: u32 = 32768;
pub const MAX_NAME_LEN: usize = 24;
pub const MAX_CHAT_LEN: usize = 160;

/// Voice is 48 kHz mono, 20 ms per frame. The game adapter sends PCM to the
/// local bridge; the bridge codes Opus for the GNS wire.
pub const VOICE_SAMPLE_RATE: u32 = 48_000;
pub const VOICE_FRAME_SAMPLES: usize = 960;
pub const VOICE_MAX_PACKET_BYTES: usize = 512;
pub const DEFAULT_VOICE_RANGE_METRES: f32 = 60.0;

/// NPC kinds in `NpcClaim::kind` and `NpcSnapshot::kind`.
pub const NPC_KIND_PED: u8 = 0;
pub const NPC_KIND_VEHICLE: u8 = 1;

/// `NpcClaimReply::reason` when `id == 0`.
pub const NPC_OK: u8 = 0;
pub const NPC_REJECT_BUDGET: u8 = 1;
pub const NPC_REJECT_DUPLICATE: u8 = 2;
pub const NPC_REJECT_TOO_FAR: u8 = 3;
pub const NPC_REJECT_INVALID: u8 = 4;
pub const NPC_REJECT_NO_VEHICLE: u8 = 5;
pub const NPC_REJECT_FULL: u8 = 6;
pub const NPC_REJECT_RATE: u8 = 7;

/// `WorldEvent::NpcRemoved::reason`.
pub const NPC_GONE_DESPAWNED: u8 = 0;
pub const NPC_GONE_TIMEOUT: u8 = 1;
pub const NPC_GONE_NO_OWNER: u8 = 2;
/// A player got into this NPC vehicle; it is now a player vehicle. The owner
/// keeps its copy of the car and lets the NPC occupants out.
pub const NPC_GONE_CLAIMED: u8 = 3;

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Vec3 {
    pub x: f32,
    pub y: f32,
    pub z: f32,
}

impl Vec3 {
    pub const fn new(x: f32, y: f32, z: f32) -> Self {
        Self { x, y, z }
    }

    pub fn is_finite(self) -> bool {
        self.x.is_finite() && self.y.is_finite() && self.z.is_finite()
    }

    pub fn distance_sq(self, other: Self) -> f32 {
        let dx = self.x - other.x;
        let dy = self.y - other.y;
        let dz = self.z - other.z;
        dx * dx + dy * dy + dz * dz
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq)]
pub struct Quat {
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub w: f32,
}

impl Quat {
    pub const IDENTITY: Self = Self {
        x: 0.0,
        y: 0.0,
        z: 0.0,
        w: 1.0,
    };

    pub fn is_finite(self) -> bool {
        self.x.is_finite() && self.y.is_finite() && self.z.is_finite() && self.w.is_finite()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct PlayerProfile {
    pub id: u64,
    pub name: String,
    pub admin: bool,
    pub balance: i64,
    pub level: u16,
    pub xp: u32,
    pub character_hash: u32,
    pub model: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct PlayerInput {
    /// Monotonic per-client sequence. Older packets are dropped.
    pub seq: u32,
    pub position: Vec3,
    pub velocity: Vec3,
    pub yaw: f32,
    pub pitch: f32,
    pub health: f32,
    pub armor: f32,
    pub weapon: u32,
    /// See the `FLAG_*` constants: on foot, aiming, shooting, reloading,
    /// dead, in vehicle, entering/exiting a vehicle and the locomotion gait
    /// (walk/run/sprint/jump/fall/climb/swim/ragdoll).
    pub flags: u32,
    pub vehicle_id: u64,
    pub seat: u8,
    /// The caller's current character/appearance hash and full 64-bit model
    /// key. These are advisory identity data, never authority: the server
    /// snapshots them so other clients can build the correct remote body.
    pub character_hash: u32,
    pub model: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct VehicleInput {
    pub seq: u32,
    pub vehicle_id: u64,
    pub position: Vec3,
    pub rotation: Quat,
    pub velocity: Vec3,
    pub health: f32,
    /// Bit 0 driver door, bit 1 passenger door, bit 2 rear-left, bit 3 rear-right.
    pub doors: u8,
    pub honk: bool,
    pub engine: bool,
    /// Vehicle state bits (lights, siren, landing gear...). Opaque to the
    /// server; relayed to other clients in the snapshot.
    pub flags: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub enum ClientEvent {
    EnterVehicle {
        vehicle_id: u64,
        seat: u8,
    },
    ExitVehicle,
    Door {
        vehicle_id: u64,
        doors: u8,
    },
    Honk {
        vehicle_id: u64,
        honk: bool,
    },
    Chat {
        text: String,
    },
    Ping {
        client_time_ms: u64,
    },
    /// The sender is entering or sitting in a game vehicle that has no
    /// network id yet (ambient traffic, a parked car, a boat, a plane...).
    /// The server creates a network vehicle owned by the sender, seats the
    /// sender at `seat` and answers with `WorldEvent::VehicleClaimed`
    /// carrying the same `claim` token.
    ClaimVehicle {
        claim: u32,
        model: u64,
        position: Vec3,
        rotation: Quat,
        seat: u8,
        /// Network id of the NPC vehicle being taken over (carjacked or
        /// boarded), 0 for a vehicle that is not a shared NPC.
        npc: u32,
    },
}

/// One ambient NPC the sender's game is simulating and wants to share.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct NpcClaim {
    /// Sender-chosen token, unique per sender session; echoed in the reply.
    pub key: u32,
    pub kind: u8,
    pub model: u64,
    pub position: Vec3,
    pub yaw: f32,
    /// For a ped seated in an NPC vehicle: that vehicle's claim key (earlier
    /// in the same batch or an earlier accepted claim); 0 for a pedestrian.
    pub vehicle_key: u32,
    /// Network seat in that vehicle (0 = driver).
    pub seat: u8,
}

/// State of one NPC the sender owns.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct NpcState {
    pub id: u32,
    pub position: Vec3,
    pub velocity: Vec3,
    pub yaw: f32,
    pub pitch: f32,
    /// `FLAG_*` gait and state bits (walking, running, dead, in vehicle...).
    pub flags: u32,
    /// Network id of the NPC vehicle this ped sits in, 0 on foot.
    pub vehicle: u32,
    pub seat: u8,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct NpcStateBatch {
    /// Monotonic per sender; an older batch is dropped.
    pub seq: u32,
    pub states: Vec<NpcState>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NpcClaimReply {
    pub key: u32,
    /// Network id, or 0 when rejected.
    pub id: u32,
    /// `NPC_OK` or one of the `NPC_REJECT_*` reasons.
    pub reason: u8,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct NpcSnapshot {
    pub id: u32,
    pub kind: u8,
    pub model: u64,
    /// Player whose game simulates this NPC.
    pub owner: u64,
    pub position: Vec3,
    pub velocity: Vec3,
    pub yaw: f32,
    pub pitch: f32,
    pub flags: u32,
    pub vehicle: u32,
    pub seat: u8,
    /// See `PlayerSnapshot::age_ms`.
    pub age_ms: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct NpcSnapshotBatch {
    pub server_time_ms: u64,
    /// NPCs near the recipient that another player owns.
    pub npcs: Vec<NpcSnapshot>,
    /// Share of the local NPC budget (0..1) still free for the recipient's own
    /// population. A client scales its ped/vehicle density by these so it does
    /// not keep spawning NPCs the server would refuse.
    pub ped_density: f32,
    pub vehicle_density: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ClientMessage {
    Hello {
        version: u16,
        name: String,
        /// Session token from the account service. Required when the server
        /// has a character database. Empty on a database-less test server.
        token: String,
    },
    Player(PlayerInput),
    Vehicle(VehicleInput),
    Event(ClientEvent),
    /// Raw 20 ms mono PCM from the game adapter to the local bridge. The
    /// bridge encodes it to Opus; this variant never goes on the GNS wire.
    VoicePcm {
        sequence: u32,
        samples: Vec<i16>,
    },
    /// Opus voice packet from the bridge to the server.
    VoicePacket {
        sequence: u32,
        opus: Vec<u8>,
    },
    /// New ambient NPCs the sender wants to share (reliable). Answered with
    /// `ServerMessage::NpcClaimed`.
    NpcClaim(Vec<NpcClaim>),
    /// States of the NPCs the sender owns (unreliable, about 10 Hz).
    NpcStates(NpcStateBatch),
    /// NPCs the sender owned that are gone from its world (reliable).
    NpcGone {
        ids: Vec<u32>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlayerSnapshot {
    pub id: u64,
    /// Display name from the server's authoritative player profile. Carried in
    /// every snapshot so a client that joins after a peer still gets a label.
    pub name: String,
    pub position: Vec3,
    pub velocity: Vec3,
    pub yaw: f32,
    pub pitch: f32,
    pub health: f32,
    pub armor: f32,
    pub weapon: u32,
    pub flags: u32,
    pub vehicle_id: u64,
    pub seat: u8,
    pub seq: u32,
    /// Milliseconds between the server receiving this state and building the
    /// snapshot. Clients stamp interpolation samples with
    /// `server_time_ms - age_ms`, so a repeated or late state never stutters.
    pub age_ms: u16,
    pub character_hash: u32,
    pub model: u64,
    pub level: u16,
    pub xp: u32,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeatOccupant {
    pub seat: u8,
    pub player: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VehicleSnapshot {
    pub id: u64,
    /// Full 64-bit title model key, so every client spawns the same vehicle.
    pub model: u64,
    pub position: Vec3,
    pub rotation: Quat,
    pub velocity: Vec3,
    pub health: f32,
    pub doors: u8,
    pub honk: bool,
    pub engine: bool,
    pub flags: u32,
    pub driver: u64,
    /// Player that claimed the vehicle; 0 for server/mod vehicles.
    pub owner: u64,
    pub occupants: Vec<SeatOccupant>,
    pub seq: u32,
    /// See `PlayerSnapshot::age_ms`.
    pub age_ms: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServerSnapshot {
    pub tick: u64,
    pub server_time_ms: u64,
    pub players: Vec<PlayerSnapshot>,
    pub vehicles: Vec<VehicleSnapshot>,
    /// Server-authoritative time of day and weather. Every snapshot carries
    /// the same values for every client, so two sessions cannot drift apart.
    pub world: WorldSnapshot,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct WorldSnapshot {
    /// Seconds since in-game midnight, `0..86400`.
    pub clock_seconds: u32,
    /// In-game day counter, incremented when `clock_seconds` wraps.
    pub day: u32,
    /// Index into the shared weather table (Extra Sunny, Clear, Clouds, ...).
    pub weather: u8,
    /// World revision. Clients only re-apply weather when this changes.
    pub revision: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WorldEvent {
    PlayerJoined {
        player: PlayerProfile,
    },
    PlayerLeft {
        player_id: u64,
        name: String,
    },
    VehicleSpawned {
        vehicle: VehicleSnapshot,
    },
    VehicleEntered {
        player_id: u64,
        vehicle_id: u64,
        seat: u8,
    },
    VehicleExited {
        player_id: u64,
        vehicle_id: u64,
    },
    VehicleDoor {
        source: u64,
        vehicle_id: u64,
        doors: u8,
    },
    VehicleHonk {
        source: u64,
        vehicle_id: u64,
        honk: bool,
    },
    Chat {
        from: u64,
        name: String,
        text: String,
    },
    Announcement {
        text: String,
    },
    /// Sent only to the claiming client: its `claim` token now maps to the
    /// network vehicle `vehicle_id`.
    VehicleClaimed {
        player_id: u64,
        claim: u32,
        vehicle_id: u64,
        seat: u8,
    },
    /// Sent only to the requesting client when an enter/claim was refused,
    /// so it can leave the seat instead of fighting the real occupant.
    VehicleEnterRejected {
        vehicle_id: u64,
        seat: u8,
        reason: String,
    },
    VehicleRemoved {
        vehicle_id: u64,
    },
    /// These NPCs now belong to `owner`: that client runs their AI and reports
    /// them; everyone else (including the previous owner) renders replicas.
    NpcOwner {
        ids: Vec<u32>,
        owner: u64,
    },
    /// These NPCs left the shared world (`NPC_GONE_*` reason).
    NpcRemoved {
        ids: Vec<u32>,
        reason: u8,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ServerMessage {
    Welcome {
        player_id: u64,
        tick_hz: u16,
        snapshot_hz: u16,
        server_name: String,
        /// The server marks this player as an admin (Eagle Eye and Kerosene
        /// menus). Never taken from the client.
        admin: bool,
        peers: Vec<PlayerProfile>,
        vehicles: Vec<VehicleSnapshot>,
        world: WorldSnapshot,
    },
    Snapshot(ServerSnapshot),
    Event(WorldEvent),
    Kick {
        reason: String,
    },
    Pong {
        client_time_ms: u64,
        server_time_ms: u64,
    },
    /// Opus voice packet relayed by the server to nearby bridges.
    VoicePacket {
        player_id: u64,
        sequence: u32,
        opus: Vec<u8>,
    },
    /// Decoded 20 ms PCM from the local bridge to the game adapter.
    VoicePcm {
        player_id: u64,
        sequence: u32,
        samples: Vec<i16>,
    },
    /// Answers to an `NpcClaim` batch, in the same order (reliable, sender only).
    NpcClaimed(Vec<NpcClaimReply>),
    /// Shared NPCs near the recipient (unreliable, about 10 Hz).
    NpcSnapshot(NpcSnapshotBatch),
}

/// Parses a 64-bit title model key as written by people: `65a46d35b8a9cfad`,
/// `0x65A46D35B8A9CFAD`, or a decimal number. Bare hex is accepted because
/// that is how the adapter logs and the cfg file spell model keys.
pub fn parse_model_key(text: &str) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok().filter(|v| *v != 0);
    }
    if text.len() > 10 || text.chars().any(|c| c.is_ascii_alphabetic()) {
        return u64::from_str_radix(text, 16).ok().filter(|v| *v != 0);
    }
    text.parse::<u64>().ok().filter(|v| *v != 0)
}

pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, bincode::Error> {
    bincode::serialize(value)
}

pub fn decode<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, bincode::Error> {
    bincode::deserialize(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_round_trips() {
        let message = ClientMessage::Hello {
            version: PROTOCOL_VERSION,
            name: "V".into(),
            token: String::new(),
        };
        let bytes = encode(&message).unwrap();
        let decoded: ClientMessage = decode(&bytes).unwrap();
        assert!(matches!(decoded, ClientMessage::Hello { .. }));
    }

    #[test]
    fn snapshot_is_bounded_for_wire() {
        let snapshot = ServerSnapshot {
            tick: 1,
            server_time_ms: 2,
            players: vec![],
            vehicles: vec![],
            world: WorldSnapshot::default(),
        };
        assert!(encode(&snapshot).unwrap().len() < 1024);
    }

    #[test]
    fn non_default_world_survives_welcome_and_snapshot() {
        let world = WorldSnapshot {
            clock_seconds: 21 * 3600 + 15 * 60,
            day: 3,
            weather: 5,
            revision: 42,
        };
        let welcome = ServerMessage::Welcome {
            player_id: 7,
            tick_hz: 30,
            snapshot_hz: 10,
            server_name: "World Test".into(),
            admin: true,
            peers: vec![],
            vehicles: vec![],
            world,
        };
        let decoded: ServerMessage = decode(&encode(&welcome).unwrap()).unwrap();
        match decoded {
            ServerMessage::Welcome {
                player_id,
                world: decoded_world,
                ..
            } => {
                assert_eq!(player_id, 7);
                assert_eq!(decoded_world, world);
            }
            _ => panic!("expected Welcome"),
        }

        let snapshot = ServerMessage::Snapshot(ServerSnapshot {
            tick: 11,
            server_time_ms: 22,
            players: vec![],
            vehicles: vec![],
            world,
        });
        let decoded: ServerMessage = decode(&encode(&snapshot).unwrap()).unwrap();
        match decoded {
            ServerMessage::Snapshot(snapshot) => assert_eq!(snapshot.world, world),
            _ => panic!("expected Snapshot"),
        }
    }

    #[test]
    fn voice_messages_round_trip() {
        let samples = (0..VOICE_FRAME_SAMPLES)
            .map(|i| ((i as i32 * 31) % 2000 - 1000) as i16)
            .collect::<Vec<_>>();
        let pcm = ClientMessage::VoicePcm {
            sequence: 9,
            samples: samples.clone(),
        };
        match decode::<ClientMessage>(&encode(&pcm).unwrap()).unwrap() {
            ClientMessage::VoicePcm {
                sequence,
                samples: decoded,
            } => {
                assert_eq!(sequence, 9);
                assert_eq!(decoded, samples);
            }
            _ => panic!("expected VoicePcm"),
        }

        let packet = ServerMessage::VoicePacket {
            player_id: 42,
            sequence: 7,
            opus: vec![1, 2, 3, 4],
        };
        match decode::<ServerMessage>(&encode(&packet).unwrap()).unwrap() {
            ServerMessage::VoicePacket {
                player_id,
                sequence,
                opus,
            } => {
                assert_eq!(player_id, 42);
                assert_eq!(sequence, 7);
                assert_eq!(opus, vec![1, 2, 3, 4]);
            }
            _ => panic!("expected VoicePacket"),
        }

        let down = ServerMessage::VoicePcm {
            player_id: 42,
            sequence: 7,
            samples: samples.clone(),
        };
        match decode::<ServerMessage>(&encode(&down).unwrap()).unwrap() {
            ServerMessage::VoicePcm {
                player_id,
                sequence,
                samples: decoded,
            } => {
                assert_eq!(player_id, 42);
                assert_eq!(sequence, 7);
                assert_eq!(decoded, samples);
            }
            _ => panic!("expected VoicePcm"),
        }
    }
}
