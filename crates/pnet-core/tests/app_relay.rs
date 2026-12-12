//! End-to-end protocol-8 path: handshake, Welcome, player state, chat relay
//! and snapshots over the real encrypted UDP stack.

use std::net::SocketAddr;
use std::thread;
use std::time::{Duration, Instant};

use pnet_core::client::{Client, ClientEvent, Protocol};
use pnet_core::crypto;
use pnet_core::proto::{Input, KIND_APP8, KIND_SNAPSHOT8, KIND_WELCOME, KIND_WELCOME8};
use pnet_core::proto8::{
    self, ClientEvent as ProtoEvent, ClientMessage, NPC_KIND_PED, NPC_OK, NpcClaim, NpcState,
    NpcStateBatch, PlayerInput, Quat, ServerMessage, Vec3, VehicleInput, WorldEvent,
};
use pnet_core::server::{Server, ServerConfig};

fn wait_welcome_kind(client: &mut Client, wanted: u8, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        for event in client.tick(start.elapsed().as_millis() as u64) {
            if let ClientEvent::App { kind, .. } = event {
                if kind == wanted {
                    return true;
                }
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    false
}

fn wait_welcome(client: &mut Client, timeout: Duration) -> bool {
    wait_welcome_kind(client, KIND_WELCOME8, timeout)
}

fn pump(client: &mut Client, start: Instant, events: &mut Vec<ClientEvent>, timeout: Duration) {
    while start.elapsed() < timeout {
        events.extend(client.tick(start.elapsed().as_millis() as u64));
        thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn protocol8_chat_relays_and_snapshots_include_the_sender() {
    let dir = std::env::temp_dir().join(format!(
        "pnet-app-relay-{}-{:?}",
        std::process::id(),
        thread::current().id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (public, secret) = crypto::keygen(&dir).unwrap();
    let server_key = crypto::load_secret(&secret).unwrap();
    let cfg = ServerConfig {
        bind: "127.0.0.1".into(),
        port: 0,
        protocol: Protocol::Game,
        max_sessions: 8,
        tick_hz: 20,
        snapshot_hz: 20,
        seconds: 15,
        quiet: true,
        ..Default::default()
    };
    let server = Server::new(cfg, server_key).unwrap();
    let addr: SocketAddr = server.local_addr().unwrap();
    thread::spawn(move || {
        let _ = server.run();
    });

    let pk = crypto::load_public(&public).unwrap();
    let mut alpha = Client::new(&pk, addr, "Alpha", Protocol::Game).unwrap();
    assert!(
        wait_welcome(&mut alpha, Duration::from_secs(5)),
        "Alpha did not receive Welcome8"
    );
    let mut bravo = Client::new(&pk, addr, "Bravo", Protocol::Game).unwrap();
    assert!(
        wait_welcome(&mut bravo, Duration::from_secs(5)),
        "Bravo did not receive Welcome8"
    );

    alpha.send_input(&Input {
        seq: 1,
        x: 10.0,
        y: 20.0,
        z: 0.0,
        yaw: 0.0,
        pitch: 0.0,
        flags: 1 | 512,
    });
    bravo.send_input(&Input {
        seq: 1,
        x: 12.0,
        y: 20.0,
        z: 0.0,
        yaw: 0.0,
        pitch: 0.0,
        flags: 1 | 512,
    });
    // Let the server create both world entries before the voice relay looks
    // at distance.
    let warmup = Instant::now();
    let mut ignored = Vec::new();
    pump(&mut alpha, warmup, &mut ignored, Duration::from_millis(400));

    let chat = ClientMessage::Event(proto8::ClientEvent::Chat {
        text: "hello from bravo".into(),
    });
    bravo.send_raw_reliable(KIND_APP8, &bincode::serialize(&chat).unwrap());
    let voice = ClientMessage::VoicePacket {
        sequence: 7,
        opus: vec![1, 2, 3, 4, 5],
    };
    bravo.send_raw_data(KIND_APP8, &bincode::serialize(&voice).unwrap());

    let start = Instant::now();
    let mut alpha_events = Vec::new();
    let mut bravo_events = Vec::new();
    pump(
        &mut alpha,
        start,
        &mut alpha_events,
        Duration::from_millis(1200),
    );
    pump(
        &mut bravo,
        start,
        &mut bravo_events,
        Duration::from_millis(1400),
    );

    let mut chat_seen = false;
    let mut snapshot_seen = false;
    let mut voice_seen = false;
    for event in alpha_events {
        if let ClientEvent::App { kind, data } = event {
            match kind {
                KIND_APP8 => {
                    // Chat and voice share KIND_APP8, so decode both here. A
                    // second `KIND_APP8 if ...` arm would be unreachable.
                    if let Ok(ServerMessage::Event(WorldEvent::Chat { name, text, .. })) =
                        bincode::deserialize::<ServerMessage>(&data)
                    {
                        if name == "Bravo" && text == "hello from bravo" {
                            chat_seen = true;
                        }
                    }
                    if let Ok(ServerMessage::VoicePacket { sequence, opus, .. }) =
                        bincode::deserialize::<ServerMessage>(&data)
                    {
                        if sequence == 7 && opus == vec![1, 2, 3, 4, 5] {
                            voice_seen = true;
                        }
                    }
                }
                KIND_SNAPSHOT8 => {
                    if let Ok(ServerMessage::Snapshot(snapshot)) =
                        bincode::deserialize::<ServerMessage>(&data)
                    {
                        if snapshot.players.iter().any(|player| player.name == "Alpha") {
                            snapshot_seen = true;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    assert!(chat_seen, "Alpha did not receive Bravo's chat event");
    assert!(voice_seen, "Alpha did not receive Bravo's voice packet");
    assert!(
        snapshot_seen,
        "Alpha's snapshot did not contain its own player state"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn protocol8_vehicle_claim_and_snapshot_sync() {
    let dir = std::env::temp_dir().join(format!(
        "pnet-vehicle-{}-{:?}",
        std::process::id(),
        thread::current().id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (public, secret) = crypto::keygen(&dir).unwrap();
    let server_key = crypto::load_secret(&secret).unwrap();
    let cfg = ServerConfig {
        bind: "127.0.0.1".into(),
        port: 0,
        protocol: Protocol::Game,
        max_sessions: 8,
        tick_hz: 20,
        snapshot_hz: 20,
        seconds: 20,
        quiet: true,
        ..Default::default()
    };
    let server = Server::new(cfg, server_key).unwrap();
    let addr: SocketAddr = server.local_addr().unwrap();
    thread::spawn(move || {
        let _ = server.run();
    });

    let pk = crypto::load_public(&public).unwrap();
    let mut alpha = Client::new(&pk, addr, "Alpha", Protocol::Game).unwrap();
    assert!(wait_welcome(&mut alpha, Duration::from_secs(5)));
    let mut bravo = Client::new(&pk, addr, "Bravo", Protocol::Game).unwrap();
    assert!(wait_welcome(&mut bravo, Duration::from_secs(5)));

    alpha.send_input(&Input {
        seq: 1,
        x: 10.0,
        y: 0.0,
        z: 0.0,
        yaw: 0.0,
        pitch: 0.0,
        flags: 1 | 512,
    });
    bravo.send_input(&Input {
        seq: 1,
        x: 0.0,
        y: 0.0,
        z: 0.0,
        yaw: 0.0,
        pitch: 0.0,
        flags: 1 | 512,
    });
    let warm = Instant::now();
    while warm.elapsed() < Duration::from_millis(300) {
        let now = warm.elapsed().as_millis() as u64;
        let _ = alpha.tick(now);
        let _ = bravo.tick(now);
        thread::sleep(Duration::from_millis(2));
    }

    let claim = ClientMessage::Event(ProtoEvent::ClaimVehicle {
        claim: 7,
        model: 0x65a4_6d35_b8a9_cfad,
        position: Vec3::new(10.0, 0.0, 0.0),
        rotation: Quat::IDENTITY,
        seat: 0,
        npc: 0,
    });
    alpha.send_raw_reliable(KIND_APP8, &bincode::serialize(&claim).unwrap());

    let mut vehicle_id = 0u64;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2) && vehicle_id == 0 {
        let now = start.elapsed().as_millis() as u64;
        for event in alpha.tick(now) {
            if let ClientEvent::App { kind, data } = event {
                if kind == KIND_APP8 {
                    if let Ok(ServerMessage::Event(WorldEvent::VehicleClaimed {
                        vehicle_id: id,
                        ..
                    })) = bincode::deserialize::<ServerMessage>(&data)
                    {
                        vehicle_id = id;
                    }
                }
            }
        }
        let _ = bravo.tick(now);
        thread::sleep(Duration::from_millis(2));
    }
    assert_ne!(vehicle_id, 0, "Alpha did not receive VehicleClaimed");

    let drive = ClientMessage::Vehicle(VehicleInput {
        seq: 1,
        vehicle_id,
        position: Vec3::new(12.0, 0.0, 0.0),
        rotation: Quat::IDENTITY,
        velocity: Vec3::new(1.0, 0.0, 0.0),
        health: 1000.0,
        doors: 0,
        honk: false,
        engine: true,
        flags: 0,
    });
    alpha.send_raw_reliable(KIND_APP8, &bincode::serialize(&drive).unwrap());

    let mut vehicle_seen = false;
    let mut alpha_seated = false;
    let drive_start = Instant::now();
    while drive_start.elapsed() < Duration::from_secs(2) && !(vehicle_seen && alpha_seated) {
        let now = drive_start.elapsed().as_millis() as u64;
        let _ = alpha.tick(now);
        for event in bravo.tick(now) {
            if let ClientEvent::App { kind, data } = event {
                if kind == KIND_SNAPSHOT8 {
                    if let Ok(ServerMessage::Snapshot(snapshot)) =
                        bincode::deserialize::<ServerMessage>(&data)
                    {
                        if snapshot.vehicles.iter().any(|v| v.id == vehicle_id) {
                            vehicle_seen = true;
                        }
                        if snapshot
                            .players
                            .iter()
                            .any(|p| p.id == 1 && p.vehicle_id == vehicle_id && p.seat == 0)
                        {
                            alpha_seated = true;
                        }
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    assert!(vehicle_seen, "Bravo did not see the claimed vehicle");
    assert!(alpha_seated, "Bravo did not see Alpha in the driver seat");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn protocol8_two_clients_agree_on_shared_npc_state() {
    let dir = std::env::temp_dir().join(format!(
        "pnet-npc-{}-{:?}",
        std::process::id(),
        thread::current().id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (public, secret) = crypto::keygen(&dir).unwrap();
    let server_key = crypto::load_secret(&secret).unwrap();
    let cfg = ServerConfig {
        bind: "127.0.0.1".into(),
        port: 0,
        protocol: Protocol::Game,
        max_sessions: 4,
        tick_hz: 20,
        snapshot_hz: 20,
        seconds: 20,
        quiet: true,
        ..Default::default()
    };
    let server = Server::new(cfg, server_key).unwrap();
    let addr: SocketAddr = server.local_addr().unwrap();
    thread::spawn(move || {
        let _ = server.run();
    });

    let pk = crypto::load_public(&public).unwrap();
    let mut alpha = Client::new(&pk, addr, "Alpha", Protocol::Game).unwrap();
    assert!(wait_welcome(&mut alpha, Duration::from_secs(5)));
    let mut bravo = Client::new(&pk, addr, "Bravo", Protocol::Game).unwrap();
    assert!(wait_welcome(&mut bravo, Duration::from_secs(5)));

    alpha.send_input(&Input {
        seq: 1,
        x: 10.0,
        y: 0.0,
        z: 0.0,
        yaw: 0.0,
        pitch: 0.0,
        flags: 1 | 512,
    });
    bravo.send_input(&Input {
        seq: 1,
        x: 11.0,
        y: 0.0,
        z: 0.0,
        yaw: 0.0,
        pitch: 0.0,
        flags: 1 | 512,
    });
    let warm = Instant::now();
    while warm.elapsed() < Duration::from_millis(300) {
        let now = warm.elapsed().as_millis() as u64;
        let _ = alpha.tick(now);
        let _ = bravo.tick(now);
        thread::sleep(Duration::from_millis(2));
    }

    let claim = ClientMessage::NpcClaim(vec![NpcClaim {
        key: 1,
        kind: NPC_KIND_PED,
        model: 0x1234_5678_9abc_def0,
        position: Vec3::new(12.0, 0.0, 0.0),
        yaw: 0.0,
        vehicle_key: 0,
        seat: 0,
    }]);
    alpha.send_raw_reliable(KIND_APP8, &bincode::serialize(&claim).unwrap());

    let mut npc_id = 0;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2) && npc_id == 0 {
        let now = start.elapsed().as_millis() as u64;
        for event in alpha.tick(now) {
            if let ClientEvent::App { kind, data } = event {
                if kind == KIND_APP8 {
                    if let Ok(ServerMessage::NpcClaimed(replies)) =
                        bincode::deserialize::<ServerMessage>(&data)
                    {
                        if let Some(reply) = replies.first() {
                            assert_eq!(reply.key, 1);
                            assert_eq!(reply.reason, NPC_OK);
                            npc_id = reply.id;
                        }
                    }
                }
            }
        }
        let _ = bravo.tick(now);
        thread::sleep(Duration::from_millis(2));
    }
    assert_ne!(npc_id, 0, "Alpha did not receive an accepted NpcClaim");

    let state = NpcState {
        id: npc_id,
        position: Vec3::new(12.5, 0.0, 0.0),
        velocity: Vec3::new(1.0, 0.0, 0.0),
        yaw: 0.25,
        pitch: 0.0,
        flags: 256,
        vehicle: 0,
        seat: 0,
    };
    let update = ClientMessage::NpcStates(NpcStateBatch {
        seq: 1,
        states: vec![state.clone()],
    });
    alpha.send_raw_reliable(KIND_APP8, &bincode::serialize(&update).unwrap());

    let mut replica = None;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2) && replica.is_none() {
        let now = start.elapsed().as_millis() as u64;
        for event in bravo.tick(now) {
            if let ClientEvent::App { kind, data } = event {
                if kind == KIND_APP8 {
                    if let Ok(ServerMessage::NpcSnapshot(batch)) =
                        bincode::deserialize::<ServerMessage>(&data)
                    {
                        if let Some(npc) = batch
                            .npcs
                            .iter()
                            .find(|npc| npc.id == npc_id && npc.position == state.position)
                        {
                            replica = Some(npc.clone());
                        }
                    }
                }
            }
        }
        let _ = alpha.tick(now);
        thread::sleep(Duration::from_millis(2));
    }
    let replica = replica.expect("Bravo did not receive the shared NPC state");

    // The owner keeps its local NPC; NpcSnapshot intentionally returns only
    // other owners' NPCs. Comparing the owner's accepted claim and sent state
    // with Bravo's replica proves both clients hold the same shared entity.
    assert_eq!(replica.id, npc_id);
    assert_eq!(replica.owner, alpha.player_id);
    assert_eq!(replica.kind, NPC_KIND_PED);
    assert_eq!(replica.model, 0x1234_5678_9abc_def0);
    assert_eq!(replica.position, state.position);
    assert_eq!(replica.velocity, state.velocity);
    assert_eq!(replica.yaw, state.yaw);
    assert_eq!(replica.pitch, state.pitch);
    assert_eq!(replica.flags, state.flags);
    assert_eq!(replica.vehicle, state.vehicle);
    assert_eq!(replica.seat, state.seat);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn protocol8_player_model_and_character_are_retained() {
    let dir = std::env::temp_dir().join(format!(
        "pnet-identity-{}-{:?}",
        std::process::id(),
        thread::current().id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (public, secret) = crypto::keygen(&dir).unwrap();
    let server_key = crypto::load_secret(&secret).unwrap();
    let cfg = ServerConfig {
        bind: "127.0.0.1".into(),
        port: 0,
        protocol: Protocol::Game,
        max_sessions: 4,
        tick_hz: 20,
        snapshot_hz: 20,
        seconds: 15,
        quiet: true,
        ..Default::default()
    };
    let server = Server::new(cfg, server_key).unwrap();
    let addr: SocketAddr = server.local_addr().unwrap();
    thread::spawn(move || {
        let _ = server.run();
    });
    let pk = crypto::load_public(&public).unwrap();
    let mut client = Client::new(&pk, addr, "Identity", Protocol::Game).unwrap();
    assert!(wait_welcome(&mut client, Duration::from_secs(5)));

    let player = ClientMessage::Player(PlayerInput {
        seq: 1,
        position: Vec3::new(100.0, 5.0, 20.0),
        velocity: Vec3::new(0.0, 0.0, 0.0),
        yaw: 0.0,
        pitch: 0.0,
        health: 100.0,
        armor: 0.0,
        weapon: 0,
        flags: 1,
        vehicle_id: 0,
        seat: 0,
        character_hash: 0x00ab_cdef,
        model: 0x1234_5678_9abc_def0,
    });
    client.send_raw_data(
        pnet_core::proto::KIND_PLAYER8,
        &bincode::serialize(&player).unwrap(),
    );

    let start = Instant::now();
    let mut found = false;
    while start.elapsed() < Duration::from_secs(2) && !found {
        for event in client.tick(start.elapsed().as_millis() as u64) {
            if let ClientEvent::App { kind, data } = event {
                if kind == KIND_SNAPSHOT8 {
                    if let Ok(ServerMessage::Snapshot(snapshot)) =
                        bincode::deserialize::<ServerMessage>(&data)
                    {
                        if let Some(me) = snapshot.players.iter().find(|player| player.id == 1) {
                            assert_eq!(me.model, 0x1234_5678_9abc_def0);
                            assert_eq!(me.character_hash, 0x00ab_cdef);
                            found = true;
                        }
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    assert!(found, "snapshot did not carry the player identity");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn compact_welcome_does_not_send_protocol8_events() {
    let dir = std::env::temp_dir().join(format!(
        "pnet-compact-boundary-{}-{:?}",
        std::process::id(),
        thread::current().id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (public, secret) = crypto::keygen(&dir).unwrap();
    let server_key = crypto::load_secret(&secret).unwrap();
    let cfg = ServerConfig {
        bind: "127.0.0.1".into(),
        port: 0,
        protocol: Protocol::Compact,
        max_sessions: 4,
        tick_hz: 20,
        snapshot_hz: 20,
        seconds: 15,
        quiet: true,
        ..Default::default()
    };
    let server = Server::new(cfg, server_key).unwrap();
    let addr: SocketAddr = server.local_addr().unwrap();
    thread::spawn(move || {
        let _ = server.run();
    });
    let pk = crypto::load_public(&public).unwrap();
    let mut alpha = Client::new(&pk, addr, "CompactA", Protocol::Compact).unwrap();
    assert!(wait_welcome_kind(
        &mut alpha,
        KIND_WELCOME,
        Duration::from_secs(5)
    ));
    let mut bravo = Client::new(&pk, addr, "CompactB", Protocol::Compact).unwrap();
    assert!(wait_welcome_kind(
        &mut bravo,
        KIND_WELCOME,
        Duration::from_secs(5)
    ));

    let start = Instant::now();
    let mut protocol8_apps = 0;
    while start.elapsed() < Duration::from_millis(800) {
        let now = start.elapsed().as_millis() as u64;
        for event in alpha.tick(now) {
            if let ClientEvent::App { .. } = event {
                protocol8_apps += 1;
            }
        }
        for event in bravo.tick(now) {
            if let ClientEvent::App { .. } = event {
                protocol8_apps += 1;
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        protocol8_apps, 0,
        "compact clients received protocol-8 application frames"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
