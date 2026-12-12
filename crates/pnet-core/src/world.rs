//! Authoritative world, interest management and the read-only frame that
//! parallel snapshot senders consume.
//!
//! A fixed grid of 50 m cells covers the 2 km × 2 km test world. It is
//! rebuilt once per snapshot tick, so 8,000 players cost 8,000 inserts per
//! tick instead of 8,000 hash-map allocations.

use std::collections::HashSet;

use crate::npcs::NpcRegistry;
use crate::proto::{self, Entity, Input, Snapshot};
use crate::proto8::{
    from_game_position, to_game_position, ClientEvent, NpcClaim, NpcClaimReply, NpcSnapshotBatch,
    NpcStateBatch, Vec3, VehicleInput, VehicleSnapshot, WorldEvent, FLAG_IN_VEHICLE,
};
use crate::vehicles::{EventOutcome, VehicleStore, MAX_VEHICLE_ENTRY_DISTANCE};

pub const SLOT_COUNT: usize = 8192;
pub const SLOT_MASK: u32 = (SLOT_COUNT as u32) - 1;
pub const WORLD_HALF_M: f32 = 1000.0;
pub const CELL_M: f32 = 50.0;
pub const GRID_DIM: usize = 40;
pub const MAX_SPEED_MPS: f32 = 300.0;
/// Sanity bound for map coordinates. The 2 km interest grid clamps its cells,
/// but the title map is larger; far positions still pass validation.
pub const MAX_COORD_M: f32 = 100_000.0;

/// Why the world validator rejected a player input. The server reports the
/// count for each reason so a small violation count can be explained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputRejection {
    NonFinite,
    OutOfBounds,
    InvalidSlot,
    ImpossibleMove,
}

/// Appearance and seat state carried by protocol 8 but not the compact input.
#[derive(Clone, Debug)]
pub struct PlayerState {
    pub health: f32,
    pub armor: f32,
    pub weapon: u32,
    pub vehicle_id: u64,
    pub seat: u8,
    pub character_hash: u32,
    pub model: u64,
}

impl Default for PlayerState {
    fn default() -> Self {
        Self {
            health: 100.0,
            armor: 0.0,
            weapon: 0,
            vehicle_id: 0,
            seat: 0,
            character_hash: 0,
            model: 0,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PlayerView {
    pub slot: u32,
    pub name: String,
    pub pos: [f32; 3],
    pub vel: [f32; 3],
    pub yaw: f32,
    pub pitch: f32,
    pub health: f32,
    pub armor: f32,
    pub weapon: u32,
    pub flags: u32,
    pub input_seq: u32,
    pub last_input_ms: u64,
    pub vehicle_id: u64,
    pub seat: u8,
    pub character_hash: u32,
    pub model: u64,
}

impl PlayerView {
    pub fn age_ms(&self, now_ms: u64) -> u32 {
        now_ms.saturating_sub(self.last_input_ms) as u32
    }
}

pub struct World {
    pub tick: u64,
    pub vehicles: VehicleStore,
    pub npcs: NpcRegistry,
    players: Vec<Option<PlayerView>>,
    active: Vec<u32>,
    grid: Vec<Vec<u32>>,
}

impl Default for World {
    fn default() -> Self {
        Self::new()
    }
}

impl World {
    pub fn new() -> Self {
        Self {
            tick: 0,
            vehicles: VehicleStore::new(),
            npcs: NpcRegistry::new(),
            players: (0..SLOT_COUNT).map(|_| None).collect(),
            active: Vec::with_capacity(SLOT_COUNT),
            grid: (0..GRID_DIM * GRID_DIM)
                .map(|_| Vec::with_capacity(16))
                .collect(),
        }
    }

    pub fn active(&self) -> &[u32] {
        &self.active
    }

    pub fn get(&self, slot: u32) -> Option<&PlayerView> {
        self.players.get(slot as usize).and_then(|p| p.as_ref())
    }

    pub fn count(&self) -> usize {
        self.active.len()
    }

    fn player_mut(&mut self, slot: u32) -> Option<&mut PlayerView> {
        self.players.get_mut(slot as usize).and_then(|p| p.as_mut())
    }

    /// Validate and store one input. Returns false when the input was rejected.
    pub fn set_input(&mut self, slot: u32, name: &str, input: &Input, now_ms: u64) -> bool {
        self.set_input_detail(slot, name, input, now_ms).is_ok()
    }

    /// Compact-input wrapper that reports the rejection reason.
    pub fn set_input_detail(
        &mut self,
        slot: u32,
        name: &str,
        input: &Input,
        now_ms: u64,
    ) -> Result<(), InputRejection> {
        self.set_input_full_detail(slot, name, input, None, now_ms)
    }

    /// Store one input plus the optional protocol-8 appearance/seat state.
    pub fn set_input_full(
        &mut self,
        slot: u32,
        name: &str,
        input: &Input,
        state: Option<&PlayerState>,
        now_ms: u64,
    ) -> bool {
        self.set_input_full_detail(slot, name, input, state, now_ms)
            .is_ok()
    }

    pub fn set_input_full_detail(
        &mut self,
        slot: u32,
        name: &str,
        input: &Input,
        state: Option<&PlayerState>,
        now_ms: u64,
    ) -> Result<(), InputRejection> {
        if !(input.x.is_finite()
            && input.y.is_finite()
            && input.z.is_finite()
            && input.yaw.is_finite())
        {
            return Err(InputRejection::NonFinite);
        }
        if input.x.abs() > MAX_COORD_M || input.y.abs() > MAX_COORD_M || input.z.abs() > MAX_COORD_M
        {
            return Err(InputRejection::OutOfBounds);
        }
        let slot_usize = slot as usize;
        if slot_usize >= SLOT_COUNT {
            return Err(InputRejection::InvalidSlot);
        }
        let extra = state.cloned().unwrap_or_default();
        let seated_vehicle = self.vehicles.seat_of(slot as u64 + 1);
        let seated_vehicle_position = seated_vehicle
            .and_then(|(vehicle_id, _seat)| self.vehicles.get(vehicle_id))
            .map(|vehicle| from_game_position(vehicle.position));
        if let Some(prev) = self.players[slot_usize].as_mut() {
            let dt = (now_ms.saturating_sub(prev.last_input_ms)).max(1) as f32 / 1000.0;
            let dx = input.x - prev.pos[0];
            let dy = input.y - prev.pos[1];
            let dz = input.z - prev.pos[2];
            let dist = (dx * dx + dy * dy + dz * dz).sqrt();
            if dist > MAX_SPEED_MPS * dt + 8.0 {
                // A seated player's position may snap to the server-owned
                // vehicle. Limit that exception to the vehicle's own position;
                // it must not become an arbitrary teleport.
                let vehicle_move = seated_vehicle_position.map_or(false, |p| {
                    let dx = input.x - p[0];
                    let dy = input.y - p[1];
                    let dz = input.z - p[2];
                    (dx * dx + dy * dy + dz * dz).sqrt() <= MAX_VEHICLE_ENTRY_DISTANCE
                });
                if !vehicle_move {
                    return Err(InputRejection::ImpossibleMove);
                }
            }
            prev.vel = [dx / dt, dy / dt, dz / dt];
            prev.pos = [input.x, input.y, input.z];
            prev.yaw = input.yaw;
            prev.pitch = input.pitch;
            prev.flags = input.flags;
            prev.health = extra.health;
            prev.armor = extra.armor;
            prev.weapon = extra.weapon;
            prev.vehicle_id = extra.vehicle_id;
            prev.seat = extra.seat;
            prev.character_hash = extra.character_hash;
            prev.model = extra.model;
            prev.input_seq = input.seq;
            prev.last_input_ms = now_ms;
            // The server owns seating. A stale or forged Player packet must not
            // seat a player in a vehicle the server did not put them in.
            if let Some((vehicle_id, seat)) = seated_vehicle {
                prev.vehicle_id = vehicle_id;
                prev.seat = seat;
            } else {
                prev.vehicle_id = 0;
                prev.seat = 0;
            }
            if prev.name != name {
                prev.name.clear();
                prev.name.push_str(name);
            }
            return Ok(());
        }
        self.active.push(slot);
        self.players[slot_usize] = Some(PlayerView {
            slot,
            name: name.to_string(),
            pos: [input.x, input.y, input.z],
            vel: [0.0; 3],
            yaw: input.yaw,
            pitch: input.pitch,
            health: extra.health,
            armor: extra.armor,
            weapon: extra.weapon,
            flags: input.flags,
            input_seq: input.seq,
            last_input_ms: now_ms,
            vehicle_id: extra.vehicle_id,
            seat: extra.seat,
            character_hash: extra.character_hash,
            model: extra.model,
        });
        Ok(())
    }

    pub fn remove(&mut self, slot: u32) {
        if let Some(p) = self.players.get_mut(slot as usize) {
            if p.take().is_some() {
                self.active.retain(|s| *s != slot);
            }
        }
    }

    /// The player's authoritative protocol-8 position (x/y ground, z up).
    pub fn player_game_position(&self, slot: u32) -> Option<Vec3> {
        self.get(slot).map(|player| to_game_position(player.pos))
    }

    fn player_game_positions(&self) -> Vec<(u64, Vec3)> {
        self.active
            .iter()
            .filter_map(|slot| {
                self.get(*slot)
                    .map(|player| (*slot as u64 + 1, to_game_position(player.pos)))
            })
            .collect()
    }

    /// Remove a player and everything the server held for them. Returns the
    /// events other clients need (the leave, vehicle removal, NPC handover).
    pub fn leave(&mut self, slot: u32, now_ms: u64, server_ms: u64) -> Vec<WorldEvent> {
        let player_id = slot as u64 + 1;
        let Some(name) = self.get(slot).map(|player| player.name.clone()) else {
            return Vec::new();
        };
        self.remove(slot);
        let mut events = vec![WorldEvent::PlayerLeft { player_id, name }];
        events.extend(self.vehicles.leave(player_id, now_ms));
        let positions = self.player_game_positions();
        events.extend(self.npcs.maintain(&positions, Some(player_id), server_ms));
        events
    }

    /// Remove several players at once. The active list and surviving positions
    /// are rebuilt once, so a mass timeout is O(n), not O(n²).
    pub fn leave_many(&mut self, slots: &[u32], now_ms: u64, server_ms: u64) -> Vec<WorldEvent> {
        let mut events = Vec::new();
        let mut removed = Vec::new();
        for slot in slots {
            let Some(player) = self.get(*slot) else {
                continue;
            };
            let player_id = *slot as u64 + 1;
            let name = player.name.clone();
            self.players[*slot as usize] = None;
            removed.push((player_id, name));
            events.extend(self.vehicles.leave(player_id, now_ms));
        }
        if removed.is_empty() {
            return events;
        }
        self.active
            .retain(|slot| self.players[*slot as usize].is_some());
        let positions = self.player_game_positions();
        for (player_id, name) in removed {
            events.push(WorldEvent::PlayerLeft { player_id, name });
            events.extend(self.npcs.maintain(&positions, Some(player_id), server_ms));
        }
        events
    }

    /// Driver-only vehicle movement.
    pub fn apply_vehicle_input(&mut self, slot: u32, input: &VehicleInput, now_ms: u64) -> bool {
        self.vehicles.apply_input(slot as u64 + 1, input, now_ms)
    }

    /// Vehicle enter/exit/door/honk/claim events from one player.
    pub fn client_event(&mut self, slot: u32, event: ClientEvent, now_ms: u64) -> EventOutcome {
        let player_id = slot as u64 + 1;
        let Some(player) = self.get(slot) else {
            return EventOutcome::default();
        };
        let player_pos = to_game_position(player.pos);
        let current_vehicle = player.vehicle_id;
        match event {
            ClientEvent::ClaimVehicle {
                claim,
                model,
                position,
                rotation,
                seat,
                npc,
            } => {
                let mut outcome = EventOutcome::default();
                if npc != 0 {
                    if let Some(event) = self.npcs.take_over_vehicle(npc, position) {
                        outcome.broadcast.push(event);
                    }
                }
                let claim_outcome = self.vehicles.claim(
                    player_id, player_pos, claim, model, position, rotation, seat, now_ms,
                );
                let accepted = claim_outcome
                    .reply
                    .iter()
                    .any(|event| matches!(event, WorldEvent::VehicleClaimed { .. }));
                outcome.broadcast.extend(claim_outcome.broadcast);
                outcome.reply.extend(claim_outcome.reply);
                if accepted {
                    let vehicle_id = self
                        .vehicles
                        .seat_of(player_id)
                        .map(|(vehicle_id, _)| vehicle_id)
                        .unwrap_or(0);
                    if let Some(player) = self.player_mut(slot) {
                        player.vehicle_id = vehicle_id;
                        player.seat = seat;
                        player.flags |= FLAG_IN_VEHICLE;
                    }
                }
                outcome
            }
            ClientEvent::EnterVehicle { vehicle_id, seat } => {
                match self.vehicles.enter(
                    player_id,
                    player_pos,
                    current_vehicle,
                    vehicle_id,
                    seat,
                    now_ms,
                ) {
                    Ok(events) => {
                        if let Some(player) = self.player_mut(slot) {
                            player.vehicle_id = vehicle_id;
                            player.seat = seat;
                            player.flags |= FLAG_IN_VEHICLE;
                        }
                        EventOutcome {
                            broadcast: events,
                            reply: Vec::new(),
                        }
                    }
                    Err(reason) => EventOutcome::rejected(vehicle_id, seat, reason),
                }
            }
            ClientEvent::ExitVehicle => {
                let mut outcome = EventOutcome::default();
                if let Some(event) = self.vehicles.exit(player_id, current_vehicle, now_ms) {
                    outcome.broadcast.push(event);
                }
                if let Some(player) = self.player_mut(slot) {
                    player.vehicle_id = 0;
                    player.seat = 0;
                    player.flags &= !FLAG_IN_VEHICLE;
                }
                outcome
            }
            ClientEvent::Door { vehicle_id, doors } => EventOutcome {
                broadcast: self
                    .vehicles
                    .door(player_id, vehicle_id, doors)
                    .into_iter()
                    .collect(),
                reply: Vec::new(),
            },
            ClientEvent::Honk { vehicle_id, honk } => EventOutcome {
                broadcast: self
                    .vehicles
                    .honk(player_id, vehicle_id, honk)
                    .into_iter()
                    .collect(),
                reply: Vec::new(),
            },
            ClientEvent::Chat { .. } | ClientEvent::Ping { .. } => EventOutcome::default(),
        }
    }

    pub fn npc_claim(
        &mut self,
        slot: u32,
        claims: &[NpcClaim],
        server_ms: u64,
    ) -> Vec<NpcClaimReply> {
        let Some(position) = self.player_game_position(slot) else {
            return Vec::new();
        };
        self.npcs
            .claim(slot as u64 + 1, position, claims, server_ms)
    }

    pub fn npc_states(&mut self, slot: u32, batch: &NpcStateBatch, server_ms: u64) -> usize {
        self.npcs.apply_states(slot as u64 + 1, batch, server_ms)
    }

    pub fn npc_gone(&mut self, slot: u32, ids: &[u32]) -> Option<WorldEvent> {
        self.npcs.gone(slot as u64 + 1, ids)
    }

    pub fn npc_snapshot(&self, slot: u32, server_ms: u64) -> Option<NpcSnapshotBatch> {
        let position = self.player_game_position(slot)?;
        Some(self.npcs.snapshot_for(slot as u64 + 1, position, server_ms))
    }

    /// Timeouts and NPC ownership handover.
    pub fn maintain_npcs(&mut self, server_ms: u64) -> Vec<WorldEvent> {
        let positions = self.player_game_positions();
        self.npcs.maintain(&positions, None, server_ms)
    }

    pub fn sweep_vehicles(&mut self, now_ms: u64, connected: &HashSet<u64>) -> Vec<WorldEvent> {
        self.vehicles.sweep(now_ms, connected)
    }

    /// Vehicles near one player, for a late-join Welcome burst.
    pub fn vehicle_snapshots_near(
        &self,
        slot: u32,
        radius_m: f32,
        cap: usize,
        now_ms: u64,
    ) -> Vec<VehicleSnapshot> {
        let Some(player) = self.get(slot) else {
            return Vec::new();
        };
        self.vehicles.snapshots_near(
            to_game_position(player.pos),
            radius_m,
            cap,
            player.vehicle_id,
            now_ms,
        )
    }

    pub fn tick(&mut self) {
        self.tick += 1;
    }

    pub fn rebuild_grid(&mut self) {
        for cell in self.grid.iter_mut() {
            cell.clear();
        }
        for slot in &self.active {
            let Some(p) = self.players[*slot as usize].as_ref() else {
                continue;
            };
            let (cx, cz) = cell_of(p.pos[0], p.pos[2]);
            self.grid[cz * GRID_DIM + cx].push(*slot);
        }
    }

    /// Immutable copy for the sender threads. The packet thread keeps the
    /// authoritative world; senders only read this frame, so no locks exist
    /// on the 20 Hz send path.
    pub fn frame(&self, now_ms: u64) -> Frame {
        Frame {
            tick: self.tick,
            players: self.players.clone(),
            active: self.active.clone(),
            grid: self.grid.clone(),
            vehicles: self.vehicles.all_snapshots(now_ms),
        }
    }

    pub fn snapshot_into(
        &self,
        slot: u32,
        radius_m: f32,
        cap: usize,
        now_ms: u64,
        out: &mut Vec<u8>,
    ) -> bool {
        snapshot_from(
            &self.players,
            &self.grid,
            self.tick,
            slot,
            radius_m,
            cap,
            now_ms,
            out,
        )
    }

    pub fn nearby(&self, slot: u32, radius_m: f32, cap: usize) -> Vec<&PlayerView> {
        nearby_from(&self.players, &self.grid, slot, radius_m, cap)
    }

    pub fn snapshot_view(
        &self,
        slot: u32,
        radius_m: f32,
        cap: usize,
        now_ms: u64,
    ) -> Option<Snapshot> {
        let mut bytes = Vec::with_capacity(1024);
        if !self.snapshot_into(slot, radius_m, cap, now_ms, &mut bytes) {
            return None;
        }
        Snapshot::decode(&bytes).ok()
    }
}

pub struct Frame {
    pub tick: u64,
    players: Vec<Option<PlayerView>>,
    active: Vec<u32>,
    grid: Vec<Vec<u32>>,
    vehicles: Vec<VehicleSnapshot>,
}

impl Frame {
    pub fn active(&self) -> &[u32] {
        &self.active
    }

    pub fn get(&self, slot: u32) -> Option<&PlayerView> {
        self.players.get(slot as usize).and_then(|p| p.as_ref())
    }

    pub fn snapshot_into(
        &self,
        slot: u32,
        radius_m: f32,
        cap: usize,
        now_ms: u64,
        out: &mut Vec<u8>,
    ) -> bool {
        snapshot_from(
            &self.players,
            &self.grid,
            self.tick,
            slot,
            radius_m,
            cap,
            now_ms,
            out,
        )
    }

    pub fn nearby(&self, slot: u32, radius_m: f32, cap: usize) -> Vec<&PlayerView> {
        nearby_from(&self.players, &self.grid, slot, radius_m, cap)
    }

    /// Build the compact snapshot as a value, for delta encoding and for an
    /// optional compression pass. It uses the same ordering and quantisation
    /// as [`Frame::snapshot_into`].
    pub fn snapshot_view(
        &self,
        slot: u32,
        radius_m: f32,
        cap: usize,
        now_ms: u64,
    ) -> Option<crate::proto::Snapshot> {
        let me = self.get(slot)?;
        let mut entities = Vec::with_capacity(cap.min(crate::proto::MAX_ENTITIES));
        let reach = (radius_m / CELL_M).ceil() as i32 + 1;
        let (cx, cz) = cell_of(me.pos[0], me.pos[2]);
        'outer: for gz in (cz as i32 - reach)..=(cz as i32 + reach) {
            if gz < 0 || gz >= GRID_DIM as i32 {
                continue;
            }
            for gx in (cx as i32 - reach)..=(cx as i32 + reach) {
                if gx < 0 || gx >= GRID_DIM as i32 {
                    continue;
                }
                for other in &self.grid[gz as usize * GRID_DIM + gx as usize] {
                    if *other == slot {
                        continue;
                    }
                    let Some(p) = self.players[*other as usize].as_ref() else {
                        continue;
                    };
                    let dx = p.pos[0] - me.pos[0];
                    let dy = p.pos[1] - me.pos[1];
                    let dz = p.pos[2] - me.pos[2];
                    if dx * dx + dz * dz > radius_m * radius_m {
                        continue;
                    }
                    entities.push(crate::proto::Entity {
                        slot: *other as u16,
                        dx: crate::proto::quantize_cm(dx),
                        dy: crate::proto::quantize_cm(dy),
                        dz: crate::proto::quantize_cm(dz),
                        yaw: crate::proto::quantize_yaw(p.yaw),
                        flags: gait(p.flags),
                    });
                    if entities.len() >= cap.min(crate::proto::MAX_ENTITIES) {
                        break 'outer;
                    }
                }
            }
        }
        Some(crate::proto::Snapshot {
            tick: self.tick as u32,
            server_ms: now_ms,
            self_pos: me.pos,
            entities,
        })
    }

    /// Vehicles near the receiver, nearest first and capped. The receiver's own
    /// vehicle is pinned first. Positions are protocol-8 (x/y ground, z up).
    pub fn nearby_vehicles(
        &self,
        origin: Vec3,
        radius_m: f32,
        cap: usize,
        own_vehicle: u64,
    ) -> Vec<VehicleSnapshot> {
        let r2 = radius_m * radius_m;
        let mut near: Vec<(f32, &VehicleSnapshot)> = self
            .vehicles
            .iter()
            .filter(|vehicle| {
                vehicle.id == own_vehicle || vehicle.position.distance_sq(origin) <= r2
            })
            .map(|vehicle| {
                let rank = if vehicle.id == own_vehicle {
                    f32::NEG_INFINITY
                } else {
                    vehicle.position.distance_sq(origin)
                };
                (rank, vehicle)
            })
            .collect();
        near.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.id.cmp(&b.1.id)));
        near.truncate(cap);
        near.into_iter()
            .map(|(_, vehicle)| vehicle.clone())
            .collect()
    }
}

#[allow(clippy::too_many_arguments)]
fn snapshot_from(
    players: &[Option<PlayerView>],
    grid: &[Vec<u32>],
    tick: u64,
    slot: u32,
    radius_m: f32,
    cap: usize,
    now_ms: u64,
    out: &mut Vec<u8>,
) -> bool {
    let Some(me) = players.get(slot as usize).and_then(|p| p.as_ref()) else {
        out.clear();
        return false;
    };
    out.clear();
    out.push(proto::KIND_SNAPSHOT);
    out.extend_from_slice(&(tick as u32).to_le_bytes());
    out.extend_from_slice(&now_ms.to_le_bytes());
    for v in me.pos {
        out.extend_from_slice(&v.to_le_bytes());
    }
    let count_at = out.len();
    out.push(0);
    let mut count = 0usize;
    let reach = (radius_m / CELL_M).ceil() as i32 + 1;
    let (cx, cz) = cell_of(me.pos[0], me.pos[2]);
    'outer: for gz in (cz as i32 - reach)..=(cz as i32 + reach) {
        if gz < 0 || gz >= GRID_DIM as i32 {
            continue;
        }
        for gx in (cx as i32 - reach)..=(cx as i32 + reach) {
            if gx < 0 || gx >= GRID_DIM as i32 {
                continue;
            }
            for other in &grid[gz as usize * GRID_DIM + gx as usize] {
                if *other == slot {
                    continue;
                }
                let Some(p) = players[*other as usize].as_ref() else {
                    continue;
                };
                let dx = p.pos[0] - me.pos[0];
                let dy = p.pos[1] - me.pos[1];
                let dz = p.pos[2] - me.pos[2];
                if dx * dx + dz * dz > radius_m * radius_m {
                    continue;
                }
                let entity = Entity {
                    slot: *other as u16,
                    dx: proto::quantize_cm(dx),
                    dy: proto::quantize_cm(dy),
                    dz: proto::quantize_cm(dz),
                    yaw: proto::quantize_yaw(p.yaw),
                    flags: gait(p.flags),
                };
                out.extend_from_slice(&(entity.slot | 0x8000).to_le_bytes());
                out.extend_from_slice(&entity.dx.to_le_bytes());
                out.extend_from_slice(&entity.dy.to_le_bytes());
                out.extend_from_slice(&entity.dz.to_le_bytes());
                out.extend_from_slice(&entity.yaw.to_le_bytes());
                out.push(entity.flags);
                count += 1;
                if count >= cap.min(proto::MAX_ENTITIES) {
                    break 'outer;
                }
            }
        }
    }
    out[count_at] = count as u8;
    true
}

fn nearby_from<'a>(
    players: &'a [Option<PlayerView>],
    grid: &[Vec<u32>],
    slot: u32,
    radius_m: f32,
    cap: usize,
) -> Vec<&'a PlayerView> {
    let Some(me) = players.get(slot as usize).and_then(|p| p.as_ref()) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(cap.min(64));
    let reach = (radius_m / CELL_M).ceil() as i32 + 1;
    let (cx, cz) = cell_of(me.pos[0], me.pos[2]);
    'outer: for gz in (cz as i32 - reach)..=(cz as i32 + reach) {
        if gz < 0 || gz >= GRID_DIM as i32 {
            continue;
        }
        for gx in (cx as i32 - reach)..=(cx as i32 + reach) {
            if gx < 0 || gx >= GRID_DIM as i32 {
                continue;
            }
            for other in &grid[gz as usize * GRID_DIM + gx as usize] {
                if *other == slot {
                    continue;
                }
                let Some(p) = players[*other as usize].as_ref() else {
                    continue;
                };
                let dx = p.pos[0] - me.pos[0];
                let dz = p.pos[2] - me.pos[2];
                if dx * dx + dz * dz > radius_m * radius_m {
                    continue;
                }
                out.push(p);
                if out.len() >= cap {
                    break 'outer;
                }
            }
        }
    }
    out
}

fn cell_of(x: f32, z: f32) -> (usize, usize) {
    let cx = (((x + WORLD_HALF_M) / CELL_M).floor() as i32).clamp(0, GRID_DIM as i32 - 1) as usize;
    let cz = (((z + WORLD_HALF_M) / CELL_M).floor() as i32).clamp(0, GRID_DIM as i32 - 1) as usize;
    (cx, cz)
}

/// Compact gait for the 1-byte entity flags. The full 32-bit flags stay in the
/// authoritative world and in protocol 8; this is only the render hint.
pub fn gait(flags: u32) -> u8 {
    const TABLE: [(u32, u8); 9] = [
        (32, 9),
        (256, 1),
        (512, 2),
        (1024, 3),
        (2048, 4),
        (4096, 5),
        (8192, 6),
        (16384, 7),
        (32768, 8),
    ];
    for (bit, value) in TABLE {
        if flags & bit != 0 {
            return value;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(seq: u32, x: f32, z: f32) -> Input {
        Input {
            seq,
            x,
            y: 0.0,
            z,
            yaw: 0.0,
            pitch: 0.0,
            flags: 1,
        }
    }

    #[test]
    fn nearby_is_radius_limited_and_self_excluded() {
        let mut world = World::new();
        assert!(world.set_input(0, "a", &input(1, 0.0, 0.0), 1000));
        assert!(world.set_input(1, "b", &input(1, 20.0, 0.0), 1000));
        assert!(world.set_input(2, "c", &input(1, 200.0, 0.0), 1000));
        world.rebuild_grid();
        let snap = world.snapshot_view(0, 60.0, 24, 1010).unwrap();
        assert_eq!(snap.entities.len(), 1);
        assert_eq!(snap.entities[0].slot, 1);
        assert_eq!(snap.self_pos, [0.0, 0.0, 0.0]);
    }

    #[test]
    fn impossible_move_is_rejected() {
        let mut world = World::new();
        assert!(world.set_input(0, "a", &input(1, 0.0, 0.0), 1000));
        assert!(!world.set_input(0, "a", &input(2, 500.0, 0.0), 1010));
        assert_eq!(world.get(0).unwrap().pos[0], 0.0);
    }

    #[test]
    fn input_rejection_reasons_are_distinct() {
        let mut world = World::new();
        let mut nan = input(1, 0.0, 0.0);
        nan.x = f32::NAN;
        assert_eq!(
            world.set_input_detail(0, "a", &nan, 1000),
            Err(InputRejection::NonFinite)
        );
        assert_eq!(
            world.set_input_detail(0, "a", &input(1, 200_000.0, 0.0), 1000),
            Err(InputRejection::OutOfBounds)
        );
        assert_eq!(
            world.set_input_detail(SLOT_COUNT as u32, "a", &input(1, 0.0, 0.0), 1000),
            Err(InputRejection::InvalidSlot)
        );
        assert!(world.set_input(0, "a", &input(1, 0.0, 0.0), 1000));
        assert_eq!(
            world.set_input_detail(0, "a", &input(2, 500.0, 0.0), 1010),
            Err(InputRejection::ImpossibleMove)
        );
    }

    #[test]
    fn seated_player_may_snap_to_vehicle() {
        let mut world = World::new();
        assert!(world.set_input(0, "a", &input(1, 0.0, 0.0), 1000));
        let _ = world.vehicles.claim(
            1,
            Vec3::default(),
            7,
            0xabc,
            Vec3::new(10.0, 0.0, 7.0),
            crate::proto8::Quat::IDENTITY,
            0,
            1000,
        );
        assert!(world.vehicles.seat_of(1).is_some());
        assert!(world.set_input(0, "a", &input(2, 10.0, 7.0), 1001));
        assert_eq!(world.get(0).unwrap().pos[0], 10.0);
        assert_eq!(world.get(0).unwrap().pos[2], 7.0);
    }

    #[test]
    fn seated_player_far_from_vehicle_is_rejected() {
        let mut world = World::new();
        assert!(world.set_input(0, "a", &input(1, 0.0, 0.0), 1000));
        let _ = world.vehicles.claim(
            1,
            Vec3::default(),
            7,
            0xabc,
            Vec3::new(10.0, 0.0, 0.0),
            crate::proto8::Quat::IDENTITY,
            0,
            1000,
        );
        assert!(world.vehicles.seat_of(1).is_some());
        assert_eq!(
            world.set_input_detail(0, "a", &input(2, 500.0, 0.0), 1001),
            Err(InputRejection::ImpossibleMove)
        );
    }

    #[test]
    fn cap_bounds_a_snapshot() {
        let mut world = World::new();
        assert!(world.set_input(0, "a", &input(1, 0.0, 0.0), 1000));
        for slot in 1..=40u32 {
            assert!(world.set_input(slot, "b", &input(1, 5.0, 5.0), 1000));
        }
        world.rebuild_grid();
        let snap = world.snapshot_view(0, 60.0, 10, 1001).unwrap();
        assert_eq!(snap.entities.len(), 10);
    }

    #[test]
    fn full_world_grid_rebuild_is_bounded() {
        let mut world = World::new();
        for slot in 0..SLOT_COUNT as u32 {
            let x = ((slot % 40) as f32) * 50.0 - 1000.0;
            let z = (((slot / 40) % 40) as f32) * 50.0 - 1000.0;
            assert!(world.set_input(slot, "p", &input(1, x, z), 1000));
        }
        world.rebuild_grid();
        let snap = world.snapshot_view(0, 60.0, 24, 1001).unwrap();
        assert!(snap.entities.len() <= 24);
    }

    #[test]
    fn frame_matches_world_snapshot() {
        let mut world = World::new();
        assert!(world.set_input(0, "a", &input(1, 0.0, 0.0), 1000));
        assert!(world.set_input(1, "b", &input(1, 10.0, 0.0), 1000));
        world.rebuild_grid();
        let frame = world.frame(1001);
        let mut a = Vec::new();
        let mut b = Vec::new();
        assert!(world.snapshot_into(0, 60.0, 24, 1000, &mut a));
        assert!(frame.snapshot_into(0, 60.0, 24, 1000, &mut b));
        assert_eq!(a, b);
    }

    #[test]
    fn leave_emits_player_left() {
        let mut world = World::new();
        assert!(world.set_input(0, "Alpha", &input(1, 0.0, 0.0), 1000));
        let events = world.leave(0, 1000, 1000);
        assert!(events.iter().any(|event| match event {
            WorldEvent::PlayerLeft { player_id, name } => *player_id == 1 && name == "Alpha",
            _ => false,
        }));
    }

    #[test]
    fn leave_many_removes_all_and_emits_each_left() {
        let mut world = World::new();
        for slot in 0..3u32 {
            assert!(world.set_input(slot, "p", &input(1, slot as f32 * 5.0, 0.0), 1000));
        }
        let events = world.leave_many(&[0, 1, 2], 1000, 1000);
        assert_eq!(world.count(), 0);
        for id in 1..=3u64 {
            assert!(events.iter().any(|event| match event {
                WorldEvent::PlayerLeft { player_id, .. } => *player_id == id,
                _ => false,
            }));
        }
    }
}
