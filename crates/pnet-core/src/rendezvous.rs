//! Shard registry and rendezvous lookup.
//!
//! A client asks the registry for a region and a session budget. The registry
//! returns a healthy shard with enough free slots and the lowest load ratio.
//! The registry keeps no player state; shards register and heartbeat, and a
//! stale shard drops out after [`HEALTH_MS`].
//!
//! [`handle_http`] is a transport-neutral request handler. `pnet-server`
//! serves it on a loopback TCP port; tests call it directly.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::handoff::ShardId;

pub const HEALTH_MS: u64 = 30_000;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ShardEntry {
    pub id: ShardId,
    pub address: String,
    pub region: String,
    pub players: u32,
    pub max_players: u32,
    pub last_seen_ms: u64,
}

impl ShardEntry {
    fn is_valid(&self) -> bool {
        !self.address.is_empty()
            && self.address.len() <= 128
            && !self.region.is_empty()
            && self.region.len() <= 48
            && self.max_players > 0
            && self.players <= self.max_players
    }

    fn load(&self) -> f64 {
        self.players as f64 / self.max_players as f64
    }

    fn free(&self) -> u32 {
        self.max_players.saturating_sub(self.players)
    }
}

#[derive(Default)]
pub struct Registry {
    entries: HashMap<u32, ShardEntry>,
    unhealthy: HashSet<u32>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Add or replace a shard. A bad entry is rejected. Registration also
    /// counts as a heartbeat and makes the shard healthy again.
    pub fn register(&mut self, entry: ShardEntry) -> bool {
        if !entry.is_valid() {
            return false;
        }
        self.unhealthy.remove(&entry.id.0);
        self.entries.insert(entry.id.0, entry);
        true
    }

    /// Refresh a live shard. Returns false for an unknown id or a bad count;
    /// the entry is left as it was.
    pub fn heartbeat(&mut self, id: ShardId, players: u32, max_players: u32, now_ms: u64) -> bool {
        let Some(entry) = self.entries.get_mut(&id.0) else {
            return false;
        };
        if max_players == 0 || players > max_players {
            return false;
        }
        entry.players = players;
        entry.max_players = max_players;
        entry.last_seen_ms = now_ms;
        self.unhealthy.remove(&id.0);
        true
    }

    /// Pick a healthy shard in `region` with at least `wanted` free slots. The
    /// lowest load ratio wins; the shard id breaks ties deterministically.
    pub fn lookup(&self, region: &str, wanted: u32, now_ms: u64) -> Option<ShardEntry> {
        self.entries
            .values()
            .filter(|entry| entry.region == region)
            .filter(|entry| !self.unhealthy.contains(&entry.id.0))
            .filter(|entry| now_ms.saturating_sub(entry.last_seen_ms) <= HEALTH_MS)
            .filter(|entry| entry.free() >= wanted)
            .min_by(|left, right| {
                left.load()
                    .total_cmp(&right.load())
                    .then(left.id.0.cmp(&right.id.0))
            })
            .cloned()
    }

    /// Hide a shard from lookup without deleting its record. A later
    /// heartbeat or registration makes it healthy again.
    pub fn mark_unhealthy(&mut self, id: ShardId) -> bool {
        if !self.entries.contains_key(&id.0) {
            return false;
        }
        self.unhealthy.insert(id.0);
        true
    }

    /// Remove shards that have not sent a heartbeat within `timeout_ms`.
    pub fn prune(&mut self, now_ms: u64, timeout_ms: u64) -> usize {
        let before = self.entries.len();
        let entries = &mut self.entries;
        let unhealthy = &mut self.unhealthy;
        entries.retain(|id, entry| {
            let keep = now_ms.saturating_sub(entry.last_seen_ms) <= timeout_ms;
            if !keep {
                unhealthy.remove(id);
            }
            keep
        });
        before - self.entries.len()
    }

    pub fn get(&self, id: ShardId) -> Option<&ShardEntry> {
        self.entries.get(&id.0)
    }
}

/// Minimal HTTP-shaped handler used by `pnet-server rendezvous`.
///
/// Routes:
/// - `POST /v1/register` — JSON `ShardEntry`
/// - `POST /v1/heartbeat` — JSON `{ "id": u32, "players": u32, "max_players": u32 }`
/// - `GET /v1/lookup?region=X&wanted=N` — JSON `ShardEntry`
/// - `GET /v1/health` — `{ "ok": true, "shards": N }`
pub fn handle_http(
    method: &str,
    path: &str,
    body: &[u8],
    now_ms: u64,
    registry: &mut Registry,
) -> (u16, String) {
    let method = method.to_ascii_uppercase();
    let (route, query) = path.split_once('?').unwrap_or((path, ""));
    match (method.as_str(), route) {
        ("POST", "/v1/register") => {
            let Ok(mut entry) = serde_json::from_slice::<ShardEntry>(body) else {
                return (400, json_error("bad shard entry"));
            };
            entry.last_seen_ms = now_ms;
            if !registry.register(entry) {
                return (400, json_error("bad shard entry"));
            }
            (
                201,
                serde_json::json!({"ok": true, "shards": registry.len()}).to_string(),
            )
        }
        ("POST", "/v1/heartbeat") => {
            #[derive(Deserialize)]
            struct Heartbeat {
                id: u32,
                players: u32,
                max_players: u32,
            }
            let Ok(beat) = serde_json::from_slice::<Heartbeat>(body) else {
                return (400, json_error("bad heartbeat"));
            };
            if registry.heartbeat(ShardId(beat.id), beat.players, beat.max_players, now_ms) {
                (200, serde_json::json!({"ok": true}).to_string())
            } else {
                (404, json_error("unknown shard or bad counts"))
            }
        }
        ("GET", "/v1/lookup") => {
            let region = query_param(query, "region").unwrap_or_default();
            if region.is_empty() {
                return (400, json_error("region is required"));
            }
            let wanted = match query_param(query, "wanted") {
                Some(value) => match value.parse::<u32>() {
                    Ok(value) => value,
                    Err(_) => return (400, json_error("wanted must be a number")),
                },
                None => 1,
            };
            match registry.lookup(&region, wanted, now_ms) {
                Some(entry) => (
                    200,
                    serde_json::to_string(&entry).unwrap_or_else(|_| "{}".into()),
                ),
                None => (404, json_error("no shard with capacity")),
            }
        }
        ("GET", "/v1/health") => (
            200,
            serde_json::json!({"ok": true, "shards": registry.len()}).to_string(),
        ),
        (_, "/v1/register" | "/v1/heartbeat") => (405, json_error("method not allowed")),
        (_, "/v1/lookup" | "/v1/health") => (405, json_error("method not allowed")),
        _ => (404, json_error("not found")),
    }
}

fn json_error(message: &str) -> String {
    serde_json::json!({"error": message}).to_string()
}

fn query_param(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        if key != name {
            return None;
        }
        Some(percent_decode(value))
    })
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok();
                match hex.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
                    Some(byte) => {
                        out.push(byte);
                        index += 3;
                    }
                    None => {
                        out.push(bytes[index]);
                        index += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: u32, region: &str, players: u32, max_players: u32, now: u64) -> ShardEntry {
        ShardEntry {
            id: ShardId(id),
            address: format!("127.0.0.1:39{id:03}"),
            region: region.into(),
            players,
            max_players,
            last_seen_ms: now,
        }
    }

    #[test]
    fn lookup_picks_the_lowest_load_with_capacity() {
        let mut registry = Registry::new();
        assert!(registry.register(entry(1, "eu", 90, 100, 1_000)));
        assert!(registry.register(entry(2, "eu", 10, 100, 1_000)));
        assert!(registry.register(entry(3, "eu", 1, 2, 1_000)));
        assert!(registry.register(entry(4, "us", 0, 100, 1_000)));
        let chosen = registry.lookup("eu", 1, 1_001).unwrap();
        assert_eq!(chosen.id, ShardId(2));
        // Wanted 80 leaves only shard 2 (90 free); shard 3 has 1 free.
        let chosen = registry.lookup("eu", 80, 1_001).unwrap();
        assert_eq!(chosen.id, ShardId(2));
        assert!(registry.lookup("eu", 91, 1_001).is_none());
        assert_eq!(registry.lookup("us", 1, 1_001).unwrap().id, ShardId(4));
    }

    #[test]
    fn unhealthy_and_stale_shards_are_excluded() {
        let mut registry = Registry::new();
        assert!(registry.register(entry(1, "eu", 1, 100, 1_000)));
        assert!(registry.register(entry(2, "eu", 2, 100, 1_000)));
        assert!(registry.mark_unhealthy(ShardId(1)));
        assert_eq!(registry.lookup("eu", 1, 1_000).unwrap().id, ShardId(2));
        // A heartbeat makes shard 1 healthy again.
        assert!(registry.heartbeat(ShardId(1), 0, 100, 1_001));
        assert_eq!(registry.lookup("eu", 1, 1_001).unwrap().id, ShardId(1));
        // Stale entries drop out even without an explicit mark.
        assert!(registry.lookup("eu", 1, 1_001 + HEALTH_MS + 1).is_none());
    }

    #[test]
    fn prune_removes_stale_entries() {
        let mut registry = Registry::new();
        registry.register(entry(1, "eu", 0, 10, 1_000));
        registry.register(entry(2, "eu", 0, 10, 9_000));
        assert_eq!(registry.len(), 2);
        assert_eq!(registry.prune(10_000, 5_000), 1);
        assert_eq!(registry.len(), 1);
        assert!(registry.get(ShardId(2)).is_some());
    }

    #[test]
    fn registration_validates_and_heartbeat_counts() {
        let mut registry = Registry::new();
        assert!(!registry.register(entry(1, "eu", 10, 5, 1_000)));
        assert!(!registry.register(entry(1, "", 0, 5, 1_000)));
        assert!(registry.register(entry(1, "eu", 0, 5, 1_000)));
        assert!(!registry.heartbeat(ShardId(9), 0, 5, 1_000));
        assert!(!registry.heartbeat(ShardId(1), 6, 5, 1_000));
        assert!(registry.heartbeat(ShardId(1), 5, 5, 1_000));
        assert_eq!(registry.get(ShardId(1)).unwrap().players, 5);
    }

    #[test]
    fn http_register_heartbeat_lookup_and_health() {
        let mut registry = Registry::new();
        let body = serde_json::to_string(&entry(7, "eu", 5, 100, 1_000)).unwrap();
        let (status, reply) = handle_http(
            "POST",
            "/v1/register",
            body.as_bytes(),
            1_000,
            &mut registry,
        );
        assert_eq!(status, 201);
        assert!(reply.contains("\"ok\":true"));
        let beat = br#"{"id":7,"players":20,"max_players":100}"#;
        let (status, _) = handle_http("POST", "/v1/heartbeat", beat, 2_000, &mut registry);
        assert_eq!(status, 200);
        let (status, reply) = handle_http(
            "GET",
            "/v1/lookup?region=eu&wanted=50",
            b"",
            2_001,
            &mut registry,
        );
        assert_eq!(status, 200);
        let found: ShardEntry = serde_json::from_str(&reply).unwrap();
        assert_eq!(found.id, ShardId(7));
        assert_eq!(found.players, 20);
        let (status, _) = handle_http(
            "GET",
            "/v1/lookup?region=eu&wanted=90",
            b"",
            2_001,
            &mut registry,
        );
        assert_eq!(status, 404);
        let (status, reply) = handle_http("GET", "/v1/health", b"", 2_001, &mut registry);
        assert_eq!(status, 200);
        assert!(reply.contains("\"shards\":1"));
    }

    #[test]
    fn http_rejects_bad_requests() {
        let mut registry = Registry::new();
        assert_eq!(
            handle_http("POST", "/v1/register", b"not json", 0, &mut registry).0,
            400
        );
        assert_eq!(
            handle_http("GET", "/v1/lookup", b"", 0, &mut registry).0,
            400
        );
        assert_eq!(
            handle_http(
                "GET",
                "/v1/lookup?region=eu&wanted=x",
                b"",
                0,
                &mut registry
            )
            .0,
            400
        );
        assert_eq!(
            handle_http("POST", "/v1/lookup", b"", 0, &mut registry).0,
            405
        );
        assert_eq!(handle_http("GET", "/nope", b"", 0, &mut registry).0, 404);
    }

    #[test]
    fn http_lookup_decodes_the_region() {
        let mut registry = Registry::new();
        registry.register(entry(1, "eu west", 0, 10, 1_000));
        let (status, reply) = handle_http(
            "GET",
            "/v1/lookup?region=eu%20west",
            b"",
            1_000,
            &mut registry,
        );
        assert_eq!(status, 200);
        let found: ShardEntry = serde_json::from_str(&reply).unwrap();
        assert_eq!(found.region, "eu west");
    }
}
