//! Loopback-only, bearer-token admin API.
//!
//! The API never returns or logs player IP addresses. The server is authoritative
//! for every kick, ban, join policy change and economy mutation.

use crate::auth;
use crate::database::Database;
use crate::protocol::Vec3;
use crate::state::Core;
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::{create_dir_all, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tiny_http::{Header, Method, Request, Response, Server};

#[derive(Clone, Debug)]
pub struct AdminConfig {
    pub bind: String,
    pub port: u16,
    pub token: String,
    pub audit_path: PathBuf,
}

#[derive(Serialize)]
struct AuditEntry {
    timestamp_ms: u64,
    action: String,
    target: String,
    reason: String,
}

pub fn start(
    core: Arc<Mutex<Core>>,
    config: AdminConfig,
    auth_db: Option<Database>,
    session_cache: Option<Arc<Mutex<auth::SessionCache>>>,
) -> std::io::Result<thread::JoinHandle<()>> {
    let server = Server::http(format!("{}:{}", config.bind, config.port))
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::AddrInUse, e.to_string()))?;
    tracing::info!(
        "admin API listening on http://{}:{} (loopback/bearer-token)",
        config.bind,
        config.port
    );
    Ok(thread::spawn(move || {
        let mut auth_attempts: HashMap<String, (Instant, u32)> = HashMap::new();
        for request in server.incoming_requests() {
            handle(
                request,
                &core,
                &config,
                auth_db.as_ref(),
                session_cache.as_ref(),
                &mut auth_attempts,
            );
        }
    }))
}

fn handle(
    mut request: Request,
    core: &Arc<Mutex<Core>>,
    config: &AdminConfig,
    auth_db: Option<&Database>,
    session_cache: Option<&Arc<Mutex<auth::SessionCache>>>,
    auth_attempts: &mut HashMap<String, (Instant, u32)>,
) {
    let method = request.method().clone();
    let path = request.url().split('?').next().unwrap_or("").to_string();

    // Public account routes. The admin token is not needed here, but the
    // server must have a database and each IP gets a small attempt budget.
    if method == Method::Post
        && matches!(
            path.as_str(),
            "/v1/auth/register" | "/v1/auth/login" | "/v1/auth/refresh"
        )
    {
        let (Some(database), Some(session_cache)) = (auth_db, session_cache) else {
            respond(
                request,
                503,
                json!({"ok": false, "error": "account storage is not configured"}),
            );
            return;
        };
        let client = request
            .headers()
            .iter()
            .find(|header| header.field.equiv("X-Real-IP"))
            .map(|header| header.value.as_str().to_string())
            .or_else(|| {
                request
                    .remote_addr()
                    .map(|address| address.ip().to_string())
            })
            .unwrap_or_else(|| "unknown".to_string());
        if !auth_allowed(auth_attempts, &client) {
            respond(
                request,
                429,
                json!({"ok": false, "error": "too many attempts; wait a minute"}),
            );
            return;
        }
        let mut body = String::new();
        if request
            .as_reader()
            .take(8192)
            .read_to_string(&mut body)
            .is_err()
        {
            respond(request, 400, json!({"ok": false, "error": "invalid body"}));
            return;
        }
        let value: Value = if body.trim().is_empty() {
            json!({})
        } else {
            match serde_json::from_str(&body) {
                Ok(value) => value,
                Err(_) => {
                    respond(request, 400, json!({"ok": false, "error": "invalid json"}));
                    return;
                }
            }
        };
        let old_token = if path == "/v1/auth/refresh" {
            bearer_token(&request)
        } else {
            None
        };
        let result = match path.as_str() {
            "/v1/auth/register" => {
                let username = value.get("username").and_then(Value::as_str).unwrap_or("");
                let password = value.get("password").and_then(Value::as_str).unwrap_or("");
                let display = value
                    .get("displayName")
                    .and_then(Value::as_str)
                    .filter(|name| !name.trim().is_empty())
                    .unwrap_or(username);
                auth::register(database, username, password, display)
            }
            "/v1/auth/login" => {
                let username = value.get("username").and_then(Value::as_str).unwrap_or("");
                let password = value.get("password").and_then(Value::as_str).unwrap_or("");
                auth::login(database, username, password)
            }
            _ => match old_token.clone() {
                Some(token) => auth::refresh(database, &token),
                None => {
                    respond(
                        request,
                        401,
                        json!({"ok": false, "error": "missing session token"}),
                    );
                    return;
                }
            },
        };
        match result {
            Ok(session) => {
                {
                    let mut cache = session_cache.lock();
                    if let Some(old_token) = &old_token {
                        cache.remove(old_token);
                    }
                    cache.insert(&session);
                }
                respond(
                    request,
                    200,
                    json!({
                        "ok": true,
                        "token": session.token,
                        "username": session.username,
                        "displayName": session.display_name,
                        "expiresAt": session.expires_at_ms,
                    }),
                )
            }
            Err(error) => respond(
                request,
                error.status(),
                json!({"ok": false, "error": error.message()}),
            ),
        }
        return;
    }

    let authorized = request.headers().iter().any(|h| {
        h.field.equiv("Authorization") && h.value.as_str() == format!("Bearer {}", config.token)
    });
    if !authorized {
        respond(request, 401, json!({"ok": false, "error": "unauthorized"}));
        return;
    }

    let mut body = String::new();
    if method == Method::Post {
        if request.as_reader().read_to_string(&mut body).is_err() {
            respond(request, 400, json!({"ok": false, "error": "invalid body"}));
            return;
        }
    }
    let value: Value = if body.trim().is_empty() {
        json!({})
    } else {
        match serde_json::from_str(&body) {
            Ok(value) => value,
            Err(_) => {
                respond(request, 400, json!({"ok": false, "error": "invalid json"}));
                return;
            }
        }
    };

    if method == Method::Get && path == "/v1/health" {
        let core = core.lock();
        respond(
            request,
            200,
            json!({
                "ok": true,
                "server": core.server_name,
                "players": core.player_count(),
                "vehicles": core.vehicle_count(),
                "tick": core.current_tick(),
                "protocol": crate::protocol::PROTOCOL_VERSION,
                "npcs": core.npc_count(),
                "npc": core.npc_stats(),
                "anticheat": core.stats(),
            }),
        );
        return;
    }

    if method == Method::Get && path == "/v1/joins" {
        let core = core.lock();
        respond(
            request,
            200,
            json!({
                "ok": true,
                "allowlist_only": core.allowlist_only(),
                "allowed": core.allowed_name_count(),
                "blocked": core.blocked_name_count(),
            }),
        );
        return;
    }

    if method == Method::Get && path == "/v1/audit" {
        let limit = request
            .url()
            .split_once("lines=")
            .and_then(|(_, value)| value.split('&').next())
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(50)
            .clamp(1, 200);
        respond(
            request,
            200,
            json!({"ok": true, "entries": audit_tail(&config.audit_path, limit)}),
        );
        return;
    }

    if method == Method::Get && path == "/v1/players" {
        let core = core.lock();
        respond(
            request,
            200,
            json!({"ok": true, "players": core.players_view()}),
        );
        return;
    }

    if method == Method::Get && path == "/v1/characters" {
        let core = core.lock();
        match core.character_rows(200) {
            Ok(characters) => respond(request, 200, json!({"ok": true, "characters": characters})),
            Err(error) => respond(request, 503, json!({"ok": false, "error": error})),
        }
        return;
    }

    if method == Method::Get && path == "/v1/vehicles" {
        let core = core.lock();
        respond(
            request,
            200,
            json!({"ok": true, "vehicles": core.vehicle_snapshots()}),
        );
        return;
    }

    if method == Method::Post {
        if let Some(id) = path
            .strip_prefix("/v1/players/")
            .and_then(|rest| rest.strip_suffix("/kick"))
            .and_then(|id| id.parse::<u64>().ok())
        {
            let reason = reason_from(&value);
            let ok = core.lock().admin_kick(id);
            audit(config, "kick", id.to_string(), &reason);
            respond(request, if ok { 200 } else { 404 }, json!({"ok": ok}));
            return;
        }
        if let Some(id) = path
            .strip_prefix("/v1/players/")
            .and_then(|rest| rest.strip_suffix("/ban"))
            .and_then(|id| id.parse::<u64>().ok())
        {
            let reason = reason_from(&value);
            let ok = core.lock().admin_ban(id);
            audit(config, "ban", id.to_string(), &reason);
            respond(request, if ok { 200 } else { 404 }, json!({"ok": ok}));
            return;
        }
        if path == "/v1/joins/allow" || path == "/v1/joins/block" {
            let Some(name) = value.get("name").and_then(Value::as_str) else {
                respond(request, 400, json!({"ok": false, "error": "name required"}));
                return;
            };
            let allowed = path.ends_with("allow");
            let ok = if allowed {
                core.lock().admin_allow(name)
            } else {
                core.lock().admin_block(name)
            };
            audit(
                config,
                if allowed { "join_allow" } else { "join_block" },
                name.to_string(),
                &reason_from(&value),
            );
            respond(request, if ok { 200 } else { 400 }, json!({"ok": ok}));
            return;
        }
        if path == "/v1/joins/allowlist-mode" {
            let enabled = value
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            core.lock().set_allowlist_only(enabled);
            audit(
                config,
                "allowlist_mode",
                enabled.to_string(),
                "admin toggle",
            );
            respond(request, 200, json!({"ok": true, "enabled": enabled}));
            return;
        }
        if path == "/v1/vehicles/spawn" {
            let model = value
                .get("model")
                .and_then(|model| {
                    model
                        .as_u64()
                        .or_else(|| model.as_str().and_then(crate::protocol::parse_model_key))
                })
                .unwrap_or(0);
            let position = value
                .get("position")
                .map(|p| Vec3 {
                    x: p.get("x").and_then(Value::as_f64).unwrap_or(0.0) as f32,
                    y: p.get("y").and_then(Value::as_f64).unwrap_or(0.0) as f32,
                    z: p.get("z").and_then(Value::as_f64).unwrap_or(0.0) as f32,
                })
                .unwrap_or_default();
            let vehicle = core.lock().spawn_vehicle(model, position);
            let ok = vehicle.is_some();
            if let Some(vehicle) = &vehicle {
                audit(
                    config,
                    "vehicle_spawn",
                    vehicle.id.to_string(),
                    &format!("model {model:016x}"),
                );
            }
            respond(
                request,
                if ok { 200 } else { 409 },
                json!({"ok": ok, "vehicle": vehicle}),
            );
            return;
        }
        if path == "/v1/economy/grant" {
            let Some(player_id) = value.get("playerId").and_then(Value::as_u64) else {
                respond(
                    request,
                    400,
                    json!({"ok": false, "error": "playerId required"}),
                );
                return;
            };
            let amount = value.get("amount").and_then(Value::as_i64).unwrap_or(0);
            let ok = core.lock().economy_grant(player_id, amount);
            audit(
                config,
                "economy_grant",
                player_id.to_string(),
                &format!("amount {amount}"),
            );
            respond(request, if ok { 200 } else { 400 }, json!({"ok": ok}));
            return;
        }
        if path == "/v1/economy/transfer" {
            let from = value.get("from").and_then(Value::as_u64).unwrap_or(0);
            let to = value.get("to").and_then(Value::as_u64).unwrap_or(0);
            let amount = value.get("amount").and_then(Value::as_i64).unwrap_or(0);
            let ok = core.lock().economy_transfer(from, to, amount);
            audit(
                config,
                "economy_transfer",
                format!("{from}->{to}"),
                &format!("amount {amount}"),
            );
            respond(request, if ok { 200 } else { 400 }, json!({"ok": ok}));
            return;
        }
    }

    respond(request, 404, json!({"ok": false, "error": "not found"}));
}

fn bearer_token(request: &Request) -> Option<String> {
    request
        .headers()
        .iter()
        .find(|header| header.field.equiv("Authorization"))
        .and_then(|header| header.value.as_str().strip_prefix("Bearer "))
        .map(|token| token.trim().to_string())
        .filter(|token| !token.is_empty())
}

/// Twenty account requests per minute per client address. The game server's
/// auth port is loopback-only; nginx supplies the real address in X-Real-IP.
fn auth_allowed(attempts: &mut HashMap<String, (Instant, u32)>, client: &str) -> bool {
    let now = Instant::now();
    if attempts.len() > 4096 {
        attempts.clear();
    }
    let entry = attempts.entry(client.to_string()).or_insert((now, 0));
    if now.duration_since(entry.0).as_secs() >= 60 {
        *entry = (now, 0);
    }
    entry.1 += 1;
    entry.1 <= 20
}

fn reason_from(value: &Value) -> String {
    value
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("admin action")
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect()
}

fn respond(request: Request, status: u16, value: Value) {
    let body = value.to_string();
    let header =
        Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).expect("static header");
    let response = Response::from_string(body)
        .with_status_code(status)
        .with_header(header);
    let _ = request.respond(response);
}

fn audit_tail(path: &std::path::Path, limit: usize) -> Vec<Value> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut entries: Vec<Value> = text
        .lines()
        .rev()
        .take(limit)
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    entries.reverse();
    entries
}

fn audit(config: &AdminConfig, action: &str, target: String, reason: &str) {
    let entry = AuditEntry {
        timestamp_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
        action: action.to_string(),
        target,
        reason: reason.to_string(),
    };
    if let Some(parent) = config.audit_path.parent() {
        let _ = create_dir_all(parent);
    }
    if let Ok(line) = serde_json::to_string(&entry) {
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&config.audit_path)
        {
            let _ = writeln!(file, "{line}");
        }
    }
}
