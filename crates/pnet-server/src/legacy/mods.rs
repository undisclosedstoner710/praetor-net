//! Server-side world mods. A mod is data-only: it can add welcome text and
//! spawn vehicles at fixed world coordinates. It cannot execute native code or
//! change the server's moderation policy.

use serde::Deserialize;
use std::fs;
use std::path::Path;
use tracing::warn;

#[derive(Clone, Debug, Deserialize)]
pub struct ModManifest {
    pub name: String,
    #[serde(default)]
    pub welcome: Option<String>,
    #[serde(default)]
    pub vehicles: Vec<ModVehicleSpawn>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ModVehicleSpawn {
    /// Full 64-bit title model key: a JSON number, or a hex string such as
    /// "65a46d35b8a9cfad" (the spelling the adapter logs use).
    #[serde(deserialize_with = "model_key")]
    pub model: u64,
    pub x: f32,
    pub y: f32,
    pub z: f32,
}

fn model_key<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Number(u64),
        Text(String),
    }
    match Raw::deserialize(deserializer)? {
        Raw::Number(value) => Ok(value),
        Raw::Text(text) => crate::protocol::parse_model_key(&text)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid model key {text:?}"))),
    }
}

pub fn load(dir: &Path) -> Vec<ModManifest> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut mods = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        match serde_json::from_str::<ModManifest>(&text) {
            Ok(manifest) => {
                tracing::info!("loaded server mod {}", manifest.name);
                mods.push(manifest);
            }
            Err(err) => warn!("ignoring {}: {err}", path.display()),
        }
    }
    mods
}
