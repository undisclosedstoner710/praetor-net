//! `pnet-server` — Praetor Net game server entry point.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use clap::{Parser, Subcommand};
use pnet_core::client::Protocol;
use pnet_core::crypto;
use pnet_core::server::{HeartbeatConfig, Server, ServerConfig};

#[derive(Parser)]
#[command(
    name = "pnet-server",
    version,
    about = "PRAETOR NET/1 — encrypted raw-UDP game server"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create server.key (secret) and server.pub (pinned by clients).
    Keygen {
        #[arg(long, default_value = "keys")]
        out: PathBuf,
    },
    /// Create join.token keys without rotating server.key.
    JoinKeygen {
        #[arg(long, default_value = "keys")]
        out: PathBuf,
    },
    /// Issue a signed, expiring join token. Print it to stdout.
    Token {
        #[arg(long, default_value = "keys/join.key")]
        join_key: PathBuf,
        /// Bind the token to this exact player name. Omit for a bearer token.
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value_t = 3600)]
        ttl_seconds: u64,
    },
    Serve(ServeArgs),
}

#[derive(clap::Args, Clone)]
struct ServeArgs {
    #[arg(long, default_value = "127.0.0.1")]
    bind: String,
    #[arg(long, default_value_t = pnet_core::server::DEFAULT_PORT)]
    port: u16,
    #[arg(long, default_value = "keys/server.key")]
    key: PathBuf,
    /// compact (high-scale sync) or game (full game-protocol bincode).
    #[arg(long, default_value = "compact")]
    protocol: String,
    #[arg(long, default_value_t = 8192)]
    sessions: usize,
    #[arg(long, default_value_t = 30)]
    tick_hz: u32,
    #[arg(long, default_value_t = 20)]
    snapshot_hz: u32,
    #[arg(long, default_value_t = 80.0)]
    radius: f32,
    #[arg(long, default_value_t = 24)]
    entities: usize,
    /// Protocol-8 vehicle interest radius and per-snapshot cap.
    #[arg(long, default_value_t = 450.0)]
    vehicle_radius: f32,
    #[arg(long, default_value_t = 48)]
    vehicles: usize,
    /// Parallel snapshot build+seal+send threads for this shard.
    #[arg(long, default_value_t = 8)]
    snap_threads: usize,
    #[arg(long, default_value_t = 8)]
    handshake_workers: usize,
    /// Per-IP handshake attempts per second. The loopback load test needs a
    /// high value; a public server should use 16–64.
    #[arg(long, default_value_t = 100_000)]
    hs_per_ip: u32,
    /// Stop after this many seconds and write the report. 0 runs forever.
    #[arg(long, default_value_t = 0)]
    seconds: u64,
    #[arg(long, default_value = "Praetor Net")]
    name: String,
    #[arg(long)]
    report: Option<PathBuf>,
    #[arg(long)]
    quiet: bool,
    /// Master registry base URL, for example http://127.0.0.1:39080.
    #[arg(long)]
    master_url: Option<String>,
    /// Ed25519 join-token verification key. Required on a public shard.
    #[arg(long)]
    join_public_key: Option<PathBuf>,
    /// Permit a non-loopback bind without a join token. Use only for a
    /// deliberate open test shard.
    #[arg(long)]
    allow_open: bool,
    /// Registry bearer token. Also read from PNET_MASTER_TOKEN.
    #[arg(long, default_value = "")]
    master_token: String,
    /// Official registry header. Also read from
    /// LEONIDAMP_MASTER_OFFICIAL_TOKEN. Leave empty for a community shard.
    #[arg(long, default_value = "")]
    master_official_token: String,
    /// Public IP and UDP port written to the registry.
    #[arg(long)]
    public_address: Option<String>,
    #[arg(long, default_value = "Test-Praetor")]
    region: String,
    #[arg(long, default_value = "Praetor Net")]
    registry_name: String,
    /// Version shown in the master list. Defaults to the pnet-server version.
    #[arg(long, default_value = env!("CARGO_PKG_VERSION"))]
    registry_version: String,
    /// Pinned public key written to the registry. Defaults to server.pub next
    /// to --key.
    #[arg(long)]
    public_key: Option<PathBuf>,
    #[arg(long, default_value_t = 30)]
    master_interval: u64,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Keygen { out } => {
            let (public, secret) = crypto::keygen(&out)?;
            println!("public: {}", public.display());
            println!("secret: {}", secret.display());
            println!("join public: {}", out.join("join.pub").display());
            println!("join secret: {}", out.join("join.key").display());
            Ok(())
        }
        Command::JoinKeygen { out } => {
            let (public, secret) = crypto::join_keygen(&out)?;
            println!("join public: {}", public.display());
            println!("join secret: {}", secret.display());
            Ok(())
        }
        Command::Token {
            join_key,
            name,
            ttl_seconds,
        } => {
            let key = crypto::load_join_secret(&join_key)?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            println!(
                "{}",
                pnet_core::join::issue(&key, name.as_deref(), ttl_seconds, now)?
            );
            Ok(())
        }
        Command::Serve(args) => run(args),
    }
}

fn run(args: ServeArgs) -> Result<()> {
    let protocol = Protocol::parse(&args.protocol)?;
    if args.sessions == 0 || args.sessions > pnet_core::world::SLOT_COUNT {
        bail!(
            "--sessions must be 1..={} (one shard = 8,192 slots)",
            pnet_core::world::SLOT_COUNT
        );
    }
    let heartbeat = match args.master_url.clone() {
        Some(master_url) => {
            let token = if args.master_token.trim().is_empty() {
                std::env::var("PNET_MASTER_TOKEN").unwrap_or_default()
            } else {
                args.master_token.clone()
            };
            if token.trim().is_empty() {
                bail!("--master-url needs --master-token or PNET_MASTER_TOKEN");
            }
            let address = args
                .public_address
                .clone()
                .context("--master-url needs --public-address (IP:port)")?;
            address
                .parse::<SocketAddr>()
                .context("--public-address must be an IP and port")?;
            let public_key_path = args
                .public_key
                .clone()
                .unwrap_or_else(|| args.key.with_file_name("server.pub"));
            let public_key = std::fs::read(&public_key_path)
                .with_context(|| format!("read pinned public key {}", public_key_path.display()))?;
            if public_key.len() != pnet_core::crypto::SERVER_PK_LEN {
                bail!(
                    "pinned public key must be {} bytes, got {}",
                    pnet_core::crypto::SERVER_PK_LEN,
                    public_key.len()
                );
            }
            let official_token = if args.master_official_token.trim().is_empty() {
                std::env::var("LEONIDAMP_MASTER_OFFICIAL_TOKEN").unwrap_or_default()
            } else {
                args.master_official_token.clone()
            };
            Some(HeartbeatConfig {
                master_url,
                token,
                address,
                name: args.registry_name.clone(),
                region: args.region.clone(),
                interval_secs: args.master_interval,
                official_token: (!official_token.trim().is_empty()).then_some(official_token),
                version: args.registry_version.clone(),
                transport: "pnet".into(),
                public_key: BASE64.encode(public_key),
            })
        }
        None => None,
    };
    let secret = crypto::load_secret(&args.key)?;
    let join_public_key = match &args.join_public_key {
        Some(path) => Some(crypto::load_join_public(path)?),
        None => None,
    };
    let loopback_bind = args
        .bind
        .parse::<IpAddr>()
        .map(|address| address.is_loopback())
        .unwrap_or(false);
    if !loopback_bind && join_public_key.is_none() && !args.allow_open {
        bail!(
            "a non-loopback bind needs --join-public-key PATH; use --allow-open only for a deliberate open test shard"
        );
    }
    let cfg = ServerConfig {
        bind: args.bind,
        port: args.port,
        max_sessions: args.sessions,
        tick_hz: args.tick_hz,
        snapshot_hz: args.snapshot_hz,
        protocol,
        radius_m: args.radius,
        max_entities: args.entities.min(pnet_core::proto::MAX_ENTITIES),
        vehicle_radius_m: args.vehicle_radius,
        max_vehicles: args.vehicles.min(pnet_core::game_protocol::MAX_VEHICLES),
        snapshot_threads: args.snap_threads,
        handshake_workers: args.handshake_workers,
        handshakes_per_ip: args.hs_per_ip,
        seconds: args.seconds,
        server_name: args.name,
        report: args.report,
        quiet: args.quiet,
        heartbeat,
        join_public_key,
    };
    let server = Server::new(cfg, secret)?;
    let report = server.run()?;
    if args.quiet {
        println!("{}", serde_json::to_string(&report)?);
    }
    Ok(())
}
