//! `pnet-server` — Praetor Net game server entry point.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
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
    /// Registry bearer token. Also read from PNET_MASTER_TOKEN.
    #[arg(long, default_value = "")]
    master_token: String,
    /// Public IP and UDP port written to the registry.
    #[arg(long)]
    public_address: Option<String>,
    #[arg(long, default_value = "Test-Praetor")]
    region: String,
    #[arg(long, default_value = "Praetor Net")]
    registry_name: String,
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
            Some(HeartbeatConfig {
                master_url,
                token,
                address,
                name: args.registry_name.clone(),
                region: args.region.clone(),
                interval_secs: args.master_interval,
            })
        }
        None => None,
    };
    let secret = crypto::load_secret(&args.key)?;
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
    };
    let server = Server::new(cfg, secret)?;
    let report = server.run()?;
    if args.quiet {
        println!("{}", serde_json::to_string(&report)?);
    }
    Ok(())
}
