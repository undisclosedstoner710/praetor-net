//! `pnet-load` — real UDP clients for the Praetor Net scale test.
//!
//! Every bot owns its own UDP socket and performs the real hybrid handshake.
//! It sends authoritative movement samples and checks that the snapshot's
//! echoed position matches what it sent, so a "connected" count cannot be
//! faked by a socket that never synchronised. Each bot also times its own
//! wait from the init send to the first Welcome the load loop reads, so the
//! wait for the next tick is part of the number.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use clap::Parser;
use pnet_core::client::{Client, Protocol};
use pnet_core::proto::Input;
use serde::Serialize;

#[derive(Parser)]
#[command(
    name = "pnet-load",
    version,
    about = "Real encrypted UDP client swarm for PRAETOR NET/1"
)]
struct Cli {
    #[arg(long, default_value = "127.0.0.1:39400")]
    server: String,
    #[arg(long, default_value = "keys/server.pub")]
    public_key: PathBuf,
    #[arg(long, default_value_t = 8000)]
    clients: usize,
    #[arg(long, default_value_t = 16)]
    threads: usize,
    #[arg(long, default_value_t = 30)]
    seconds: u64,
    #[arg(long, default_value = "compact")]
    protocol: String,
    /// Input samples per second per client.
    #[arg(long, default_value_t = 10)]
    rate: u64,
    /// Metres allowed between the last sent position and the server echo.
    #[arg(long, default_value_t = 3.0)]
    sync_radius: f32,
    /// WAN profile preset: cable, wan, lossy or mobile. Explicit loss and
    /// jitter flags override the preset.
    #[arg(long, default_value = "cable")]
    profile: String,
    /// Simulated packet loss in both directions, percent. Overrides --profile.
    #[arg(long)]
    loss_pct: Option<f64>,
    /// Simulated downstream jitter, milliseconds. Overrides --profile.
    #[arg(long)]
    jitter_ms: Option<u32>,
    /// Soak gate: minimum p05 per-client snapshot rate in Hz.
    #[arg(long, default_value_t = 15.0)]
    min_hz: f64,
    /// Soak gate: minimum percent of requested clients that must be synced.
    #[arg(long, default_value_t = 99.0)]
    min_sync_pct: f64,
    /// Signed join token. Use one with no name binding for a bot swarm.
    #[arg(long)]
    join_token: Option<String>,
    #[arg(long)]
    report: Option<PathBuf>,
    #[arg(long)]
    quiet: bool,
}

#[derive(Default)]
struct Live {
    connected: AtomicU64,
    welcomed: AtomicU64,
    synced: AtomicU64,
    peers: AtomicU64,
    snapshots: AtomicU64,
    inputs: AtomicU64,
}

struct Bot {
    client: Client,
    seq: u32,
    center: [f32; 2],
    phase: f32,
    next_send_ms: u64,
    ever_synced: bool,
    ever_peer: bool,
    handshake_started: Instant,
    handshake_ms: Option<u32>,
}

#[derive(Serialize, Default)]
struct LoadReport {
    protocol: String,
    version: String,
    clients_requested: usize,
    clients_created: usize,
    connected: u64,
    welcomed: u64,
    synced: u64,
    saw_peers: u64,
    total_snapshots: u64,
    total_inputs: u64,
    /// Bots that read a Welcome. The time runs from the init send to that
    /// Welcome, so the wait for the next load-loop tick is included.
    handshake_clients: u64,
    handshake_avg_ms: f64,
    handshake_p50_ms: u32,
    handshake_p95_ms: u32,
    handshake_max_ms: u32,
    rtt_avg_ms: f64,
    rtt_p50_ms: u32,
    rtt_p95_ms: u32,
    snapshot_hz: f64,
    /// 5th percentile of per-client snapshot rate across all created bots.
    snapshot_hz_p05: f64,
    /// Median per-client snapshot rate across all created bots.
    snapshot_hz_p50: f64,
    /// Created clients below the --min-hz soak gate.
    sessions_below_min_hz: u64,
    min_hz: f64,
    min_sync_pct: f64,
    /// Resident set size of the load process. Linux only; 0 elsewhere.
    rss_kb: u64,
    /// True when every soak gate passed.
    passed: bool,
    errors: u64,
    threads: usize,
    seconds: u64,
    rate_hz: u64,
    profile: String,
    sync_radius_m: f32,
    sim_loss_pct: f64,
    sim_jitter_ms: u32,
    wan_dropped: u64,
    wan_delayed: u64,
}

/// Packet loss and jitter presets. A soak run must name the profile it used,
/// so two reports with the same numbers are comparable.
fn profile_preset(name: &str) -> Result<(f64, u32)> {
    match name.to_ascii_lowercase().as_str() {
        "cable" => Ok((0.0, 0)),
        "wan" => Ok((2.0, 20)),
        "lossy" => Ok((5.0, 30)),
        "mobile" => Ok((5.0, 50)),
        other => bail!("unknown --profile '{other}' (cable|wan|lossy|mobile)"),
    }
}

fn rss_kb() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(value) = line.strip_prefix("VmRSS:") {
                    return value
                        .split_whitespace()
                        .next()
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(0);
                }
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let protocol = Protocol::parse(&cli.protocol)?;
    let (preset_loss, preset_jitter) = profile_preset(&cli.profile)?;
    let loss_pct = cli.loss_pct.unwrap_or(preset_loss);
    let jitter_ms = cli.jitter_ms.unwrap_or(preset_jitter);
    if !(0.0..=100.0).contains(&loss_pct) {
        bail!("--loss-pct must be 0..=100, got {loss_pct}");
    }
    if cli.min_sync_pct > 100.0 {
        bail!("--min-sync-pct must be 0..=100, got {}", cli.min_sync_pct);
    }
    let pk = pnet_core::crypto::load_public(&cli.public_key)?;
    let server: SocketAddr = cli
        .server
        .parse()
        .with_context(|| format!("bad --server {}", cli.server))?;
    let threads = cli.threads.clamp(1, 64).min(cli.clients.max(1));
    let base = cli.clients / threads;
    let rem = cli.clients % threads;
    let barrier = Arc::new(Barrier::new(threads + 1));
    let live = Arc::new(Live::default());
    let mut workers = Vec::new();
    let config = Arc::new(Config {
        pk,
        server,
        protocol,
        seconds: cli.seconds,
        rate: cli.rate,
        base,
        rem,
        sync_radius: cli.sync_radius,
        loss_pct,
        jitter_ms,
        join_token: cli.join_token.clone(),
        quiet: cli.quiet,
    });

    for index in 0..threads {
        let cfg = config.clone();
        let barrier = barrier.clone();
        let live = live.clone();
        workers.push(
            thread::Builder::new()
                .name(format!("pnet-load-{index}"))
                .spawn(move || run_thread(cfg, barrier, live, index))?,
        );
    }

    barrier.wait();
    let started = Instant::now();
    if !cli.quiet {
        println!(
            "{}",
            serde_json::json!({
                "event": "start",
                "clients": cli.clients,
                "threads": threads,
                "protocol": cli.protocol,
                "server": cli.server,
                "seconds": cli.seconds,
                "profile": cli.profile,
                "loss_pct": loss_pct,
                "jitter_ms": jitter_ms,
            })
        );
    }
    while started.elapsed() < Duration::from_secs(cli.seconds) {
        thread::sleep(Duration::from_millis(1000));
        if !cli.quiet {
            println!(
                "{}",
                serde_json::json!({
                    "event": "live",
                    "t_ms": started.elapsed().as_millis() as u64,
                    "welcomed": live.welcomed.load(Ordering::Relaxed),
                    "connected": live.connected.load(Ordering::Relaxed),
                    "synced": live.synced.load(Ordering::Relaxed),
                    "peers": live.peers.load(Ordering::Relaxed),
                    "snapshots": live.snapshots.load(Ordering::Relaxed),
                    "inputs": live.inputs.load(Ordering::Relaxed),
                })
            );
        }
    }

    let mut report = LoadReport {
        protocol: cli.protocol.clone(),
        version: pnet_core::VERSION.into(),
        clients_requested: cli.clients,
        threads,
        seconds: cli.seconds,
        rate_hz: cli.rate,
        sync_radius_m: cli.sync_radius,
        profile: cli.profile.clone(),
        sim_loss_pct: loss_pct,
        sim_jitter_ms: jitter_ms,
        min_hz: cli.min_hz,
        min_sync_pct: cli.min_sync_pct,
        ..Default::default()
    };
    let mut rtts = Vec::new();
    let mut handshakes = Vec::new();
    let mut per_client_snapshots = Vec::new();
    for worker in workers {
        let result = worker.join().expect("load thread panicked");
        report.clients_created += result.created;
        report.connected += result.connected;
        report.welcomed += result.welcomed;
        report.synced += result.synced;
        report.saw_peers += result.saw_peers;
        report.total_snapshots += result.snapshots;
        report.total_inputs += result.inputs;
        report.errors += result.errors;
        report.wan_dropped += result.wan_dropped;
        report.wan_delayed += result.wan_delayed;
        rtts.extend(result.rtts);
        handshakes.extend(result.handshakes);
        per_client_snapshots.extend(result.snapshots_per_client);
    }
    if !rtts.is_empty() {
        let sum: u64 = rtts.iter().map(|v| *v as u64).sum();
        report.rtt_avg_ms = sum as f64 / rtts.len() as f64;
        rtts.sort_unstable();
        report.rtt_p50_ms = rtts[rtts.len() / 2];
        report.rtt_p95_ms = rtts[(rtts.len() * 95 / 100).min(rtts.len() - 1)];
    }
    if !handshakes.is_empty() {
        handshakes.sort_unstable();
        let sum: u64 = handshakes.iter().map(|v| *v as u64).sum();
        report.handshake_clients = handshakes.len() as u64;
        report.handshake_avg_ms = sum as f64 / handshakes.len() as f64;
        report.handshake_p50_ms = handshakes[handshakes.len() / 2];
        report.handshake_p95_ms =
            handshakes[(handshakes.len() * 95 / 100).min(handshakes.len() - 1)];
        report.handshake_max_ms = handshakes[handshakes.len() - 1];
    }
    let seconds = cli.seconds.max(1) as f64;
    report.snapshot_hz =
        report.total_snapshots as f64 / report.clients_created.max(1) as f64 / seconds;
    if !per_client_snapshots.is_empty() {
        per_client_snapshots.sort_unstable();
        let len = per_client_snapshots.len();
        report.snapshot_hz_p05 =
            per_client_snapshots[(len * 5 / 100).min(len - 1)] as f64 / seconds;
        report.snapshot_hz_p50 = per_client_snapshots[len / 2] as f64 / seconds;
        report.sessions_below_min_hz = per_client_snapshots
            .iter()
            .filter(|snapshots| **snapshots as f64 / seconds < cli.min_hz)
            .count() as u64;
    }
    report.rss_kb = rss_kb();

    let requested = cli.clients as u64;
    let created = report.clients_created as u64;
    // Every gate is explicit in the report, so a soak log says why it failed.
    let ok = report.clients_created == cli.clients
        && report.welcomed >= requested
        // At least 95% of the clients that were created must be synced.
        && report.synced * 100 >= created * 95
        && report.synced as f64 * 100.0 >= requested as f64 * cli.min_sync_pct
        && report.snapshot_hz >= cli.min_hz
        && report.snapshot_hz_p05 >= cli.min_hz;
    report.passed = ok;

    let text = serde_json::to_string_pretty(&report)?;
    if let Some(path) = &cli.report {
        std::fs::write(path, &text)?;
    }
    println!("{text}");

    if !ok {
        eprintln!(
            "FAIL: created={} welcomed={} synced={} avg_hz={:.2} p05_hz={:.2} below_min_hz={} \
             (need all clients created and welcomed, {:.1}% synced, {:.1} Hz average and p05)",
            report.clients_created,
            report.welcomed,
            report.synced,
            report.snapshot_hz,
            report.snapshot_hz_p05,
            report.sessions_below_min_hz,
            cli.min_sync_pct,
            cli.min_hz,
        );
        std::process::exit(1);
    }
    Ok(())
}

struct Config {
    pk: Vec<u8>,
    server: SocketAddr,
    protocol: Protocol,
    seconds: u64,
    rate: u64,
    base: usize,
    rem: usize,
    sync_radius: f32,
    loss_pct: f64,
    jitter_ms: u32,
    join_token: Option<String>,
    quiet: bool,
}

#[derive(Default)]
struct ThreadResult {
    created: usize,
    connected: u64,
    welcomed: u64,
    synced: u64,
    saw_peers: u64,
    snapshots: u64,
    inputs: u64,
    errors: u64,
    wan_dropped: u64,
    wan_delayed: u64,
    rtts: Vec<u32>,
    handshakes: Vec<u32>,
    snapshots_per_client: Vec<u64>,
}

fn run_thread(
    cfg: Arc<Config>,
    barrier: Arc<Barrier>,
    live: Arc<Live>,
    index: usize,
) -> ThreadResult {
    let mut result = ThreadResult::default();
    let count = cfg.base + usize::from(index < cfg.rem);
    let first = index * cfg.base + index.min(cfg.rem);
    let mut bots = Vec::with_capacity(count);
    for i in 0..count {
        let global = first + i;
        let name = format!("bot-{global}");
        match Client::new_with_token(
            &cfg.pk,
            cfg.server,
            &name,
            cfg.protocol,
            cfg.join_token.as_deref(),
        ) {
            Ok(mut client) => {
                // The constructor sends the init just before it returns.
                let handshake_started = Instant::now();
                client.set_wan(cfg.loss_pct, cfg.jitter_ms);
                let col = (global % 100) as f32;
                let row = (global / 100) as f32;
                bots.push(Bot {
                    client,
                    seq: 0,
                    center: [(col - 50.0) * 20.0, (row - 40.0) * 20.0],
                    phase: global as f32 * 0.37,
                    next_send_ms: (global as u64 % 100) * 10,
                    ever_synced: false,
                    ever_peer: false,
                    handshake_started,
                    handshake_ms: None,
                });
                result.created += 1;
            }
            Err(_) => result.errors += 1,
        }
    }
    barrier.wait();
    let start = Instant::now();
    let period_ms = (1000 / cfg.rate.max(1)).max(1);
    let mut last_live = 0u64;
    let mut last_snapshots = 0u64;
    let mut last_inputs = 0u64;
    let mut last_welcomed = 0u64;
    let mut last_connected = 0u64;
    let mut last_synced = 0u64;
    let mut last_peers = 0u64;

    while start.elapsed() < Duration::from_secs(cfg.seconds) {
        let now = start.elapsed().as_millis() as u64;
        for bot in &mut bots {
            let _ = bot.client.tick(now);
            if bot.handshake_ms.is_none() && bot.client.welcomed {
                bot.handshake_ms = Some(
                    bot.handshake_started
                        .elapsed()
                        .as_millis()
                        .min(u32::MAX as u128) as u32,
                );
            }
            if bot.client.welcomed && now >= bot.next_send_ms {
                bot.seq = bot.seq.wrapping_add(1);
                let t = now as f32 / 1000.0;
                let angle = bot.phase + t * 0.15;
                let x = bot.center[0] + angle.cos() * 6.0;
                let z = bot.center[1] + angle.sin() * 6.0;
                bot.client.send_input(&Input {
                    seq: bot.seq,
                    x,
                    y: 0.0,
                    z,
                    yaw: angle,
                    pitch: 0.0,
                    flags: 1 | 512,
                });
                bot.next_send_ms = if now > bot.next_send_ms + period_ms * 4 {
                    now + period_ms
                } else {
                    bot.next_send_ms + period_ms
                };
            }
            if !bot.ever_synced {
                if let (Some(sent), Some(echo)) = (bot.client.last_sent_input, bot.client.self_pos)
                {
                    let dx = sent[0] - echo[0];
                    let dz = sent[2] - echo[2];
                    if dx * dx + dz * dz <= cfg.sync_radius * cfg.sync_radius {
                        bot.ever_synced = true;
                    }
                }
            }
            if bot.client.peers_seen > 0 {
                bot.ever_peer = true;
            }
        }

        if now.saturating_sub(last_live) >= 250 {
            last_live = now;
            let connected = bots.iter().filter(|b| b.client.connected).count() as u64;
            let welcomed = bots.iter().filter(|b| b.client.welcomed).count() as u64;
            let synced = bots.iter().filter(|b| b.ever_synced).count() as u64;
            let peers = bots.iter().filter(|b| b.ever_peer).count() as u64;
            let snapshots = bots
                .iter()
                .map(|b| b.client.snapshots + b.client.snapshots8)
                .sum::<u64>();
            let inputs = bots.iter().map(|b| b.client.inputs_sent).sum::<u64>();
            live.connected
                .fetch_add(connected.saturating_sub(last_connected), Ordering::Relaxed);
            live.welcomed
                .fetch_add(welcomed.saturating_sub(last_welcomed), Ordering::Relaxed);
            live.synced
                .fetch_add(synced.saturating_sub(last_synced), Ordering::Relaxed);
            live.peers
                .fetch_add(peers.saturating_sub(last_peers), Ordering::Relaxed);
            live.snapshots
                .fetch_add(snapshots.saturating_sub(last_snapshots), Ordering::Relaxed);
            live.inputs
                .fetch_add(inputs.saturating_sub(last_inputs), Ordering::Relaxed);
            last_connected = connected;
            last_welcomed = welcomed;
            last_synced = synced;
            last_peers = peers;
            last_snapshots = snapshots;
            last_inputs = inputs;
        }
        thread::sleep(Duration::from_millis(20));
    }

    for bot in &bots {
        if bot.client.connected {
            result.connected += 1;
        }
        if bot.client.welcomed {
            result.welcomed += 1;
        }
        if bot.ever_synced {
            result.synced += 1;
        }
        if bot.ever_peer {
            result.saw_peers += 1;
        }
        result.snapshots += bot.client.snapshots + bot.client.snapshots8;
        result.inputs += bot.client.inputs_sent;
        result
            .snapshots_per_client
            .push(bot.client.snapshots + bot.client.snapshots8);
        if let Some(ms) = bot.handshake_ms {
            result.handshakes.push(ms);
        }
        result.errors += bot.client.errors;
        result.wan_dropped += bot.client.wan_dropped;
        result.wan_delayed += bot.client.wan_delayed;
        if bot.client.connected {
            result.rtts.push(bot.client.rtt_ms);
        }
    }
    if !cfg.quiet {
        println!(
            "{}",
            serde_json::json!({
                "event": "thread_done",
                "thread": index,
                "created": result.created,
                "welcomed": result.welcomed,
                "synced": result.synced,
                "snapshots": result.snapshots,
            })
        );
    }
    result
}
