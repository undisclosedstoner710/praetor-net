//! End-to-end checks for the release features that cross the wire:
//! stateless cookies, in-place rekey, delta snapshots and path migration.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use pnet_core::client::{Client, ClientEvent, Protocol};
use pnet_core::crypto;
use pnet_core::proto::Input;
use pnet_core::server::{Server, ServerConfig};

fn keypair(tag: &str) -> (std::path::PathBuf, Vec<u8>, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!(
        "pnet-features-{}-{tag}-{:?}",
        std::process::id(),
        thread::current().id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (public, secret) = crypto::keygen(&dir).unwrap();
    (
        dir,
        crypto::load_public(&public).unwrap(),
        crypto::load_secret(&secret).unwrap(),
    )
}

fn start(
    cfg: ServerConfig,
    key: Vec<u8>,
) -> (
    SocketAddr,
    thread::JoinHandle<anyhow::Result<pnet_core::server::ServerReport>>,
) {
    let server = Server::new(cfg, key).unwrap();
    let addr = server.local_addr().unwrap();
    let handle = thread::spawn(move || server.run());
    (addr, handle)
}

fn wait_welcome(client: &mut Client, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        let events = client.tick(start.elapsed().as_millis() as u64);
        if events
            .iter()
            .any(|event| matches!(event, ClientEvent::Welcome(_)))
        {
            return true;
        }
        if client.failed {
            return false;
        }
        thread::sleep(Duration::from_millis(2));
    }
    false
}

fn sample(seq: u32, x: f32) -> Input {
    Input {
        seq,
        x,
        y: 0.0,
        z: 0.0,
        yaw: 0.0,
        pitch: 0.0,
        flags: 1 | 512,
    }
}

#[test]
fn cookie_handshake_rekeys_and_delta_snapshots_work_end_to_end() {
    let (dir, public, secret) = keypair("wire");
    let shutdown = Arc::new(AtomicBool::new(false));
    let cfg = ServerConfig {
        bind: "127.0.0.1".into(),
        port: 0,
        protocol: Protocol::Compact,
        max_sessions: 8,
        tick_hz: 60,
        snapshot_hz: 100,
        rekey_records: 8,
        quiet: true,
        shutdown: Some(shutdown.clone()),
        ..Default::default()
    };
    let (addr, handle) = start(cfg, secret);
    let mut client = Client::new(&public, addr, "Alice", Protocol::Compact).unwrap();
    assert!(
        wait_welcome(&mut client, Duration::from_secs(5)),
        "client did not pass the cookie challenge and join: {:?}",
        client.fail_reason
    );

    let start = Instant::now();
    let mut seq = 0u32;
    while start.elapsed() < Duration::from_millis(1_500) {
        seq = seq.wrapping_add(1);
        client.send_input(&sample(seq, seq as f32 * 0.1));
        let _ = client.tick(start.elapsed().as_millis() as u64);
        thread::sleep(Duration::from_millis(5));
    }
    let applied = client.snapshots;
    // Keyframes arrive every 40 frames. A client that could not apply deltas
    // would see only about four snapshots in this window.
    assert!(applied > 40, "client applied only {applied} snapshots");
    let last = client.last_snapshot.as_ref().expect("a snapshot").tick;
    assert!(last > 40, "snapshot tick did not advance: {last}");

    shutdown.store(true, Ordering::SeqCst);
    let report = handle.join().unwrap().unwrap();
    assert!(
        report.cookies_challenged >= 1,
        "server never sent a stateless cookie"
    );
    assert!(report.key_rekeys > 0, "no rekey happened");
    assert!(
        report.delta_snapshots > 20,
        "only {} delta snapshots",
        report.delta_snapshots
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn compressed_snapshots_work_when_the_client_advertises_them() {
    let (dir, public, secret) = keypair("compress");
    let shutdown = Arc::new(AtomicBool::new(false));
    let cfg = ServerConfig {
        bind: "127.0.0.1".into(),
        port: 0,
        protocol: Protocol::Compact,
        max_sessions: 8,
        tick_hz: 60,
        snapshot_hz: 100,
        compress_snapshots: true,
        quiet: true,
        shutdown: Some(shutdown.clone()),
        ..Default::default()
    };
    let (addr, handle) = start(cfg, secret);
    let mut client = Client::new(&public, addr, "Bob", Protocol::Compact).unwrap();
    assert!(wait_welcome(&mut client, Duration::from_secs(5)));

    let start = Instant::now();
    let mut seq = 0u32;
    while start.elapsed() < Duration::from_millis(900) {
        seq = seq.wrapping_add(1);
        client.send_input(&sample(seq, 1.0));
        let _ = client.tick(start.elapsed().as_millis() as u64);
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        client.snapshots > 20,
        "compressed client applied only {} snapshots",
        client.snapshots
    );
    shutdown.store(true, Ordering::SeqCst);
    let report = handle.join().unwrap().unwrap();
    assert!(
        report.compressed_snapshots > 0,
        "server sent no compressed snapshot"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_client_survives_a_local_socket_rebind() {
    let (dir, public, secret) = keypair("rebind");
    let cfg = ServerConfig {
        bind: "127.0.0.1".into(),
        port: 0,
        protocol: Protocol::Compact,
        max_sessions: 8,
        tick_hz: 30,
        snapshot_hz: 30,
        seconds: 6,
        quiet: true,
        ..Default::default()
    };
    let (addr, handle) = start(cfg, secret);
    let mut client = Client::new(&public, addr, "Carol", Protocol::Compact).unwrap();
    assert!(wait_welcome(&mut client, Duration::from_secs(5)));
    let start = Instant::now();
    let mut seq = 0u32;
    while start.elapsed() < Duration::from_millis(300) {
        seq = seq.wrapping_add(1);
        client.send_input(&sample(seq, 0.0));
        let _ = client.tick(start.elapsed().as_millis() as u64);
        thread::sleep(Duration::from_millis(5));
    }
    let before = client.snapshots;
    client.rebind().expect("rebind");
    let rebind_at = Instant::now();
    while rebind_at.elapsed() < Duration::from_millis(1_200) {
        seq = seq.wrapping_add(1);
        client.send_input(&sample(seq, 1.0));
        let _ = client.tick(start.elapsed().as_millis() as u64);
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        !client.failed,
        "session failed after rebind: {:?}",
        client.fail_reason
    );
    assert!(
        client.snapshots > before + 10,
        "client saw {} snapshots before and {} after the rebind",
        before,
        client.snapshots
    );
    assert!(
        client.path_responses >= 1,
        "client answered no path challenge"
    );
    let report = handle.join().unwrap().unwrap();
    assert!(report.migrations >= 1, "server recorded no migration");
    let _ = std::fs::remove_dir_all(dir);
}
