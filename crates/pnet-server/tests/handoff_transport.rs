//! Two-process shard handoff test.
//!
//! It starts two real `pnet-server` processes. The source serves a handoff
//! control listener with a signing key. The target serves a listener that
//! trusts the source public key. The test triggers an export on the source,
//! which opens a TCP control connection to the target, stages the signed
//! ticket, commits it, releases the entity on the source and confirms the
//! target holds it.

use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use pnet_core::handoff::{self, EntitySnapshot, HandoffManager, ShardId};
use pnet_core::handoff_transport::{self, HandoffReply, HandoffRequest};

struct ServerProcess {
    child: Child,
    log: PathBuf,
}

impl Drop for ServerProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_tcp_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind free TCP port")
        .local_addr()
        .expect("TCP local address")
        .port()
}

fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .expect("bind free UDP port")
        .local_addr()
        .expect("UDP local address")
        .port()
}

fn read_log(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|_| "<no log>".into())
}

fn wait_ready(process: &mut ServerProcess, port: u16) {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = process.child.try_wait().expect("server status") {
            panic!(
                "pnet-server exited before its handoff port was ready: {status}\n{}",
                read_log(&process.log)
            );
        }
        if TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_ok() {
            return;
        }
        if Instant::now() >= deadline {
            panic!(
                "handoff port {port} did not open\n{}",
                read_log(&process.log)
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_server(
    binary: &Path,
    server_key: &Path,
    temp: &Path,
    name: &str,
    udp_port: u16,
    handoff_port: u16,
    shard: u32,
    handoff_key: Option<&Path>,
    trust: Option<(u32, &Path)>,
    report: Option<&Path>,
) -> ServerProcess {
    let log = temp.join(format!("{name}.log"));
    let stderr = std::fs::File::create(&log).expect("create server log");
    let mut command = Command::new(binary);
    command
        .arg("serve")
        .arg("--bind")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(udp_port.to_string())
        .arg("--key")
        .arg(server_key)
        .arg("--protocol")
        .arg("compact")
        .arg("--sessions")
        .arg("8")
        .arg("--snap-threads")
        .arg("1")
        .arg("--handshake-workers")
        .arg("1")
        .arg("--seconds")
        .arg("20")
        .arg("--quiet")
        .arg("--handoff-bind")
        .arg("127.0.0.1")
        .arg("--handoff-port")
        .arg(handoff_port.to_string())
        .arg("--handoff-shard")
        .arg(shard.to_string());
    if let Some(key) = handoff_key {
        command.arg("--handoff-key").arg(key);
    }
    if let Some((source, public)) = trust {
        command
            .arg("--handoff-trust")
            .arg(format!("{source}={}", public.display()));
    }
    if let Some(report) = report {
        command.arg("--handoff-report").arg(report);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr));
    let child = command.spawn().expect("spawn pnet-server");
    ServerProcess { child, log }
}

fn status(addr: SocketAddr, player_id: u64) -> (bool, bool, bool, bool) {
    match handoff_transport::request(addr, &HandoffRequest::Status { player_id })
        .expect("status request")
    {
        HandoffReply::Status {
            held,
            pending,
            committed,
            exporting,
        } => (held, pending, committed, exporting),
        other => panic!("unexpected status reply: {other:?}"),
    }
}

fn test_entity() -> EntitySnapshot {
    EntitySnapshot {
        player_id: 7,
        slot: 6,
        name: "handoff-test".into(),
        position: [12.0, 0.5, -3.0],
        yaw: 1.25,
        health: 90,
        character_hash: 0xabc,
        model: 12,
    }
}

#[test]
fn two_server_processes_move_an_entity_across_a_shard_border() {
    let binary = Path::new(env!("CARGO_BIN_EXE_pnet-server"));
    let temp =
        std::env::temp_dir().join(format!("pnet-handoff-two-process-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp);
    std::fs::create_dir_all(&temp).expect("create temp dir");

    let (_server_public, server_key) = pnet_core::crypto::keygen(&temp).expect("server keypair");

    let (secret, public) = handoff::keygen().expect("handoff keypair");
    let secret_path = temp.join("source.key");
    let public_path = temp.join("source.pub");
    std::fs::write(&secret_path, secret).expect("write secret");
    std::fs::write(&public_path, public).expect("write public");

    let target_udp = free_udp_port();
    let source_udp = free_udp_port();
    let target_handoff = free_tcp_port();
    let source_handoff = free_tcp_port();
    let target_report = temp.join("target-report.jsonl");

    let mut target = spawn_server(
        binary,
        &server_key,
        &temp,
        "target",
        target_udp,
        target_handoff,
        2,
        None,
        Some((1, &public_path)),
        Some(&target_report),
    );
    let mut source = spawn_server(
        binary,
        &server_key,
        &temp,
        "source",
        source_udp,
        source_handoff,
        1,
        Some(&secret_path),
        None,
        None,
    );
    wait_ready(&mut target, target_handoff);
    wait_ready(&mut source, source_handoff);

    let source_addr = SocketAddr::from(([127, 0, 0, 1], source_handoff));
    let target_addr = SocketAddr::from(([127, 0, 0, 1], target_handoff));
    let entity = test_entity();

    // A source that the target does not trust cannot stage an import.
    let (rogue_secret, _rogue_public) = handoff::keygen().expect("rogue keypair");
    let mut rogue = HandoffManager::new(ShardId(3));
    rogue.hold(entity.clone()).unwrap();
    let (rogue_ticket, _guard) = rogue
        .prepare_export(
            entity.clone(),
            ShardId(2),
            &rogue_secret,
            30,
            handoff_transport::now_secs(),
        )
        .unwrap();
    let reply = handoff_transport::request(target_addr, &HandoffRequest::Import(rogue_ticket))
        .expect("untrusted import reply");
    assert!(
        matches!(&reply, HandoffReply::Error(message) if message.contains("untrusted")),
        "untrusted source was not rejected: {reply:?}"
    );
    assert_eq!(
        status(target_addr, entity.player_id),
        (false, false, false, false),
        "untrusted import changed target state"
    );

    let hold = handoff_transport::request(source_addr, &HandoffRequest::Hold(entity.clone()))
        .expect("hold reply");
    assert!(matches!(hold, HandoffReply::Held), "hold failed: {hold:?}");
    assert_eq!(
        status(source_addr, entity.player_id),
        (true, false, false, false),
        "source must own the entity before export"
    );

    let export = HandoffRequest::Export {
        target: ShardId(2),
        target_addr,
        entity: entity.clone(),
        ttl_secs: 30,
    };

    let reply = handoff_transport::request(source_addr, &export).expect("source reply");
    match reply {
        HandoffReply::Exported {
            released,
            target_held,
            entity: moved,
        } => {
            assert!(released, "source did not release after commit");
            assert!(target_held, "target did not report the committed entity");
            assert_eq!(moved, entity, "entity state changed in transport");
        }
        other => panic!("unexpected export reply: {other:?}"),
    }

    assert_eq!(
        status(target_addr, entity.player_id),
        (true, false, true, false),
        "target must hold the committed entity"
    );
    assert_eq!(
        status(source_addr, entity.player_id),
        (false, false, false, false),
        "source must release the entity after commit"
    );
    let report = std::fs::read_to_string(&target_report).expect("target handoff report");
    assert!(
        report.contains("\"player_id\":7") && report.contains("handoff-test"),
        "target did not record the committed entity: {report}"
    );

    // A second export must fail because the source no longer holds the entity.
    // The source must not claim authority again just because the target is
    // already committed.
    let duplicate = handoff_transport::request(source_addr, &export).expect("duplicate reply");
    assert!(
        matches!(duplicate, HandoffReply::Error(_)),
        "duplicate handoff was accepted: {duplicate:?}"
    );
    assert_eq!(
        status(source_addr, entity.player_id),
        (false, false, false, false),
        "source must not reclaim an entity it released"
    );
    drop(source);
    drop(target);
    let _ = std::fs::remove_dir_all(&temp);
}
