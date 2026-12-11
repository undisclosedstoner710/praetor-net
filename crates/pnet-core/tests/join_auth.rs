//! Join-token admission over the real UDP handshake.

use std::net::SocketAddr;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pnet_core::client::{Client, ClientEvent, Protocol};
use pnet_core::crypto;
use pnet_core::join;
use pnet_core::server::{Server, ServerConfig};

fn wait_for(client: &mut Client, wanted: fn(&ClientEvent) -> bool, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        let events = client.tick(start.elapsed().as_millis() as u64);
        if events.iter().any(wanted) {
            return true;
        }
        thread::sleep(Duration::from_millis(2));
    }
    false
}

#[test]
fn valid_token_joins_and_missing_token_is_rejected() {
    let dir = std::env::temp_dir().join(format!("pnet-join-auth-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (public, secret) = crypto::keygen(&dir).unwrap();
    let join_secret = crypto::load_join_secret(&dir.join("join.key")).unwrap();
    let join_public = crypto::load_join_public(&dir.join("join.pub")).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = join::issue(&join_secret, Some("Alice"), 60, now).unwrap();

    let cfg = ServerConfig {
        bind: "127.0.0.1".into(),
        port: 0,
        protocol: Protocol::Compact,
        max_sessions: 8,
        seconds: 8,
        quiet: true,
        join_public_key: Some(join_public),
        ..Default::default()
    };
    let server = Server::new(cfg, crypto::load_secret(&secret).unwrap()).unwrap();
    let addr: SocketAddr = server.local_addr().unwrap();
    thread::spawn(move || {
        let _ = server.run();
    });

    let pk = crypto::load_public(&public).unwrap();
    let mut denied = Client::new(&pk, addr, "Alice", Protocol::Compact).unwrap();
    assert!(
        wait_for(
            &mut denied,
            |event| matches!(event, ClientEvent::Failed(_)),
            Duration::from_secs(3)
        ),
        "server accepted a client without a token"
    );

    let mut allowed =
        Client::new_with_token(&pk, addr, "Alice", Protocol::Compact, Some(&token)).unwrap();
    assert!(
        wait_for(
            &mut allowed,
            |event| matches!(event, ClientEvent::Welcome(_)),
            Duration::from_secs(5)
        ),
        "valid token did not receive Welcome"
    );

    let expired = join::issue(&join_secret, Some("Alice"), 1, now.saturating_sub(10)).unwrap();
    let mut expired_client =
        Client::new_with_token(&pk, addr, "Alice", Protocol::Compact, Some(&expired)).unwrap();
    assert!(
        wait_for(
            &mut expired_client,
            |event| matches!(event, ClientEvent::Failed(_)),
            Duration::from_secs(4)
        ),
        "server accepted an expired token"
    );

    let mut wrong_name =
        Client::new_with_token(&pk, addr, "Bob", Protocol::Compact, Some(&token)).unwrap();
    assert!(
        wait_for(
            &mut wrong_name,
            |event| matches!(event, ClientEvent::Failed(_)),
            Duration::from_secs(4)
        ),
        "server accepted a token for another name"
    );
}
