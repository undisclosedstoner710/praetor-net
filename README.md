<p align="center">
  <a href="docs/banner.svg"><img src="docs/banner.png" alt="PRAETOR NET — the game networking stack of the future" width="100%"></a>
</p>

<h1 align="center">PRAETOR NET / pnet</h1>

<p align="center">
  <strong>The game networking stack of the future.</strong><br>
  Raw UDP. Hybrid post-quantum security. Thousands of synced clients per shard.
</p>

<p align="center">
  <em>Private preview · version 0.1.0 · Rust 2021 · GPL-3.0-or-later</em>
</p>

> **pnet — Praetor Net — is the game networking stack of the future. It supports and syncs thousands of game clients effortlessly over raw UDP.**

PRAETOR NET/1 is a complete, server-authoritative networking stack for real-time
games. It owns the path from the encrypted handshake to the snapshot on the
client: raw UDP records, session management, a 30 Hz authoritative world, a
20 Hz interest-filtered snapshot pipeline, per-session congestion control and
pacing, a small reliable control channel and a real client implementation.

It is built to remove the two limits that hold most game transports back:

1. **TCP-style head-of-line blocking.** A late packet must not delay every newer
   packet. pnet sends every state update as its own UDP datagram.
2. **Per-packet overhead.** A snapshot at 20 Hz leaves no room for 80-byte
   envelopes or fixed 1 KiB cells. pnet uses a 33-byte record envelope and an
   optional 11-byte-per-player compact snapshot.

The result is a stack that can hold a fixed 8,192-session shard, keep every
client synchronised at about 18.6 snapshots per second on loopback, and 16.7
with 5% loss and 30 ms jitter, and run snapshot senders in parallel without a
mutex on the 20 Hz path.

**This repository is the networking stack, not a game.** It contains no game
client, game-rules server, launcher, mod, map or game content. The optional
game-protocol schema is a generic wire contract for an adapter that you own.

---

## Contents

- [Status](#status)
- [Headline result](#headline-result)
- [Why pnet](#why-pnet)
- [Feature set](#feature-set)
- [Architecture](#architecture)
- [Protocol](#protocol)
- [Quick start](#quick-start)
- [Server CLI](#server-cli)
- [Client API](#client-api)
- [Game protocol](#game-protocol)
- [Scaling model](#scaling-model)
- [Security model](#security-model)
- [Testing](#testing)
- [Benchmarks](#benchmarks)
- [Deployment](#deployment)
- [Repository layout](#repository-layout)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [FAQ](#faq)
- [License and credits](#license-and-credits)

---

## Status

**Private preview.** The repository is private while the API, wire format and
operational model settle. PRAETOR NET/1 is a working stack, not a finished
product. Version 1.0 will freeze the wire format and add the items in the
[roadmap](#roadmap).

What is proven today:

- 8,192 encrypted UDP clients on one shard, all welcomed and synced.
- 18.55 snapshots per second per client at 8,192 sessions on loopback.
- 8,192/8,192 clients synced at 16.66 Hz with 5% simulated loss in both
  directions and 30 ms downstream jitter; 0 client errors.
- 0 client errors, 0 server send errors and 0 protocol violations in the
  headline run.
- 8,000 protocol-8 bots plus both real LARP clients with the supported mixed
  profile: 9 entities and 16 snapshot threads, 15.43 Hz and 8,000/8,000 synced.
- A full unit and integration test suite, including a real handshake, encrypted
  records, snapshot sync, vehicle claims, identity retention, disconnect events
  and the compact/game protocol boundary.

What is **not** proven today:

- Real WAN behaviour, NAT, Wi-Fi, mobile networks or a multi-hour soak. Loss
  and jitter are simulated inside the load client.
- Human gameplay at 8,192 players.
- The 24-entity, 8-thread protocol-8 mixed profile at 8,000 clients. It synced
  3,082/8,000 at 6.71 Hz; 9 entities with 16 snapshot threads is the supported
  single-host mixed profile. See [Capacity](docs/CAPACITY.md#protocol-8-mixed-8k-profile--supported-limit).
- An independent cryptographic audit.
- Rekeying or delta snapshots.
- One-use join tokens. A copied bearer token works until it expires.

Those limits are deliberate and are listed again in [Limitations](#limitations).
The headline number is a transport and server-loop result on loopback; it is
not a promise about every network or every game.

### What "protocol violations" means

The `violations` field in the server report counts **player inputs rejected by
the world validator**. It is not a packet decryption, authentication or
checksum failure. It increments for:

- a non-finite coordinate or yaw;
- a coordinate outside ±100 km;
- an invalid player slot;
- movement faster than 300 m/s plus 8 m of tolerance in one interval.

A player seated in a server-owned vehicle may take that vehicle's position only
when the input is within the vehicle entry distance. That normal car or seat
transition is not counted as a violation. The report also has
`violation_reasons` with the count for each of the four reasons above.

---

## Headline result

One server process, one client process, both on the same Windows PC. Every
client owns a real UDP socket, completes the real hybrid handshake, sends
encrypted input and checks its own authoritative echo. The load is not a set of
fake counters.

| Metric | Result |
| --- | ---: |
| Clients created | **8,192 / 8,192** |
| Handshakes | 8,192 |
| Welcomed | **8,192** |
| Synced (echo within 3 m) | **8,192** |
| Saw a peer in a snapshot | 8,192 |
| Snapshot rate per client | **18.554 Hz** |
| RTT average / p95 | **57.4 / 99 ms** |
| Client inputs | 1,600,955 |
| Client snapshots received | 3,039,889 |
| Server snapshots sent | 6,439,868 |
| Client errors | **0** |
| Server send / receive errors | **0 / 0** |
| Protocol violations | **0** |
| Snapshot pass maximum | 34 ms |
| Event-loop maximum lag | **115 ms** |
| Server lifetime | 60 s (20 s load + idle tail) |
| **Impaired 8k run** | **16.66 Hz, 8,192/8,192 synced, 5% loss + 30 ms jitter** |

Hardware: Windows, 32 logical cores, 64 GB RAM, loopback, release build with
thin LTO. The server used 8 snapshot threads, a 30 Hz tick, a 20 Hz snapshot,
80 m interest radius and 24 entities. The client used 16 threads and 10 Hz
input. Raw reports:

- [`docs/benchmarks/load-8192-final.json`](docs/benchmarks/load-8192-final.json)
- [`docs/benchmarks/server-8192-final.json`](docs/benchmarks/server-8192-final.json)

The server wrote 2.09 GB and read 115.5 MB over its 60 s lifetime, including the
idle tail after the clients stopped. That is about 278 Mbit/s cumulative
average, not a steady-state peak. See [Benchmarks](#benchmarks) for the method,
the earlier scaling curve and the caveats.

The impaired 8k run used 16 snapshot threads. The server measured 3.94% loss,
reduced its average send rate to 18.51 Hz, and recorded 1,848,973 pace or
congestion skips. The tick stayed at 26.9-28.7 Hz under load and returned to
30 Hz after the load stopped. See [Capacity](docs/CAPACITY.md#8192-sessions-with-simulated-wan-loss-and-jitter).

---

## Why pnet

### 1. Raw UDP is the right base

A game state is useful only while it is fresh. If packet 101 is lost, waiting
for a TCP retransmission also holds back packets 102 through 200. pnet keeps
state updates unreliable and fresh. Only the small control channel — Welcome,
roster changes and application events — is reliable.

### 2. The snapshot is the product

The server does not replicate the whole world to every client. It keeps an
authoritative world, rebuilds a spatial grid, and gives each client a short
snapshot of the entities inside its interest radius. The client's own
authoritative position is always included, so a client can verify that it is
actually in sync.

### 3. Scale is a design constraint, not a benchmark trick

- **8,192 fixed session slots per shard.** No hash-map growth on the hot path.
- **One packet thread** owns receive, decrypt, validation and the world.
- **Eight snapshot threads** build, encrypt and send disjoint session chunks.
- **A handshake worker pool** keeps ML-KEM work off the packet loop.
- **A bounded receive batch** prevents an endless flood from starving the tick.

### 4. Security is part of the transport

Every session starts with a hybrid **X-Wing** handshake: ML-KEM-768 to the
pinned server key plus X25519, followed by an ephemeral X25519 exchange for
forward secrecy. Both sides confirm the transcript with HMAC-SHA256. Every
datagram after that is ChaCha20-Poly1305 with a sequence-derived nonce and a
32-packet replay window.

### 5. It is a library, not a platform prison

`pnet-core` is a Rust library. You can use the compact protocol for a pure
transport/sync test, or the generic game-protocol schema for an open-world
adapter. The server and load generator are separate binaries. There is no
required game engine, launcher or account system.

---

## Feature set

| Area | What is included |
| --- | --- |
| Transport | Raw UDP, one datagram per state update, 1,200-byte maximum datagram |
| Handshake | X-Wing (ML-KEM-768 + X25519), ephemeral X25519, HKDF-SHA256, HMAC confirmations |
| Records | ChaCha20-Poly1305, 17-byte header, 16-byte tag, 33-byte total overhead |
| Replay defence | 32-packet sliding window, sequence-derived nonce |
| Sessions | Fixed 8,192-slot table, salted 32-bit connection ids, source-address binding |
| Tick / snapshot | 30 Hz authoritative tick, 20 Hz snapshot, configurable radius and entity cap |
| Interest | 50 m spatial grid, per-client radius, per-snapshot entity cap |
| Snapshot path | Parallel build/seal/send threads, no 20 Hz mutex, per-session ACK loss control and token pacing |
| Reliable channel | Ordered delivery, cumulative ack, 250 ms RTO, 24 attempts, 900-byte bodies |
| Compact mode | 29-byte input, 26 + 11n snapshot, centimetre deltas, centidegree yaw |
| Game mode | Bincode `ClientMessage` / `ServerMessage`, players, vehicles, NPCs, chat, voice, events |
| Fragmentation | Up to 64 fragments per message, 2 s reassembly window, best-effort |
| Disconnect | Batched removal, `PlayerLeft` events, vehicle cleanup, NPC handover |
| Client | Non-blocking state machine, real handshake, encrypted records, snapshot decode |
| Load generator | One real UDP socket per bot, sync verification against its own echo, optional loss and jitter simulation |
| Operations | JSON reports, optional registry heartbeat, systemd unit |

---

## Architecture

```mermaid
flowchart TB
    C["Game clients / bots<br/>real UDP sockets"] -->|encrypted datagrams| P["Packet thread<br/>decrypt · replay check · validate"]
    P --> H["Handshake worker pool<br/>X-Wing decap · HKDF · confirm"]
    H --> S["Fixed session table<br/>8,192 slots"]
    P --> S
    S --> W["Authoritative world<br/>30 Hz tick · age inputs"]
    W --> G["Spatial grid<br/>50 m cells"]
    G --> F["Snapshot frame<br/>20 Hz"]
    F --> T1["Snapshot sender 0..n<br/>build · encrypt · send"]
    T1 -->|encrypted snapshots| C
    S --> R["Reliable control<br/>Welcome · events · chat"]
    R -->|reliable records| C
```

### The one-shard loop

1. **Receive.** The packet thread drains a bounded batch from the UDP socket.
   Each record is decrypted in place, checked against the 32-packet replay
   window, matched to a session by salted connection id and source address.
2. **Handshake.** New init packets go to the worker pool. ML-KEM
   decapsulation never runs on the packet thread. A session is created only
   after the client's confirmation tag verifies.
3. **Validate.** Input sequence numbers must increase. Non-finite values,
   impossible speed/teleport moves and malformed payloads are rejected. A
   compact client cannot inject game-protocol application frames.
4. **Tick.** The world clock advances at 30 Hz. Inputs age out; stale sessions
   are removed in one batch and their seats, vehicles and NPC ownership are
   released.
5. **Snapshot.** At 20 Hz the world builds a read-only frame. Eight scoped
   threads take disjoint chunks of the session table, build the per-client
   snapshot, encrypt it and send it. No session mutex is held on this path.
6. **Control.** Welcome, roster events, chat and application events use the
   reliable channel. Snapshots never use it.

### Crate map

| Crate | Responsibility |
| --- | --- |
| `pnet-core` | Handshake, records, sessions, world, compact/game schemas, server, client |
| `pnet-server` | Server binary and CLI |
| `pnet-load` | Real encrypted client swarm and sync verifier |
| `vendor/praetor-rs` | Vendored hybrid post-quantum primitives used by `pnet-core` |

The vendored Praetor crate is kept intact rather than trimmed to the two modules
that pnet links (`praetor::xwing` and `praetor::util`). Keeping the upstream
construction, tests and license together makes the cryptographic dependency
easier to audit.

Inside `pnet-core`:

```text
src/crypto.rs        X-Wing handshake and key schedule
src/packet.rs        33-byte record layer and replay window
src/proto.rs         compact input/snapshot, reliable frames, fragmentation
src/proto8.rs        mapping between the internal world and game protocol v8
src/game_protocol.rs generic game wire schema (players, vehicles, NPCs, events)
src/world.rs         authoritative world, spatial grid, snapshot frame
src/session.rs       per-session keys, reliable transmit/receive
src/server.rs        packet loop, handshake pool, world, snapshot senders
src/client.rs        non-blocking client state machine
```

---

## Protocol

PRAETOR NET/1 uses little-endian integers. The full byte-level description is
in [`docs/WIRE.md`](docs/WIRE.md).

### Handshake

| Flight | Direction | Size | Contents |
| --- | --- | ---: | --- |
| Init | client → server | 1,176 + 3 + name + token | magic, version 2, nonce, ephemeral X25519 key, X-Wing ciphertext, name, optional join token |
| Accept | server → client | 92 | connection id, nonce, ephemeral X25519 key, server confirmation |
| Confirm | client → server | 40 | client confirmation |
| Reject | server → client | 8 | join-token rejection reason |

The client pins a 1,216-byte X-Wing public key. The server keeps the 2,432-byte
secret. The session secret mixes the X-Wing secret, the ephemeral X25519 secret
and the transcript hash, then expands it with HKDF-SHA256 into a client→server
key, a server→client key and a confirmation key. A wrong server key or a
tampered accept cannot produce a valid confirmation.

A public shard can also require a signed join token. The token is an Ed25519
credential with an expiry and an optional player-name binding. The server checks
it before allocating a handshake slot or starting ML-KEM. A bad token gets an
8-byte reject packet, so the client fails with a clear reason instead of a
timeout. `--join-public-key` turns this check on; an open private test server
can omit it.

### Record layer

```text
type u8 · connection id u32 · sequence u32 · ack u32 · ack_bits u32
ciphertext · 16-byte Poly1305 tag
```

- Header: **17 bytes**. Tag: **16 bytes**. Total overhead: **33 bytes**.
- Nonce: direction (u32 LE) ‖ sequence (u64 LE). A key is unique per direction
  per session, so the nonce never repeats.
- The header is the AEAD associated data.
- Replay window: 32 packets. A record at or below the window is rejected before
  decryption; the window advances only after the tag verifies.
- A key may produce 2^32 records; the sender refuses to wrap. A session must
  reconnect before that point.

### Compact mode

Compact mode is the high-scale path. It does not need a game schema.

- **Input:** 29 bytes: sequence, x/y/z, yaw, pitch, flags.
- **Snapshot:** 26 bytes of header plus 11 bytes per entity.
  - own authoritative position (absolute, so the client can verify sync)
  - entity slot, centimetre deltas, centidegree yaw, gait flags
- **Interest:** spatial grid at 50 m; default 80 m radius and 24 entities in the
  scale run. Both are configurable.
- **Rate:** 20 Hz snapshots, 30 Hz tick. Input is client-driven; the load test
  uses 10 Hz.

### Game protocol v8

`Protocol::Game` adds a generic open-world schema on top of the same transport:

- reliable **Hello** and **Welcome**
- unreliable **Player** input and **Snapshot** state
- vehicle claims, seats and removal events
- NPC claims, snapshots, ownership and removal
- chat, voice and application events
- fragmentation for messages above one datagram

The schema is a local module, `game_protocol.rs`. It is not tied to a game
engine, title or game-rules server. See [Game protocol](#game-protocol) and
[`docs/GAME_PROTOCOL.md`](docs/GAME_PROTOCOL.md).

### Reliable channel

The reliable channel is deliberately small:

- message id, cumulative ack and application kind
- ordered delivery, duplicate suppression
- retransmit every 250 ms, up to 24 attempts
- body limit 900 bytes
- only Welcome, control events and chat use it

A late snapshot is never retransmitted. A new snapshot replaces it.

### Fragmentation

Large game-protocol messages use unreliable fragments:

- 13-byte fragment header: message id, index, count, total length
- up to 64 fragments
- at most four partial messages per client
- 2 s reassembly window
- a lost fragment drops that message, not the session

---

## Quick start

### Requirements

- Rust stable, 1.75 or newer
- Git
- A UDP port that clients can reach
- Linux, macOS or Windows (the reference run is Windows)

### Clone and build

```bash
git clone https://github.com/undisclosedstoner710/praetor-net.git
cd praetor-net
cargo build --release
```

On Windows, use Git Bash and add `.exe` if your shell does not do it for you:

```bash
./target/release/pnet-server.exe --help
./target/release/pnet-load.exe --help
```

### Create the server identity

```bash
./target/release/pnet-server keygen --out keys
chmod 600 keys/server.key
```

This writes:

- `keys/server.pub` — 1,216-byte public key; give it to every client
- `keys/server.key` — 2,432-byte secret; never commit or share it
- `keys/join.pub` — 32-byte Ed25519 join-token verification key; give it to the shard
- `keys/join.key` — 32-byte join-token signing key; keep it on the token issuer

On Unix, `keygen` sets both secret files to mode `0600`. The `chmod` above is a
belt-and-braces check. To add join keys to an existing deployment without
rotating the server key, run `pnet-server join-keygen --out keys`. To issue a
ten-minute token for one player:

```bash
./target/release/pnet-server token \
  --join-key keys/join.key --name player-1 --ttl-seconds 600
```

Print the token once and give it to that player. For a public shard, add
`--join-public-key keys/join.pub` to the `serve` command; clients then pass the
token to `Client::new_with_token` (or `pnet-load --join-token`). Keep one join
key per shard: tokens have no audience field, so shards that share a key also
accept each other's tokens.

### Run a compact shard

Terminal 1:

```bash
mkdir -p out
./target/release/pnet-server serve \
  --bind 127.0.0.1 --port 39400 \
  --key keys/server.key \
  --protocol compact \
  --sessions 8192 --snap-threads 8 \
  --seconds 70 --report out/server.json
```

Terminal 2:

```bash
./target/release/pnet-load \
  --server 127.0.0.1:39400 \
  --public-key keys/server.pub \
  --protocol compact \
  --clients 8192 --threads 16 \
  --seconds 20 --rate 10 \
  --report out/load.json
```

A passing load reports all clients created, welcomed and synced, a snapshot
rate of at least 15 Hz, and zero errors.

### Run a game-protocol shard

```bash
./target/release/pnet-server serve \
  --key keys/server.key --port 39400 \
  --protocol game --sessions 2048 --radius 100 --entities 16 \
  --vehicle-radius 450 --vehicles 48 \
  --seconds 60
```

```bash
./target/release/pnet-load \
  --server 127.0.0.1:39400 \
  --public-key keys/server.pub \
  --protocol game \
  --clients 200 --threads 8 --seconds 12
```

### Reproducible scripts

```bash
./scripts/scale-test.sh                 # 8,192 compact clients, 20 s
CLIENTS=500 DURATION=10 ./scripts/scale-test.sh
./scripts/late-join.sh                  # late join on a game-protocol shard
```

`scale-test.sh` builds, creates a key if needed, starts one shard, runs the
swarm, waits for the server report and exits with the load status. `out/` is
git-ignored.

---

## Server CLI

```text
pnet-server keygen [--out keys]
pnet-server join-keygen [--out keys]
pnet-server token [--join-key keys/join.key] [--name NAME] [--ttl-seconds 3600]
pnet-server serve [options]
```

### `serve` options

| Option | Default | Meaning |
| --- | ---: | --- |
| `--bind` | `127.0.0.1` | Address to bind |
| `--port` | `39400` | UDP port |
| `--key` | `keys/server.key` | Server secret key |
| `--join-public-key` | — | Require a signed join token; use `keys/join.pub` on a public shard |
| `--allow-open` | off | Permit a non-loopback bind without a token; deliberate open test shards only |
| `--protocol` | `compact` | `compact` or `game` (aliases: `full`, `protocol8`, `pnet8`) |
| `--sessions` | `8192` | Slots to open, 1..8192; game mode is capped at 2,048 |
| `--tick-hz` | `30` | Authoritative tick rate |
| `--snapshot-hz` | `20` | Snapshot rate |
| `--radius` | `80` | Player interest radius, metres |
| `--entities` | `24` | Maximum players per snapshot; capped at 64 |
| `--vehicle-radius` | `450` | Vehicle interest radius, metres |
| `--vehicles` | `48` | Maximum vehicles per snapshot; capped at 1,000 |
| `--snap-threads` | `8` | Parallel snapshot build/seal/send threads |
| `--handshake-workers` | `8` | Handshake worker threads |
| `--hs-per-ip` | `100000` | Handshake attempts per IP per second |
| `--seconds` | `0` | Stop after N seconds; 0 runs forever |
| `--name` | `Praetor Net` | Server name in Welcome |
| `--report` | — | Write a JSON report on exit |
| `--quiet` | off | Print only the final JSON report |
| `--master-url` | — | Optional registry base URL |
| `--master-token` | — | Registry token; or `PNET_MASTER_TOKEN` |
| `--public-address` | — | Public `IP:port` sent to the registry |
| `--region` | `Test-Praetor` | Registry region label |
| `--registry-name` | `Praetor Net` | Registry display name |
| `--master-interval` | `30` | Registry heartbeat interval, seconds |

For a public shard, lower `--hs-per-ip` to 16–64. The default is high because
the loopback load generator opens thousands of sockets from one address. A
non-loopback bind now refuses to start without `--join-public-key`; use
`--allow-open` only for a deliberate open test shard. Without this, the
handshake is open to anyone with `server.pub`.

---

## Client API

`pnet-core::client::Client` is a non-blocking state machine. The caller drives
`tick`; there is no hidden thread and no async runtime.

```rust
use std::time::{Duration, Instant};
use pnet_core::client::{Client, ClientEvent, Protocol};
use pnet_core::crypto;
use pnet_core::proto::Input;

fn main() -> anyhow::Result<()> {
    let public = crypto::load_public(std::path::Path::new("keys/server.pub"))?;
    let server = "127.0.0.1:39400".parse()?;
    let join_token = std::env::var("JOIN_TOKEN").ok();
    let mut client = Client::new_with_token(
        &public, server, "player-1", Protocol::Game, join_token.as_deref(),
    )?;
    let started = Instant::now();
    let mut seq = 0u32;

    loop {
        let now = started.elapsed().as_millis() as u64;
        for event in client.tick(now) {
            match event {
                ClientEvent::Welcome8 { player_id, .. } => {
                    println!("joined as player {player_id}");
                }
                ClientEvent::App { kind, data } => {
                    println!("application frame kind={kind} bytes={}", data.len());
                }
                ClientEvent::Failed(reason) => {
                    eprintln!("connection failed: {reason}");
                    return Ok(());
                }
                _ => {}
            }
        }

        if client.welcomed {
            seq = seq.wrapping_add(1);
            client.send_input(&Input {
                seq,
                x: 0.0,
                y: 0.0,
                z: 0.0,
                yaw: 0.0,
                pitch: 0.0,
                flags: 1,
            });
        }

        std::thread::sleep(Duration::from_millis(10));
    }
}
```

Useful public fields and methods:

| Item | Purpose |
| --- | --- |
| `Client::new` | Allocate a socket and send the first handshake init |
| `Client::new_with_token` | Same, with a signed join token |
| `Client::connect_with_token` | Blocking connect with a token and timeout |
| `Client::tick(now_ms)` | Drive timers, receive packets, return events |
| `Client::send_input` | Send one input sample; wraps it for the active protocol |
| `Client::send_raw_data` | Send one unreliable application payload |
| `Client::send_raw_reliable` | Send one reliable application payload |
| `Client::connected` | Handshake and confirmation complete |
| `Client::welcomed` | Welcome received and the session is live |
| `Client::peers_seen` | Peer count in the last snapshot |
| `Client::rtt_ms` | Latest ping round-trip time |
| `Client::errors` | Client-side error count |
| `Client::connect` | Blocking convenience wrapper for tools |

The load generator uses the same `Client` type. Its 8,192 sockets complete the
same handshake and decrypt the same records as a game adapter would.

---

## Game protocol

The optional game protocol is a versioned bincode schema for a server-authoritative
open-world game. It lives in `crates/pnet-core/src/game_protocol.rs` and is
available as `pnet_core::game_protocol`.

It defines:

- player input, profiles and snapshots
- vehicle input, profiles, seats and snapshots
- NPC claims, ownership, state batches and removal
- Hello/Welcome, chat, voice and world events
- a 64-bit model key parser and world snapshot metadata

Transport mapping:

| Data | Path |
| --- | --- |
| Hello | reliable |
| Welcome | reliable |
| Player input | unreliable |
| Player snapshot | unreliable |
| Vehicle / NPC events | reliable |
| Vehicle / NPC snapshots | unreliable |
| Chat / application events | reliable |
| Voice | unreliable, fragmented if needed |

The game protocol uses **x/y ground, z up**. The internal world uses **x/z
ground, y up**. `proto8` converts only at the boundary.

A game adapter owns:

- mapping engine transforms and model ids to the schema
- authority for vehicles, NPCs and game rules
- account, chat, moderation and anti-cheat policy
- packing/unpacking engine-specific state

pnet owns:

- encrypted delivery
- session lifecycle and interest management
- snapshot scheduling and parallel send
- reliable control and fragmentation
- the authoritative echo used for sync checks

The reference networking server implements the world, vehicles and NPCs needed
to prove the protocol. It does not contain game rules, a map, a launcher or game
content.

For the single-host 8,000-client mixed test, the supported profile is **9
entities per snapshot and 16 snapshot threads**. The 9/16 profile synced
8,000/8,000 at 15.43 Hz. The 24-entity / 8-thread mixed profile synced only
3,082 of 8,000 clients at 6.71 Hz. Protocol-8 snapshots are full bincode
snapshots, not the compact 11-byte player records; two real game clients, 8,000
bots and a 24-entity, 8-thread snapshot pass exceed the one-host CPU and loopback
budget. A 10/16 run fell to 9.01 Hz and 638 Mbit/s, so the estimated 1 Gbit/s
demand line starts at 10 entities; the first actual mixed run above 1 Gbit/s is 24/8 at
1,143 Mbit/s, but only 6.71 Hz. The 9-entity cap is a test-profile cap, not a
wire-protocol limit; a larger host or more snapshot threads can use more
entities at a lower session count.

See [`docs/GAME_PROTOCOL.md`](docs/GAME_PROTOCOL.md) for message flow and
integration notes.

---

## Scaling model

### One shard

A shard is one process with a fixed 8,192-session table. The design is sized
for one packet thread plus N snapshot threads. On the reference machine:

- 8 snapshot threads reached 18.55 Hz at 8,192 sessions on loopback.
- 16 snapshot threads reached 16.66 Hz at 8,192 sessions with 5% loss and
  30 ms jitter; all 8,192 clients stayed synced.
- The 20 Hz snapshot pass peaked at 16 ms in the impaired 16-thread run.
- The event loop peaked at 51 ms in that run.
- The server had zero send, receive and protocol errors.

The one packet thread is the next limit: at 8,192 clients and 10 Hz input it
decrypts about 82k inputs/s, then runs the world and reliable channel.

### Multiple shards

- Run one process per UDP port or per CPU group.
- Point each client at the nearest shard.
- Shard by region or play area.
- Use a rendezvous/registry service to publish addresses.
- Hand off entities at shard borders in your game layer; pnet does not
  implement cross-shard migration.

A 1 Gbit link can carry the compact 8,192 profile with little headroom. A
10 Gbit link or multiple shards leaves room for bursts, retransmits and growth.

### Bandwidth arithmetic

Compact snapshot at 24 players:

```text
payload      26 + 24 × 11          = 290 B
record       290 + 33              = 323 B
UDP/IPv4     323 + 28              = 351 B
per second   8,192 × 20 × 351      ≈ 57.5 MB/s = 460 Mbit/s
```

Input at 10 Hz:

```text
payload      29 B
record       29 + 33               = 62 B
UDP/IPv4     62 + 28               = 90 B
per second   8,192 × 10 × 90        ≈ 7.4 MB/s = 59 Mbit/s
```

The measured average was lower because not every client had 24 visible peers.
The server report is a lifetime average, not an instantaneous peak.

---

## Security model

### What is protected

- **Server authentication:** only the holder of the pinned X-Wing secret can
  produce a valid accept and server confirmation.
- **Join authentication:** when `--join-public-key` is set, a client needs an
  Ed25519 token with a valid signature and an unexpired lifetime. A token can
  also be bound to one handshake name. The server checks the token before the
  KEM step.
- **Confidentiality:** every record after the handshake is ChaCha20-Poly1305.
- **Integrity:** the 17-byte header is authenticated as associated data.
- **Replay resistance:** 32-packet window; a replay is rejected before decrypt.
- **Forward secrecy:** the ephemeral X25519 exchange is destroyed after the
  handshake; a later server-key compromise does not recover recorded sessions.
- **Transcript binding:** init, accept, nonces, connection id and keys are
  hashed; no algorithm negotiation means no downgrade path.

### What is not protected yet

- **Join tokens are bearer credentials.** Anyone who sees a valid token can use
  it until it expires. The init is plaintext, so a network observer can copy a
  token. Use short lifetimes and a firewall. Tokens are not one-use yet. Use a
  different join key per shard; there is no audience field.
- **No rekey.** One key per direction per session. The sequence limit is 2^32
  records; at a sustained 160k records/s that is about 7.4 hours.
- **No stateless handshake cookie.** A flood can occupy pending handshake slots.
  Use a low `--hs-per-ip`, a firewall and admission control.
- **Not audited.** The construction is documented and tested, but it is not a
  substitute for an independent cryptographic review.

The transport uses the vendored Praetor X-Wing construction and a new datagram
record profile. It is **not** PSEAL/1, and it does not claim PSEAL's SIV or key
commitment properties. See [`docs/WIRE.md`](docs/WIRE.md) for the exact bytes
and [`SECURITY.md`](SECURITY.md) for reporting.

---

## Testing

```bash
cargo test --release
```

The suite covers:

- handshake round-trip, wrong keys and tampered accepts
- record encryption, replay rejection, tamper rejection and ack bitmaps
- compact input/snapshot encoding and size limits
- reliable ordering, deduplication, retransmit and ack
- spatial grid, radius filtering, entity cap and impossible-move rejection
- game-protocol Hello, Welcome, Player, Snapshot and model-key parsing
- two real clients seeing each other, chatting and claiming a vehicle
- player identity retention across snapshots
- `PlayerLeft` on disconnect and batched multi-player removal
- compact clients receiving no game-protocol application frames

The integration tests start a real server on an ephemeral port and use the real
`Client` state machine. They do not mock the transport.

For scale:

```bash
./scripts/scale-test.sh
./scripts/late-join.sh
```

The load generator reports a client as **synced** only when its own
authoritative echo is within `--sync-radius` of the position it sent. A socket
that only completes a handshake cannot pass.

---

## Benchmarks

### Method

1. Start one server shard with a fresh key.
2. Start `pnet-load` with one OS UDP socket per client.
3. Every client performs the real handshake and sends input at 10 Hz.
4. Every client decrypts snapshots and compares its own echo with its last sent
   position.
5. A client is welcomed only after a valid Welcome, and synced only after the
   echo check.
6. Read the load report for per-client snapshot rate and the server report for
   loop health.

### Final run

Commands:

```bash
pnet-server serve --key keys/server.key --port 39501 \
  --sessions 8192 --snap-threads 8 --protocol compact \
  --radius 80 --entities 24 --seconds 60 \
  --report out/server-8192-final.json

pnet-load --server 127.0.0.1:39501 --public-key keys/server.pub \
  --clients 8192 --threads 16 --protocol compact \
  --seconds 20 --rate 10 --report out/load-8192-final.json
```

Results:

| Metric | Value |
| --- | ---: |
| Created / welcomed / synced | 8,192 / 8,192 / 8,192 |
| Snapshot rate | 18.554 Hz |
| RTT average / p95 | 57.4 / 99 ms |
| Client errors | 0 |
| Server send / receive errors | 0 / 0 |
| Protocol violations | 0 |
| Snapshot pass maximum | 34 ms |
| Event-loop maximum lag | 115 ms |
| Server snapshots sent | 6,439,868 |
| Server bytes out / in | 2.09 GB / 115.5 MB |

### Earlier scaling runs

| Clients | Snapshot rate | RTT avg / p95 | Notes |
| ---: | ---: | ---: | --- |
| 64 | 19.2 Hz | 20.8 / 21 ms | early build |
| 2,000 | 19.1 Hz | 22.4 / 23 ms | early build |
| 8,000 | 18.7 Hz | 37.2 / 74 ms | before final tuning |
| **8,192** | **18.55 Hz** | **57.4 / 99 ms** | final loopback run |
| **8,192 + 5% loss + 30 ms jitter** | **16.66 Hz** | **56.8 / 77 ms** | 16 snapshot threads |
| 200 game protocol | 19.1 Hz | 20.8 / 21 ms | game mode |

The RTT floor is the client ping interval plus scheduling; the load process
polls each socket every 20 ms. The rise at 8,192 is CPU and queueing on one PC.

### Reproduce

```bash
./scripts/scale-test.sh
```

The script writes `out/server.json` and `out/load.json`. See
[`docs/CAPACITY.md`](docs/CAPACITY.md) and
[`docs/benchmarks/README.md`](docs/benchmarks/README.md) for the full method and
the raw files.

**These are loopback and client-side impairment figures.** The loss test drops
packets inside `pnet-load`. It does not prove a real WAN, a home router, a
mobile network or 8,192 human players.

---

## Deployment

A systemd unit is included at [`deploy/pnet.service`](deploy/pnet.service).

```bash
sudo useradd --system --home /opt/pnet --shell /usr/sbin/nologin pnet
sudo mkdir -p /opt/pnet/bin /etc/pnet/keys
sudo cp target/release/pnet-server /opt/pnet/bin/
sudo cp keys/server.key /etc/pnet/keys/
sudo chown -R pnet:pnet /opt/pnet /etc/pnet
sudo chmod 600 /etc/pnet/keys/server.key
sudo cp deploy/pnet.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pnet
```

Operating notes:

- Open only the UDP game port; keep the key directory private.
- Set `--hs-per-ip` to 16–64 on a public address.
- Use a firewall and a DDoS scrubbing layer before exposing a shard.
- Do not run the server as root.
- Keep `server.pub` with clients; never ship `server.key`.
- A registry heartbeat is optional. Set `PNET_MASTER_TOKEN` in
  `/etc/pnet/pnet.env` and add `--master-url` / `--public-address` only if you
  run a registry service.
- Rotate keys by starting a new shard with a new key and moving clients in a
  controlled rollout. This build has no in-place rekey.

---

## Repository layout

```text
.
├── crates/
│   ├── pnet-core/          transport, crypto, world, server, client, game schema
│   ├── pnet-server/        server binary
│   └── pnet-load/          encrypted client swarm and sync verifier
├── vendor/
│   └── praetor-rs/         vendored hybrid post-quantum primitives (GPL)
├── docs/
│   ├── ARCHITECTURE.md     one-shard design and packet flow
│   ├── CAPACITY.md         benchmark method and capacity analysis
│   ├── GAME_PROTOCOL.md    generic game schema and adapter notes
│   ├── WIRE.md             byte-level wire format
│   ├── banner.svg          editable banner source
│   ├── banner.png          rendered repository banner
│   └── benchmarks/         raw final benchmark reports
├── deploy/pnet.service     systemd unit
├── scripts/                scale and late-join tests
├── Cargo.toml              workspace
├── LICENSE                 GPL-3.0
├── NOTICE.md               copyright and scope
├── SECURITY.md             security policy
└── README.md
```

Generated material is ignored: `target/`, `out/`, `keys/`, logs, `.env` and
key files. The repository contains source, docs and sanitized benchmark reports
only.

---

## Limitations

- **Loopback benchmark.** No real WAN path. Loss and jitter are simulated in
  the load client; snapshots are paced per session but not delta-compressed.
- **Join tokens are bearer credentials.** They prove a token was issued, not
  that the holder is the named player, unless the issuer keeps the token secret.
- **No rekey.** A very long-lived high-rate session must reconnect.
- **No NAT traversal or connection migration.**
- **No delta snapshots or compression.** These are the next bandwidth wins.
- **One shard = 8,192 slots.** Cross-shard handoff is not implemented.
- **Game protocol max 2,048 players.** The transport can hold 8,192 compact
  sessions; the full schema has a lower practical player cap.
- **Synthetic clients.** The swarm proves the transport and server loop; it is
  not a human gameplay soak test.
- **Not audited.**
- **No game content.** This is a networking stack only.

---

## Roadmap

- [x] Client authentication with signed, short-lived join tokens
- [ ] In-place rekey and sequence rollover
- [x] Congestion control, pacing and per-session send budgets
- [ ] Delta snapshots and optional compression
- [ ] Stateless handshake cookies and stronger admission control
- [ ] NAT traversal and connection migration
- [ ] Cross-shard entity handoff and a rendezvous service
- [ ] Metrics endpoint and structured tracing
- [ ] Fuzzing, property tests and an independent security audit
- [ ] Human gameplay soak tests and WAN profiles

---

## FAQ

**Is pnet a game?**

No. It is the network stack a game can use. This repository has no game client,
launcher, map or content.

**Does it really support 8,192 clients?**

One shard welcomed and synced 8,192 encrypted clients on loopback in the final
run. That is a transport and server-loop result. It is not a claim about WAN
conditions, human gameplay or every machine.

**Why raw UDP?**

Fresh state beats ordered stale state. Snapshots are disposable; only control
messages are reliable. TCP head-of-line blocking would delay new state behind a
lost packet.

**Is it encrypted?**

Yes. X-Wing (ML-KEM-768 + X25519) for the handshake, ephemeral X25519 for
forward secrecy, and ChaCha20-Poly1305 for records. It is not audited.

**Can I use it with my engine?**

Yes. Link `pnet-core`, implement a game adapter for your state, and use either
the compact protocol or the generic game protocol. The client API is a
non-blocking state machine.

**Why GPL?**

The vendored Praetor crate is GPL-3.0-or-later. Keep that license in mind before
combining pnet with code under an incompatible license, or isolate it behind a
process boundary.

**Where are the keys and reports?**

`keys/` and `out/` are git-ignored. Generate keys on the server; never commit
them. Benchmark reports are copied into `docs/benchmarks/` after review.

---

## License and credits

PRAETOR NET/1 is licensed under **GPL-3.0-or-later**. See [`LICENSE`](LICENSE)
and [`NOTICE.md`](NOTICE.md).

The hybrid post-quantum construction and primitives come from the Praetor
protocol crate, vendored at `vendor/praetor-rs`:

- Copyright (C) 2026 PRAETOR contributors
- GPL-3.0-or-later

The datagram record profile, game-protocol schema, server, client, world,
snapshot pipeline and load generator are part of PRAETOR NET/1.

**PRAETOR NET — the game networking stack of the future.**
