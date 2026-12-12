# LeonidaMP integration

## Scope

This is the **LeonidaMP / Grand Theft Auto VI (Xbox Series build) / LARP**
network stack. It is not RedSync and not Cyberpunk 2077. The repository is
`C:\Users\matthew goodwin\Downloads\leonidamp-repo`, and the wire target is
LeonidaMP protocol 8 (`server/src/protocol.rs`).

## What is already tested

The stack includes the real LeonidaMP protocol types by path:

```rust
#[path = "../../../../server/src/protocol.rs"]
mod leonidamp;
```

That means `ClientMessage`, `ServerMessage`, `PlayerInput`, `PlayerSnapshot`,
`ServerSnapshot` and `WorldSnapshot` are the same Rust definitions the
LeonidaMP server and gamebridge use, not a copy.

A 200-client run exchanged:

* `ClientMessage::Hello` (protocol 8, empty token, database-less server),
* `ServerMessage::Welcome`,
* `ClientMessage::Player` at 10 Hz,
* `ServerMessage::Snapshot` with names, ids and the world block,
* bincode decoding of every snapshot on the client.

Result: 200/200 welcomed, 200/200 synced, 19.1 Hz snapshots, 20.8 ms average
RTT, 0 errors. Snapshots above one datagram were split into unreliable
fragments and reassembled. A separate late-join test added a 101st client to a
busy 100-client shard: 1/1 welcomed and synced, because the peer roster in the
Welcome is capped to one reliable frame.

Axes: LeonidaMP is x/y ground and z up. The internal world is x/z ground and y
up. `proto8::to_lmp_position` and `proto8::from_lmp_position` convert at the
wire boundary, in both input and snapshot directions.

This proves wire compatibility and the transport. It does **not** prove the
in-game adapter, because the gamebridge still opens a Valve GNS socket.

## What the game path looks like today

```text
eagle-eye.dll ── bincode over stdin/stdout ── eagle-eye-mp.exe (gamebridge)
                                                   │
                                                   │ Valve GNS / UDP
                                                   ▼
                                          leonida-mp server (GNS)
```

The DLL never links GNS. All GNS use is in two Rust files:

* `server/src/gamebridge.rs` — client side (`GnsSocket`, `SendFlags`).
* `server/src/main.rs` — server side (`GnsSocket<IsServer>`, `GnsConnection`).

That is the seam. The DLL, the bincode frames and protocol 8 stay the same.

## Integration steps

### 1. Add a transport option to the server

```rust
#[arg(long, default_value = "gns")]
transport: String, // gns | pnet

#[arg(long, default_value = "keys/server.key")]
pnet_key: PathBuf,
```

Keep GNS as the default. A pnet shard listens on its own UDP port.

### 2. Map GNS handles to pnet slots

The existing server keeps `GnsConnection` handles in `HashMap`s. Introduce a
small `ConnId(u32)` newtype and store that instead. The adapter:

| GNS today | PRAETOR NET/1 |
| --- | --- |
| `socket.accept()` | session confirmed after `confirm_c` |
| `connection` handle | `conn_id` / slot |
| `send_message(.., RELIABLE)` | reliable frame, `kind` + bincode |
| `send_message(.., UNRELIABLE)` | data record, one datagram or fragments |
| `receive_messages()` | packet loop → `Inbound { conn, message }` |
| disconnect | idle timeout or explicit close |

`state.rs` already has no GNS dependency. Keep it that way: feed it decoded
`ClientMessage`s and let it produce `ServerMessage`s.

### 3. Replace the gamebridge socket

`gamebridge.rs` has one socket. Replace it with `pnet_core::client::Client`:

```rust
let mut client = Client::new(&pinned_pk, server_addr, &config.name, Protocol::Game)?;
// reliable (chat/events): client.send_raw_reliable(KIND_APP8, &bincode_bytes)
// unreliable (voice):     client.send_raw_data(KIND_APP8, &bincode_bytes)
// recv: client.tick(now) -> ClientEvent::App { kind, data }
```

The `Client` API in this crate already speaks the protocol-8 encoding. The
gamebridge's stdin/stdout bincode contract with the DLL does not change.

### 4. Send the real snapshot once per tick

The current `pnet-server` is a transport test bed: it carries player transforms
and relays chat and distance-limited voice, but its snapshots have empty
`vehicles` and no NPC list. The full game needs the existing state core's
vehicles, seats, NPCs and events. Build the real `ServerSnapshot` in `state.rs`
as it does now, prefix the kind byte (`KIND_SNAPSHOT8`), and hand it to
`send_payload`, which fragments it if needed. Do not claim an in-game feature
that this test bed has not carried.

### 5. Test in-game

1. Build the adapter as usual (`mod/build.cmd`).
2. Start a pnet shard on port 39001 with the same server name and protocol 8.
3. Two LARP clients: set `EAGLE_EYE_MP_CFG` per client, point `server=` at the
   pnet shard, join.
4. Use the existing `autotest=driver` / `autotest=passenger` scenario.
5. Check `logs/eagle-eye.log` for both clients, the shared vehicle, the seats
   and the 300 m drive.
6. Then run the bot swarm against the pnet shard and watch the tick rate.

The 8,192-client result is a transport result. The in-game result must be
measured separately; do not claim it from the bot run.

## Licensing decision

`pnet-core` links the vendored `praetor` crate. Praetor is
**GPL-3.0-or-later**. LeonidaMP's server is **MIT OR Apache-2.0**.

Options:

1. **Keep the transport as a separate GPL binary** and let the MIT server talk
   to it over a local UDP/Unix socket. This is the cleanest separation and is
   how the current test runs (separate processes).
2. Accept GPL-3.0-or-later for a combined server build. That changes the
   distribution terms of the server binary.
3. Ask the Praetor author for a different licence.

Do not link `pnet-core` into `leonida-mp` and ship it without deciding this.
This document is not legal advice.

## Protocol versioning

`proto8.rs` includes `server/src/protocol.rs` at build time. A protocol 9 change
will break the include until the crate is updated. That is deliberate: the
compiler catches a wire mismatch. Pin the LeonidaMP commit used for a release.

## Current gaps before a public GTA VI shard

* Client authentication exists for private shards, but there is no public
  token issuer. The official shard is deliberately `--allow-open`.
* No account database, character progression persistence or admin API in
  `pnet-server`; the legacy master/admin services remain the authority.
* No stateless handshake cookie; only a per-IP rate limit.
* No rekey after 2^32 records.
* No congestion control or pacing for real WAN loss.
* No NAT traversal or connection migration.
* No delta snapshots or compression.
* The game protocol is capped at 2,048 sessions; a city needs geographic shards.
* The in-game adapter points at the Praetor transport through
  `server/src/pnetbridge.rs`, but the two-client `:49251` cutover test still
  has to pass before the official master default moves.
