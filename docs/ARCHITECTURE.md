# Architecture

## One shard

```text
                       ┌──────────── handshake workers (8) ────────────┐
                       │  ML-KEM decap + X25519 + HKDF + confirm HMAC  │
                       └───────────────────────┬───────────────────────┘
                                               │ accept / keys
clients ──UDP──▶ packet thread ────────────────┼──▶ session slot table (8,192)
                  recv, decrypt                 │        │
                  replay check                  │        │ tick 30 Hz
                  input validation              │        ▼
                  reliable ACK                  │   authoritative world
                  pong                          │   spatial grid 50 m
                                               │        │ frame at 20 Hz
                                               ▼        ▼
                       ┌──────── 8 snapshot senders (scoped threads) ────────┐
                       │ build payload → seal → send for its slot chunk     │
                       └────────────────────────────────────────────────────┘
```

No mutex is on the 20 Hz send path. The packet thread owns the session's
receive half and the world; each sender thread owns a disjoint `chunks_mut`
slice of the session table for the duration of one snapshot pass.

## Why the split exists

A single thread that receives 10 Hz inputs from 8,192 clients (about 82k
packets/s) and also builds, encrypts and sends 20 Hz snapshots (about 164k
packets/s) cannot keep the 20 Hz deadline on Windows. The first version of this
server measured 6.6 Hz snapshots per client at 8,000 sessions. Moving the send
work to eight scoped threads raised the same run to 18.7 Hz.

The packet thread keeps a bounded receive batch (4,096 datagrams per pass), so
the 20 Hz timer is never starved by an endless drain. Inputs that arrive during
a snapshot pass wait in the kernel receive buffer (16 MB).

## Session table

* 8,192 fixed slots. `--sessions` can only lower the count.
* `conn_id = random_high_bits | slot`. A packet's slot is `conn_id & 0x1fff`;
  the high bits are a per-run salt, so a forged id that misses the salt is
  dropped before any table access.
* A packet is accepted only if the authenticated header's `conn_id` matches the
  slot and the source address matches the session.
* Sessions are evicted after 20 s without a valid packet.

## Handshake

1. Client sends a 1,176-byte init plus its name and an optional signed join
   token: KEM ciphertext, X25519 ephemeral key, client nonce.
2. The packet thread charges the attempt to the per-IP budget, then, if the
   shard has a join public key, verifies the Ed25519 signature, expiry and
   optional name binding before it allocates a slot. A bad token gets an 8-byte
   reject and no KEM work.
3. A worker runs ML-KEM decapsulation, generates the server ephemeral key,
   derives 96 bytes with HKDF-SHA256, and returns an 92-byte accept plus the
   confirm key. The accept carries the assigned connection id.
4. The client verifies the server confirmation, sends a 40-byte confirm, and
   immediately sends its first reliable message (a Welcome request in
   protocol-8 mode) or waits for the compact Welcome.
5. The server creates the session only after the client confirmation verifies.

The packet thread never does a KEM operation. The pending map is capped at the
free slot count, and a per-IP token bucket limits init attempts. Join tokens are
bearer credentials: they prove that the issuer signed the token, not that the
holder is its named subject. Use short lifetimes on a public shard.

## Game loop

* **Tick: 30 Hz.** Increments the world clock and ages inputs.
* **Snapshot: 20 Hz.** Rebuilds the spatial grid, copies a read-only `Frame`,
  then the configured sender threads build and send. Each session can skip a
  pass under its own loss and pacing budget.
* **Input: 10 Hz in the load test, up to 20 Hz per client in a game.** Sequence
  numbers must increase. Non-finite, out-of-range and over-speed transforms are
  rejected and counted in the report's `violations` field. The report also
  splits them by reason. A seated player may take the server-owned vehicle's
  position within the vehicle entry distance; that transition is not a violation.
* **Interest: configurable.** The compact test uses 80 m and 24 players for the
  8,192 run; a game profile can use 100–350 m and 16–64 players at a lower
  session count per shard.   The supported single-host 8k protocol-8 mixed test
  uses 9 entities and 16 snapshot threads; it synced 8,000/8,000 at 15.43 Hz.
  The 10-entity run fell to 9.01 Hz and 638 Mbit/s; 24 entities with 8 threads
  synced only 3,082/8,000 at 6.71 Hz and 1,143 Mbit/s. The estimated 1 Gbit/s
  demand line starts at 10 entities; the first actual mixed run above 1 Gbit/s is 24/8. The
  cap is a test-profile limit, not a wire limit.
* **Axes:** the internal world is x/z ground and y height. The game protocol is
  x/y ground and z height; `proto8` converts at the boundary in both directions.
* **Compact snapshot:** 26 bytes of header plus 11 bytes per player.
* **Game snapshot:** the bincode `ServerMessage::Snapshot`, including
  names, ids and the world block, split into unreliable fragments above 1,167
  bytes.

## Reliable channel

Welcome is reliable. The frame carries a message id, the sender's cumulative
ack and the application kind. Retransmission is 250 ms, up to 24 attempts. The
receiver delivers in order, drops duplicates and answers with a cumulative ack.
This is deliberately small: snapshots stay unreliable and are never retransmitted.

## Per-session congestion control and pacing

Every server packet gets a sequence number. The peer's header carries a 32-packet
ACK bitmap. A session feeds that bitmap into a flow controller that:

* resolves delivered and lost packets, including packets older than the bitmap;
* keeps an EWMA loss estimate and an RTT estimate;
* reduces its target snapshot rate as loss rises, with a floor of 25% of the
  20 Hz base;
* holds a two-snapshot token bucket and a 2-256 packet congestion window.

A snapshot that the token bucket or window rejects is a pace skip, not a send
error. One lossy client does not change another session's rate. The token bucket
paces each session; it is not a global burst shaper. A multi-fragment protocol-8
snapshot still uses one token and sends its fragments back-to-back. The
controller lives in `flow.rs`; `Session` owns one instance.

`pnet-load` can inject loss in both directions and downstream jitter. This
let the 8,192-client test run at 5% loss and 30 ms jitter with all clients
synced and zero client errors.

## Scale-out

* One process = one shard = up to 8,192 sessions.
* Run one shard per UDP port (or one process per core/area) and point clients
  at the nearest one.
* On Linux, `SO_REUSEPORT` can spread several sockets over one port, but the
  session table then has to be partitioned by a consistent hash; this build does
  not implement that.
* The world is per shard. For a seamless city, shard by geographic zone and hand
  off entities at the border, or run the world on a separate process.

## Not implemented yet

* Rekey. One key per direction; see the wire document for limits.
* NAT traversal, connection migration, stateless handshake cookies.
* One-use join tokens and an issuer service. Tokens are bearer credentials.
* Compression and delta snapshots. Delta is the next big bandwidth win.
