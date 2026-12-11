# Wire format — PRAETOR NET/1

All integers are little-endian. `||` is concatenation. `H` is SHA-256, `H3` is
SHA3-256, `HMAC` is HMAC-SHA256 and `HKDF` is HKDF-SHA256 (RFC 5869).

## 1. Handshake

The client pins a 1,216-byte X-Wing public key (`server.pub`). The secret is
2,432 bytes (`server.key`).

### 1.1 Init (client → server, 1,179 + name + token bytes)

```text
0     4    magic "PNET"
4     1    version 2
5     1    type 1
6     2    reserved 0
8     16   client nonce
24    32   client ephemeral X25519 public key
56    1120 X-Wing ciphertext (ML-KEM-768 ct || X25519 ct)
1176  1    UTF-8 name length, 1..32
1177  n    UTF-8 name
1177+n 2   join token length, 0..118
1179+n t   join token bytes
```

The largest init is 1,329 bytes, so it fits a normal 1,500-byte IPv4 path. It
is larger than the IPv6 minimum MTU; keep handshake packets on a path that
can carry 1,350 bytes.

### 1.2 Accept (server → client, 92 bytes)

```text
0     4    magic "PNET"
4     1    version 2
5     1    type 2
6     2    reserved 0
8     4    connection id (random salt | slot)
12    16   server nonce
28    32   server ephemeral X25519 public key
60    32   server confirmation HMAC
```

### 1.3 Confirm (client → server, 40 bytes)

```text
0     4    magic "PNET"
4     1    version 2
5     1    type 3
6     2    reserved 0
8     32   client confirmation HMAC
```

### 1.4 Reject (server → client, 8 bytes)

```text
0     4    magic "PNET"
4     1    version 2
5     1    type 4
6     1    reserved 0
7     1    reason: 1 bad token, 2 expired, 3 name mismatch
```

The reject does not authenticate the server. A client must not treat it as a
session failure unless it is waiting for an accept.

### 1.5 Join token

The token is a URL-safe base64 string in configuration, and raw bytes on the
wire. The signed body is:

```text
0     4    magic "PJNT"
4     1    version 1
5     8    issued at, Unix seconds
13    8    expires at, Unix seconds
21    1    subject length, 0..32
22    n    UTF-8 subject, empty for any name
22+n  64   Ed25519 signature over bytes 0..22+n
```

The issuer signs with `join.key` and the shard verifies with `join.pub`. A
token with a subject must match the init name. A token with no subject is a
bearer token for any name. Tokens are not one-use: a copied token works until
it expires.

### 1.6 Key schedule

```text
ss1 = X-Wing secret               # ML-KEM-768 to server key + X25519 to its static key
ssE = X25519(client eph, server eph)
transcript = init || accept[0..60]
th = H(transcript)
ss = H3("PRAETOR-NET/1" || ss1 || ssE || th)
salt = H(client_nonce || server_nonce)
okm = HKDF(ss, salt, "PRAETOR/1/session", 96)
    = c2s (32) || s2c (32) || confirm_key (32)

confirm_s = HMAC(confirm_key, "PRAETOR/1/server-confirm" || th)
confirm_c = HMAC(confirm_key, "PRAETOR/1/client-confirm" || th)
```

Properties:

* **Hybrid:** breaking X25519 or ML-KEM-768 alone does not recover `ss`.
* **Server authentication:** only the pinned server key can produce `ss1` and a
  valid `confirm_s`.
* **Join authentication:** when enabled, the shard verifies an Ed25519 token and
  its expiry before the KEM step. A token with a subject is bound to the name.
* **Forward secrecy:** `ssE` uses one-time keys destroyed after the handshake.
* **Transcript binding:** every init byte, the connection id, both nonces and
  the server ephemeral key are hashed.
* **Explicit confirmation:** payloads are accepted only after `confirm_c`.

No algorithm negotiation exists, so there is no downgrade path.

## 2. Record layer

```text
0     1    type: 0x10 data, 0x11 reliable, 0x12 reliable ack
1     4    connection id
5     4    sequence (monotonic per sender, starts at 0)
9     4    ack: highest received peer sequence
13    4    ack_bits: bit i = ack-1-i was received
17    n+16 ciphertext || Poly1305 tag
```

* Nonce = `direction (u32 LE) || sequence (u64 LE)`, 12 bytes.
  `direction` is 1 for client→server and 2 for server→client.
* Key = `c2s` or `s2c` from the handshake. One key per direction per session.
* The 17-byte header is the AEAD associated data.
* **Overhead: 33 bytes.** There is no nonce, length, version or connection
  magic on the wire after the handshake.
* Replay window: 32 packets (the header carries a 32-bit ack bitmap). A
  sequence equal to the highest or 32 behind is rejected before decryption; the
  window advances only after the tag verifies.
* A record larger than 1,167 plaintext bytes is not sent; large messages use
  fragmentation.

### 2.1 Why not PSEAL cells?

Praetor's PSEAL/1 envelope is 80 bytes of overhead and its transport uses
1,024-byte fixed cells (1,104 bytes on the wire). At 20 Hz and 8,000 players
that is about 176 MB/s of padding and tags before any game data. The datagram
profile drops:

* the 16-byte random nonce (sequence-derived nonce instead),
* the 16-byte SIV prefix and the 32-byte commitment tag,
* the fixed cell and its random padding.

What remains is standard ChaCha20-Poly1305 with a unique nonce. This is not
PSEAL/1. It does not claim SIV nonce-misuse resistance or key commitment. The
handshake binds the key and both sides confirm it.

## 3. Application messages

The first plaintext byte is the kind.

| Kind | Name | Direction | Payload |
| ---: | --- | --- | --- |
| 0 | Input | C→S | `seq u32, x/y/z/yaw/pitch f32, flags u32` (29 B) |
| 1 | Snapshot | S→C | `tick u32, server_ms u64, self xyz f32, count u8, entities` |
| 2 | Welcome | S→C | `player_id u64, tick_hz u16, snapshot_hz u16, name` |
| 5 | Ping | C→S | `client_ms u32` |
| 6 | Pong | S→C | `client_ms u32, server_ms u64` |
| 7 | Hello (Game v8) | C→S | kind byte + bincode `ClientMessage::Hello` |
| 8 | Player (Game v8) | C→S | kind byte + bincode `ClientMessage::Player` |
| 9 | Snapshot (Game v8) | S→C | kind byte + bincode `ServerMessage::Snapshot` |
| 10 | Welcome (Game v8) | S→C | reliable frame, bincode `ServerMessage::Welcome` |
| 11 | Reliable ACK | both | `ack u32` |
| 12 | Fragment | both | see below |

### 3.1 Compact snapshot

```text
kind 1
tick u32
server_ms u64
self position: x, y, z f32   (authoritative echo)
count u8 (max 64)
for each entity:
  slot u16 (high bit set as a marker)
  dx, dy, dz i16             centimetres relative to the receiver
  yaw u16                    centidegrees
  flags u8                   gait hint
```

Size is `26 + 11 * count` bytes. The receiver's own position is included so a
client can verify synchronisation, not just count packets.

### 3.2 Fragment

```text
kind 12
msg_id u32
index u16
count u16
total_len u32
data (up to 1,154 bytes)
```

Fragments are unreliable. A receiver keeps at most four partial messages, each
at most 64 fragments (about 75 KiB), and drops a set older than 2 s. A game-protocol
snapshot commonly needs two fragments. A lost fragment loses that snapshot,
which is correct: snapshots are not retransmitted.

## 4. Reliable frames

```text
type 0x11
kind u8
msg_id u32
ack u32        # sender's cumulative ack, 0xffffffff = none
body           # at most 900 bytes
```

The receiver buffers out-of-order ids, delivers in order, drops duplicates and
answers with type 0x12 `kind 11, ack u32`. The sender removes every id at or
below the ack. Retry is 250 ms, at most 24 attempts. A body is at most 900
bytes, so game-protocol Welcome truncates its peer roster to fit one frame; the
snapshots carry the full names. Only Welcome and control events use this
channel.

## 5. Limits

* Packet sequence: 2^32 per key. At 160k records/s that is about 7.4 hours.
  **No rekey exists in this build.**
* Session id: 32 bits, with 13 bits of slot and 19 bits of per-run salt.
* Snapshot entities: 64 maximum, 24 in the scale test.
* Compact snapshot: 26 + 64 × 11 = 730 bytes worst case, under one datagram.
* game-protocol snapshot: up to 64 fragments, 64 KiB reassembly cap.
* Names: 1..32 UTF-8 bytes, control characters removed.
