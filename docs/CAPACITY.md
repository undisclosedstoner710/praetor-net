# Capacity and measurements

## Machine

* Windows 10/11 x64, 32 logical cores, 64 GB RAM.
* Rust 1.98.1, release build, thin LTO.
* One server process and one load process, both on the same PC.
* All traffic on `127.0.0.1` loopback.

## Method

Every simulated client:

1. Binds its own UDP socket.
2. Runs the real PRAETOR NET/1 handshake: X-Wing encapsulation to the pinned
   server key, ephemeral X25519, HKDF, server and client confirmation.
3. Sends a movement sample at 10 Hz with a 29-byte compact input.
4. Decrypts every snapshot and checks that its own authoritative echo is within
   3 m of the position it sent.
5. Counts a peer only if it appeared in a snapshot.

A client is reported as **welcomed** only after a valid Welcome, and as
**synced** only after its own echo matched. A socket that merely completed a
handshake cannot pass those checks.

The server report is written by the server process. The load report is written
by the client process and is the source for the per-client snapshot rate.

## Results

### 8,192 sessions — the headline run

```text
command: pnet-server serve --sessions 8192 --snap-threads 8 --seconds 60
         pnet-load --clients 8192 --threads 16 --seconds 20 --rate 10

clients created:       8,192 / 8,192
connected:             8,192
welcomed:              8,192
synced:                8,192  (100%)
saw a peer:            8,192
snapshots received:    3,039,889
snapshot rate:         18.55 Hz per client
inputs sent:           1,600,955
server inputs:         1,600,955  (no loss on loopback)
handshakes:            8,192
RTT average / p95:     57.4 / 99 ms
client errors:         0
server send errors:    0
server receive errors: 0
protocol violations:   0
server snapshot pass:  max 34 ms
event-loop max lag:    115 ms
server bytes out:      2.09 GB (60 s lifetime, including idle tail)
server bytes in:       115.5 MB
```

The 20 s steady phase ran after all clients connected. The server kept sending
snapshots to now-dead sessions until their 20 s idle timeout, so the lifetime
byte count includes an idle tail. Per-client receive rate comes from the load
report, not from the server's lifetime counter. The 60 s lifetime average was
about 278 Mbit/s, not a steady peak.

### Scaling curve

| Clients | Snapshot rate | RTT avg / p95 | Egress average |
| ---: | ---: | ---: | ---: |
| 64 | 19.2 Hz | 20.8 / 21 ms | — |
| 2,000 | 19.1 Hz | 22.4 / 23 ms | 97.8 Mbit/s |
| 8,000 | 18.7 Hz | 37.2 / 74 ms | 386.6 Mbit/s |
| **8,192** | **18.55 Hz** | **57.4 / 99 ms** | **≈278 Mbit/s lifetime average** |
| 200 (game mode) | 19.1 Hz | 20.8 / 21 ms | — |

The 64/2,000/8,000 rows are earlier builds of the same code; their egress is
the server's cumulative counter at the end of the load. The 8,192 row is the
final compact run. The game-mode row is a smaller game run. The RTT is the
client's ping interval plus the server's queueing delay. The load process polls
each socket every 20 ms, so 20 ms is the floor; the rise at 8,192 is CPU and
queueing on one PC.

### Before the sender split

At 8,000 sessions on one send thread, the same test welcomed and synced all
8,000 clients, but snapshots fell to 6.6 Hz and RTT rose to 80 ms. That result
is kept here on purpose: the fix was architectural, not a lower assertion.

## Bandwidth arithmetic

Compact snapshot at 24 players:

```text
payload     26 + 24 × 11                 = 290 B
record      290 + 33                     = 323 B
UDP/IPv4    323 + 28                     = 351 B
per second  8,192 × 20 × 351             ≈ 57.5 MB/s = 460 Mbit/s
```

The measured average was below the 460 Mbit/s theoretical figure because the
average visible count was below 24. The server's `mbps_out` is a cumulative
running average, not an instantaneous peak. The final 60 s lifetime average was
about 278 Mbit/s including the idle tail after the clients stopped.

Input at 10 Hz:

```text
payload     29 B
record      29 + 33                      = 62 B
UDP/IPv4    62 + 28                      = 90 B
per second  8,192 × 10 × 90              ≈ 7.4 MB/s = 59 Mbit/s
```

Total steady traffic is therefore about 520 Mbit/s of UDP payload plus headers.
A 1 Gbit link can carry this profile only with little headroom; a 10 Gbit link
or multiple shards leaves room for bursts and retransmits.

## What limits this run

* One packet thread per shard. It must decrypt about 82k inputs/s and run the
  world; at 8,192 it is the next bottleneck.
* The client swarm is one process on the same PC and competes for the same
  cores. 16 threads poll 512 sockets each.
* Windows loopback has no packet loss, so this does not test congestion control
  (there is none yet).
* ML-KEM handshakes are CPU-heavy. 8,192 inits complete in the connect phase;
  an Internet join storm needs admission control.

## Honest caveats

* Loopback only. No WAN, NAT, Wi-Fi, mobile, jitter or loss.
* Synthetic bots, not human players and not a real game client.
* 20 s steady phase, not a multi-hour soak.
* One machine. A dedicated server with more cores can run more shards; the
  result does not prove what a specific VPS can do.
* The server binary is a network test bed, not a full game server. It implements
  the transport and the sync loop; game rules, accounts and anti-cheat remain
  in the host application.

## How to reproduce

```bash
cd praetor-net
./scripts/scale-test.sh
```

The script builds, generates a key if needed, starts one shard, runs the swarm,
and leaves `out/server.json` and `out/load.json`.
