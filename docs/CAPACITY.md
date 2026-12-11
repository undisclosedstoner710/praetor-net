# Capacity and measurements

## Machine

* Windows 10/11 x64, 32 logical cores, 64 GB RAM.
* Rust 1.98.1, release build, thin LTO.
* One server process and one load process, both on the same PC.
* All traffic on `127.0.0.1` loopback. The WAN variant adds client-side loss
  and jitter, not a real Internet path.

## Method

Every simulated client:

1. Binds its own UDP socket.
2. Runs the real PRAETOR NET/1 handshake: X-Wing encapsulation to the pinned
   server key, ephemeral X25519, HKDF, server and client confirmation.
3. Sends a movement sample at 10 Hz with a 29-byte compact input.
4. Decrypts every snapshot and checks that its own authoritative echo is within
   3 m of the position it sent.
5. Counts a peer only if it appeared in a snapshot.

For the WAN variant, `pnet-load` drops 5% of datagrams in both directions and
adds 0-30 ms of downstream jitter. The loss is inside the load client, not a
kernel or router emulator; it still exercises the real ACK path, loss estimate
and per-session pacing in the server.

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

### 8,192 sessions with simulated WAN loss and jitter

Measured 2026-12-11. The compact run used 8,192 clients, 16 load threads, 25 s
of load, 5% loss in both directions and 0-30 ms downstream jitter. The server
used 16 snapshot threads. Per-session flow control reduced the send rate to a
measured 18.51 Hz; clients received 16.66 Hz after path loss.

```text
clients created:       8,192 / 8,192
welcomed:              8,192
synced:                8,192  (100%)
saw a peer:            8,192
snapshot rate:         16.66 Hz per client
client inputs:         1,910,515
client snapshots:      3,412,445
client errors:         0
RTT average / p95:     56.8 / 77 ms
server inputs:         1,910,515
server snapshots:      3,666,100
server send / recv:    0 / 0 errors
protocol violations:   0
server flow loss:      3.94% average
server send rate:      18.51 Hz average
server cwnd:           4,358 bytes average
server flow RTT:       65.7 ms average
pacer/cwnd skips:      1,848,973
snapshot pass:         max 19 ms
loop lag:              max 58 ms
tick rate under load:  26.9-28.7 Hz
server CPU:            333-410% (3.3-4.1 cores)
```

The 8-thread repeat delivered 16.56 Hz, but its tick fell to about 20 Hz during
the load. The 16-thread profile is the supported WAN test profile here. The
same 16-thread server returned to 30 Hz after the load stopped. The prior
loopback headline run delivered 18.55 Hz with no path loss.

The raw impaired reports are
[`docs/benchmarks/wan-8192-load.json`](benchmarks/wan-8192-load.json) and
[`docs/benchmarks/wan-8192-server.json`](benchmarks/wan-8192-server.json).

#### How the per-session control works

Each session records the sequence, bytes and send time of every datagram. The
client's ACK bitmap resolves delivered and lost packets. The server keeps an
EWMA loss estimate and an RTT estimate, then sets:

* a target snapshot rate of `base × (1 - 2 × loss)`, with a floor of 25% of the
  20 Hz base;
* a token bucket with two snapshots of capacity, so a lossy session skips
  occasional snapshots without a large burst;
* a congestion window between 2 and 256 packets, reduced on loss and increased
  on clean feedback.

A lossy client slows only its own session. The compact 8k run still built one
20 Hz frame for all sessions; the pacer skipped sends inside that pass. This is
per-session rate pacing, not a global burst shaper: the pass still sends all due
sessions in parallel. The 8k WAN test is compact. A multi-fragment protocol-8
snapshot uses one pacing token and sends its fragments back-to-back.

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

### Protocol-8 mixed 8k profile — supported limit

The 8,000-client mixed test with two real LARP clients is supported at **9
entities per snapshot and 16 snapshot threads** on one host. This is a
single-host test profile, not a protocol limit.

Measured 2026-12-11. The 9/16 report is in `praetor-net/out/cap9-*.json` and the
prior 8/16 report is in `praetor-net/out/pass8e16t/`.

| Profile | Entities | Snapshot threads | Synced | Snapshot rate | Peak egress | Meets mixed requirement? |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| 8k mixed, 9/16 | 9 | 16 | 8,000 / 8,000 | 15.43 Hz | 860 Mbit/s | yes; both clients in world |
| 8k mixed, 10/16 | 10 | 16 | 8,000 / 8,000 | 9.01 Hz | 638 Mbit/s | no; below 15 Hz |
| 8k mixed, 8/16, prior | 8 | 16 | 8,000 / 8,000 | 16.14 Hz | 910 Mbit/s | yes; both clients in world |
| 8k mixed, 24/8 | 24 | 8 | 3,082 / 8,000 | 6.71 Hz | 1,143 Mbit/s | no; clients lost each other |
| 8k bots only, 24/8 | 24 | 8 | 8,000 / 8,000 | 10.96 Hz | 2,069 Mbit/s | no; no real clients |
| 8k focused, 24/8 | 24 | 8 | 8,000 / 8,000 | 7.77 Hz | 1,331 Mbit/s | no; Alpha only; 100 rejected inputs |

The 9/16 run kept both real clients in world, with 0 errors and 0 violations,
a 68 ms maximum snapshot pass and 571 ms maximum loop lag. The 10/16 run kept
both clients in world and synced all 8,000 bots, but fell to 9.01 Hz, 119 ms
snapshot pass and 713 ms loop lag; its RTT average rose to 830 ms. The 9/16 and
10/16 runs used a 120 s load; the 8/16 run used 180 s.

#### Passing 8/16 baseline

The 8-entity / 16-thread run is the earlier passing baseline. It used a 180 s
load and predates the later input-reporting change. It synced 8,000/8,000 at
16.14 Hz with both real clients in world. It had 0 send and receive errors, one
rejected input, a 68 ms maximum snapshot pass and 635 ms maximum loop lag. Peak
egress was 910 Mbit/s. The report is in `praetor-net/out/pass8e16t/`. It is a
lower cap than 9/16, so it is the baseline, not the highest passing profile.

The 9/16 run peaked at 860 Mbit/s. The 10/16 run delivered 638 Mbit/s at 9.01
Hz; to hold 15 Hz it would need about 1.0 Gbit/s. **The estimated 1 Gbit/s demand
line starts at 10 entities.** The first actual mixed run above 1 Gbit/s is 24/8 at
1,143 Mbit/s, but its snapshot rate is only 6.71 Hz. The 24/8 bot-only run is
not a mixed result.

#### 24-entity bandwidth limit

The 24/8 mixed run delivered 1,143 Mbit/s at 6.71 Hz. The 24/8 bots-only run
delivered 2,069 Mbit/s at 10.96 Hz. A 24-entity snapshot at 15 Hz would need
roughly 2.5-2.8 Gbit/s: the mixed rate extrapolates to about 2.56 and the
bots-only rate to about 2.83. That is an estimate from the snapshot size, not a
measured 15 Hz run. The one-host 1 Gbit/s loopback cannot carry it. This is why
the 24/8 profile is not a supported 15 Hz mixed profile.

The reason is the snapshot cost. A protocol-8 snapshot carries names, ids and
the world block; it is much larger than the compact 11-byte player record. At
8,000 sessions and 24 entities, 8 snapshot threads cannot keep the pass short
enough while two game clients, the load process and the server share one PC.
The 9-entity profile is the highest cap that still holds 15 Hz on this host. It
is a test-profile cap, not a wire limit; a larger host or more snapshot threads
can use more entities at a lower session count.

Supported 9/16 commands:

```bash
pnet-server serve --bind 127.0.0.1 --port 39500 --protocol leonidamp \
  --sessions 8192 --tick-hz 30 --snapshot-hz 20 --snap-threads 16 \
  --radius 80 --entities 9 --seconds 250 --report out/mixed-server.json

pnet-load --server 127.0.0.1:39500 --protocol leonidamp --clients 8000 \
  --threads 16 --seconds 120 --rate 10 --report out/mixed-load.json
```

#### Per-second mixed telemetry

The server prints a status object every second. `cpu_pct` is the server process
CPU (Windows; it can exceed 100 on a multi-core host), `snapshot_lag_ms` is the
last snapshot schedule lag, `snapshot_pass_ms` is the last build/send pass,
`tick` and `tick_hz_actual` are the world tick count and measured rate, and
`loop_lag_max_ms` is the cumulative maximum.

Redirect the server output and run the client sampler with the two game PIDs:

```powershell
pnet-server serve ... > out/mixed-server.log
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/mixed-client-fps.ps1 `
  -AlphaPid <pid> -BetaPid <pid> -Seconds 300 -OutFile out/client-fps.csv
```

The sampler writes one row per client per second: elapsed seconds, client,
FPS, milliseconds per frame, draw calls and the full window title. It appends
each second, so an interrupted run keeps the samples already taken. Run it while
the load and both clients are active. The server status lines and the CSV share
the run clock.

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
* Windows loopback has no packet loss. The new test injects loss and jitter in
  `pnet-load`; it does not test a real WAN, NAT or a congested uplink.
* ML-KEM handshakes are CPU-heavy. 8,192 inits complete in the connect phase;
  an Internet join storm needs admission control.

## Honest caveats

* Loopback with client-side simulated loss and jitter. No real WAN, NAT,
  Wi-Fi, mobile path or uplink congestion.
* The 8k tick rate is below 30 Hz during the loaded phase, even with 16 snapshot
  threads. The packet thread and one host remain the limit.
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

The WAN-loss test is:

```powershell
pnet-server serve --port 39515 --sessions 8192 --snap-threads 16 --seconds 40 `
  --report out/loss8k-server.json > out/loss8k-server.log
pnet-load --server 127.0.0.1:39515 --clients 8192 --threads 16 --seconds 25 `
  --rate 10 --loss-pct 5 --jitter-ms 30 --report out/loss8k-load.json
```

Check `flow_loss_pct_avg`, `flow_rate_hz_avg`, `flow_paced`, `tick_hz_actual`
and `snapshot_pass_max_ms` in the server report. The load report is the source
for delivered snapshot rate and client errors.
