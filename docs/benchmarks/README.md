# Benchmark reports

These are the raw JSON reports from the final 8,192-client compact runs.

| File | Source |
| --- | --- |
| [`load-8192-final.json`](load-8192-final.json) | `pnet-load` loopback headline |
| [`server-8192-final.json`](server-8192-final.json) | `pnet-server` loopback headline |
| [`wan-8192-load.json`](wan-8192-load.json) | `pnet-load` with 5% loss and 30 ms jitter |
| [`wan-8192-server.json`](wan-8192-server.json) | `pnet-server` for the impaired run |

## Run

```bash
pnet-server serve --key keys/server.key --port 39501 \
  --sessions 8192 --snap-threads 8 --protocol compact \
  --radius 80 --entities 24 --seconds 60 \
  --report out/server-8192-final.json

pnet-load --server 127.0.0.1:39501 --public-key keys/server.pub \
  --clients 8192 --threads 16 --protocol compact \
  --seconds 20 --rate 10 --report out/load-8192-final.json
```

## WAN-loss run

```bash
pnet-server serve --key keys/server.key --port 39517 \
  --sessions 8192 --snap-threads 16 --protocol compact \
  --radius 80 --entities 24 --seconds 40 \
  --report out/wan8k-server.json

pnet-load --server 127.0.0.1:39517 --public-key keys/server.pub \
  --clients 8192 --threads 16 --protocol compact \
  --seconds 25 --rate 10 --loss-pct 5 --jitter-ms 30 \
  --report out/wan8k-load.json
```

Result: 8,192/8,192 welcomed and synced, 16.66 Hz delivered, 0 client errors,
3.94% measured loss and 18.51 Hz average send rate. The tick was 26.9-28.7 Hz
under load and 30 Hz after it. See [`docs/CAPACITY.md`](../CAPACITY.md) for the
full table and the controller description.

## Environment

- Windows, 32 logical cores, 64 GB RAM
- Rust release build, thin LTO
- One server process and one load process on the same PC
- `127.0.0.1` loopback

## Headline

- 8,192 created, welcomed and synced
- 18.554 snapshots per second per client
- 57.4 ms average RTT, 99 ms p95
- 3,039,889 client snapshots, 6,439,868 server snapshots
- 1,600,955 inputs
- 0 client errors, 0 server send/receive errors, 0 protocol violations
- 34 ms maximum snapshot pass, 115 ms maximum event-loop lag

## Caveats

The headline run is loopback. The WAN run adds 5% loss in both directions and
0-30 ms downstream jitter inside the load client, not a kernel or router
emulator. The clients are synthetic and run on the same machine as the server.
The result proves the stack and the machine, not a home router, a real WAN, a
multi-hour soak or 8,192 human players. The server lifetime includes an idle
tail after the clients stop, so the byte counters are not a steady-state
bandwidth measurement.
