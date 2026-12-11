# Benchmark reports

These are the raw JSON reports from the final 8,192-client compact run.

| File | Source |
| --- | --- |
| [`load-8192-v6.json`](load-8192-v6.json) | `pnet-load` (client side) |
| [`server-8192-v6.json`](server-8192-v6.json) | `pnet-server` (server side) |

## Run

```bash
pnet-server serve --key keys/server.key --port 39501 \
  --sessions 8192 --snap-threads 8 --protocol compact \
  --radius 80 --entities 24 --seconds 60 \
  --report out/server-8192-v6.json

pnet-load --server 127.0.0.1:39501 --public-key keys/server.pub \
  --clients 8192 --threads 16 --protocol compact \
  --seconds 20 --rate 10 --report out/load-8192-v6.json
```

## Environment

- Windows, 32 logical cores, 64 GB RAM
- Rust release build, thin LTO
- One server process and one load process on the same PC
- `127.0.0.1` loopback

## Headline

- 8,192 created, welcomed and synced
- 18.665 snapshots per second per client
- 59.3 ms average RTT, 96 ms p95
- 3,058,104 client snapshots, 6,400,471 server snapshots
- 1,601,368 inputs
- 0 client errors, 0 server send/receive errors, 0 protocol violations
- 28 ms maximum snapshot pass, 87 ms maximum event-loop lag

## Caveats

Loopback has no packet loss, jitter or WAN path. The clients are synthetic and
run on the same machine as the server. The result proves the stack and the
machine, not a home router, a mobile network, a multi-hour soak or 8,192 human
players. The server lifetime includes an idle tail after the clients stop, so
the byte counters are not a steady-state bandwidth measurement.
