#!/usr/bin/env bash
# Reproducible PRAETOR NET/1 scale test (Git Bash, macOS or Linux).
set -euo pipefail
cd "$(dirname "$0")/.."

CLIENTS=${CLIENTS:-8192}
# Do not use SECONDS: bash overwrites it with the shell's elapsed time.
DURATION=${DURATION:-20}
THREADS=${THREADS:-16}
SNAP_THREADS=${SNAP_THREADS:-8}
PROTOCOL=${PROTOCOL:-compact}
RADIUS=${RADIUS:-80}
ENTITIES=${ENTITIES:-24}
OUT=${OUT:-out}
PORT=${PORT:-39400}

mkdir -p "$OUT"
cargo build --release

if [ ! -f keys/server.key ] || [ ! -f keys/server.pub ]; then
  ./target/release/pnet-server keygen --out keys
fi

# Keep the shard alive while the swarm creates its sockets and finishes.
LIFETIME=$((DURATION + 30))
./target/release/pnet-server serve \
  --key keys/server.key \
  --port "$PORT" \
  --sessions 8192 \
  --snap-threads "$SNAP_THREADS" \
  --protocol "$PROTOCOL" \
  --radius "$RADIUS" \
  --entities "$ENTITIES" \
  --seconds "$LIFETIME" \
  --report "$OUT/server.json" > "$OUT/server.log" 2>&1 &
SPID=$!
trap 'kill $SPID 2>/dev/null || true' EXIT
sleep 1

set +e
./target/release/pnet-load \
  --server "127.0.0.1:$PORT" \
  --public-key keys/server.pub \
  --clients "$CLIENTS" \
  --threads "$THREADS" \
  --protocol "$PROTOCOL" \
  --seconds "$DURATION" \
  --rate 10 \
  --report "$OUT/load.json"
LOAD=$?
set -e

wait $SPID || true
trap - EXIT
echo "load exit: $LOAD"
echo "reports: $OUT/load.json $OUT/server.json"
echo "server log: $OUT/server.log"
exit "$LOAD"
