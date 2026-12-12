#!/usr/bin/env bash
# PRAETOR NET/1 soak and WAN profile test (Git Bash, macOS or Linux).
#
# Runs one shard per profile. Each profile is a fixed loss and jitter preset
# in pnet-load, so the load result and the server report can be compared.
# This is a long run: SOAK_SECONDS defaults to two hours per profile.
set -euo pipefail
cd "$(dirname "$0")/.."

SOAK_SECONDS=${SOAK_SECONDS:-7200}
CLIENTS=${CLIENTS:-200}
THREADS=${THREADS:-8}
SESSIONS=${SESSIONS:-512}
RATE=${RATE:-10}
MIN_HZ=${MIN_HZ:-15}
PROTOCOL=${PROTOCOL:-compact}
PROFILES=${PROFILES:-"cable wan lossy mobile"}
OUT=${OUT:-out}
PORT=${PORT:-39600}

mkdir -p "$OUT"
cargo build --release

if [ ! -f keys/server.key ] || [ ! -f keys/server.pub ]; then
  ./target/release/pnet-server keygen --out keys
fi

SPID=""
cleanup() {
  if [ -n "${SPID:-}" ]; then
    kill "$SPID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

LIFETIME=$((SOAK_SECONDS + 30))
FAILED=0

for PROFILE in $PROFILES; do
  echo "== profile: $PROFILE (${SOAK_SECONDS}s, $CLIENTS clients) =="
  ./target/release/pnet-server serve \
    --key keys/server.key \
    --port "$PORT" \
    --sessions "$SESSIONS" \
    --snap-threads 4 \
    --protocol "$PROTOCOL" \
    --radius 80 \
    --entities 24 \
    --seconds "$LIFETIME" \
    --report "$OUT/soak-$PROFILE-server.json" \
    > "$OUT/soak-$PROFILE-server.log" 2>&1 &
  SPID=$!
  sleep 1

  set +e
  ./target/release/pnet-load \
    --server "127.0.0.1:$PORT" \
    --public-key keys/server.pub \
    --clients "$CLIENTS" \
    --threads "$THREADS" \
    --protocol "$PROTOCOL" \
    --seconds "$SOAK_SECONDS" \
    --rate "$RATE" \
    --profile "$PROFILE" \
    --min-hz "$MIN_HZ" \
    --report "$OUT/soak-$PROFILE-load.json" \
    > "$OUT/soak-$PROFILE-load.log" 2>&1
  LOAD=$?
  set -e

  # Let the server reach its own --seconds limit. It writes the JSON report on
  # every platform; a Windows kill would end the process before that write.
  wait "$SPID" || true
  SPID=""

  if [ "$LOAD" -ne 0 ]; then
    echo "$PROFILE: FAIL (load exit $LOAD; see $OUT/soak-$PROFILE-load.log)"
    FAILED=1
  else
    echo "$PROFILE: pass"
  fi
done

echo "reports: $OUT/soak-<profile>-load.json and -server.json"
exit "$FAILED"
