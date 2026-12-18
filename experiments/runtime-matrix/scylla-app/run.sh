#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
. ./docker-platform.sh
offline=${OFFLINE:-0}
network=""
if [ "$offline" = 1 ]; then network="--network none"; fi
docker run --rm --platform "$platform" $network \
    -v "$PWD/experiments/runtime-matrix/scylla-app":/app:ro -w /app \
    -v "$target_volume":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/runtime-matrix "$image" sh -ec '
    if [ "$1" = 1 ]; then set -- --offline; else set --; fi
    cargo build -j 3 --locked --release "$@"
' sh "$offline"

db=$(docker run -d --rm --platform "$platform" --tmpfs /var/lib/scylla:rw,size=1500m --network none scylladb/scylla:6.2 \
    --smp 1 --memory 750M --overprovisioned 1 --developer-mode 1 \
    --listen-address 127.0.0.1 --rpc-address 127.0.0.1 --seeds 127.0.0.1)
trap 'docker rm -f "$db" >/dev/null' EXIT
for i in $(seq 1 60); do
    if docker exec "$db" cqlsh -e "SELECT key FROM system.local" >/dev/null 2>&1; then break; fi
    if [ "$i" = 60 ]; then docker logs --tail 30 "$db"; exit 1; fi
    sleep 1
done
docker run --rm --platform "$platform" --network "container:$db" -e SCYLLA_SHARED="${SCYLLA_SHARED:-0}" \
    -v "$PWD/experiments/runtime-matrix":/matrix:ro -w /matrix/scylla-app \
    -v "$PWD/compatibility:/evidence:ro" -e MATRIX_EVIDENCE="${MATRIX_EVIDENCE:-0}" \
    -v "$PWD/target/linux-$arch":/bin_agent:ro -v "$target_volume":/target:ro \
    "$image" sh -ec '
    cp /target/runtime-matrix/release/scylla-app /tmp/scylla-app
    strip /tmp/scylla-app
    sha256sum /tmp/scylla-app > /tmp/sha
    timeout 45 env RUST_AGENT_CQL_COPY="$SCYLLA_SHARED" RUST_AGENT_BIN_DIR=/bin_agent RUST_AGENT_CAPTURE_PLAIN_HTTP=1 \
        /bin_agent/rust-agent-run --service scylla-app --exporter jsonl \
        --spans-out /tmp/scylla-app.spans.jsonl --meta-out /tmp/scylla-app.meta.json \
        -- /tmp/scylla-app
    sha256sum -c /tmp/sha
    if [ "$MATRIX_EVIDENCE" = 1 ]; then python3 /evidence/record.py scylla-app; fi
    python3 -B check.py
'
