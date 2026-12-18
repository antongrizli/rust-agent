#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
. ./docker-platform.sh
offline=${OFFLINE:-0}
network=""
if [ "$offline" = 1 ]; then network="--network none"; fi
docker run --rm --platform "$platform" $network \
    -v "$PWD/experiments/runtime-matrix/pg-app":/app:ro -w /app \
    -v "$target_volume":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/pg-opt3 "$image" sh -ec '
    if [ "$1" = 1 ]; then set -- --offline; else set --; fi
    cargo build --locked --release "$@"
' sh "$offline"

pg=$(docker run -d --rm --network none --platform "$platform" -e POSTGRES_PASSWORD=SECRET_password postgres:16-alpine)
trap 'docker rm -f "$pg" >/dev/null' EXIT
for i in $(seq 1 30); do
    if docker exec "$pg" pg_isready -h 127.0.0.1 -U postgres >/dev/null; then break; fi
    sleep 1
done
if [ "$#" = 0 ]; then set -- sqlx sea-orm diesel diesel-eager; fi
docker run --rm --platform "$platform" -v "$PWD/compatibility:/evidence:ro" -e MATRIX_EVIDENCE="${MATRIX_EVIDENCE:-0}" \
    --network "container:$pg" -e PG_SINGLE="${PG_SINGLE:-0}" \
    -v "$PWD/experiments/runtime-matrix":/matrix:ro -w /matrix/pg-app \
    -v "$PWD/target/linux-$arch":/bin_agent:ro -v "$target_volume":/target:ro \
    "$image" sh -ec '
    cp /target/pg-opt3/release/pg-app /tmp/pg-app
    strip /tmp/pg-app
    ldd /tmp/pg-app | grep libpq
    sha256sum /tmp/pg-app > /tmp/sha
    result=0
    for driver do
        echo "==> $driver"
        rm -f /tmp/pg-app.*json*
        timeout 30 env RUST_AGENT_BIN_DIR=/bin_agent RUST_AGENT_CAPTURE_PLAIN_HTTP=1 \
            /bin_agent/rust-agent-run --service pg-app --exporter jsonl \
            --spans-out /tmp/pg-app.spans.jsonl --meta-out /tmp/pg-app.meta.json \
            -- /tmp/pg-app "$driver"
        sha256sum -c /tmp/sha
        if [ "$MATRIX_EVIDENCE" = 1 ]; then python3 /evidence/record.py pg-app "$driver"; fi
        python3 -B check.py "$driver" || result=1
    done
    exit "$result"
' sh "$@"
