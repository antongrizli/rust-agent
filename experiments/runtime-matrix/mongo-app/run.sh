#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
. ./docker-platform.sh
offline=${OFFLINE:-0}
network=""
if [ "$offline" = 1 ]; then network="--network none"; fi
docker run --rm --platform "$platform" $network \
    -v "$PWD/experiments/runtime-matrix/mongo-app":/app:ro -w /app \
    -v "$target_volume":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/runtime-matrix "$image" sh -ec '
    if [ "$1" = 1 ]; then set -- --offline; else set --; fi
    cargo build --locked -j 3 --release "$@"
' sh "$offline"

mongo=$(docker run -d --rm --network none --platform "$platform" mongo:7.0 --bind_ip 127.0.0.1)
trap 'docker rm -fv "$mongo" >/dev/null' EXIT
docker run --rm --platform "$platform" --network "container:$mongo" -e MONGO_SINGLE="${MONGO_SINGLE:-0}" \
    -v "$PWD/experiments/runtime-matrix":/matrix:ro -w /matrix/mongo-app \
    -v "$PWD/compatibility:/evidence:ro" -e MATRIX_EVIDENCE="${MATRIX_EVIDENCE:-0}" \
    -v "$PWD/target/linux-$arch":/bin_agent:ro -v "$target_volume":/target:ro \
    "$image" sh -ec '
    cp /target/runtime-matrix/release/mongo-app /tmp/mongo-app
    strip /tmp/mongo-app
    sha256sum /tmp/mongo-app > /tmp/sha
    timeout 30 env RUST_AGENT_BIN_DIR=/bin_agent RUST_AGENT_CAPTURE_PLAIN_HTTP=1 \
        /bin_agent/rust-agent-run --service mongo-app --exporter jsonl \
        --spans-out /tmp/mongo-app.spans.jsonl --meta-out /tmp/mongo-app.meta.json \
        -- /tmp/mongo-app
    sha256sum -c /tmp/sha
    if [ "$MATRIX_EVIDENCE" = 1 ]; then python3 /evidence/record.py mongo-app; fi
    python3 -B check.py
'
