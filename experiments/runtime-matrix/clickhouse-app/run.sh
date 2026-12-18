#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
. ./docker-platform.sh
app=/src/experiments/runtime-matrix/clickhouse-app
network=bridge
if [ "${OFFLINE:-0}" = 1 ]; then
    network=none
    set -- --offline
else
    set --
fi
docker run --rm --platform "$platform" --network "$network" \
    -v "$PWD":/src -w "$app" -v "$target_volume":/target \
    -v rust-agent-registry:/usr/local/cargo/registry -e CARGO_TARGET_DIR=/target/runtime-matrix \
    "$image" cargo build --release --locked "$@"

db=$(docker run --rm -d --platform "$platform" --network none \
    -e CLICKHOUSE_PASSWORD=SECRET_pass clickhouse/clickhouse-server:25.8-alpine)
trap 'docker rm -f "$db" >/dev/null' EXIT
docker exec "$db" sh -ec '
    timeout 60 sh -c "until wget -qO- http://127.0.0.1:8123/ping | grep -q Ok; do sleep 1; done"
'
docker run --rm --platform "$platform" --network "container:$db" \
    -v "$PWD":/src:ro -w "$app" -v "$target_volume":/target:ro \
    -v "$PWD/compatibility:/evidence:ro" -e MATRIX_EVIDENCE="${MATRIX_EVIDENCE:-0}" \
    -v "$PWD/target/linux-$arch":/bin_agent:ro "$image" sh -ec '
    cp /target/runtime-matrix/release/clickhouse-app /tmp/clickhouse-app
    strip /tmp/clickhouse-app
    sha256sum /tmp/clickhouse-app >/tmp/checksum
    timeout 20 env RUST_AGENT_BIN_DIR=/bin_agent RUST_AGENT_CAPTURE_PLAIN_HTTP=1 \
        /bin_agent/rust-agent-run --service clickhouse-app --exporter jsonl \
        --spans-out /tmp/clickhouse-app.spans.jsonl --meta-out /tmp/clickhouse-app.meta.json -- /tmp/clickhouse-app
    sha256sum -c /tmp/checksum
    if [ "$MATRIX_EVIDENCE" = 1 ]; then python3 /evidence/record.py clickhouse-app; fi
    python3 check.py
'
