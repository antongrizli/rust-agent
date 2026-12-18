#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
. ./docker-platform.sh
app=/src/experiments/runtime-matrix/redis-app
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

db=$(docker run --rm -d --network none redis:7-alpine)
trap 'docker rm -f "$db" >/dev/null' EXIT
docker exec "$db" sh -ec '
    timeout 10 sh -c "until redis-cli ping | grep -q PONG; do sleep 0.1; done"
    redis-cli SET matrix:hit SECRET_value
    redis-cli LPUSH matrix:error SECRET_list
'
docker run --rm --platform "$platform" -v "$PWD/compatibility:/evidence:ro" -e MATRIX_EVIDENCE="${MATRIX_EVIDENCE:-0}" \
    --network "container:$db" -e REDIS_BLOCKING="${REDIS_BLOCKING:-0}" \
    -v "$PWD":/src:ro -w "$app" -v "$target_volume":/target:ro \
    -v "$PWD/target/linux-$arch":/bin_agent:ro "$image" sh -ec '
    cp /target/runtime-matrix/release/redis-app /tmp/redis-app
    strip /tmp/redis-app
    sha256sum /tmp/redis-app >/tmp/checksum
    timeout 20 env RUST_AGENT_BIN_DIR=/bin_agent RUST_AGENT_CAPTURE_PLAIN_HTTP=1 \
        /bin_agent/rust-agent-run --service redis-app --exporter jsonl \
        --spans-out /tmp/redis-app.spans.jsonl --meta-out /tmp/redis-app.meta.json -- /tmp/redis-app
    sha256sum -c /tmp/checksum
    if [ "$MATRIX_EVIDENCE" = 1 ]; then python3 /evidence/record.py redis-app; fi
    python3 check.py
'
