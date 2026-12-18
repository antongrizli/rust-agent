#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
. ./docker-platform.sh
offline=${OFFLINE:-0}
network=""
if [ "$offline" = 1 ]; then network="--network none"; fi
docker run --rm --platform "$platform" $network \
    -v "$PWD/experiments/runtime-matrix/mysql-app":/app:ro -w /app \
    -v "$target_volume":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/runtime-matrix "$image" sh -ec '
    if [ "$1" = 1 ]; then set -- --offline; else set --; fi
    cargo build -j3 --locked --release "$@"
' sh "$offline"

db=$(docker run -d --rm --network none --platform "$platform" -e MYSQL_ROOT_PASSWORD=SECRET_password mysql:8.4)
trap 'docker rm -f "$db" >/dev/null' EXIT
for i in $(seq 1 30); do
    if docker exec "$db" mysqladmin ping -h 127.0.0.1 --silent >/dev/null; then break; fi
    sleep 1
done
if [ "$#" = 0 ]; then set -- mysql mysql_async; fi
docker run --rm --platform "$platform" --network "container:$db" -e MYSQL_SINGLE="${MYSQL_SINGLE:-0}" \
    -v "$PWD/experiments/runtime-matrix":/matrix:ro -w /matrix/mysql-app \
    -v "$PWD/compatibility:/evidence:ro" -e MATRIX_EVIDENCE="${MATRIX_EVIDENCE:-0}" \
    -v "$PWD/target/linux-$arch":/bin_agent:ro -v "$target_volume":/target:ro \
    "$image" sh -ec '
    cp /target/runtime-matrix/release/mysql-app /tmp/mysql-app
    strip /tmp/mysql-app
    sha256sum /tmp/mysql-app > /tmp/sha
    result=0
    for driver do
        echo "==> $driver"
        rm -f /tmp/mysql-app.*json*
        timeout 30 env RUST_AGENT_BIN_DIR=/bin_agent RUST_AGENT_CAPTURE_PLAIN_HTTP=1 \
            /bin_agent/rust-agent-run --service mysql-app --exporter jsonl \
            --spans-out /tmp/mysql-app.spans.jsonl --meta-out /tmp/mysql-app.meta.json \
            -- /tmp/mysql-app "$driver"
        sha256sum -c /tmp/sha
        if [ "$MATRIX_EVIDENCE" = 1 ]; then python3 /evidence/record.py mysql-app "$driver"; fi
        python3 -B check.py "$driver" || result=1
    done
    exit "$result"
' sh "$@"
