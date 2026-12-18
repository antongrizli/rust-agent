#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
. ./docker-platform.sh
out=$(mktemp -d "$PWD/target/workers.XXXXXXXX")
echo "Raw measurements in $out"
if [ -n "${WORKERS_BINARY:-}" ]; then
    test -f "$WORKERS_BINARY"
    cp "$WORKERS_BINARY" "$out/workers"
else
    docker run --rm --platform "$platform" -v "$PWD/compatibility/workers:/app:ro" -w /app \
        -v rust-agent-registry:/usr/local/cargo/registry -v "$target_volume:/target" \
        -e CARGO_TARGET_DIR=/target/compat-workers "$image" cargo build --locked --release
fi
docker run --rm --platform "$platform" --network none --cap-drop=ALL \
    -v "$target_volume:/target:ro" -v "$PWD/target/dist/rust-agent-linux-$arch:/agent:ro" \
    -v "$out:/results" "$image" sh -ec '
    if [ -f /results/workers ]; then
        cp /results/workers /tmp/workers
        chmod +x /tmp/workers
    else
        cp /target/compat-workers/release/workers /tmp/workers
        strip /tmp/workers
    fi
    for name in inline rayon crossbeam-channel parking_lot heed rayon-on crossbeam-channel-on parking_lot-on; do
        path=/results/$name
        mkdir "$path"
        rustc -Vv >"$path/compiler"
        readelf -lW /tmp/workers >"$path/headers"
        sha256sum /tmp/workers >"$path/sha"
        mode=auto
        if [ "${name%-on}" != "$name" ]; then mode=on; fi
        timeout 10 /tmp/workers "${name%-on}"
        rc=0
        timeout 15 env RUST_AGENT_BIN_DIR=/agent RUST_AGENT_CAPTURE_PLAIN_HTTP=1 \
            RUST_AGENT_LOCK_WAIT_MS=40 /agent/rust-agent-run --tokio-corr "$mode" --service "workers-$name" \
            --exporter jsonl --spans-out "$path/spans" --meta-out "$path/meta" \
            -- /tmp/workers "${name%-on}" || rc=$?
        sha256sum -c "$path/sha"
        echo "$rc" >"$path/exit"
    done'
python3 compatibility/profiles.py "$out" "$arch"
python3 compatibility/generate.py
