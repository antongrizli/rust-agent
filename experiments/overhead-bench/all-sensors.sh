#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
bundle=${RUST_AGENT_TEST_BUNDLE:-"$PWD/target/dist/rust-agent-linux-$arch"}
test -x "$bundle/rust-agent-run" || { echo "Run sh build-release.sh first" >&2; exit 1; }
mkdir -p target
out=$(mktemp -d "$PWD/target/all-sensors.XXXXXX")
echo "Results $out"
docker run --rm --platform "$platform" --network none \
    -e CHECKOUT_INLINE="${CHECKOUT_INLINE:-1}" -v "$PWD:/src:ro" -v "$bundle:/agent:ro" -v "$out:/out" -v "$target_volume:/target" \
    -v rust-agent-registry:/usr/local/cargo/registry -w /tmp "$image" timeout 300 sh -ec '
    CARGO_TARGET_DIR=/target/http-events cargo build --manifest-path /src/core/agent-runner/Cargo.toml --locked --offline --release --example sensor_cost
    bench=/target/http-events/release/examples/sensor_cost
    "$bench" > /out/replay.txt
    cat /out/replay.txt
    "$bench" --packets > /tmp/packets
    CARGO_TARGET_DIR=/target/async-corr cargo build --manifest-path /src/experiments/tokio-preload/Cargo.toml --locked --offline --release --example all_sensors
    cp /target/async-corr/release/examples/all_sensors /tmp/app
    strip /tmp/app
    RUST_AGENT_LARGE_ALLOC_MB=1 RUST_AGENT_LOCK_WAIT_MS=150 RUST_AGENT_LONG_POLL_MS=100 timeout 30 python3 /src/experiments/overhead-bench/all_sensors.py'
