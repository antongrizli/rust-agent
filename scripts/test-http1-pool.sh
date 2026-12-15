#!/bin/sh
# Exercise the release sensors with a stripped Axum/Reqwest binary, offline.
set -eu
cd "$(dirname "$0")/.."
. ./docker-platform.sh
bundle=${RUST_AGENT_TEST_BUNDLE:-"$PWD/target/dist/rust-agent-linux-$arch"}
test -x "$bundle/rust-agent-run" || { echo "Run sh build-release.sh first" >&2; exit 1; }
docker run --rm --platform "$platform" --network none \
    -v "$PWD:/src:ro" -v "$bundle:/agent:ro" -v "$target_volume:/target" \
    -v rust-agent-registry:/usr/local/cargo/registry -e CARGO_TARGET_DIR=/target/async-corr \
    -w /tmp "$image" sh -ec '
    cargo build --manifest-path /src/experiments/tokio-preload/Cargo.toml --release --example steady --offline --locked
    cp /target/async-corr/release/examples/steady /tmp/steady
    strip /tmp/steady
    timeout 60 python3 /src/scripts/e2e/check_http1_pool.py'
