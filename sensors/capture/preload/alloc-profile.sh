#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
. ./docker-platform.sh
docker run --rm --platform "$platform" --network none --read-only --tmpfs /tmp \
    -v "$PWD:/src:ro" -w /src -v "${target_volume}":/target \
    -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/alloc-profile "$image" sh -ec '
    cargo build --offline --locked --release -p rust-agent-preload --features alloc-profile
    python3 -u sensors/capture/preload/bench.py --alloc-profile
    python3 -u sensors/capture/preload/bench.py --soak'
