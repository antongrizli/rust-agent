#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
. ./docker-platform.sh
sh experiments/run.sh --fixtures-only
docker run --rm --platform "$platform" -v "$PWD:/src:ro" -w /src \
    -v "${target_volume}":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/stage2 "$image" sh -ec '
    rustc -V
    cargo build --locked --release -p rust-agent-preload
    cargo test --locked --release --workspace'
docker run --rm --platform "$platform" --network none --read-only --tmpfs /tmp \
    -v "${target_volume}":/target:ro -v "$PWD:/src:ro" -w /src "$image" sh -ec '
    for variant in ordinary debug-bin lto stripped dynamic static; do
        sha256sum /target/$variant
    done
    python3 -u experiments/observer/disconnect.py /target/ordinary /target/stage2/release/librust_agent_preload.so
    timeout 15 python3 -u sensors/capture/preload/wire.py
    timeout 20 python3 -u sensors/capture/preload/runtime_test.py
    timeout 20 python3 -u sensors/capture/preload/fd_reuse.py
    python3 -u sensors/capture/preload/bench.py'
