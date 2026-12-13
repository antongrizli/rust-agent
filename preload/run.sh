#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
image=rust:1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85
sh experiments/run.sh --fixtures-only
docker run --rm --platform linux/amd64 -v "$PWD:/src:ro" -w /src \
    -v rust-agent-target:/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/stage2 "$image" sh -ec '
    rustc -V
    cargo build --locked --release -p rust-agent-preload
    cargo test --locked --release --workspace'
docker run --rm --platform linux/amd64 --network none --read-only --tmpfs /tmp \
    -v rust-agent-target:/target:ro -v "$PWD:/src:ro" -w /src "$image" sh -ec '
    for variant in ordinary debug-bin lto stripped dynamic static; do
        sha256sum /target/$variant
    done
    python3 -u experiments/observer/disconnect.py /target/ordinary /target/stage2/release/librust_agent_preload.so
    timeout 15 python3 -u preload/wire.py
    timeout 20 python3 -u preload/runtime_test.py
    python3 -u preload/bench.py'
