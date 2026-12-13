#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
image=rust:1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85
docker run --rm --platform linux/amd64 -v "$PWD:/src:ro" -w /src \
    -v rust-agent-target:/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target "$image" cargo build --locked --release \
    --manifest-path context-lab/Cargo.toml --bins --examples
docker run --rm --platform linux/amd64 --network none --read-only \
    -v rust-agent-target:/target:ro "$image" /target/release/context-lab
docker run --rm --platform linux/amd64 --network none --read-only \
    -v rust-agent-target:/target:ro "$image" /target/release/examples/parentage
docker run --rm --platform linux/amd64 --network none --read-only \
    -v rust-agent-target:/target:ro "$image" /target/release/examples/lifecycle
if [ "${CHECK_DISPATCH:-0}" = 1 ]; then
    docker run --rm --platform linux/amd64 --network none \
        -v "$PWD:/src:ro" -w /src -v rust-agent-target:/target \
        -v rust-agent-registry:/usr/local/cargo/registry:ro \
        -e CARGO_TARGET_DIR=/target "$image" python3 context-lab/dispatch.py
fi
