#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
out="$PWD/target/linux-$arch"
mkdir -p "$out"
docker run --rm --platform "$platform" -v "$PWD:/src:ro" -w /src \
    -v "${target_volume}":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -v "$out:/out" -e CARGO_TARGET_DIR=/target/http-events "$image" sh -ec '
    cargo test --release --locked --manifest-path core/agent-runner/Cargo.toml
    cargo build --release --locked --manifest-path core/agent-runner/Cargo.toml
    cp /target/http-events/release/rust-agent-run /out/rust-agent-run.new
    mv /out/rust-agent-run.new /out/rust-agent-run'
