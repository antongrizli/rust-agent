#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
. ./docker-platform.sh
out="$PWD/target/linux-$arch"
mkdir -p "$out"
docker run --rm --platform "$platform" -v "$PWD:/src:ro" -w /src \
    -v "${target_volume}":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -v "$out:/out" -e CARGO_TARGET_DIR=/target/http-events "$image" sh -ec '
    cargo test --release --locked --manifest-path sensors/http/tower-events/Cargo.toml
    cargo build --release --locked --manifest-path sensors/http/tower-events/Cargo.toml
    cp /target/http-events/release/tower-events /out/tower-events.new
    mv /out/tower-events.new /out/tower-events'
