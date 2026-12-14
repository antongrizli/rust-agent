#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
. ../docker-platform.sh
docker run --rm --platform "$platform" -v "$PWD:/src:ro" -w /src \
    -v "${target_volume}":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target "$image" cargo build --locked --release \
    --manifest-path context-lab/Cargo.toml --bins --examples
docker run --rm --platform "$platform" --network none --read-only \
    -v "${target_volume}":/target:ro "$image" /target/release/context-lab
docker run --rm --platform "$platform" --network none --read-only \
    -v "${target_volume}":/target:ro "$image" /target/release/examples/parentage
docker run --rm --platform "$platform" --network none --read-only \
    -v "${target_volume}":/target:ro "$image" /target/release/examples/lifecycle
if [ "${CHECK_DISPATCH:-0}" = 1 ]; then
    docker run --rm --platform "$platform" --network none \
        -v "$PWD:/src:ro" -w /src -v "${target_volume}":/target \
        -v rust-agent-registry:/usr/local/cargo/registry:ro \
        -e CARGO_TARGET_DIR=/target "$image" python3 context-lab/dispatch.py
fi
