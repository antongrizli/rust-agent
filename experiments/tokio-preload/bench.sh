#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
docker run --rm --platform "$platform" --network none \
    -v "$PWD":/src:ro -w /src/experiments/tokio-preload \
    -v "$target_volume":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/async-corr "$image" sh -ec '
gcc -O2 -shared -fPIC -DBATCH=1 probe.c -o /tmp/scalar.so -ldl
gcc -O2 -shared -fPIC probe.c -o /tmp/batch.so -ldl
cargo build --offline --locked --release --example cancel
cp "$CARGO_TARGET_DIR/release/examples/cancel" /tmp/app
strip /tmp/app
python3 bench.py'
