#!/bin/sh
# Build and verify 5 stripped zero-code test apps across different Rust runtimes and library versions.
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh

if [ ! -x "target/linux-$arch/rust-agent-run" ] || [ ! -f "target/linux-$arch/libtls_preload.so" ]; then
    echo "Missing target/linux-$arch binaries; run 'sh build-release.sh' first." >&2
    exit 1
fi

NET_FLAG=""
if [ "${OFFLINE:-0}" = "1" ]; then
    NET_FLAG="--network none"
fi

docker run --rm --platform "$platform" $NET_FLAG \
    -v "$PWD":/src -w /src/experiments/runtime-matrix \
    -v "$PWD/target/linux-$arch":/bin_agent:ro \
    -v "$target_volume":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/runtime-matrix \
    -e OFFLINE="${OFFLINE:-0}" \
    "$image" sh -ec '
CARGO_FLAGS="--release"
if [ "$OFFLINE" = "1" ]; then
    CARGO_FLAGS="$CARGO_FLAGS --offline --locked"
fi
for app in tokio-modern tokio-legacy actix-app smol-app std-blocking; do
    echo "==> Building $app..."
    cargo build --manifest-path "$app/Cargo.toml" $CARGO_FLAGS
    cp "$CARGO_TARGET_DIR/release/$app" "/tmp/$app"
    strip "/tmp/$app"
    sha256sum "/tmp/$app" > "/tmp/$app.sha256"
    timeout 20 env RUST_AGENT_BIN_DIR=/bin_agent RUST_AGENT_CAPTURE_PLAIN_HTTP=1 \
        /bin_agent/rust-agent-run \
            --service "$app" \
            --exporter jsonl \
            --spans-out "/tmp/$app.spans.jsonl" \
            --meta-out "/tmp/$app.meta.json" \
            -- "/tmp/$app"
    sha256sum -c "/tmp/$app.sha256"
    python3 verify.py "$app"
done
'
