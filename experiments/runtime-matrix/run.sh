#!/bin/sh
# Build and verify stripped zero-code test apps across different Rust runtimes and library versions.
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

if [ "$#" -eq 0 ]; then
    set -- tokio-modern tokio-legacy actix-app smol-app std-blocking ureq-app ws-app tonic-app sqlite-app
fi
docker run --rm --platform "$platform" $NET_FLAG \
    -v "$PWD":/src -w /src/experiments/runtime-matrix \
    -v "$PWD/target/linux-$arch":/bin_agent:ro \
    -v "$target_volume":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e UREQ_SPLIT_STATUS="${UREQ_SPLIT_STATUS:-0}" \
    -e SQLITE_REUSE="${SQLITE_REUSE:-0}" -e SQLITE_BLOCKING="${SQLITE_BLOCKING:-0}" -e TONIC_AUTO_CONTEXT="${TONIC_AUTO_CONTEXT:-1}" \
    -e CARGO_TARGET_DIR=/target/runtime-matrix \
    -e MATRIX_EVIDENCE="${MATRIX_EVIDENCE:-0}" \
    -e OFFLINE="${OFFLINE:-0}" \
    "$image" sh -ec '
CARGO_FLAGS="--release --locked"
if [ "$OFFLINE" = "1" ]; then
    CARGO_FLAGS="$CARGO_FLAGS --offline"
fi
for app do
    case "$app" in
        sqlite-app) export LIBSQLITE3_SYS_USE_PKG_CONFIG=1 ;;
        tokio-modern|tokio-legacy|actix-app|smol-app|std-blocking|ureq-app|ws-app|tonic-app) ;;
        *) echo "Unknown app $app" >&2; exit 2 ;;
    esac
    echo "==> Building $app..."
    cargo build --manifest-path "$app/Cargo.toml" $CARGO_FLAGS
    cp "$CARGO_TARGET_DIR/release/$app" "/tmp/$app"
    strip "/tmp/$app"
    if [ "$app" = sqlite-app ]; then ldd "/tmp/$app" | grep "libsqlite3.so"; fi
    sha256sum "/tmp/$app" > "/tmp/$app.sha256"
    timeout 20 env RUST_AGENT_BIN_DIR=/bin_agent RUST_AGENT_CAPTURE_PLAIN_HTTP=1 \
        /bin_agent/rust-agent-run \
            --service "$app" \
            --exporter jsonl \
            --spans-out "/tmp/$app.spans.jsonl" \
            --meta-out "/tmp/$app.meta.json" \
            -- "/tmp/$app"
    sha256sum -c "/tmp/$app.sha256"
    if [ "$MATRIX_EVIDENCE" = 1 ]; then
        python3 /src/compatibility/record.py "$app"
    fi
    case "$app" in
        sqlite-app|tonic-app|ws-app) (cd "$app" && python3 check.py) ;;
        *) python3 verify.py "$app" ;;
    esac
done
' sh "$@"
