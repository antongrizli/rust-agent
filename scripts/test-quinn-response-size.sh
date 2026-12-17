#!/bin/sh
# Strict diagnostic. Build only the isolated test peer, never secure.
set -eu
cd "$(dirname "$0")/.."
. ./docker-platform.sh
bundle=${RUST_AGENT_TEST_BUNDLE:-"$PWD/target/dist/rust-agent-linux-$arch"}
test -x "$bundle/rust-agent-run" || { echo "Missing agent bundle: $bundle" >&2; exit 1; }
out=$(mktemp -d "$PWD/target/quinn-size.XXXXXX")
echo "Results $out"
docker run --rm --network none --cap-drop=ALL --platform "$platform" \
    -v "$PWD/experiments/pair:/tmp/experiments/pair:ro" -v "$PWD/core:/tmp/core:ro" \
    -v "$PWD/sensors:/tmp/sensors:ro" \
    -v "$PWD/scripts/e2e:/checks:ro" -v "$out:/out" -v "$bundle:/agent:ro" \
    -v "$target_volume:/target" -v rust-agent-registry:/usr/local/cargo/registry \
    -w /tmp -e CARGO_TARGET_DIR=/target/async-corr -e PAIR_CERT_DIR=/tmp \
    -e PAIR_QUINN_DATAGRAM -e RUST_AGENT_LOCK_WAIT_MS=500 -e RUST_AGENT_LONG_POLL_MS=500 \
    "$image" timeout 180 sh -ec '
    cargo build --manifest-path experiments/pair/Cargo.toml --release --no-default-features \
        --locked --offline --example quinn_response_size
    cp "$CARGO_TARGET_DIR/release/examples/quinn_response_size" /tmp/
    strip /tmp/quinn_response_size
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
        -addext basicConstraints=critical,CA:FALSE -keyout key.pem -outform DER -out cert.der
    openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
    python3 /checks/check_quinn_response_size.py'
