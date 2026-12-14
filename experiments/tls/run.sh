#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
docker run --rm --platform "$platform" -v "$PWD:/src:ro" -w /src \
    -v "${target_volume}":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/stage2 "$image" sh -ec '
    for backend in plain openssl native rustls; do
        cargo build --release --locked --manifest-path experiments/tls/Cargo.toml --features "$backend"
        cp "$CARGO_TARGET_DIR/release/https-fixture" "$CARGO_TARGET_DIR/https-$backend"
        echo "$backend"
        nm -D "$CARGO_TARGET_DIR/https-$backend" | grep -E "SSL_(connect|accept)| (send|recv|writev)@" || true
    done
    cargo test --locked --release -p rust-agent-preload --features openssl-metrics
    cargo build --locked --release -p rust-agent-preload --features openssl-metrics
    cp "$CARGO_TARGET_DIR/release/librust_agent_preload.so" "$CARGO_TARGET_DIR/libagent_openssl.so"
    cargo build --locked --release -p rust-agent-preload'
docker run --rm --platform "$platform" --network none --read-only --tmpfs /tmp \
    -v "${target_volume}":/target:ro -v "$PWD:/src:ro" -w /tmp "$image" sh -ec '
    umask 077
    openssl version
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
        -keyout key.pem -out cert.pem 2>/dev/null
    openssl x509 -in cert.pem -outform DER -out cert.der
    openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
    timeout 90 python3 -u /src/experiments/tls/check.py
    timeout 45 python3 -u /src/experiments/tls/lengths.py
    timeout 90 python3 -u /src/experiments/tls/proxy_test.py'
