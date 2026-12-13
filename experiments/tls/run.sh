#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
image=rust:1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85
docker run --rm --platform linux/amd64 -v "$PWD:/src:ro" -w /src \
    -v rust-agent-target:/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/stage2 "$image" sh -ec '
    for backend in openssl native rustls; do
        cargo build --release --locked --manifest-path experiments/tls/Cargo.toml --features "$backend"
        cp "$CARGO_TARGET_DIR/release/https-fixture" "$CARGO_TARGET_DIR/https-$backend"
        echo "$backend"
        nm -D "$CARGO_TARGET_DIR/https-$backend" | grep -E "SSL_(connect|accept)| (send|recv|writev)@" || true
    done
    cargo test --locked --release -p rust-agent-preload --features openssl-metrics
    cargo build --locked --release -p rust-agent-preload --features openssl-metrics
    cp "$CARGO_TARGET_DIR/release/librust_agent_preload.so" "$CARGO_TARGET_DIR/libagent_openssl.so"
    cargo build --locked --release -p rust-agent-preload'
docker run --rm --platform linux/amd64 --network none --read-only --tmpfs /tmp \
    -v rust-agent-target:/target:ro -v "$PWD:/src:ro" -w /tmp "$image" sh -ec '
    umask 077
    openssl version
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
        -keyout key.pem -out cert.pem 2>/dev/null
    openssl x509 -in cert.pem -outform DER -out cert.der
    openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
    timeout 90 python3 -u /src/experiments/tls/check.py'
