#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
docker run --rm --platform "$platform" -v "$PWD:/src:ro" -w /src \
    -v "${target_volume}":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/http-events "$image" sh -ec '
    cargo build --release --locked --manifest-path experiments/events/Cargo.toml --lib --target-dir /target
    cargo build --release --locked -p rust-agent-preload --target-dir /target/stage2
    cargo test --release --locked --manifest-path sensors/http/tower-events/Cargo.toml >&2
    cargo build --release --locked --manifest-path sensors/http/tower-events/Cargo.toml
    cargo build --release --locked --manifest-path experiments/http-events/Cargo.toml
    RUSTFLAGS="--cfg tokio_unstable --cfg hyper_unstable_tracing" cargo build --release --locked \
        --manifest-path experiments/http-events/Cargo.toml --target-dir /target/runtime-trace --features runtime-trace'
docker run --rm --platform "$platform" --network none --read-only --tmpfs /tmp \
    -v "${target_volume}":/target:ro -v "$PWD:/src:ro" -w /tmp "$image" sh -ec '
    umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
        -keyout key.pem -out cert.pem 2>/dev/null
    openssl x509 -in cert.pem -outform DER -out cert.der
    openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
    for build in http-events runtime-trace; do
        timeout 90 python3 -u /src/experiments/http-events/probe.py "$build"
    done'
