#!/bin/sh
# Replay synthetic traffic from the Quinn integration test through Http3Decoder.
# Keep application binaries out of this build, including Cargo's implicit builds
# of binary targets when running an integration test.
set -eu
cd "$(dirname "$0")/.."
. ./docker-platform.sh
docker run --rm --network none --platform "$platform" \
    -v "$PWD/core:/tmp/core:ro" \
    -v "$PWD/sensors:/tmp/sensors:ro" \
    -v "$PWD/experiments/pair/Cargo.toml:/tmp/experiments/pair/Cargo.toml:ro" \
    -v "$PWD/experiments/pair/Cargo.lock:/tmp/experiments/pair/Cargo.lock:ro" \
    -v "$PWD/experiments/pair/tests:/tmp/experiments/pair/tests:ro" \
    -v "$target_volume:/target" -v rust-agent-registry:/usr/local/cargo/registry \
    -w /tmp -e CARGO_TARGET_DIR=/target/async-corr -e PAIR_CERT_DIR=/tmp \
    "$image" timeout 180 sh -ec '
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
        -addext basicConstraints=critical,CA:FALSE -keyout key.pem -outform DER -out cert.der
    openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
    cargo test --manifest-path experiments/pair/Cargo.toml --release --no-default-features \
        --locked --offline --test quinn_lifecycle --test quinn_readiness -- --ignored --nocapture'
