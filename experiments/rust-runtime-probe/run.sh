#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
docker run --rm --platform "$platform" -v "$PWD:/src:ro" -w /src \
    -v "${target_volume}":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/http-events -e TRIPLE="$triple" "$image" sh -ec '
    M=experiments/rust-runtime-probe/Cargo.toml
    cargo build --release --locked --manifest-path tools/sensor-probe/Cargo.toml >&2
    cargo build --release --locked --manifest-path sensors/http/tower-events/Cargo.toml >&2
    cargo build --release --locked -p rust-agent-preload --target-dir /target/stage2 >&2
    rm -rf /target/rrp; mkdir -p /target/rrp
    b() { name=$1; shift; env CARGO_TARGET_DIR=/target/rrp-$name "$@" >&2; }
    b release cargo build --release --locked --manifest-path $M
    cp /target/rrp-release/release/rust-runtime-probe /target/rrp/release
    L="CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1"
    b lto-fat env $L cargo build --release --locked --manifest-path $M
    cp /target/rrp-lto-fat/release/rust-runtime-probe /target/rrp/lto-fat
    cp /target/rrp/lto-fat /target/rrp/stripped; strip --strip-all /target/rrp/stripped
    b max-level-info env $L cargo build --release --locked --manifest-path $M --features max-level-info
    cp /target/rrp-max-level-info/release/rust-runtime-probe /target/rrp/max-level-info
    b static-crt env RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --locked \
        --manifest-path $M --target $TRIPLE
    cp /target/rrp-static-crt/$TRIPLE/release/rust-runtime-probe /target/rrp/static-crt
    b runtime-trace env RUSTFLAGS="--cfg tokio_unstable --cfg hyper_unstable_tracing" cargo build \
        --release --locked --manifest-path $M --features runtime-trace
    cp /target/rrp-runtime-trace/release/rust-runtime-probe /target/rrp/runtime-trace'
docker run --rm --platform "$platform" --network none --read-only --tmpfs /tmp \
    -v "${target_volume}":/target:ro -v "$PWD:/src:ro" -w /tmp "$image" sh -ec '
    umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
        -keyout key.pem -out cert.pem 2>/dev/null
    openssl x509 -in cert.pem -outform DER -out cert.der
    openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
    timeout 600 python3 -u /src/experiments/rust-runtime-probe/probe.py'
