#!/bin/sh
# Docker-only verification of:
# 1. Empirical SERVER -> CLIENT correlation accuracy (OS TID, timestamp, tokio::task::Id, W3C)
# 2. Continuous mid-run batched export (OTLP/HTTP JSON, OneAgent SDK adapter) and --attach-pid
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
sh tools/sensor-probe/build.sh >&2
sh core/agent-runner/build.sh >&2
docker run --rm --platform "$platform" -v "$PWD:/src" -w /src/experiments/async-correlation \
    -v "${target_volume}":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/async-corr "$image" sh -ec '
    if [ ! -f Cargo.lock ]; then cargo generate-lockfile --offline; fi
    cargo build --release --locked' >&2
docker run --rm --privileged --pid=host --platform "$platform" --network none --tmpfs /tmp:exec \
    -v "${target_volume}":/target:ro -v "$PWD:/src:ro" -w /tmp "rust-agent-ebpf-dev:$arch" sh -ec '
    mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null || true
    umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
        -keyout key.pem -out cert.pem 2>/dev/null
    openssl x509 -in cert.pem -outform DER -out cert.der
    openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
    timeout 180 python3 -u /src/experiments/async-correlation/analyze.py'
