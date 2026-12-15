#!/bin/sh
# 100% UNPRIVILEGED Docker overhead benchmark: baseline vs rust-agent-run (OTLP traces + metrics, 520 H2 requests).
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
docker run --rm --platform "$platform" --network none --read-only --tmpfs /tmp:exec \
    -v "$PWD/target/dist/rust-agent-linux-$arch:/agent:ro" -e RUST_AGENT_BIN_DIR=/agent \
    -v "${target_volume}":/target:ro -v "$PWD:/src:ro" -w /tmp "$image" sh -ec '
    umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
        -keyout key.pem -out cert.pem 2>/dev/null
    openssl x509 -in cert.pem -outform DER -out cert.der
    openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
    timeout 180 python3 -u /src/experiments/overhead-bench/bench.py'
