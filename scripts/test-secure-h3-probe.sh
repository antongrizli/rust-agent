#!/bin/sh
# Only the agent is compiled. The server is a pre-existing, read-only fixture.
set -eu
cd "$(dirname "$0")/.."
. ./docker-platform.sh
: "${PAIR_SECURE_BIN:?Set PAIR_SECURE_BIN to the absolute path of secure without the observer}"
test -f "$PAIR_SECURE_BIN" && test -x "$PAIR_SECURE_BIN" || exit 1
mkdir -p target
out=$(mktemp -d "$PWD/target/secure-probe.XXXXXX")
echo "Results $out"
network=none
if [ "${PAIR_JAEGER:-0}" = 1 ]; then
    jaeger=$(docker run -d --rm --network none jaegertracing/jaeger:latest)
    trap 'docker rm -f "$jaeger" >/dev/null' EXIT
    network="container:$jaeger"
fi
docker run --rm --platform "$platform" --network "$network" -e PAIR_JAEGER \
    -v "$PAIR_SECURE_BIN:/fixture/secure:ro" -v "$PWD/core:/src/core:ro" \
    -v "$PWD/sensors:/src/sensors:ro" \
    -v "$PWD/scripts/e2e:/checks:ro" -v "$out:/out" -v "$target_volume:/target" \
    -v rust-agent-registry:/usr/local/cargo/registry -e CARGO_TARGET_DIR=/target/async-corr \
    -e PAIR_AES_GCM=1 -e PAIR_H3_HEADER_ORDER -w /tmp/server "$image" timeout 240 sh -ec '
    sha256sum /fixture/secure > /out/secure.sha256
    cat /out/secure.sha256
    if grep -aq rust_agent_quic_v1 /fixture/secure; then
        echo "Expected secure without the rustls observer" >&2
        exit 1
    fi
    cargo build --locked --offline --release --features quinn-probe --bin rust-agent-run \
        --manifest-path /src/core/agent-runner/Cargo.toml
    cp "$CARGO_TARGET_DIR/release/rust-agent-run" /out/
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
        -subj /CN=localhost -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
        -keyout key.pem -outform DER -out cert.der
    openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
    timeout 75 python3 -Bu /checks/check_secure_probe.py
    sha256sum -c /out/secure.sha256'
