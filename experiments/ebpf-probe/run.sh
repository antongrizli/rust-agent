#!/bin/sh
# All steps run in Docker Linux. Needs experiments/rust-runtime-probe/run.sh first (builds /target/rrp).
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
sh tools/sensor-probe/build.sh >&2
sh core/agent-runner/build.sh >&2
docker run --rm --platform "$platform" -v "$PWD:/src:ro" -w /src \
    -v "${target_volume}":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/http-events "$image" sh -ec '
    cargo build --release --locked --manifest-path sensors/tower-events/Cargo.toml
    cargo build --release --locked -p rust-agent-preload --target-dir /target/stage2
    cargo build --release --locked -p rust-agent-preload --features openssl-metrics --target-dir /target/stage2-ssl
    cargo build --release --locked --manifest-path experiments/tls/Cargo.toml --features openssl --target-dir /target/stage2-tls
    cp /target/stage2-ssl/release/librust_agent_preload.so /target/http-events/release/libagent_openssl.so
    cp /target/stage2-tls/release/https-fixture /target/http-events/release/https-openssl
    cp /target/stage2/release/librust_agent_preload.so /target/http-events/release/librust_agent_preload.so
    test -x /target/rrp/stripped' >&2
docker build -q --platform "$platform" -t "rust-agent-ebpf:$arch" experiments/ebpf-probe >&2
docker run --rm --privileged --pid=host --platform "$platform" --network none --tmpfs /tmp:exec \
    -v "${target_volume}":/target:ro -v "$PWD:/src:ro" -w /tmp "rust-agent-ebpf:$arch" sh -ec '
    mount -t tracefs nodev /sys/kernel/tracing
    mount -t debugfs none /sys/kernel/debug 2>/dev/null || true
    umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
        -keyout key.pem -out cert.pem 2>/dev/null
    openssl x509 -in cert.pem -outform DER -out cert.der
    openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
    cp /target/http-events/release/https-openssl /tmp/https-openssl
    cp /tmp/https-openssl /tmp/https-openssl-stripped; strip --strip-all /tmp/https-openssl-stripped
    timeout 600 python3 -u /src/experiments/ebpf-probe/probe.py'
