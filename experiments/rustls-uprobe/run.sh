#!/bin/sh
# Docker-only verification of code-signature uprobes on stripped and static rustls binaries.
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
sh tools/sensor-probe/build.sh >&2
sh core/agent-runner/build.sh >&2
docker build -q --platform "$platform" -t "rust-agent-ebpf-dev:$arch" experiments/rustls-uprobe >&2
docker run --rm --platform "$platform" -v "$PWD:/src:ro" -w /src \
    -v "${target_volume}":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/http-events "rust-agent-ebpf-dev:$arch" sh -ec '
    clang -O2 -g -target bpf -D__TARGET_ARCH_arm64 -I/usr/include/aarch64-linux-gnu \
        -c experiments/rustls-uprobe/ebpf/ring_uprobe.bpf.c -o /target/http-events/release/ring_uprobe.bpf.o
    gcc -O2 -Wall experiments/rustls-uprobe/ebpf/ring_uprobe.c -lbpf -lelf -lz \
        -o /target/http-events/release/ring-uprobe
    cargo build --release --locked --manifest-path sensors/tower-events/Cargo.toml
    cargo build --release --locked -p rust-agent-preload --target-dir /target/stage2
    cp /target/stage2/release/librust_agent_preload.so /target/http-events/release/librust_agent_preload.so
    cargo build --release --locked --manifest-path experiments/tls/Cargo.toml --features rustls --target-dir /target/stage2-rustls
    cp /target/stage2-rustls/release/https-fixture /target/http-events/release/https-rustls
    test -x /target/rrp/stripped
    test -x /target/rrp/static-crt' >&2
docker run --rm --privileged --pid=host --platform "$platform" --network none --tmpfs /tmp:exec \
    -v "${target_volume}":/target:ro -v "$PWD:/src:ro" -w /tmp "rust-agent-ebpf-dev:$arch" sh -ec '
    mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null || true
    umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
        -keyout key.pem -out cert.pem 2>/dev/null
    openssl x509 -in cert.pem -outform DER -out cert.der
    openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
    cp /target/http-events/release/https-rustls /tmp/https-rustls-stripped
    strip --strip-all /tmp/https-rustls-stripped
    cp /target/http-events/release/https-openssl /tmp/https-openssl-stripped
    strip --strip-all /tmp/https-openssl-stripped
    timeout 600 python3 -u /src/experiments/rustls-uprobe/probe.py'
