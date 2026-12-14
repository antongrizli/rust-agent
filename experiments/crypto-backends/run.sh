#!/bin/sh
# Docker-only verification of native libbpf TLS instrumentation across aws-lc-rs, ring, and OpenSSL (H1 + H2).
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
sh tools/sensor-probe/build.sh >&2
sh core/agent-runner/build.sh >&2
docker run --rm --platform "$platform" -v "$PWD:/src:ro" -w /src \
    -v "${target_volume}":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/http-events "rust-agent-ebpf-dev:$arch" sh -ec '
    clang -O2 -g -target bpf -D__TARGET_ARCH_arm64 -I/usr/include/aarch64-linux-gnu \
        -c experiments/rustls-uprobe/ebpf/ring_uprobe.bpf.c -o /target/http-events/release/ring_uprobe.bpf.o
    gcc -O2 -Wall experiments/rustls-uprobe/ebpf/ring_uprobe.c -lbpf -lelf -lz \
        -o /target/http-events/release/ring-uprobe
    CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
        cargo build --release --locked --manifest-path experiments/crypto-backends/Cargo.toml --target-dir /target/awslc-lto
    cp /target/awslc-lto/release/aws-lc-fixture /target/http-events/release/aws-lc-fixture
    test -x /target/http-events/release/https-openssl
    test -x /target/http-events/release/https-rustls' >&2
docker run --rm --privileged --pid=host --platform "$platform" --network none --tmpfs /tmp:exec \
    -v "${target_volume}":/target:ro -v "$PWD:/src:ro" -w /tmp "rust-agent-ebpf-dev:$arch" sh -ec '
    mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null || true
    umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
        -keyout key.pem -out cert.pem 2>/dev/null
    openssl x509 -in cert.pem -outform DER -out cert.der
    openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
    for b in aws-lc-fixture https-openssl https-rustls; do
        cp "/target/http-events/release/$b" "/tmp/$b-stripped"
        strip --strip-all "/tmp/$b-stripped"
    done
    timeout 300 python3 -u /src/experiments/crypto-backends/probe.py'
