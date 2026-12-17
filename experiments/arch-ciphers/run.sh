#!/bin/sh
# 100% UNPRIVILEGED Docker verification of:
# 1. AArch64 ChaCha20-Poly1305 (TLS 1.2 ECDHE-RSA-CHACHA20-POLY1305) on stripped silent rustls
# 2. x86_64 (linux/amd64) ChaCha20-Poly1305 & AES-GCM on stripped silent LTO rustls
set -eu
cd "$(dirname "$0")/../.."
sh sensors/capture/tls-preload/build.sh >&2
sh tools/sensor-probe/build.sh >&2
sh core/agent-runner/build.sh >&2
RUST_AGENT_ARCH=amd64 sh sensors/capture/tls-preload/build.sh >&2

# 1. ARM64 unprivileged ChaCha20-Poly1305 verification
. ./docker-platform.sh
docker run --rm --platform "$platform" --network none --read-only --tmpfs /tmp:exec \
    -v "${target_volume}":/target:ro -v "$PWD:/src:ro" -w /tmp "$image" sh -ec '
    umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
        -keyout key.pem -out cert.pem 2>/dev/null
    openssl x509 -in cert.pem -outform DER -out cert.der
    openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
    cp /target/http-events/release/https-rustls /tmp/https-rustls-stripped
    strip --strip-all /tmp/https-rustls-stripped
    timeout 60 python3 -u /src/experiments/arch-ciphers/probe.py arm64'

# 2. x86_64 (linux/amd64) unprivileged ChaCha20-Poly1305 & AES-GCM verification
RUST_AGENT_ARCH=amd64 . ./docker-platform.sh
docker run --rm --platform "$platform" --network none --read-only --tmpfs /tmp:exec \
    -v "${target_volume}":/target:ro -v "$PWD:/src:ro" -w /tmp "$image" sh -ec '
    umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
        -keyout key.pem -out cert.pem 2>/dev/null
    openssl x509 -in cert.pem -outform DER -out cert.der
    openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
    cp /target/x86-lto/release/https-fixture /tmp/https-rustls-stripped
    strip --strip-all /tmp/https-rustls-stripped
    timeout 60 python3 -u /src/experiments/arch-ciphers/probe.py amd64'
