#!/bin/sh
# 100% UNPRIVILEGED Docker verification of Priority-1 reliability:
# 1. Crash survival (SIGABRT mid-request -> completed span + ERROR crash span + exit 134)
# 2. Bounded shutdown_timeout_ms against a stalled OTLP collector
# 3. FIFO pipe zero-disk-growth + anti-duplication (100/100 spans on tower-enabled binary)
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
sh sensors/capture/tls-preload/build.sh >&2
sh tools/sensor-probe/build.sh >&2
sh core/agent-runner/build.sh >&2
docker run --rm --platform "$platform" -v "$PWD:/src:ro" -v "${target_volume}":/target \
    -w /tmp "$image" sh -ec '
    gcc -O2 -Wall /src/experiments/reliability-probe/crash_srv.c -lssl -lcrypto -o /target/http-events/release/crash-srv
    strip --strip-all /target/http-events/release/crash-srv' >&2
docker run --rm --platform "$platform" --network none --read-only --tmpfs /tmp:exec \
    -v "${target_volume}":/target:ro -v "$PWD:/src:ro" -w /tmp "$image" sh -ec '
    umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
        -keyout key.pem -out cert.pem 2>/dev/null
    openssl x509 -in cert.pem -outform DER -out cert.der
    openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
    timeout 180 python3 -u /src/experiments/reliability-probe/probe.py'
