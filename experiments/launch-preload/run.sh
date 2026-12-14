#!/bin/sh
# 100% UNPRIVILEGED Docker verification of launch-time TLS instrumentation (no --privileged, no --pid=host, no CAP_BPF).
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
sh sensor-probe/build.sh >&2
sh agent-runner/build.sh >&2
docker run --rm --platform "$platform" -v "$PWD:/src:ro" -v "${target_volume}":/target \
    -w /tmp "$image" sh -ec '
    gcc -O2 -Wall -shared -fPIC /src/experiments/launch-preload/src/tls_preload.c \
        -ldl -o /target/http-events/release/libtls_preload.so
    test -x /target/http-events/release/https-openssl
    test -x /target/http-events/release/https-rustls
    test -x /target/http-events/release/aws-lc-fixture
    test -x /target/rrp/stripped' >&2
# Notice: NO --privileged, NO --pid=host, NO --cap-add, --read-only rootfs, --network none!
docker run --rm --platform "$platform" --network none --read-only --tmpfs /tmp:exec \
    -v "${target_volume}":/target:ro -v "$PWD:/src:ro" -w /tmp "$image" sh -ec '
    umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
        -keyout key.pem -out cert.pem 2>/dev/null
    openssl x509 -in cert.pem -outform DER -out cert.der
    openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
    for b in https-openssl https-rustls aws-lc-fixture; do
        cp "/target/http-events/release/$b" "/tmp/$b-stripped"
        strip --strip-all "/tmp/$b-stripped"
    done
    timeout 180 python3 -u /src/experiments/launch-preload/probe.py'
