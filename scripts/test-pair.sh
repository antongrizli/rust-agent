#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
. ./docker-platform.sh
bundle=${RUST_AGENT_TEST_BUNDLE:-"$PWD/target/dist/rust-agent-linux-$arch"}
test -x "$bundle/rust-agent-run" || { echo "Run sh build-release.sh first" >&2; exit 1; }
out=$(mktemp -d "$PWD/target/pair.XXXXXX")
echo "Results $out"
set -- --network none --dns 127.0.0.1
if [ "${PAIR_JAEGER:-0}" = 1 ]; then
  jaeger=$(docker run -d --rm --network none --dns 127.0.0.1 jaegertracing/jaeger:latest)
  trap 'docker rm -f "$jaeger" >/dev/null 2>&1 || true' EXIT
  set -- --network "container:$jaeger"
fi
docker run --rm -e PAIR_AES_GCM -e PAIR_JAEGER --platform "$platform" "$@" \
  -v "$PWD:/src:ro" -v "$bundle:/agent:ro" -v "$out:/out" -v "$target_volume:/target" \
  -v rust-agent-registry:/usr/local/cargo/registry -w /tmp "$image" timeout 300 sh -ec '
  CARGO_TARGET_DIR=/target/http-events cargo build --manifest-path /src/core/agent-runner/Cargo.toml --locked --offline --release --example sensor_cost
  /target/http-events/release/examples/sensor_cost --packets > /tmp/packets
  CARGO_TARGET_DIR=/target/async-corr cargo build --manifest-path /src/experiments/pair/Cargo.toml --locked --offline --release
  CARGO_TARGET_DIR=/target/async-corr cargo test --manifest-path /src/experiments/pair/Cargo.toml --locked --offline --release --bin secure
  cp /target/async-corr/release/pair /target/async-corr/release/secure /tmp/
  strip /tmp/pair /tmp/secure
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE -keyout key.pem -outform DER -out cert.der
  openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
  RUST_AGENT_LOCK_WAIT_MS=500 RUST_AGENT_LONG_POLL_MS=500 timeout 90 python3 -u /src/scripts/e2e/check_pair.py'
