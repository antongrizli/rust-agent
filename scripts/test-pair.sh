#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
. ./docker-platform.sh
bundle=${RUST_AGENT_TEST_BUNDLE:-"$PWD/target/dist/rust-agent-linux-$arch"}
test -x "$bundle/rust-agent-run" || { echo "Run sh build-release.sh first" >&2; exit 1; }
out=$(mktemp -d "$PWD/target/pair.XXXXXX")
echo "Results $out"
if [ "${PAIR_H3_PASSIVE_STATS:-0}" = 1 ]; then
  export PAIR_H3_PERMUTATIONS=1
fi
if [ "${PAIR_H3_PERMUTATIONS:-0}" = 1 ]; then
  if [ -z "${PAIR_SECURE_BIN:-}" ] || [ "${PAIR_REQUEST_ONLY:-0}" = 1 ] ||
     [ "${PAIR_PEER_CHECK:-0}" = 1 ] || [ "${PAIR_JAEGER:-0}" = 1 ]; then
    echo "PAIR_H3_PERMUTATIONS requires PAIR_SECURE_BIN and strict direct JSONL checks" >&2
    exit 1
  fi
  export PAIR_AES_GCM=1
fi
set -- --network none --dns 127.0.0.1
if [ "${PAIR_H3_PASSIVE_STATS:-0}" = 1 ]; then
  set -- "$@" --cap-drop=ALL -e PAIR_H3_PASSIVE_STATS
fi
if [ "${PAIR_JAEGER:-0}" = 1 ]; then
  jaeger=$(docker run -d --rm --network none --dns 127.0.0.1 jaegertracing/jaeger:latest)
  trap 'docker rm -f "$jaeger" >/dev/null 2>&1 || true' EXIT
  set -- --network "container:$jaeger"
fi
if [ -n "${PAIR_SECURE_BIN:-}" ]; then
  test -x "$PAIR_SECURE_BIN" && test -f "$PAIR_SECURE_BIN" || { echo "Expected executable PAIR_SECURE_BIN" >&2; exit 1; }
  set -- "$@" -v "$PAIR_SECURE_BIN:/fixture/secure:ro"
  export PAIR_PRELOAD_ONLY=1
fi
if [ "${PAIR_PEER_CHECK:-0}" = 1 ]; then
  export PAIR_REQUEST_ONLY=1
fi
if [ "${PAIR_REQUEST_ONLY:-0}" = 1 ]; then
  export PAIR_PRELOAD_ONLY=1 PAIR_AES_GCM=1
fi
docker run --rm -e PAIR_PEER_CHECK -e PAIR_REQUEST_ONLY -e PAIR_PRELOAD_ONLY -e PAIR_AES_GCM -e PAIR_JAEGER -e PAIR_H3_HEADER_ORDER -e PAIR_H3_PERMUTATIONS --platform "$platform" "$@" \
  -v "$PWD:/src:ro" -v "$bundle:/agent:ro" -v "$out:/out" -v "$target_volume:/target" \
  -v rust-agent-registry:/usr/local/cargo/registry -w /tmp "$image" timeout 300 sh -ec '
  export CARGO_TARGET_DIR=/target/async-corr
  manifest=/src/experiments/pair/Cargo.toml
  if [ "${PAIR_H3_PERMUTATIONS:-0}" != 1 ]; then
    CARGO_TARGET_DIR=/target/http-events cargo build --manifest-path /src/core/agent-runner/Cargo.toml --locked --offline --release --example sensor_cost
    /target/http-events/release/examples/sensor_cost --packets > /tmp/packets
    cargo build --manifest-path "$manifest" --locked --offline --release --bin pair
    cp "$CARGO_TARGET_DIR/release/pair" /tmp/
    strip /tmp/pair
  fi
  if [ -f /fixture/secure ]; then
    cp /fixture/secure /tmp/secure
  else
    set --
    if [ "${PAIR_PRELOAD_ONLY:-0}" = 1 ]; then
      set -- --no-default-features
    else
      cargo test --manifest-path "$manifest" --locked --offline --release --bin secure
    fi
    cargo build "$@" --manifest-path "$manifest" --locked --offline --release --bin secure
    cp "$CARGO_TARGET_DIR/release/secure" /tmp/
    strip /tmp/secure
  fi
  if [ "${PAIR_PRELOAD_ONLY:-0}" = 1 ]; then
    if grep -aq rust_agent_quic_v1 /tmp/secure; then
      echo "Unexpected rustls observer in preload-only fixture" >&2
      exit 1
    fi
    cp /tmp/secure /out/secure
    sha256sum /tmp/secure
  fi
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE -keyout key.pem -outform DER -out cert.der
  openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
  if [ ! -f /fixture/secure ]; then
    PAIR_CERT_DIR=/tmp cargo test --manifest-path "$manifest" --locked --offline --release --no-default-features --test quinn_lifecycle -- --ignored --nocapture
  fi
  if [ "${PAIR_PEER_CHECK:-0}" = 1 ]; then
    cargo build --manifest-path "$manifest" --locked --offline --release --no-default-features --example quinn_peer
    cp "$CARGO_TARGET_DIR/release/examples/quinn_peer" /tmp/
    export PAIR_CERT_DIR=/tmp
  fi
  # Exact protocol span counts should be independent of scheduler latency.
  RUST_AGENT_LOCK_WAIT_MS=500 RUST_AGENT_LONG_POLL_MS=0 timeout 90 python3 -u /src/scripts/e2e/check_pair.py'
