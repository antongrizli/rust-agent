#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
. ./docker-platform.sh
bundle=${RUST_AGENT_TEST_BUNDLE:-"$PWD/target/dist/rust-agent-linux-$arch"}
test -x "$bundle/rust-agent-run" || { echo "Run sh build-release.sh first" >&2; exit 1; }
out=$(mktemp -d "$PWD/target/h3-edge.XXXXXX")
echo "Results $out"
cert=$(mktemp -d)
container=rust-agent-edge-$$
cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$cert"
}
trap cleanup EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
  -keyout "$cert/key.pem" -out "$cert/cert.pem"
openssl x509 -in "$cert/cert.pem" -outform DER -out "$cert/cert.der"
docker run -d --name "$container" --network none --platform "$platform" \
  -v "$PWD/experiments/pair/tests/nginx-h3.conf:/etc/nginx/nginx.conf:ro" \
  -v "$cert:/cert:ro" -v "$out:/out" nginx:stable-alpine >/dev/null
docker run --rm --platform "$platform" --network "container:$container" \
  -v "$PWD:/src:ro" -v "$bundle:/agent:ro" -v "$out:/out" -v "$cert/cert.der:/tmp/cert.der:ro" \
  -v "$target_volume:/target" -v rust-agent-registry:/usr/local/cargo/registry \
  -e RUST_AGENT_LOCK_WAIT_MS=500 -e RUST_AGENT_LONG_POLL_MS=500 -e CARGO_TARGET_DIR=/target/async-corr -w /tmp "$image" timeout 90 sh -ec '
    cargo build --manifest-path /src/experiments/pair/Cargo.toml --release --no-default-features --locked --offline --bin pair --example h3_edge
    cp /target/async-corr/release/pair /tmp/pair
    strip /tmp/pair
    /agent/rust-agent-run --service backend --exporter jsonl --spans-out /out/backend.jsonl --meta-out /out/backend.json -- /tmp/pair 19000 > /out/app.log 2>/out/runner.log &
    runner=$!
    for i in $(seq 1 100); do grep -q ready /out/app.log && break; sleep .05; done
    grep -q ready /out/app.log
    timeout 10 /target/async-corr/release/examples/h3_edge
    touch /tmp/stop
    wait "$runner"
  ' || { docker logs "$container" 2>&1 |tail -6; exit 1; }
python3 scripts/e2e/check_h3_edge.py "$out"
