#!/bin/sh
# Use a fresh results directory and a private network namespace for each test.
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
bundle=${RUST_AGENT_TEST_BUNDLE:-"$PWD/target/dist/rust-agent-linux-$arch"}
test -x "$bundle/rust-agent-run" || { echo "Run sh build-release.sh first" >&2; exit 1; }
mode=${1:-soak}
case "$mode" in
    baseline|instrumented|soak|smoke|offline|delayed|clean) ;;
    *) echo "Use baseline, instrumented, soak, smoke, offline, delayed or clean" >&2; exit 1 ;;
esac
mkdir -p target
out=$(mktemp -d "$PWD/target/stability-$mode.XXXXXX")
echo "Results $out"
docker run --rm --platform "$platform" --network none \
    -v "$PWD:/src:ro" -v "$target_volume:/target" \
    -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/async-corr -w /src/experiments/tokio-preload \
    "$image" cargo build --offline --locked --release --example steady --example paced
docker run --rm --platform "$platform" --network none --read-only --tmpfs /tmp:exec \
    -v "$PWD:/src:ro" -v "$target_volume:/target:ro" -v "$out:/out" -v "$bundle:/agent:ro" \
    -e RUST_AGENT_OTLP_BUFFER_BYTES="${RUST_AGENT_OTLP_BUFFER_BYTES:-10485760}" \
    -w /tmp "$image" sh -ec '
    cp /target/async-corr/release/examples/steady /target/async-corr/release/examples/paced /tmp/
    strip /tmp/steady /tmp/paced
    timeout 330 python3 -u /src/experiments/overhead-bench/stability.py "$@"' sh "$mode" "${RATE:-30000}"
