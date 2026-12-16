#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
. ./docker-platform.sh
sh experiments/runtime-matrix/run.sh tonic-app
docker run --rm --platform "$platform" --network none \
    -v "$PWD/experiments/runtime-matrix":/matrix:ro -w /matrix/tonic-app \
    -v "$PWD/target/linux-$arch":/bin_agent:ro -v "$target_volume":/target:ro \
    -e TONIC_AUTO_CONTEXT="${TONIC_AUTO_CONTEXT:-1}" \
    "$image" sh -ec '
cp /target/runtime-matrix/release/tonic-app /tmp/tonic-app
strip /tmp/tonic-app
run_role() {
    timeout 15 env RUST_AGENT_BIN_DIR=/bin_agent RUST_AGENT_CAPTURE_PLAIN_HTTP=1 \
        /bin_agent/rust-agent-run --service "tonic-$1" --exporter jsonl \
        --spans-out "/tmp/tonic-$1.spans.jsonl" --meta-out "/tmp/tonic-$1.meta.json" \
        -- /tmp/tonic-app "$1"
}
run_role server &
pid=$!
for i in $(seq 1 100); do [ ! -s /tmp/tonic.addr ] || break; sleep 0.05; done
run_role client
wait "$pid"
python3 -B check.py pair
'
