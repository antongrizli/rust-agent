#!/bin/sh
# One release process per case per round. Keep stdout machine-readable.
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
docker run --rm --platform "$platform" --network none \
    -v "$PWD:/src:ro" -w /src/core/agent-runner \
    -v "$target_volume:/target" -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/http-events "$image" timeout 300 sh -ec '
    cargo build --locked --offline --release --example sensor_cost
    bench=/target/http-events/release/examples/sensor_cost
    "$bench" > /tmp/cases
    echo "case,events,spans,round,iterations,wall_ns,cpu_ns,rss_start_kib,rss_end_kib"
    for round in 1 2 3; do
        while read -r name events spans; do
            result=$("$bench" "$name")
            echo "$name,$events,$spans,$round,$result" | tr " " ","
        done < /tmp/cases
    done'
