#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
image=ghcr.io/antongrizli/rust-agent:0.1.4
tmp=$(mktemp -d)
cid=$(docker create "$image")
trap 'docker rm "$cid" >/dev/null; rm -rf "$tmp"' EXIT
docker cp "$cid:/opt/rust-agent" "$tmp/agent"
docker run -i --rm --network none -v "$tmp/agent:/opt/rust-agent:ro" \
    -v "$PWD:/src:ro" rust:1-alpine sh -eu <<'INNER'
cd /tmp
rustc -O /src/benchmarks/client.rs -o client
for abi in dynamic static; do
    feature=-crt-static
    if [ "$abi" = static ]; then feature=+crt-static; fi
    rustc -O -C target-feature="$feature" /src/deploy/quickstart/main.rs -o "$abi"
done
echo abi,mode,rps,p50_us,p99_us,span_lines
for round in 1 2 3; do
    for abi in dynamic static; do
        for mode in baseline agent; do
            : > spans
            if [ "$mode" = agent ]; then
                /opt/rust-agent/rust-agent-run --spans-out /tmp/spans -- "/tmp/$abi" 10500 &
            else
                "/tmp/$abi" 10500 &
            fi
            pid=$!
            sleep 1
            result=$(./client)
            wait "$pid"
            count=$(wc -l < spans)
            echo "$abi,$mode,$result,$count"
            if [ "$mode" = agent ]; then test "$count" -gt 0; fi
        done
    done
done
INNER
