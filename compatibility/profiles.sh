#!/bin/sh
# Use identical fixture source on each Docker target. Keep the primary snapshot intact.
set -eu
cd "$(dirname "$0")/.."
out=$(mktemp -d "$PWD/target/profiles.XXXXXXXX")
echo "Raw measurements in $out"
for RUST_AGENT_ARCH in arm64 amd64; do
    . ./docker-platform.sh
    agent="$PWD/target/dist/rust-agent-linux-$arch"
    test -x "$agent/rust-agent-run"
    for libc in gnu musl; do
        builder=$image
        if [ "$libc" = musl ]; then builder=alpine:3.25; fi
        docker run --rm --platform "$platform" \
            -v "$agent:/agent:ro" -v "$PWD:/src:ro" -v "$out:/results" \
            -e ARCH="$arch" -e LIBC="$libc" "$builder" sh -ec '
            modes=dynamic
            if [ "$LIBC" = musl ]; then
                apk add --no-cache rust gcc musl-dev binutils >/dev/null
                modes="dynamic static"
            fi
            for mode in $modes; do
                path=/results/$ARCH-$LIBC-$mode
                mkdir "$path"
                rustc -Vv >"$path/compiler"
                feature=-crt-static
                if [ "$mode" = static ]; then feature=+crt-static; fi
                rustc --edition 2024 -O -C strip=symbols -C target-feature="$feature" \
                    /src/experiments/runtime-matrix/std-blocking/src/main.rs -o /tmp/std-blocking
                readelf -lW /tmp/std-blocking >"$path/headers"
                sha256sum /tmp/std-blocking >"$path/sha"
                if [ "$ARCH-$mode" = amd64-static ]; then
                    cp /tmp/std-blocking "$path/std-blocking"
                fi
                timeout 15 /tmp/std-blocking
                rc=0
                timeout -k 3 30 env RUST_AGENT_BIN_DIR=/agent RUST_AGENT_CAPTURE_PLAIN_HTTP=1 \
                    /agent/rust-agent-run --service std-blocking --exporter jsonl \
                    --spans-out "$path/spans" --meta-out "$path/meta" -- /tmp/std-blocking 2>"$path/stderr" || rc=$?
                sha256sum -c "$path/sha"
                echo "$rc" >"$path/exit"
            done'
    done
done
if [ "${STATIC_AMD64_VM:-0}" = 1 ]; then
    sh compatibility/static-vm.sh "$out/amd64-musl-static" "$PWD/target/dist/rust-agent-linux-amd64"
fi
python3 compatibility/profiles.py "$out"
python3 compatibility/generate.py
