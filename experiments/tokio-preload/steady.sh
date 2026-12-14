#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
docker run --rm --platform "$platform" --network none \
    -v "$PWD":/src:ro -w /src/experiments/tokio-preload \
    -v "$target_volume":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/async-corr -e CONCURRENCY="${CONCURRENCY:-16}" -e MODES="${MODES:-baseline queue wake}" -e ROUNDS="${ROUNDS:-1}" -e SECONDS_PER_MODE="${SECONDS_PER_MODE:-10}" "$image" sh -ec '
gcc -Wall -Werror -O2 -shared -fPIC -DSYNC_OUTPUT probe.c -o /tmp/sync.so -ldl
gcc -Wall -Werror -O2 -shared -fPIC probe.c -o /tmp/queue.so -ldl
gcc -Wall -Werror -O2 -shared -fPIC -DINDEX_ARC probe.c -o /tmp/index.so -ldl
gcc -Wall -Werror -O2 -shared -fPIC -DWAKE_PROBE -DWAKE_STATS probe.c -o /tmp/wake.so -ldl
gcc -Wall -Werror -O2 -shared -fPIC -DWAKE_PROBE -DWAKE_STATS -DIDLE_ONLY probe.c -o /tmp/idle.so -ldl
gcc -Wall -Werror -O2 -shared -fPIC -DWAKE_PROBE -DWAKE_STATS -DBENCH_QUIET probe.c -o /tmp/quiet.so -ldl
gcc -Wall -Werror -O2 -shared -fPIC -DWAKE_PROBE -DWAKE_STATS -DTHREAD_RINGS probe.c -o /tmp/rings.so -ldl
gcc -Wall -Werror -O2 -shared -fPIC -DWAKE_PROBE -DWAKE_STATS -DTHREAD_RINGS -DBINARY_EVENTS probe.c -o /tmp/binary.so -ldl
rustc --edition 2024 -O /src/core/agent-runner/examples/tokio-events.rs -o /tmp/reader
cargo build --offline --locked --release --example steady
cp "$CARGO_TARGET_DIR/release/examples/steady" /tmp/app
strip /tmp/app
sha256sum /tmp/app >/tmp/hash
python3 steady.py "$SECONDS_PER_MODE" $MODES
sha256sum -c /tmp/hash'
