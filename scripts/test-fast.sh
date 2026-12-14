#!/bin/sh
# Fast Tier 1 local regression suite (< 5s warm, offline, zero DB containers).
# Runs C unit tests (tokio-corr + tls_rings) and Rust unit tests (span-export + agent-runner).
set -eu
cd "$(dirname "$0")/.."
. ./docker-platform.sh

docker run --rm --platform "$platform" --network none \
    -v "$PWD:/src:ro" -w /src \
    -v "$target_volume:/target" -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/http-events \
    "$image" sh -ec '
mkdir -p /target/http-events/release
echo "==> [1/4] C unit tests: sensors/tokio-corr"
gcc -O2 -Wall -Wextra -Werror -rdynamic sensors/tokio-corr/src/test.c -ldl -pthread -o /target/http-events/release/test_tokio_corr
/target/http-events/release/test_tokio_corr

echo "==> [2/4] C unit tests: sensors/tls-preload (tls_rings)"
gcc -O2 -Wall -Wextra -Werror sensors/tls-preload/src/test_rings.c -pthread -o /target/http-events/release/test_rings
/target/http-events/release/test_rings

echo "==> [3/4] Rust unit tests: core/span-export"
cargo test --manifest-path /src/core/span-export/Cargo.toml --offline --lib --quiet

echo "==> [4/4] Rust unit tests: core/agent-runner"
cargo test --manifest-path /src/core/agent-runner/Cargo.toml --offline --release --quiet

echo "FAST_REGRESSION_SUITE_OK"
'
