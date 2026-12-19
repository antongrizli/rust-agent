#!/bin/sh
# Build Pingora with CMake, then isolate the proxy and origin on loopback.
set -eu
cd "$(dirname "$0")/.."
. ./docker-platform.sh
bundle=${RUST_AGENT_TEST_BUNDLE:-"$PWD/target/dist/rust-agent-linux-$arch"}
test -x "$bundle/rust-agent-run" || { echo "Run sh build-release.sh first" >&2; exit 1; }
docker run --rm --platform "$platform" -v "$PWD:/src:ro" -v "$target_volume:/target" \
    -v rust-agent-registry:/usr/local/cargo/registry -e CARGO_TARGET_DIR=/target/pingora \
    -w /src/experiments/pingora "$image" sh -ec '
    apt-get update -qq
    apt-get install -y --no-install-recommends cmake
    CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked
    cargo build --release --locked'
for profile in debug release; do
    echo "Testing Pingora $profile"
    docker run --rm --platform "$platform" --network none -e profile="$profile" \
    -v "$PWD:/src:ro" -v "$bundle:/agent:ro" -v "$target_volume:/target:ro" \
    -w /tmp "$image" sh -ec '
    cp /target/pingora/$profile/pingora-probe /tmp/proxy
    timeout 60 python3 /src/scripts/e2e/check_pingora.py'
done
