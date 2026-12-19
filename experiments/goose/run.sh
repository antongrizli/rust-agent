#!/bin/sh
# Use the official ARM64 CLI and an isolated, loopback-only model and collector.
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
[ "$arch" = arm64 ] || { echo "This fixture pins Linux ARM64" >&2; exit 1; }
agent=${RUST_AGENT_BUNDLE:-"$PWD/target/dist/rust-agent-linux-arm64"}
[ -x "$agent/rust-agent-run" ] || { echo "Run sh build-release.sh first" >&2; exit 1; }
work="$PWD/target/goose-lab"
mkdir -p "$work"
archive="$work/goose.tar.bz2"
if [ ! -f "$archive" ]; then
    curl -fsSL --retry 2 -o "$archive.part" \
        https://github.com/aaif-goose/goose/releases/download/v1.63.0/goose-aarch64-unknown-linux-gnu.tar.bz2
    mv "$archive.part" "$archive"
fi
echo "d60d2370e79d35cc60232c83f35f30a6e80798a9ba19a9f9f64f4c231225464c  $archive" | shasum -a 256 -c -
out=$(mktemp -d "$work/run.XXXXXXXX")
echo "Results in $out"
tar -xjf "$archive" -C "$out"
collector=$(docker run --rm -d --network none jaegertracing/jaeger:latest)
trap 'docker stop "$collector" >/dev/null 2>&1 || true' EXIT
mkdir "$out/results"
docker run --rm --platform "$platform" --network "container:$collector" --cap-drop=ALL \
    -v "$agent:/agent:ro" -v "$out/goose:/usr/local/bin/goose:ro" \
    -v "$PWD/experiments/goose/check.py:/test/check.py:ro" \
    -v "$PWD/scripts/e2e/verify_jaeger_v2.py:/test/verify_jaeger_v2.py:ro" \
    -v "$out/results:/results" -w /tmp python:3.13-slim-trixie python -u /test/check.py
