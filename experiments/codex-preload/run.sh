#!/bin/sh
# Exercise the official Linux ARM64 GNU and static musl builds.
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
[ "$arch" = arm64 ] || { echo "This fixture pins Linux ARM64" >&2; exit 1; }
agent=${RUST_AGENT_BUNDLE:-"$PWD/target/dist/rust-agent-linux-arm64"}
[ -f "$agent/libagent_auto.so" ] || { echo "Run sh build-release.sh first" >&2; exit 1; }
work="$PWD/target/codex-preload"
mkdir -p "$work"
mode=${1:-preload}
case "$mode" in
    preload)
        version=0.120.0
        abi=gnu
        digest=81e0b51a4052a05578bfed0789181e683cba727675a8d69c04544b66df9f307e
        ;;
    static|https|wss|deflate|commands)
        version=0.178.0
        abi=musl
        digest=bb12c2b70cfbdddf9a3026799980a02657e91bf295a94a1490b54f760b869dea
        ;;
    *) echo "Usage: $0 [preload|static|https|wss|deflate|commands]" >&2; exit 2 ;;
esac
binary=codex-aarch64-unknown-linux-$abi
archive="$work/$version.tar.gz"
if [ ! -f "$archive" ]; then
    curl -fsSL --retry 2 -o "$archive.part" \
        "https://github.com/openai/codex/releases/download/rust-v$version/$binary.tar.gz"
    echo "$digest  $archive.part" | shasum -a 256 -c -
    mv "$archive.part" "$archive"
fi
echo "$digest  $archive" | shasum -a 256 -c -
tar -xzf "$archive" -C "$work" "$binary"
out=$(mktemp -d "$work/run.XXXXXXXX")
echo "Results in $out"
set --
if [ "$mode" = commands ]; then
    helper=codex-code-mode-host-aarch64-unknown-linux-musl
    if [ ! -f "$work/$helper.tar.gz" ]; then
        curl -fsSL --retry 2 -o "$work/$helper.tar.gz" \
            "https://github.com/openai/codex/releases/download/rust-v$version/$helper.tar.gz"
    fi
    echo "44d094d45a2d73605ff7fce26c67b6b38499194a7585e3eebadc2f2fd26e1518  $work/$helper.tar.gz" | shasum -a 256 -c -
    tar -xzf "$work/$helper.tar.gz" -C "$work" "$helper"
    set -- -v "$work/$helper:/codex-code-mode-host:ro"
fi
if [ "$mode" = commands ] || [ "$mode" = https ] || [ "$mode" = wss ] || [ "$mode" = deflate ]; then
    collector=$(docker run --rm -d --network none jaegertracing/jaeger:latest)
    trap 'docker stop "$collector" >/dev/null 2>&1 || true' EXIT
    docker run --rm --platform "$platform" --network "container:$collector" "$@" \
        -v "$agent:/opt/rust-agent:ro" \
        -v "$work/$binary:/usr/local/bin/trace-client:ro" \
        -v "$PWD/experiments/codex-preload/secure.py:/test/secure.py:ro" \
        -v "$PWD/scripts/e2e/verify_jaeger_v2.py:/test/verify_jaeger_v2.py:ro" \
        -v "$out:/results" -w /tmp python:3.13-slim-trixie python3 -u /test/secure.py "$mode"
    exit
fi
docker run --rm --platform "$platform" --network none \
    -v "$agent:/opt/rust-agent:ro" \
    -v "$work/$binary:/usr/local/bin/codex:ro" \
    -v "$PWD/experiments/codex-preload/check.py:/check.py:ro" \
    -v "$out:/results" -w /results python:3.13-slim-trixie python3 /check.py "$mode"
