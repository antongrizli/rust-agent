#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
. ./docker-platform.sh
out="$PWD/target/linux-$arch"
mkdir -p "$out"
docker run --rm --platform "$platform" -v "$PWD:/src:ro" -w /src \
    -v rust-agent-registry:/usr/local/cargo/registry -e CARGO_TARGET_DIR=/target/http-events -v "${target_volume}":/target -v "$out:/out" "$image" sh -ec '
    mkdir -p /target/http-events/release
    gcc -O2 -Wall -Wextra -Werror sensors/capture/tls-preload/src/test_rings.c -pthread -o /target/http-events/release/test_rings
    /target/http-events/release/test_rings
    cargo build --manifest-path sensors/capture/tls-preload/codec/Cargo.toml --release --locked
    gcc -DBROKER_CODEC -O2 -Wall -shared -fPIC sensors/capture/tls-preload/src/tls_preload.c -Wl,--exclude-libs,ALL /target/http-events/release/libbroker_codec.a -ldl -lpthread -lm -o /target/http-events/release/libtls_preload.so
    cp /target/http-events/release/libtls_preload.so /out/libtls_preload.so.new
    mv /out/libtls_preload.so.new /out/libtls_preload.so'
