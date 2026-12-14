#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
out="$PWD/target/linux-$arch"
mkdir -p "$out"
docker run --rm --platform "$platform" -v "$PWD:/src:ro" -w /src \
    -v "${target_volume}":/target -v "$out:/out" "$image" sh -ec '
    mkdir -p /target/http-events/release
    gcc -O2 -Wall -Wextra -Werror sensors/tls-preload/src/test_rings.c -pthread -o /target/http-events/release/test_rings
    /target/http-events/release/test_rings
    gcc -O2 -Wall -shared -fPIC sensors/tls-preload/src/tls_preload.c -ldl -o /target/http-events/release/libtls_preload.so
    cp /target/http-events/release/libtls_preload.so /out/libtls_preload.so.new
    mv /out/libtls_preload.so.new /out/libtls_preload.so'
