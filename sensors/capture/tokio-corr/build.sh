#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
. ./docker-platform.sh
mkdir -p "target/linux-$arch"
docker run --rm --platform "$platform" --network none \
    -v "$PWD/sensors/capture/tokio-corr:/src:ro" -v "$PWD/target/linux-$arch:/out" "$image" \
    sh -ec '
    gcc -O2 -Wall -Wextra -Werror -fno-builtin -shared -fPIC -o /out/libcql_copy.so /src/src/cql_copy.c
    gcc -O2 -Wall -Wextra -Werror -shared -fPIC -o /out/libtokio_corr.so /src/src/tokio_corr.c -ldl -lpthread
    gcc -O2 -Wall -Wextra -Werror -rdynamic -o /tmp/test-tokio-corr /src/src/test.c -ldl -lpthread
    /tmp/test-tokio-corr
    '
