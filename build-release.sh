#!/bin/sh
# Unified Docker release build & packaging for rust-agent (default: arm64; set RUST_AGENT_ARCH=amd64 for x86_64).
set -eu
cd "$(dirname "$0")"
. ./docker-platform.sh

echo "==> Building & testing rust-agent for linux/$arch (glibc + musl)..."
sh sensors/capture/tls-preload/build.sh
sh sensors/capture/tokio-corr/build.sh
sh sensors/capture/static-sensor/build.sh
sh tools/sensor-probe/build.sh
sh sensors/http/tower-events/build.sh
sh core/agent-runner/build.sh

docker run --rm --platform "$platform" -v "$PWD:/src:ro" -w /src \
    -v "${target_volume}":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -v "$PWD/target/linux-$arch:/out" "$image" sh -ec '
    cargo test --release --locked --manifest-path core/span-export/Cargo.toml --target-dir /target/span-export
    gcc -O2 -Wall -Wextra -Werror -fPIC -shared -nostdlib -o /out/libagent_auto.so sensors/capture/preload/auto.c
    cargo build --release --locked -p rust-agent-preload --target-dir /target/stage2
    cp /target/stage2/release/librust_agent_preload.so /out/librust_agent_preload.so'

case "$arch" in
    arm64) alpine_triple=aarch64-alpine-linux-musl; alpine_rf_var=CARGO_TARGET_AARCH64_ALPINE_LINUX_MUSL_RUSTFLAGS ;;
    amd64) alpine_triple=x86_64-alpine-linux-musl; alpine_rf_var=CARGO_TARGET_X86_64_ALPINE_LINUX_MUSL_RUSTFLAGS ;;
esac
alpine_image=${RUST_AGENT_ALPINE_IMAGE:-alpine:3.25}
mkdir -p "$PWD/target/linux-$arch/musl"
echo "==> Building static-musl CLI binaries & musl sensors on $alpine_image ($alpine_triple)..."
docker run --rm --platform "$platform" -v "$PWD:/src:ro" -w /src \
    -v "rust-agent-target-musl-$arch:/target" -v rust-agent-registry:/usr/local/cargo/registry \
    -v "$PWD/target/linux-$arch:/out" \
    -e CARGO_HOME=/usr/local/cargo \
    -e ALPINE_TRIPLE="$alpine_triple" \
    -e "$alpine_rf_var=-C target-feature=+crt-static" \
    "$alpine_image" sh -ec '
    apk add --no-cache rust cargo gcc musl-dev linux-headers >/dev/null
    mkdir -p /target/musl-c /out/musl
    # Minimal Alpine may lack libgcc_s. Link only the unwind runtime statically
    # while keeping the musl adapter a dynamically loadable shared object.
    mkdir -p /target/unwind
    echo "GROUP ( libgcc_eh.a libgcc.a )" > /target/unwind/libgcc_s.so
    RUSTFLAGS="-C target-feature=-crt-static" cargo rustc --release --locked \
        -p rust-agent-preload --target-dir /target/preload -- -L native=/target/unwind
    cp /target/preload/release/librust_agent_preload.so /out/musl/
    gcc -O2 -Wall -Wextra -Werror sensors/capture/tls-preload/src/test_rings.c -pthread -o /target/musl-c/test_rings
    /target/musl-c/test_rings
    gcc -O2 -Wall -shared -fPIC sensors/capture/tls-preload/src/tls_preload.c -ldl -o /out/musl/libtls_preload.so.new
    mv /out/musl/libtls_preload.so.new /out/musl/libtls_preload.so
    gcc -O2 -Wall -Wextra -Werror -shared -fasynchronous-unwind-tables -Wl,--eh-frame-hdr -static-libgcc -fPIC -o /out/musl/libtokio_corr.so.new sensors/capture/tokio-corr/src/tokio_corr.c -ldl -lpthread
    mv /out/musl/libtokio_corr.so.new /out/musl/libtokio_corr.so
    gcc -O2 -Wall -Wextra -Werror -rdynamic -o /target/musl-c/test-tokio-corr sensors/capture/tokio-corr/src/test.c -ldl -lpthread
    /target/musl-c/test-tokio-corr
    cargo build --release --locked --target "$ALPINE_TRIPLE" --manifest-path tools/sensor-probe/Cargo.toml --target-dir /target/sensor-probe
    cp "/target/sensor-probe/$ALPINE_TRIPLE/release/sensor-probe" /out/sensor-probe.new
    mv /out/sensor-probe.new /out/sensor-probe
    cargo build --release --locked --target "$ALPINE_TRIPLE" --manifest-path sensors/http/tower-events/Cargo.toml --target-dir /target/tower-events
    cp "/target/tower-events/$ALPINE_TRIPLE/release/tower-events" /out/tower-events.new
    mv /out/tower-events.new /out/tower-events
    cargo build --release --locked --target "$ALPINE_TRIPLE" --manifest-path core/agent-runner/Cargo.toml --target-dir /target/agent-runner
    cp "/target/agent-runner/$ALPINE_TRIPLE/release/rust-agent-run" /out/rust-agent-run.new
    mv /out/rust-agent-run.new /out/rust-agent-run'

stage="$PWD/target/dist/rust-agent-linux-$arch"
rm -rf "$stage"
mkdir -p "$stage/musl"
for f in rust-agent-run sensor-probe tower-events libtls_preload.so libtokio_corr.so libcql_copy.so libagent_auto.so librust_agent_preload.so static-sensor.bin; do
    cp "$PWD/target/linux-$arch/$f" "$stage/$f"
done
for f in libtls_preload.so libtokio_corr.so librust_agent_preload.so; do
    cp "$PWD/target/linux-$arch/musl/$f" "$stage/musl/$f"
done
(cd "$stage" && shasum -a 256 \
    rust-agent-run sensor-probe tower-events \
    libtls_preload.so libtokio_corr.so libcql_copy.so libagent_auto.so librust_agent_preload.so static-sensor.bin \
    musl/libtls_preload.so musl/libtokio_corr.so musl/librust_agent_preload.so > SHA256SUMS)
COPYFILE_DISABLE=1 tar --format ustar -czf "$PWD/target/dist/rust-agent-linux-$arch.tar.gz" -C "$PWD/target/dist" "rust-agent-linux-$arch"
echo "==> Packaged target/dist/rust-agent-linux-$arch.tar.gz"
cat "$stage/SHA256SUMS"
