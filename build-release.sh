#!/bin/sh
# Unified Docker release build & packaging for rust-agent (default: arm64; set RUST_AGENT_ARCH=amd64 for x86_64).
set -eu
cd "$(dirname "$0")"
. ./docker-platform.sh

echo "==> Building & testing rust-agent for linux/$arch..."
sh sensors/tls-preload/build.sh
sh sensors/tokio-corr/build.sh
sh tools/sensor-probe/build.sh
sh sensors/tower-events/build.sh
sh core/agent-runner/build.sh

docker run --rm --platform "$platform" -v "$PWD:/src:ro" -w /src \
    -v "${target_volume}":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -v "$PWD/target/linux-$arch:/out" "$image" sh -ec '
    cargo test --release --locked --manifest-path core/span-export/Cargo.toml --target-dir /target/span-export
    cargo build --release --locked -p rust-agent-preload --target-dir /target/stage2
    cp /target/stage2/release/librust_agent_preload.so /out/librust_agent_preload.so'

stage="$PWD/target/dist/rust-agent-linux-$arch"
rm -rf "$stage"
mkdir -p "$stage"
for f in rust-agent-run sensor-probe tower-events libtls_preload.so libtokio_corr.so librust_agent_preload.so; do
    cp "$PWD/target/linux-$arch/$f" "$stage/$f"
done
(cd "$stage" && shasum -a 256 * > SHA256SUMS)
tar -czf "$PWD/target/dist/rust-agent-linux-$arch.tar.gz" -C "$PWD/target/dist" "rust-agent-linux-$arch"
echo "==> Packaged target/dist/rust-agent-linux-$arch.tar.gz"
cat "$stage/SHA256SUMS"
