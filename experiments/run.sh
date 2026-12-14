#!/bin/sh
set -eu
cd "$(dirname "$0")"
. ../docker-platform.sh
build() {
    docker run --rm --platform "$platform" -v "$PWD:/src:ro" -w /src \
        -v "${target_volume}":/target -v rust-agent-registry:/usr/local/cargo/registry \
        -e CARGO_TARGET_DIR=/target "$image" "$@"
}
build rustc --edition 2024 --crate-type cdylib load-probe/lib.rs -o /target/probe.so
build cargo build --manifest-path fixture-a/Cargo.toml --locked
build cp /target/debug/service-a /target/debug-bin
build cargo build --manifest-path fixture-a/Cargo.toml --release --locked
build cp /target/release/service-a /target/ordinary
build strip -o /target/stripped /target/ordinary
build env CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
    cargo build --manifest-path fixture-a/Cargo.toml --release --locked --target-dir /target/lto-build
build cp /target/lto-build/release/service-a /target/lto
build cargo rustc --manifest-path fixture-a/Cargo.toml --release --locked -- -C prefer-dynamic -C rpath
build cp /target/release/service-a /target/dynamic
build env RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --manifest-path fixture-a/Cargo.toml --target $triple --release --locked
build cp /target/$triple/release/service-a /target/static
if [ "${1:-}" = "--fixtures-only" ]; then exit 0; fi
build cargo test --locked --release --manifest-path trace-context/Cargo.toml
CHECK_DISPATCH=1 sh context-lab/run.sh
build cargo test --locked --release --manifest-path connections/Cargo.toml
build cargo build --locked --release --manifest-path connections/Cargo.toml
for variant in ordinary stripped dynamic; do
    echo "$variant"
    build readelf -lW "/target/$variant" | grep 'Requesting program interpreter'
    build readelf -dW "/target/$variant" | grep -E 'NEEDED|RUNPATH|RPATH'
    build readelf --dyn-syms -W "/target/$variant" | awk '/UND/ && /axum|reqwest|hyper/ {count++} END {print "Named HTTP imports:", count+0}'
    docker run --rm --network none --read-only --platform "$platform" \
        -v "${target_volume}":/target:ro -v "$PWD/observer:/observer:ro" \
        "$image" python3 /observer/check.py "/target/$variant" /target/probe.so
    docker run --rm --network none --read-only --platform "$platform" \
        -v "${target_volume}":/target:ro -v "$PWD/observer:/observer:ro" \
        "$image" python3 /observer/concurrency.py "/target/$variant" /target/probe.so
    docker run --rm --network none --read-only --platform "$platform" \
        -v "${target_volume}":/target:ro -v "$PWD/observer:/observer:ro" \
        "$image" python3 /observer/relay_test.py "/target/$variant" /target/probe.so
    docker run --rm --network none --read-only --platform "$platform" \
        -v "${target_volume}":/target:ro -v "$PWD/observer:/observer:ro" \
        "$image" python3 /observer/connections.py "/target/$variant"
    docker run --rm --network none --read-only --platform "$platform" \
        -v "${target_volume}":/target:ro -v "$PWD/observer:/observer:ro" \
        "$image" python3 /observer/disconnect.py "/target/$variant"
done
build cargo build --locked --release --manifest-path events/Cargo.toml
docker run --rm --network none --read-only --platform "$platform" \
    -v "${target_volume}":/target:ro -v "$PWD/observer:/observer:ro" \
    "$image" python3 /observer/events.py
docker run --rm --network none --read-only --platform "$platform" \
    -v "${target_volume}":/target:ro -v "$PWD/observer:/observer:ro" \
    "$image" python3 /observer/matrix.py
