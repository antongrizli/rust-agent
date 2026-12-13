#!/bin/sh
set -eu
cd "$(dirname "$0")"
image=rust:1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85
build() {
    docker run --rm --platform linux/amd64 -v "$PWD:/src:ro" -w /src \
        -v rust-agent-target:/target -v rust-agent-registry:/usr/local/cargo/registry \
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
    cargo build --manifest-path fixture-a/Cargo.toml --target x86_64-unknown-linux-gnu --release --locked
build cp /target/x86_64-unknown-linux-gnu/release/service-a /target/static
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
    docker run --rm --network none --read-only --platform linux/amd64 \
        -v rust-agent-target:/target:ro -v "$PWD/observer:/observer:ro" \
        "$image" python3 /observer/check.py "/target/$variant" /target/probe.so
    docker run --rm --network none --read-only --platform linux/amd64 \
        -v rust-agent-target:/target:ro -v "$PWD/observer:/observer:ro" \
        "$image" python3 /observer/concurrency.py "/target/$variant" /target/probe.so
    docker run --rm --network none --read-only --platform linux/amd64 \
        -v rust-agent-target:/target:ro -v "$PWD/observer:/observer:ro" \
        "$image" python3 /observer/relay_test.py "/target/$variant" /target/probe.so
    docker run --rm --network none --read-only --platform linux/amd64 \
        -v rust-agent-target:/target:ro -v "$PWD/observer:/observer:ro" \
        "$image" python3 /observer/connections.py "/target/$variant"
    docker run --rm --network none --read-only --platform linux/amd64 \
        -v rust-agent-target:/target:ro -v "$PWD/observer:/observer:ro" \
        "$image" python3 /observer/disconnect.py "/target/$variant"
done
build cargo build --locked --release --manifest-path events/Cargo.toml
docker run --rm --network none --read-only --platform linux/amd64 \
    -v rust-agent-target:/target:ro -v "$PWD/observer:/observer:ro" \
    "$image" python3 /observer/events.py
docker run --rm --network none --read-only --platform linux/amd64 \
    -v rust-agent-target:/target:ro -v "$PWD/observer:/observer:ro" \
    "$image" python3 /observer/matrix.py
