#!/bin/sh
# Fast Tier 1 local regression suite (< 5s warm, offline, zero DB containers).
# Runs C unit tests (tokio-corr + tls_rings) and Rust unit tests (span-export + agent-runner).
set -eu
cd "$(dirname "$0")/.."
. ./docker-platform.sh

docker run --rm --platform "$platform" --network none \
    -v "$PWD:/src:ro" -w /src \
    -v "$target_volume:/target" -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/http-events \
    "$image" sh -ec '
mkdir -p /target/http-events/release
# The runtime check is host-specific. Docker may deny perf_event_open.
gcc -O2 -Wall -Wextra -Werror scripts/check-linux-perf.c -o /target/http-events/release/check-linux-perf
echo "==> [1/5] C unit tests: sensors/capture/tokio-corr"
gcc -O2 -Wall -Wextra -Werror -rdynamic sensors/capture/tokio-corr/src/test.c -ldl -pthread -o /target/http-events/release/test_tokio_corr
/target/http-events/release/test_tokio_corr

gcc -O2 -Wall -Wextra -Werror -fno-builtin sensors/capture/tokio-corr/src/test_cql_copy.c -o /tmp/test_cql_copy
/tmp/test_cql_copy

echo "==> [2/5] C unit tests: sensors/capture/tls-preload (tls_rings)"
gcc -O2 -Wall -Wextra -Werror sensors/capture/tls-preload/src/test_rings.c -pthread -o /target/http-events/release/test_rings
/target/http-events/release/test_rings

gcc -O2 -Wall -Wextra -Werror sensors/capture/tls-preload/src/test_broker.c -o /tmp/test_broker
/tmp/test_broker

cargo build --manifest-path /src/sensors/capture/tls-preload/codec/Cargo.toml --release --locked --offline --quiet
gcc -DBROKER_CODEC -O2 -Wall -Werror sensors/capture/tls-preload/src/test_native.c /target/http-events/release/libbroker_codec.a -ldl -pthread -lm -o /tmp/test_native
/tmp/test_native
gcc -O2 -Wall -Wextra -Werror sensors/capture/static-sensor/src/test_native.c -o /tmp/test_static_native
/tmp/test_static_native
gcc -O2 -Wall -Wextra -Werror sensors/capture/static-sensor/src/test_tls_record.c -o /tmp/test_tls_record
/tmp/test_tls_record
gcc -O2 -Wall -Wextra -Werror sensors/capture/static-sensor/src/test_gcm_update.c -o /tmp/test_gcm_update
/tmp/test_gcm_update

if [ "$(uname -m)" = aarch64 ]; then
    # Both ARM64 consumers must build with the shared state machine.
    gcc -O2 -Wall -Wextra -Werror -fpie -fno-plt -ffreestanding -nostdlib -mno-outline-atomics \
        -c sensors/capture/static-sensor/src/static_sensor.c -o /target/http-events/release/test_static_sensor.o
    gcc -O2 -Wall -Werror sensors/capture/tls-preload/src/test_block_bounds.c -ldl -pthread -o /target/http-events/release/test_block_bounds
    /target/http-events/release/test_block_bounds
fi

echo "==> [3/5] Rust unit tests: core/span-export"
cargo test --release --locked -p rust-agent-preload --offline --quiet
cargo build --release --locked -p rust-agent-preload --offline --quiet
python3 scripts/e2e/check_preload_otlp.py $CARGO_TARGET_DIR/release/librust_agent_preload.so
cargo test --manifest-path /src/core/span-export/Cargo.toml --offline --lib --quiet

rustc --edition 2024 --test experiments/runtime-matrix/std-blocking/src/main.rs -o /tmp/test_std_batch
/tmp/test_std_batch
echo "==> [4/5] Rust unit & 18-sensor hierarchy tests: core/agent-runner"
cargo test --manifest-path /src/sensors/capture/tls-preload/codec/Cargo.toml --locked --offline --release --quiet
cargo test --manifest-path /src/tools/sensor-probe/Cargo.toml --locked --offline --release --quiet
cargo test --manifest-path /src/core/agent-runner/Cargo.toml --offline --release --quiet
cargo test --manifest-path /src/core/agent-runner/Cargo.toml --offline --release --quiet --example sensor_cost
'

echo "==> [5/5] Python unit tests: scripts/e2e/verify_jaeger_v2.py"
python3 -m unittest scripts/e2e/test_verify_jaeger_v2.py scripts/e2e/test_check_pair.py scripts/e2e/test_check_h3_edge.py

python3 -B -m unittest discover -s scripts/broker-build -p test_build.py
python3 -m unittest discover -s experiments/runtime-matrix -p test_verify.py
python3 -m unittest discover -s experiments/runtime-matrix/sqlite-app -p test_check.py
python3 -m unittest discover -s experiments/runtime-matrix/pg-app -p test_check.py
python3 -m unittest discover -s experiments/runtime-matrix/redis-app -p test_check.py
for app in mysql-app mongo-app scylla-app clickhouse-app broker-app web-app; do
    python3 -m unittest discover -s "experiments/runtime-matrix/$app" -p "test_*.py"
done
python3 -m unittest discover -s compatibility
python3 compatibility/generate.py --check
echo "FAST_REGRESSION_SUITE_OK"
