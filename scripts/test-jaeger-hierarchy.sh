#!/bin/sh
# Exports all 18 sensor scenarios via real OtlpHttpExporter to Jaeger v2,
# downloads all traces as JSON from /api/v3/traces, and verifies expected vs actual
# trace hierarchy with zero orphan/singleton traces.
set -eu
cd "$(dirname "$0")/.."

CONTAINER="rust-agent-jaeger-hierarchy-$$"
JAEGER_UI_PORT="${JAEGER_UI_PORT:-16689}"
JAEGER_OTLP_PORT="${JAEGER_OTLP_PORT:-14318}"
SERVICE="sensor-matrix-verify"
EXPECTED_JSON="/tmp/rust-agent-expected-trees-$$.json"
ACTUAL_JSON="/tmp/rust-agent-actual-jaeger-$$.json"

cleanup() {
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
    rm -f "$EXPECTED_JSON"
}
trap cleanup EXIT

echo "==> Starting Jaeger v2 ($CONTAINER) on UI:${JAEGER_UI_PORT} OTLP:${JAEGER_OTLP_PORT}"
docker run -d --name "$CONTAINER" \
    -p "127.0.0.1:${JAEGER_UI_PORT}:16686" \
    -p "127.0.0.1:${JAEGER_OTLP_PORT}:4318" \
    jaegertracing/jaeger:latest >/dev/null

for _ in $(seq 1 40); do
    if curl -sf "http://127.0.0.1:${JAEGER_UI_PORT}/api/v3/operations?service=ping" >/dev/null 2>&1; then
        break
    fi
    sleep 0.25
done

echo "==> Exporting 18-sensor matrix via real OtlpHttpExporter"
cargo run --quiet --manifest-path core/agent-runner/Cargo.toml --example jaeger_sensor_matrix -- \
    --otlp-endpoint "http://127.0.0.1:${JAEGER_OTLP_PORT}/v1/traces" \
    --service "$SERVICE" \
    --expected-out "$EXPECTED_JSON"

sleep 1.5

echo "==> Fetching Jaeger v2 JSON and verifying expected vs actual hierarchy (forbid orphans)"
python3 scripts/e2e/verify_jaeger_v2.py \
    --jaeger "http://127.0.0.1:${JAEGER_UI_PORT}" \
    --service "$SERVICE" \
    --forbid-orphans \
    --allow-root-kind "SERVER,CLIENT" \
    --expect-tree "$EXPECTED_JSON" \
    --dump-json "$ACTUAL_JSON"

echo "==> Actual Jaeger v2 JSON saved to: $ACTUAL_JSON"
