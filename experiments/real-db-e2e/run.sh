#!/bin/sh
# End-to-end zero-code test against real Postgres 16, real Redis 7, and Jaeger v2.
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh

NET=rust-agent-real-e2e
docker network create "$NET" >/dev/null 2>&1 || true
docker rm -f real-e2e-pg real-e2e-redis rust-agent-jaeger >/dev/null 2>&1 || true

echo "==> Starting real Postgres 16, Redis 7, and Jaeger v2..."
docker run -d --name real-e2e-pg --network "$NET" \
    -e POSTGRES_PASSWORD=postgres -e POSTGRES_USER=postgres -e POSTGRES_DB=postgres \
    postgres:16-alpine >/dev/null
docker run -d --name real-e2e-redis --network "$NET" redis:7-alpine >/dev/null
docker run -d --name rust-agent-jaeger --network "$NET" \
    -p 16686:16686 -p 4318:4318 -p 4317:4317 \
    jaegertracing/jaeger:latest >/dev/null

# Wait for Postgres to accept connections
for i in $(seq 1 30); do
    if docker exec real-e2e-pg pg_isready -U postgres >/dev/null 2>&1; then
        break
    fi
    sleep 0.5
done

echo "==> Building stripped zero-SDK real-db-e2e..."
docker run --rm --platform "$platform" --network none \
    -v "$PWD":/src -w /src/experiments/real-db-e2e \
    -v "$target_volume":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/real-db-e2e \
    "$image" cargo build --release --offline

echo "==> Running stripped real-db-e2e under rust-agent-run (JSONL + OTLP -> Jaeger v2)..."
docker run --rm -i --platform "$platform" --network "$NET" \
    -v "$PWD/target/linux-$arch":/bin_agent:ro \
    -v "$target_volume":/target:ro \
    "$image" python3 - <<'PY'
import json, os, shutil, signal, subprocess, time, urllib.request

shutil.copy("/target/real-db-e2e/release/real-db-e2e", "/tmp/real-db-e2e")
subprocess.check_call(["strip", "/tmp/real-db-e2e"])

def run_test(exporter, port, extra_args):
    env = os.environ.copy()
    env["RUST_AGENT_BIN_DIR"] = "/bin_agent"
    env["PORT"] = str(port)
    env["DATABASE_URL"] = "host=real-e2e-pg user=postgres password=postgres dbname=postgres"
    env["REDIS_ADDR"] = "real-e2e-redis:6379"
    cmd = [
        "/bin_agent/rust-agent-run",
        "--service", "orders-api-real",
        "--exporter", exporter,
        *extra_args,
        "--meta-out", f"/tmp/meta-{exporter}.json",
        "--", "/tmp/real-db-e2e",
    ]
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        line = proc.stdout.readline()
        assert line == b"ready\n", f"expected ready, got {line!r}"
        for oid in (101, 102, 103):
            body = urllib.request.urlopen(f"http://127.0.0.1:{port}/orders/{oid}", timeout=5).read().decode()
            assert f"order={oid}" in body, body
            print(f"[{exporter}] GET /orders/{oid} -> {body}", flush=True)
        urllib.request.urlopen(f"http://127.0.0.1:{port}/shutdown", timeout=5).read()
    finally:
        proc.wait(timeout=10)

run_test("jsonl", 18080, ["--spans-out", "/tmp/real.spans.jsonl"])
run_test("otlp", 18081, ["--otlp-endpoint", "http://rust-agent-jaeger:4318/v1/traces"])

raw = open("/tmp/real.spans.jsonl").read()
assert "SECRET_REDIS_TOKEN" not in raw, "Redis secret leaked!"
assert "SECRET_PG_CUSTOMER" not in raw, "Postgres secret leaked!"
spans = [json.loads(l) for l in raw.splitlines() if l.strip()]
meta_j = json.load(open("/tmp/meta-jsonl.json"))
meta_o = json.load(open("/tmp/meta-otlp.json"))
print("meta jsonl:", meta_j["sensors"]["tokio_corr"], meta_j["export_stats"])
print("meta otlp :", meta_o["sensors"]["tokio_corr"], meta_o["export_stats"])
print(f"Total JSONL spans: {len(spans)}")
for s in spans:
    sys_tag = s["attributes"].get("db.system") or s["attributes"].get("url.path") or ""
    print(f"  {s['kind']:8s} {s['name']:24s} tid={s['trace_id'][:8]} sid={s['span_id'][:8]} parent={str(s.get('parent_span_id'))[:8]} {sys_tag}")

order_srvs = [s for s in spans if s["kind"] == "SERVER" and s["attributes"].get("url.path", "").startswith("/orders/")]
assert len(order_srvs) == 3, order_srvs
assert len({s["trace_id"] for s in order_srvs}) == 3, "each request must have a unique trace_id"
for srv in order_srvs:
    children = [s for s in spans if s.get("parent_span_id") == srv["span_id"] and s["trace_id"] == srv["trace_id"]]
    pg_ops = sorted(s["name"] for s in children if s["attributes"].get("db.system") == "postgresql")
    rd_ops = sorted(s["name"] for s in children if s["attributes"].get("db.system") == "redis")
    assert pg_ops == ["INSERT orders", "SELECT orders"], (srv["attributes"]["url.path"], pg_ops)
    assert rd_ops == ["GET", "SET"], (srv["attributes"]["url.path"], rd_ops)
    srv_start = srv["start_unix_ns"]
    srv_end = srv_start + srv["duration_ns"]
    for ch in children:
        ch_start = ch["start_unix_ns"]
        ch_end = ch_start + ch["duration_ns"]
        assert srv_start <= ch_start and ch_end <= srv_end, (
            f"child {ch['name']} [{ch_start}..{ch_end}] outside parent {srv['name']} [{srv_start}..{srv_end}]"
        )
print("REAL_DB_E2E_ZERO_CODE_CORRELATION_OK")
PY
echo "==> Done! Jaeger v2 UI is live at http://localhost:16686 (service: orders-api-real)"
