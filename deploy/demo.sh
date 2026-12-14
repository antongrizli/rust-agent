#!/bin/sh
# Run unprivileged silent stripped Rust apps under rust-agent-run and stream OTLP traces to local Jaeger.
set -eu
cd "$(dirname "$0")/.."
. ./docker-platform.sh
docker run --rm --platform "$platform" --network rust-agent-otel --read-only --tmpfs /tmp:exec \
    -v "${target_volume}":/target:ro -v "$PWD:/src:ro" -w /tmp "$image" sh -ec '
    umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
        -keyout key.pem -out cert.pem 2>/dev/null
    openssl x509 -in cert.pem -outform DER -out cert.der
    openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
    export RUST_AGENT_BIN_DIR=/target/http-events/release
    OTLP="http://rust-agent-jaeger:4318/v1/traces"

    # 1. Silent stripped Axum/Hyper/h2/rustls (13 distributed HTTPS HTTP/2 traces: inventory-client -> orders-api)
    /target/http-events/release/rust-agent-run \
        --role server --service orders-api --exporter otlp --otlp-endpoint "$OTLP" \
        --batch-size 4 --flush-ms 100 --meta-out /tmp/s.meta --mode auto \
        -- /target/rrp/stripped silent server > /tmp/port.txt 2>/dev/null &
    SRV_PID=$!
    for i in $(seq 1 50); do [ -s /tmp/port.txt ] && break; sleep 0.05; done
    PORT=$(cat /tmp/port.txt)
    /target/http-events/release/rust-agent-run \
        --role client --service inventory-client --exporter otlp --otlp-endpoint "$OTLP" \
        --batch-size 4 --flush-ms 100 --meta-out /tmp/c.meta --mode auto \
        -- /target/rrp/stripped silent "$PORT" h2 >/dev/null 2>&1
    sleep 0.35
    pkill -TERM -f "^/target/rrp/stripped silent server$" || true
    wait "$SRV_PID" || true
    cat /tmp/s.meta
    cat /tmp/c.meta

    # 2. Silent stripped OpenSSL server crashing mid-request with SIGABRT (payments-crash-demo)
    python3 - << "PY"
import os, socket, ssl, subprocess
env = dict(os.environ, RUST_AGENT_BIN_DIR="/target/http-events/release")
p = subprocess.Popen([
    "/target/http-events/release/rust-agent-run",
    "--role", "server", "--service", "payments-crash-demo",
    "--exporter", "otlp", "--otlp-endpoint", "http://rust-agent-jaeger:4318/v1/traces",
    "--batch-size", "2", "--flush-ms", "50", "--meta-out", "/tmp/cr.meta",
    "--mode", "auto", "--", "/target/http-events/release/crash-srv"
], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
port = int(p.stdout.readline())
ctx = ssl.create_default_context(cafile="cert.pem")
with socket.create_connection(("127.0.0.1", port), timeout=5) as tcp, \
        ctx.wrap_socket(tcp, server_hostname="localhost") as conn:
    conn.sendall(b"GET /payments/ok HTTP/1.1\r\nHost: localhost\r\n\r\n")
    conn.recv(1024)
    conn.sendall(b"GET /payments/charge?card=SECRET HTTP/1.1\r\nHost: localhost\r\n\r\n")
    try:
        conn.recv(1024)
    except OSError:
        pass
p.wait(10)
print(open("/tmp/cr.meta").read().strip())
PY'
