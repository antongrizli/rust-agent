"""Small independent checks for timing, zero sampling and bounded shutdown."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

LIB = "/target/stage2/release/librust_agent_preload.so"


def run(rate, limit=64, budget=16777216):
    config = json.loads(Path("sensors/capture/preload/http.json").read_text())
    config.update(sample_rate=rate, runtime=dict(metrics_interval_ms=100,
                  queue_capacity=32, max_field_bytes=budget, max_connections=limit, shutdown_ms=500))
    with tempfile.NamedTemporaryFile(mode="w") as f:
        json.dump(config, f)
        f.flush()
        result = subprocess.run([sys.executable, "sensors/capture/preload/wire.py", "fixture"], input=b"\n",
                                env={"LD_PRELOAD": LIB, "RUST_AGENT_CONFIG": f.name},
                                capture_output=True, timeout=5)
    assert result.returncode == 0 and b"SECRET" not in result.stderr, result.stderr[:300]
    rows = [json.loads(line) for line in result.stderr.splitlines()]
    assert rows and rows[-1].get("final"), [r.get("type") for r in rows]
    metrics = rows[-1]
    spans = [r for r in rows if "span_id" in r]
    agent = metrics["agent"]
    assert agent["tracked"] == agent["queue_size"] == agent["queue_lost"] == 0
    assert agent["created"] == agent["exported"] == len(spans)
    if limit == 1:
        assert agent["socket_limit_hits"] == 1 and len(spans) == 2
        return
    assert agent["field_bytes"] == 0 and agent["peak_field_bytes"] <= budget
    if budget == 1:
        assert agent["field_limit_hits"] == 4 and not spans
        assert metrics["http.server"]["request.duration_ns"]["count"] == 2
        return
    assert len(spans) == (4 if rate else 0)
    assert agent["sampled_out"] == (0 if rate else 4)
    for role in ("http.client", "http.server"):
        r = metrics[role]
        assert r["active_requests"] == r["open_connections"] == 0, r
        assert r["request.duration_ns"]["count"] == r["response.first_byte_ns"]["count"] == 2, r
        assert r["request.body.size"]["sum"] == r["response.body.size"]["sum"] == 6
        assert r["errors"] == 1 and r["dropped"] == 0
    for span in spans:
        a = span["attributes"]
        assert a["agent.http.request_headers_ns"] <= a["agent.http.request_complete_ns"]
        assert a["agent.http.ttfb_ns"] <= a["agent.http.response_headers_ns"] <= span["duration_ns"]
        assert a["agent.http.response_headers_ns"] + a["agent.http.response_body_ns"] == span["duration_ns"]
        assert a["agent.http.connection_reused"] == (a["http.response.status_code"] == 503)


run(0)
run(1)
run(1, limit=1)
run(1, budget=1)
print("ok sampling-independent HTTP metrics, timing, connection cap, final flush")

# Observe the application's own SO_ERROR read and verify the error is preserved.
probe = """
import socket, errno, select, time
with socket.socket() as bound, socket.socket() as client:
    bound.bind(("127.0.0.1",0))
    client.setblocking(False)
    assert client.connect_ex(bound.getsockname()) == errno.EINPROGRESS
    assert select.select([], [client], [], 2)[1]
    assert client.getsockopt(socket.SOL_SOCKET,socket.SO_ERROR) == errno.ECONNREFUSED
    assert client.getsockopt(socket.SOL_SOCKET,socket.SO_ERROR) == 0
time.sleep(.25)
"""
config = json.loads(Path("sensors/capture/preload/agent.json").read_text())
config["runtime"] = {"metrics_interval_ms": 100, "shutdown_ms": 50, "queue_capacity": 8}
with tempfile.NamedTemporaryFile(mode="w") as f:
    json.dump(config, f)
    f.flush()
    env = {"LD_PRELOAD": LIB, "RUST_AGENT_CONFIG": f.name}
    result = subprocess.run([sys.executable, "-c", probe], env=env, capture_output=True, timeout=5)
    assert result.returncode == 0, result.stderr[:300]
    reports = [json.loads(line) for line in result.stderr.splitlines()]
    assert len(reports) >= 2 and reports[-1]["final"] and not reports[0]["final"]
    assert reports[-1]["http.client"]["connect.errors"] == 1
    # Fill the pipe without reading it. Exit must still complete with a full queue.
    blocked = """
import socket
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    with socket.create_connection(listener.getsockname()) as client, listener.accept()[0] as server:
        for i in range(500):
            client.sendall(b"GET / HTTP/1.1\\r\\nHost: local\\r\\n\\r\\n")
            assert server.recv(100)
            server.sendall(b"HTTP/1.1 204 OK\\r\\n\\r\\n")
            assert client.recv(100)
"""
    with subprocess.Popen([sys.executable, "-c", blocked], env=env,
                          stderr=subprocess.PIPE, pipesize=4096) as p:
        try:
            assert p.wait(timeout=4) == 0
        finally:
            if p.poll() is None:
                p.kill()
        assert len(p.stderr.read()) > 0
print("ok SO_ERROR unchanged, periodic snapshots and bounded shutdown under backpressure")
