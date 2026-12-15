"""Verify actual task correlation independently of path-based test fixtures."""
import concurrent.futures
import http.client
import json
import os
from pathlib import Path
import signal
import subprocess
import time

WORKERS = 8
COUNT = 2000


def request_loop(first):
    conn = http.client.HTTPConnection("127.0.0.1", 19081, timeout=5)
    try:
        for i in range(first, COUNT, WORKERS):
            conn.request("GET", f"/a/{i}")
            response = conn.getresponse()
            assert response.status == 200 and response.read() == str(i).encode()
    finally:
        conn.close()


def verify(spans):
    servers = {}
    clients = {}
    for span in spans:
        path = span["attributes"].get("url.path", "")
        if span["kind"] == "SERVER" and path.startswith("/a/"):
            target = servers
        elif span["kind"] == "CLIENT" and path.startswith("/b/"):
            target = clients
        else:
            continue
        key = int(path[3:])
        assert key not in target, f"duplicate {path}"
        target[key] = span
    assert servers.keys() == clients.keys() == set(range(COUNT)), (len(servers), len(clients))
    errors = []
    for i, client in clients.items():
        parent = servers[i]
        start = parent["start_unix_ns"]
        if (client["trace_id"] != parent["trace_id"]
                or client.get("parent_span_id") != parent["span_id"]
                or not start <= client["start_unix_ns"] <= start + parent["duration_ns"]):
            errors.append(i)
    assert not errors, f"{len(errors)}/{COUNT} invalid parents, first IDs {errors[:10]}"
    print(f"HTTP1_POOL_OK {COUNT} matching parents including tokio::spawn")


def main():
    proc = subprocess.Popen([
        "/agent/rust-agent-run", "--tokio-corr", "auto", "--exporter", "jsonl",
        "--spans-out", "/tmp/spans.jsonl", "--meta-out", "/tmp/meta.json",
        "--", "/tmp/steady",
    ], stdout=subprocess.PIPE)
    assert proc.stdout.readline().strip() == b"ready"
    pid = int(subprocess.check_output(["pgrep", "-fx", "/tmp/steady"]))
    try:
        with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
            list(pool.map(request_loop, range(WORKERS)))
        time.sleep(0.3)
    finally:
        os.kill(pid, signal.SIGTERM)
        proc.wait(timeout=10)
    meta = json.loads(Path("/tmp/meta.json").read_text())
    assert meta["sensors"]["tokio_corr"] == "enabled"
    assert meta["capture_stats"]["ring_dropped"] == meta["export_stats"]["dropped"] == 0
    with open("/tmp/spans.jsonl") as stream:
        verify(map(json.loads, stream))


if __name__ == "__main__":
    main()
