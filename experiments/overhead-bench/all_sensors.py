"""Local protocol peers for the stripped checkout service."""
from collections import Counter
import concurrent.futures
import http.client
import json
from pathlib import Path
import socket
import struct
import subprocess


def peer(listener, actions):
    with listener:
        listener.settimeout(10)
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(5)
            with conn.makefile("rb") as stream:
                for direction, data in actions:
                    if direction == "R":
                        conn.sendall(data)
                    else:
                        got = stream.read(len(data))
                        assert got == data, (got[:80], data[:80])


TRACE = "33333333333333333333333333333303"
actions = {}
with open("/tmp/packets") as packets, open("/tmp/exchanges", "wb") as script:
    for fd, direction, payload in map(json.loads, packets):
        data = bytes(payload).replace(b"44444444444444444444444444444404", TRACE.encode())
        actions.setdefault(fd, []).append((direction, data))
        script.write(struct.pack("!BcH", fd, direction.encode(), len(data)) + data)

with concurrent.futures.ThreadPoolExecutor(len(actions)) as pool:
    jobs = [pool.submit(peer, socket.create_server(("127.0.0.1", 20000 + fd)), steps)
            for fd, steps in actions.items()]
    # Exact packet comparisons require preserving the captured HTTP headers.
    Path("/tmp/config.json").write_text(json.dumps({"sensors": {"traceparent_inject": False}}))
    proc = subprocess.Popen([
        "/agent/rust-agent-run", "--config", "/tmp/config.json", "--service", "checkout", "--tokio-corr", "auto",
        "--exporter", "jsonl", "--spans-out", "/out/spans.jsonl",
        "--meta-out", "/out/meta.json", "--", "/tmp/app",
    ], stdout=subprocess.PIPE, stderr=Path("/out/runner.log").open("w"))
    try:
        assert proc.stdout.readline().strip() == b"ready"
        client = http.client.HTTPConnection("127.0.0.1", 19081, timeout=10)
        client.request("GET", "/checkout", headers={"traceparent": f"00-{TRACE}-aaaaaaaaaaaaaaaa-01"})
        response = client.getresponse()
        assert response.status == 200 and response.read() == b"ok"
        client.close()
        for job in jobs:
            job.result()
    finally:
        Path("/tmp/stop").touch()
        assert proc.wait(timeout=10) == 0

meta = json.loads(Path("/out/meta.json").read_text())
assert meta["sensors"]["tokio_corr"] == "enabled"
assert meta["export_stats"]["dropped"] == 0
if "capture_stats" in meta:
    assert meta["capture_stats"]["ring_dropped"] == 0
else:
    print("Older bundle without ring counters. Rebuild to check ring drops.")
with open("/out/spans.jsonl") as stream:
    spans = list(map(json.loads, stream))
print("Live spans", len(spans))
assert "TEST_SECRET" not in json.dumps(spans)
assert len({s["span_id"] for s in spans}) == len(spans)
assert {s["trace_id"] for s in spans} == {TRACE}
root, = [s for s in spans if s["kind"] == "SERVER"]
assert root["parent_span_id"] == "aaaaaaaaaaaaaaaa"
assert root["attributes"]["url.path"] == "/checkout"
expected = Counter({
    ("CLIENT", "DNS localhost"): 1, ("CLIENT", "SELECT"): 1,
    ("CLIENT", "qdrant.Points/Search"): 1, ("CLIENT", "SELECT products"): 1,
    ("CLIENT", "SELECT orders"): 1, ("CLIENT", "GET"): 2, ("CLIENT", "SET"): 1,
    ("CLIENT", "SELECT accounts"): 1, ("CLIENT", "find reviews"): 1,
    ("CLIENT", "SELECT system.local"): 1, ("CLIENT", "SELECT metrics"): 1, ("CLIENT", "MEMCACHED GET"): 1,
    ("CLIENT", "POST"): 1, ("CLIENT", "chat gpt-4o"): 1, ("CLIENT", "S3.PutObject"): 1,
    ("CLIENT", "AzureBlob.PUT"): 1, ("CLIENT", "graphql mutation CreateOrder"): 1,
    ("PRODUCER", "PubSub.publish"): 1, ("PRODUCER", "ws send /ws/stream"): 1,
    ("CONSUMER", "ws receive /ws/stream"): 1, ("INTERNAL", "memory.large_alloc"): 1,
})
for topic, count in [("orders.events", 4), ("alerts.new", 2), ("jobs.ex", 2)]:
    expected["PRODUCER", topic + " publish"] = 1
    expected["CONSUMER", topic + " receive"] = count
actual = Counter((s["kind"], s["name"]) for s in spans if s is not root)
assert actual == expected, (expected - actual, actual - expected)
for span in spans:
    if span is root:
        continue
    parent = root
    if span["name"] == "chat gpt-4o":
        parent, = [s for s in spans if s["kind"] == "CLIENT" and s["name"] == "POST"]
    if span["name"].endswith(" receive"):
        publish = span["name"].removesuffix(" receive") + " publish"
        parent, = [s for s in spans if s["name"] == publish]
    assert span["parent_span_id"] == parent["span_id"], span["name"]
print("CHECKOUT_OK", len(spans), "spans with verified parents")
