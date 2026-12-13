"""Distinguish connections from requests using only the isolated fixture."""
import hashlib
import json
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from check import PARENT
import selectors
import subprocess
import sys
import threading
import time

MIXED = [(201, 404), (204, 429), (302, 500), (299, 599)]


class Dependency(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.server.paths.append(self.path)
        _, route, index = self.path.split("/")
        code = self.server.codes[int(index)][int(route == "price")]
        if self.server.barrier:
            self.server.barrier.wait(timeout=5)
        if code == 429:
            time.sleep(0.075)
        if self.server.split:
            self.wfile.write(b"HTTP/1.1 " + str(code)[0].encode())
            time.sleep(0.01)
            self.wfile.write(str(code)[1:].encode() + b" Test\r\nContent-Length: 0\r\n\r\n")
            return
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def check_spans(events, expected, start, end, ports):
    assert not any("PRIVATE" in line for line in events)
    rows = [json.loads(line) for line in events if line.startswith("{")]
    actual = Counter()
    for row in rows:
        kind = row["kind"]
        attrs = row["attributes"]
        code = attrs["http.response.status_code"]
        method = attrs["http.request.method"]
        path = attrs["url.path"]
        actual[kind, method, path, code] += 1
        assert row["name"] == method
        assert attrs["server.address"] == "127.0.0.1"
        assert attrs["server.port"] == ports[kind]
        assert "url.query" not in attrs
        assert attrs["network.protocol.version"] == "1.1"
        assert row["parent_span_id"] is None
        for field, size in (("trace_id", 32), ("span_id", 16)):
            assert re.fullmatch("[0-9a-f]{%d}" % size, row[field]) and int(row[field], 16)
        assert start <= row["start_unix_ns"] <= end
        assert 0 < row["duration_ns"] <= end - start
        failed = code >= 500 or (kind == "CLIENT" and code >= 400)
        assert row["status"] == ("ERROR" if failed else "UNSET")
        assert attrs.get("error.type") == (str(code) if failed else None)
        if code == 429:
            assert row["duration_ns"] >= 75_000_000, row
            print("delayed response", json.dumps(row), flush=True)
    assert actual == expected, (actual, expected)
    for field in ("trace_id", "span_id"):
        assert len({row[field] for row in rows}) == len(rows)
    print("verified spans", dict(actual), flush=True)
    return rows


def run(binary, server, count, reuse, mixed=False, overlap=False):
    server.paths = []
    server.barrier = threading.Barrier(4) if overlap else None
    server.codes = MIXED if mixed else [(200, 503)] * count
    expected = Counter()
    env = {"DOWNSTREAM": f"http://127.0.0.1:{server.server_port}",
           "RUST_AGENT_FIXTURE_HTTP": "1",
           "LD_PRELOAD": "/target/release/librust_agent.so"}
    with subprocess.Popen([binary], env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        # Drain diagnostics concurrently, even on systems with a small pipe buffer.
        events = []
        reader = threading.Thread(target=lambda: events.extend(proc.stderr.readlines()))
        reader.start()
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                if not selector.select(10):
                    raise TimeoutError("service startup")
            address = proc.stdout.readline().decode().strip()
            assert address.startswith("127.0.0.1:"), address
            client = HTTPConnection(address, timeout=5)
            start = time.time_ns()
            if overlap:
                def same_path(index):
                    conn = HTTPConnection(address, timeout=10)
                    parent = PARENT.replace("00f067aa0ba902b7", f"{index:016x}")
                    conn.request("GET", "/orders/0", headers={"traceparent": parent})
                    response = conn.getresponse()
                    assert response.status == 200 and response.read() == b"200,503"
                    conn.close()
                with ThreadPoolExecutor(2) as pool:
                    list(pool.map(same_path, (1, 2)))
            for i, (stock, price) in enumerate(server.codes):
                order = 0 if overlap else i
                expected.update([("SERVER", "GET", f"/orders/{order}", 200),
                                 ("CLIENT", "GET", f"/stock/{order}", stock),
                                 ("CLIENT", "GET", f"/price/{order}", price)])
                if overlap:
                    continue
                client.request("GET", f"/orders/{i}?test=PRIVATE", headers={"X-Test": "PRIVATE"})
                response = client.getresponse()
                assert response.status == 200 and response.read() == f"{stock},{price}".encode()
                if not reuse:
                    client.close()
            if mixed:
                client.request("GET", "/missing")
                response = client.getresponse()
                assert response.status == 404 and response.read() == b""
                expected.update([("SERVER", "GET", "/missing", 404)])
                client.request("POST", "/orders/42?test=PRIVATE", body=b"PRIVATE")
                response = client.getresponse()
                assert response.status == 405
                response.read()
                expected.update([("SERVER", "POST", "/orders/42", 405)])
            client.close()
            time.sleep(0.05)
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            reader.join(timeout=5)
            assert not reader.is_alive()
            end = time.time_ns()
    assert sorted(server.paths) == sorted(
        f"/{path}/{0 if overlap else i}" for i in range(count) for path in ("stock", "price"))
    events = [line.decode().strip() for line in events]
    accepted = events.count("rust-agent accept4")
    attempts = events.count("rust-agent connect")
    print(binary.name, count, "reuse" if reuse else "fresh",
          "accept4", accepted, "connect", attempts, "downstream", len(server.paths), flush=True)
    rows = check_spans(events, expected, start, end,
                       {"SERVER": client.port, "CLIENT": server.server_port})
    assert len(events) == accepted + attempts + len(rows), events
    if overlap:
        parents = [row for row in rows if row["kind"] == "SERVER"]
        assert len(parents) == 2
        # A first branch may start before the second inbound request arrives.
        # The barrier guarantees both parents overlap the later branches.
        clients = [row for row in rows if row["kind"] == "CLIENT"]
        ambiguous = sum(
            all(p["start_unix_ns"] <= row["start_unix_ns"]
                <= p["start_unix_ns"] + p["duration_ns"] for p in parents)
            for row in clients
        )
        print("clients with two time-compatible parents", ambiguous, flush=True)
        assert ambiguous >= 2
    assert accepted == (min(count, 1) if reuse else count)
    if count == 5:
        assert 1 <= attempts < 2 * count, "expected connection reuse by Reqwest"
    elif count:
        assert 1 <= attempts <= 2 * count
    else:
        assert attempts == 0


binary = Path(sys.argv[1])
digest = hashlib.sha256(binary.read_bytes()).digest()
with ThreadingHTTPServer(("127.0.0.1", 0), Dependency) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        server.split = False
        for count, reuse in [(0, True), (1, True), (5, True), (5, False)]:
            run(binary, server, count, reuse)
        server.split = True
        print("split status line", flush=True)
        run(binary, server, 5, True)
        run(binary, server, len(MIXED), True, mixed=True)
        run(binary, server, 2, False, overlap=True)
    finally:
        server.shutdown()
assert hashlib.sha256(binary.read_bytes()).digest() == digest
