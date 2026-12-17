"""A dependency closes mid-status. Verify the next request still succeeds."""
from collections import Counter
import hashlib
from http.client import HTTPConnection, RemoteDisconnected
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from urllib.parse import urlsplit
from pathlib import Path
import selectors
import subprocess
import sys
import threading

from check import PARENT


class Dependency(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.server.paths.append(self.path)
        if self.path.endswith("/3"):
            self.server.waiting.wait(timeout=5)
            self.connection.settimeout(5)
            try:
                assert self.connection.recv(1) == b""
            except ConnectionResetError:
                pass
            self.server.finished.wait(timeout=5)
            self.close_connection = True
            return
        if self.path == "/price/1":
            assert self.server.stock_sent.wait(5)
            self.wfile.write(b"HTTP/1.1 50")
            self.close_connection = True
            return
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        if self.path == "/stock/1":
            self.server.stock_sent.set()

    def log_message(self, *args):
        pass


def exercise(binary, server):
    env = {"DOWNSTREAM": f"http://127.0.0.1:{server.server_port}",
           "RUST_AGENT_FIXTURE_HTTP": "1",
           "LD_PRELOAD": "/target/release/librust_agent.so"}
    if len(sys.argv) > 2:
        env = {"DOWNSTREAM": env["DOWNSTREAM"], "RUST_AGENT_CONFIG": "/src/sensors/capture/preload/agent.json",
               "LD_PRELOAD": sys.argv[2]}
    with subprocess.Popen([binary], env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        lines = []
        recorded = threading.Event()

        def drain():
            for line in proc.stderr:
                if line.startswith(b"{"):
                    lines.append(line)
                    if len(lines) >= 9:
                        recorded.set()

        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                if not selector.select(10):
                    raise TimeoutError("service startup")
            address = proc.stdout.readline().decode().strip()
            assert address.startswith("127.0.0.1:")
            client = HTTPConnection(address, timeout=10)
            client.request("GET", "/orders/1", headers={"traceparent": PARENT})
            try:
                client.getresponse()
            except (RemoteDisconnected, ConnectionResetError):
                # The fixture handler calls expect() on dependency errors.
                pass
            else:
                raise AssertionError("expected the first handler to fail")
            finally:
                client.close()
            client = HTTPConnection(address, timeout=10)
            client.request("GET", "/orders/3", headers={"traceparent": PARENT})
            server.waiting.wait(timeout=5)
            client.close()
            server.finished.wait(timeout=7)
            client = HTTPConnection(address, timeout=5)
            client.request("GET", "/orders/2")
            response = client.getresponse()
            assert response.status == 200 and response.read() == b"200,200"
            client.close()
            assert recorded.wait(5), "missing span before shutdown"
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            reader.join(timeout=5)
            assert not reader.is_alive()
    assert sorted(server.paths) == sorted(
        f"/{branch}/{i}" for i in [1,2,3] for branch in ("stock","price"))
    rows = [json.loads(line) for line in lines]
    # The shared core emits url.full for clients and omits absent parent IDs.
    for row in rows:
        attrs = row["attributes"]
        if row["kind"] == "CLIENT" and "url.full" in attrs:
            attrs["url.path"] = urlsplit(attrs["url.full"]).path
        row.setdefault("parent_span_id", None)
    paths = Counter(row["attributes"]["url.path"] for row in rows)
    print(binary.name, "disconnect outcomes",
          {r["attributes"]["url.path"]: r["outcome"] for r in rows}, flush=True)
    assert paths == Counter(server.paths + ["/orders/1", "/orders/2", "/orders/3"])
    assert len({r["span_id"] for r in rows}) == 9
    failed = [row for row in rows if row["attributes"]["url.path"] == "/price/1"]
    assert len(failed) == 1, failed
    span = failed[0]
    assert span["kind"] == "CLIENT" and span["outcome"] == "failure"
    assert span["status"] == "ERROR" and span["duration_ns"] > 0
    assert span["attributes"]["error.type"] == "unexpected_eof"
    assert "http.response.status_code" not in span["attributes"]
    for path in ("/orders/1", "/orders/3", "/stock/3", "/price/3"):
        assert paths[path] == 1, path
        dropped = next(r for r in rows if r["attributes"]["url.path"] == path)
        assert dropped["outcome"] == "dropped" and dropped["status"] == "UNSET"
        assert "http.response.status_code" not in dropped["attributes"]
        assert "error.type" not in dropped["attributes"]
        assert dropped["kind"] == ("SERVER" if path.startswith("/orders/") else "CLIENT")
        if dropped["kind"] == "SERVER":
            assert dropped["trace_id"] == PARENT.split("-")[1]
            assert dropped["parent_span_id"] == PARENT.split("-")[2]
    for path in ("/orders/2", "/stock/2", "/price/2"):
        assert paths[path] == 1
        row = next(r for r in rows if r["attributes"]["url.path"] == path)
        assert row["attributes"]["http.response.status_code"] == 200
        assert row["outcome"] == "response" and row["parent_span_id"] is None
        assert row["trace_id"] != PARENT.split("-")[1]
    assert not any(row["outcome"] == "failure" for row in rows if row is not span)


binary = Path(sys.argv[1])
digest = hashlib.sha256(binary.read_bytes()).digest()
with ThreadingHTTPServer(("127.0.0.1", 0), Dependency) as server:
    server.paths = []
    server.stock_sent = threading.Event()
    server.waiting = threading.Barrier(3)
    server.finished = threading.Barrier(3)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        exercise(binary, server)
    finally:
        server.shutdown()
assert hashlib.sha256(binary.read_bytes()).digest() == digest
