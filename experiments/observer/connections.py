"""Distinguish connections from requests using only the isolated fixture."""
import hashlib
from collections import Counter
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import selectors
import subprocess
import sys
import threading
import time


class Dependency(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.server.paths.append(self.path)
        code = 200 if self.path.startswith("/stock/") else 503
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


def run(binary, server, count, reuse):
    server.paths = []
    env = {"DOWNSTREAM": f"http://127.0.0.1:{server.server_port}",
           "RUST_AGENT_FIXTURE_HTTP": "1",
           "LD_PRELOAD": "/target/release/librust_agent.so"}
    with subprocess.Popen([binary], env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                if not selector.select(10):
                    raise TimeoutError("service startup")
            address = proc.stdout.readline().decode().strip()
            assert address.startswith("127.0.0.1:"), address
            client = HTTPConnection(address, timeout=5)
            for i in range(count):
                client.request("GET", f"/orders/{i}")
                response = client.getresponse()
                assert response.status == 200 and response.read() == b"200,503"
                if not reuse:
                    client.close()
            client.close()
            time.sleep(0.05)
        finally:
            proc.terminate()
            _, err = proc.communicate(timeout=5)
    assert sorted(server.paths) == sorted(
        f"/{path}/{i}" for i in range(count) for path in ("stock", "price"))
    events = err.decode().splitlines()
    accepted = events.count("rust-agent accept4")
    attempts = events.count("rust-agent connect")
    print(binary.name, count, "reuse" if reuse else "fresh",
          "accept4", accepted, "connect", attempts, "downstream", len(server.paths), flush=True)
    status_events = Counter(line for line in events if line.startswith("http "))
    assert status_events == Counter({
        "http SERVER 200": count,
        "http CLIENT 200": count,
        "http CLIENT 503": count,
    }), status_events
    print("verified", dict(status_events), flush=True)
    assert len(events) == accepted + attempts + sum(status_events.values()), events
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
    finally:
        server.shutdown()
assert hashlib.sha256(binary.read_bytes()).digest() == digest
