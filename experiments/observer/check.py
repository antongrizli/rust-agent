"""Run a fixed binary twice with a loopback-only downstream observer."""
import hashlib
import os
from pathlib import Path
import selectors
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen

PARENT = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
MARKER = b"rust-agent: loaded"


class Receiver(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.calls.append((self.path, self.headers.get_all("traceparent", [])))
        self.send_response(200 if self.path.startswith("/stock/") else 503)
        self.end_headers()


def run(binary, server, library=None):
    server.calls = []
    env = {"DOWNSTREAM": f"http://127.0.0.1:{server.server_port}"}
    if library:
        env["LD_PRELOAD"] = library
    with subprocess.Popen([binary], env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                if not selector.select(10):
                    raise TimeoutError("service startup")
            address = proc.stdout.readline().decode().strip()
            if not address:
                raise RuntimeError(proc.stderr.read().decode())
            req = Request(f"http://{address}/orders/42", headers={"traceparent": PARENT})
            with urlopen(req, timeout=5) as response:
                result = response.status, response.read()
        finally:
            proc.terminate()
            _, stderr = proc.communicate(timeout=5)
    assert stderr.splitlines().count(MARKER) == int(bool(library)), stderr
    assert result == (200, b"200,503"), result
    assert sorted(server.calls) == [("/price/42", []), ("/stock/42", [])], server.calls
    print("preload" if library else "baseline", result, server.calls)


if __name__ == "__main__":
    binary = Path(sys.argv[1]).resolve()
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    with ThreadingHTTPServer(("127.0.0.1", 0), Receiver) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        run(binary, server)
        run(binary, server, str(Path(sys.argv[2]).resolve()))
        server.shutdown()
    assert hashlib.sha256(binary.read_bytes()).hexdigest() == digest
    print(digest, "unchanged; load verified; W3C propagation absent")
