"""Measure only HTTP metadata available at the two test boundaries."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import selectors
import subprocess
import sys
import threading
from time import monotonic_ns
from urllib.request import Request, urlopen

from check import MARKER, PARENT


class Downstream(BaseHTTPRequestHandler):
    def do_GET(self):
        status = 200 if self.path == "/stock/42" else 503
        observation = {
            "method": self.command,
            "path": self.path,
            "version": self.request_version,
            "host": self.headers.get("Host"),
            "peer": self.client_address,
            "header_names": sorted(self.headers.keys()),
            "traceparent": self.headers.get_all("traceparent", []),
            "status_sent": status,
        }
        self.server.calls.append(observation)
        # No response until both inbound calls have reached both dependencies.
        self.server.pending.wait(timeout=10)
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()


def request(address, parent):
    req = Request(f"http://{address}/orders/42", headers={"traceparent": parent})
    start = monotonic_ns()
    with urlopen(req, timeout=15) as response:
        elapsed = monotonic_ns() - start
        assert response.status == 200 and response.read() == b"200,503"
        return {
            "parent_sent": parent,
            "status_received": response.status,
            "time_to_headers_ns": elapsed,
            "response_headers": sorted(response.headers.keys()),
            "content_type": response.headers.get("Content-Type"),
            "content_length": response.headers.get("Content-Length"),
        }


def observe(binary, library, server):
    env = {"DOWNSTREAM": f"http://127.0.0.1:{server.server_port}",
           "LD_PRELOAD": library}
    with subprocess.Popen([binary], env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                if not selector.select(10):
                    raise TimeoutError("service startup")
            address = proc.stdout.readline().decode().strip()
            if not address:
                raise RuntimeError("service failed to start")
            second = PARENT.split("-")
            second[2] = "1111111111111111"
            with ThreadPoolExecutor(2) as pool:
                results = list(pool.map(lambda p: request(address, p),
                                        [PARENT, "-".join(second)]))
        finally:
            proc.terminate()
            _, stderr = proc.communicate(timeout=5)
    assert stderr.splitlines().count(MARKER) == 1
    assert Counter(c["path"] for c in server.calls) == {"/stock/42": 2, "/price/42": 2}
    assert all(not c["traceparent"] for c in server.calls)
    print(json.dumps({"binary": binary, "external_client": results,
                      "downstream": server.calls}, indent=2))


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 0), Downstream) as listener:
        listener.pending = threading.Barrier(4)
        listener.calls = []
        threading.Thread(target=listener.serve_forever, daemon=True).start()
        try:
            observe(sys.argv[1], os.path.abspath(sys.argv[2]), listener)
        finally:
            listener.shutdown()
