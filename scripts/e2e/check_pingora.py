"""Check both HTTP legs of a Pingora reverse proxy under the release agent."""
import concurrent.futures
import http.client
import http.server
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import threading
import time


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.send_response(503 if self.path.endswith("/error") else 200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


def exercise(worker):
    conn = http.client.HTTPConnection("127.0.0.1", 19081, timeout=5)
    try:
        for i in range(10):
            path = f"/probe/{worker}/{i}"
            if i % 2:
                path += "/error"
            conn.request("GET", path)
            response = conn.getresponse()
            assert response.status == (503 if i % 2 else 200) and response.read() == b"ok"
    finally:
        conn.close()


def main():
    origin = http.server.ThreadingHTTPServer(("127.0.0.1", 19082), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    proc = subprocess.Popen([
        "/agent/rust-agent-run", "--tokio-corr", "auto", "--exporter", "jsonl",
        "--spans-out", "/tmp/spans.jsonl", "--meta-out", "/tmp/meta.json",
        "--", "/tmp/proxy",
    ], stdout=subprocess.DEVNULL)
    for _ in range(200):
        if proc.poll() is not None:
            raise RuntimeError("proxy exited")
        try:
            with socket.create_connection(("127.0.0.1", 19081), timeout=1):
                break
        except ConnectionRefusedError:
            time.sleep(0.05)
    else:
        raise TimeoutError("Pingora did not start")
    try:
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            list(pool.map(exercise, range(4)))
        time.sleep(0.5)
    finally:
        os.kill(int(subprocess.check_output(["pgrep", "-fx", "/tmp/proxy"])), signal.SIGINT)
        proc.wait(timeout=15)
        origin.shutdown()
    meta = json.loads(Path("/tmp/meta.json").read_text())
    stats = meta["export_stats"]
    drops = meta["capture_stats"]["ring_dropped"]
    print(f"tokio_corr={meta['sensors']['tokio_corr']} ring_dropped={drops} export={stats}")
    assert meta["sensors"]["tokio_corr"] == "enabled"
    assert drops == stats["dropped"] == stats["errors"] == 0
    spans = [json.loads(line) for line in Path("/tmp/spans.jsonl").read_text().splitlines()]
    expected = {
        f"/probe/{worker}/{i}" + ("/error" if i % 2 else ""): 503 if i % 2 else 200
        for worker in range(4) for i in range(10)
    }
    legs = {"SERVER": {}, "CLIENT": {}}
    for span in spans:
        if span["name"] == "tokio.long_poll":
            assert span["status"] == "UNSET" and "error.type" not in span["attributes"], span
        if span["kind"] not in legs:
            continue
        attrs = span["attributes"]
        path = attrs["url.path"]
        leg = legs[span["kind"]]
        assert path not in leg, span
        assert attrs["http.response.status_code"] == expected[path], span
        assert attrs["http.request.method"] == "GET" and span["duration_ns"] > 0, span
        leg[path] = span
    servers, clients = legs["SERVER"], legs["CLIENT"]
    print(f"SERVER={len(servers)} CLIENT={len(clients)} expected={len(expected)} each")
    assert servers.keys() == clients.keys() == expected.keys()
    assert len({s["trace_id"] for s in servers.values()}) == len(expected)
    failures = []
    for path, server in servers.items():
        client = clients[path]
        if (server.get("parent_span_id") or client["trace_id"] != server["trace_id"]
                or client.get("parent_span_id") != server["span_id"]):
            failures.append(path)
    print(f"correct parents={len(expected) - len(failures)}/{len(expected)} "
          f"parentless clients={sum(not c.get('parent_span_id') for c in clients.values())}")
    ids = {(s["trace_id"], s["span_id"]) for s in spans}
    orphans = [s["name"] for s in spans if s["kind"] not in legs
               and (s["trace_id"], s.get("parent_span_id")) not in ids]
    print(f"unlinked non-HTTP spans={orphans}")
    assert not orphans, orphans
    slow = servers["/probe/0/0"]
    assert any(s["name"] == "tokio.long_poll" and s["trace_id"] == slow["trace_id"]
               and s.get("parent_span_id") == slow["span_id"] for s in spans), "missing slow poll"
    print("slow poll linked to /probe/0/0")
    assert not failures, f"invalid trace hierarchy for {failures[:5]}"


if __name__ == "__main__":
    main()
