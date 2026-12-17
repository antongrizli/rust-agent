"""Offline glibc smoke test. Both application sockets belong to the child."""
import http.server
import json
import os
import subprocess
import sys
import threading

APP = r"""
import socket
listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen()
client = socket.create_connection(listener.getsockname())
server, _ = listener.accept()
client.sendall(b"GET /probe HTTP/1.1\r\nHost: local\r\nAuthorization: TEST_SECRET\r\n\r\n")
server.recv(4096)
server.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")
client.recv(4096)
client.close()
server.close()
listener.close()
"""


class Collector(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        payload = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.requests.append((self.path, self.headers["X-Test"], payload))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *_):
        pass


def check(library, sensors, expected):
    with http.server.HTTPServer(("127.0.0.1", 0), Collector) as collector:
        collector.requests = []
        worker = threading.Thread(target=collector.serve_forever, args=(0.01,), daemon=True)
        worker.start()
        try:
            result = subprocess.run(
                [sys.executable, "-c", APP],
                env=dict(
                    LD_PRELOAD=library,
                    RUST_AGENT_SENSORS=sensors,
                    OTEL_SERVICE_NAME="orders",
                    OTEL_EXPORTER_OTLP_ENDPOINT=f"http://127.0.0.1:{collector.server_port}/",
                    OTEL_EXPORTER_OTLP_HEADERS="X-Test=one%20two",
                ),
                capture_output=True, check=True, timeout=5,
            )
        finally:
            collector.shutdown()
            worker.join()
        assert not result.stderr, result.stderr
        kinds = []
        for path, header, body in collector.requests:
            assert path == "/v1/traces" and header == "one two"
            assert b"TEST_SECRET" not in body
            for resource in json.loads(body)["resourceSpans"]:
                attrs = resource["resource"]["attributes"]
                assert {"key": "service.name", "value": {"stringValue": "orders"}} in attrs
                for scope in resource["scopeSpans"]:
                    kinds.extend(span["kind"] for span in scope["spans"])
        assert sorted(kinds) == expected, (sensors, kinds)


if __name__ == "__main__":
    for selection, kinds in [
        ("enable:http", [2, 3]),
        ("enable:http;disable:http_client", [2]),
        ("disable:http;enable:http_client", [3]),
        ("disable:http", []),
    ]:
        check(os.path.abspath(sys.argv[1]), selection, kinds)
