"""Fixture-only HTTP relay for two known loopback GETs with empty responses."""
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
import secrets
import time
from urllib.parse import urlsplit


def identifier(size):
    value = secrets.token_hex(size)
    while int(value, 16) == 0:
        value = secrets.token_hex(size)
    return value


class Relay(BaseHTTPRequestHandler):
    def do_GET(self):
        port = self.server.target_port
        authority = f"127.0.0.1:{port}"
        url = urlsplit(self.path)
        if (url.scheme != "http" or url.netloc != authority
                or url.path not in ("/stock/42", "/price/42")
                or url.query or url.fragment or self.headers.get("Host") != authority):
            self.send_error(403)
            return
        if "traceparent" in self.headers or "tracestate" in self.headers:
            self.send_error(400, "Fixture expects missing context")
            return

        trace = identifier(16)
        span = identifier(8)
        headers = {"traceparent": f"00-{trace}-{span}-01",
                   "Accept": self.headers.get("Accept", "*/*")}
        connection = HTTPConnection("127.0.0.1", port, timeout=5)
        start = time.time_ns()
        before = time.monotonic_ns()
        try:
            connection.request("GET", url.path, headers=headers)
            response = connection.getresponse()
            duration = time.monotonic_ns() - before
            status = response.status
            assert response.read() == b""
        finally:
            connection.close()
        attrs = {"http.request.method": "GET", "url.full": self.path,
                 "server.address": "127.0.0.1", "server.port": port,
                 "http.response.status_code": status}
        if status >= 400:
            attrs["error.type"] = str(status)
        self.server.calls.append({
            "service.name": "fixture-relay", "kind": "CLIENT", "name": "GET",
            "trace_id": trace, "span_id": span, "parent_span_id": None,
            "start_unix_ns": start, "duration_ns": duration,
            "status": "ERROR" if status >= 400 else "UNSET", "attributes": attrs,
        })
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()
