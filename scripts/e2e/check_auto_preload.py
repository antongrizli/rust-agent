"""Exercise the packaged preload entry, using loopback only."""
import http.server
import json
import selectors
import socket
import subprocess
import sys
import threading

from check_preload_otlp import Collector


def check(binary, libc, enabled):
    with http.server.HTTPServer(("127.0.0.1", 0), Collector) as collector, socket.socket() as cache:
        cache.bind(("127.0.0.1", 0))
        cache.listen()
        cache.settimeout(4)
        collector.requests = []
        worker = threading.Thread(target=collector.serve_forever, args=(0.01,), daemon=True)
        worker.start()
        env = dict(
            CACHE=f"127.0.0.1:{cache.getsockname()[1]}",
            LD_PRELOAD="/opt/rust-agent/libagent_auto.so",
            RUST_AGENT_SENSORS="enable:http_server,redis,grpc_client,kafka_producer;disable:grpc_server,metrics"
            + ("" if enabled else ",redis"),
            OTEL_SERVICE_NAME="orders",
            OTEL_EXPORTER_OTLP_ENDPOINT=f"http://127.0.0.1:{collector.server_port}",
            OTEL_EXPORTER_OTLP_HEADERS="X-Test=one%20two",
        )
        with subprocess.Popen(
            ["orders-alias", "", "--service", b"\xff"], executable=binary, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as child:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(child.stdout, selectors.EVENT_READ)
                    assert selector.select(5), "timeout waiting for application"
                line = child.stdout.readline()
                assert line, child.stderr.read()
                with socket.create_connection(("127.0.0.1", int(line)), timeout=5) as client:
                    client.sendall(b"GET /probe HTTP/1.1\r\nHost: local\r\nAuthorization: TEST_SECRET\r\n\r\n")
                    conn, _ = cache.accept()
                    with conn:
                        conn.settimeout(4)
                        assert b"GET" in conn.recv(4096)
                        conn.sendall(b"$2\r\nok\r\n")
                    assert b"200 OK" in client.recv(4096)
                _, logs = child.communicate(timeout=6)
            finally:
                if child.poll() is None:
                    child.kill()
                collector.shutdown()
                worker.join()
        assert child.returncode == 0, logs
        meta = json.loads(logs.splitlines()[-1])
        assert meta["startup"] == "ld_preload" and meta["facts"]["libc"] == libc, meta
        assert "ld_preload_tls" in meta["strategies"], meta
        assert meta["sensors"]["grpc_client"] and not meta["sensors"]["grpc_server"]
        assert meta["sensors"]["kafka_producer"] and meta["sensors"]["redis"] == enabled
        spans = []
        for path, header, body in collector.requests:
            assert path == "/v1/traces" and header == "one two"
            assert b"TEST_SECRET" not in body
            for resource in json.loads(body)["resourceSpans"]:
                for scope in resource["scopeSpans"]:
                    spans.extend(scope["spans"])
        assert sorted(s["kind"] for s in spans) == ([2, 3] if enabled else [2]), (spans, meta)
        if enabled:
            server, redis = sorted(spans, key=lambda span: span["kind"])
            assert "redis" in json.dumps(redis).lower(), redis
            assert redis["traceId"] == server["traceId"] and redis["parentSpanId"] == server["spanId"], spans
        print(libc, "redis", enabled, "ok")


if __name__ == "__main__":
    for state in (True, False):
        check(sys.argv[1], sys.argv[2], state)
