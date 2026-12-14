"""Replace a socket between request and response while other workers churn fds."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading

WORKERS = 4
ROUNDS = 40
barrier = threading.Barrier(WORKERS)
RESPONSE = b"HTTP/1.1 204 OK\r\n\r\n"


def worker(worker_id):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        for i in range(ROUNDS):
            for replace in (True, False):
                with socket.create_connection(listener.getsockname()) as client, listener.accept()[0] as server:
                    path = "stale" if replace else f"{worker_id}/{i}"
                    req = f"GET /{path} HTTP/1.1\r\nHost: local\r\n\r\n".encode()
                    client.sendall(req)
                    assert server.recv(len(req), socket.MSG_WAITALL) == req
                    if replace:
                        other, reader = socket.socketpair()
                        with other, reader:
                            barrier.wait(timeout=5)
                            os.dup2(other.fileno(), server.fileno())
                            server.sendall(RESPONSE)
                            assert reader.recv(len(RESPONSE), socket.MSG_WAITALL) == RESPONSE
                    else:
                        server.sendall(RESPONSE)
                        assert client.recv(len(RESPONSE), socket.MSG_WAITALL) == RESPONSE


def check():
    config = dict(enabled=True, service_name="reuse", sensors=dict(http_server=True, http_client=False),
                  runtime=dict(metrics_interval_ms=100, shutdown_ms=500))
    with tempfile.NamedTemporaryFile(mode="w") as f:
        json.dump(config, f)
        f.flush()
        env = dict(LD_PRELOAD="/target/stage2/release/librust_agent_preload.so", RUST_AGENT_CONFIG=f.name)
        result = subprocess.run([sys.executable, __file__, "worker"], env=env,
                                capture_output=True, timeout=15)
    assert result.returncode == 0, result.stderr[-3000:]
    rows = [json.loads(line) for line in result.stderr.splitlines()]
    spans = [r for r in rows if "span_id" in r]
    assert len(spans) == WORKERS * ROUNDS, len(spans)
    assert {r["attributes"]["url.path"] for r in spans} == {
        f"/{w}/{i}" for w in range(WORKERS) for i in range(ROUNDS)}
    assert all(r["attributes"]["http.response.status_code"] == 204 for r in spans)
    assert rows[-1]["final"] and rows[-1]["agent"]["tracked"] == 0
    print("ok concurrent dup2 replacement, no stale spans, all valid requests recorded")


if __name__ == "__main__":
    if sys.argv[1:] == ["worker"]:
        with ThreadPoolExecutor(WORKERS) as pool:
            list(pool.map(worker, range(WORKERS)))
    else:
        check()
