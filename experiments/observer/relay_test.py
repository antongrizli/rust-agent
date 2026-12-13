"""Exercise the unmodified service in the isolated Linux fixture."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import selectors
import subprocess
import sys
import threading
from urllib.request import Request, urlopen

from check import MARKER, PARENT, Receiver
from relay import Relay


@contextmanager
def serve(handler):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        server.calls = []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield server
        finally:
            server.shutdown()


def exercise(binary, library, downstream, proxy, count):
    env = {"DOWNSTREAM": f"http://127.0.0.1:{downstream.server_port}",
           "LD_PRELOAD": library}
    if proxy:
        env["HTTP_PROXY"] = f"http://127.0.0.1:{proxy.server_port}"
    with subprocess.Popen([binary], env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                if not selector.select(10):
                    raise TimeoutError("service startup")
            address = proc.stdout.readline().decode().strip()
            assert address.startswith("127.0.0.1:")

            def send(index):
                parent = PARENT.replace("00f067aa0ba902b7", f"{index+1:016x}")
                req = Request(f"http://{address}/orders/42", headers={"traceparent": parent})
                with urlopen(req, timeout=10) as response:
                    return response.status, response.read()

            with ThreadPoolExecutor(count) as pool:
                assert list(pool.map(send, range(count))) == [(200, b"200,503")] * count
        finally:
            proc.terminate()
            _, stderr = proc.communicate(timeout=5)
        assert stderr.splitlines().count(MARKER) == 1


def check(binary, library):
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    with serve(Receiver) as target, serve(Relay) as proxy:
        proxy.target_port = target.server_port
        exercise(binary, library, target, None, 1)
        assert sorted(target.calls) == [("/price/42", []), ("/stock/42", [])]
        target.calls.clear()
        exercise(binary, library, target, proxy, 2)
        assert len(proxy.calls) == 4, (proxy.calls, target.calls)
        assert len(target.calls) == 4
        expected = Counter()
        for row in proxy.calls:
            attrs = row["attributes"]
            path = attrs["url.full"].split(str(target.server_port), 1)[1]
            status = 200 if path == "/stock/42" else 503
            assert attrs["http.response.status_code"] == status
            assert row["status"] == ("UNSET" if status == 200 else "ERROR")
            assert row["parent_span_id"] is None
            assert row["trace_id"] != PARENT.split("-")[1]
            assert row["duration_ns"] > 0
            expected[path, f"00-{row['trace_id']}-{row['span_id']}-01"] += 1
        assert len({row["trace_id"] for row in proxy.calls}) == 4
        assert Counter((path, tuple(headers)) for path, headers in target.calls) == Counter(
            (path, (value,)) for path, value in expected.elements())
        print(json.dumps(proxy.calls))
    assert hashlib.sha256(binary.read_bytes()).hexdigest() == digest
    print(binary.name, digest, "4 outbound spans, 4 wire matches, no inferred parents")


if __name__ == "__main__":
    check(Path(sys.argv[1]), sys.argv[2])
