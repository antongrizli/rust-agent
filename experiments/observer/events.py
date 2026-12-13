"""Compare diagnostic registries in an ELF library and a linked control."""
import hashlib
from pathlib import Path
import selectors
import subprocess
import threading
from http.server import ThreadingHTTPServer
from urllib.request import Request, urlopen

from check import Receiver, PARENT


def sample(server, name, linked=False):
    binary = Path("/target") / name
    before = hashlib.sha256(binary.read_bytes()).digest()
    env = {"DOWNSTREAM": f"http://127.0.0.1:{server.server_port}"}
    if linked:
        env["LINKED_CONTROL"] = "1"
    else:
        env["LD_PRELOAD"] = "/target/release/libevents_lab.so"
    server.calls = []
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
            request = Request(f"http://{address}/orders/42", headers={"traceparent": PARENT})
            with urlopen(request, timeout=5) as response:
                assert response.status == 200 and response.read() == b"200,503"
        finally:
            proc.terminate()
            _, stderr = proc.communicate(timeout=5)
    assert before == hashlib.sha256(binary.read_bytes()).digest()
    assert sorted(server.calls) == [("/price/42", []), ("/stock/42", [])]
    lines = stderr.decode().splitlines()
    print(name, "linked" if linked else "preload", sorted(set(lines)), flush=True)
    for api in ("log", "event"):
        assert lines.count(f"{api} observer_control") == 1, lines
        assert lines.count(f"{api} application_control") == int(linked), lines
    if linked:
        assert any(line.startswith("log reqwest::") for line in lines), lines
    else:
        assert len(lines) == 2, lines


with ThreadingHTTPServer(("127.0.0.1", 0), Receiver) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        sample(server, "release/events-lab", linked=True)
        sample(server, "release/events-lab")
        for variant in ("ordinary", "stripped", "dynamic"):
            sample(server, variant)
    finally:
        server.shutdown()
