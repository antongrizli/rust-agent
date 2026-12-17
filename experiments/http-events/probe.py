"""Use unmodified release executables. Persist only aggregate event counts."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import sys
from urllib.parse import urlsplit

ROOT = Path("/target/http-events/release")
BUILD = sys.argv[1] if len(sys.argv) > 1 else "http-events"
APP = Path("/target") / BUILD / "release/http-events-lab"
READER = ROOT / "tower-events"
REGISTRY = "/target/release/libevents_lab.so"
AGENT = "/target/stage2/release/librust_agent_preload.so"
TARGET = "tower_http::trace::on_response"


def inspect(data, role, mode, proto, preload):
    if preload == "registry":
        assert data.splitlines().count(b"event observer_control") == 1
        assert data.splitlines().count(b"log observer_control") == 1
        assert all(line.startswith(b"{") or line in (b"event observer_control", b"log observer_control")
                   for line in data.splitlines())
    rows = [json.loads(line) for line in data.splitlines() if line.startswith(b"{")]
    targets = Counter(row["target"] for row in rows if "target" in row)
    assert not any("span_id" in row for row in rows)
    if preload == "agent" and role == "client":
        final = next(row for row in rows if row.get("final"))
        assert final["agent"]["created"] == 0
        if proto == "h2":
            assert final["tls.client"]["client_hello"] == 1, final["tls.client"]
    if mode == "silent":
        assert not targets
    elif mode == "tower" or proto == "h2" or role == "client":
        assert targets
    expected = 13 if mode in ("tower","w3c") else 0
    assert targets[TARGET] == expected
    assert targets["tower_http::trace::on_failure"] == (5 if expected else 0)
    converted = subprocess.run([READER, "https-" + role, "fixture-" + role], input=data,
                               capture_output=True, check=True, timeout=5)
    assert b"SECRET" not in converted.stdout and not converted.stderr
    records = [json.loads(line) for line in converted.stdout.splitlines()]
    assert len(records) == len({row["span_id"] for row in records}) == expected
    paths = {}
    for row in records:
        a = row["attributes"]
        assert row["kind"] == role.upper()
        assert ("parent_span_id" in row) == (mode == "w3c" and role == "server")
        assert a["http.request.method"] == "GET" and a["url.scheme"] == "https"
        if role == "client":
            path = urlsplit(a["url.full"]).path
        else:
            path = a["url.path"]
            assert a["network.protocol.version"] == ("2" if proto == "h2" else "1.1")
        if mode == "w3c":
            seed = int(path.rsplit("/", 1)[1]) + 1
            assert row["trace_id"] == f"{seed:032x}"
            assert row["parent_span_id" if role == "server" else "span_id"] == f"{seed:016x}"
        paths[path] = a["http.response.status_code"]
        assert row["status"] == ("ERROR" if paths[path] == 503 else "UNSET")
    if expected:
        assert paths == {f"/orders/{i}": (503 if i % 3 == 0 else 200) for i in range(13)}
    families = Counter()
    for target, count in targets.items():
        families[target.split("::")[0]] += count
    complete = 0
    for row in rows:
        keys = set(row.get("fields", {})) | set(row.get("span", {}))
        if {"method", "status", "latency"} <= keys and ("uri" in keys or "path" in keys):
            complete += 1
    assert complete == expected
    return_ids = {row["trace_id"]: (row.get("parent_span_id"), row["span_id"]) for row in records}
    print(json.dumps(dict(build=BUILD, complete=complete, role=role, mode=mode, protocol=proto, preload=preload,
                          events=families, records=len(records)), sort_keys=True))
    return return_ids


def run(mode, proto, preload):
    env = {}
    if preload == "registry":
        env["LD_PRELOAD"] = REGISTRY
    elif preload == "agent":
        env.update(LD_PRELOAD=AGENT, RUST_AGENT_CONFIG="/src/sensors/capture/preload/tls.json")
    with tempfile.TemporaryFile() as logs:
        server = subprocess.Popen([APP, mode, "server"], stdout=subprocess.PIPE, stderr=logs, env=env)
        try:
            port = server.stdout.readline().strip()
            assert port.isdigit()
            client = subprocess.run([APP, mode, port, proto], capture_output=True, env=env, timeout=10)
            assert client.returncode == 0
            assert sorted(map(int, client.stdout.splitlines())) == list(range(13))
        finally:
            server.terminate()
            server.wait(timeout=3)
        logs.seek(0)
        incoming = inspect(logs.read(), "server", mode, proto, preload)
        outgoing = inspect(client.stderr, "client", mode, proto, preload)
        if mode == "w3c":
            assert len(incoming) == 13 and incoming.keys() == outgoing.keys()
            for trace, (parent, child) in incoming.items():
                assert parent == outgoing[trace][1] and parent != child
        else:
            assert incoming.keys().isdisjoint(outgoing)


before = hashlib.sha256(APP.read_bytes()).digest()
for proto in ("h1", "h2"):
    for mode in ("silent", "subscriber", "tower", "w3c"):
        for preload in ("none", "registry", "agent"):
            run(mode, proto, preload)
assert before == hashlib.sha256(APP.read_bytes()).digest()
