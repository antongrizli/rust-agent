"""Measure event survival and sensor selection on unmodified binaries. Aggregates only."""
from collections import Counter
import hashlib, json, re, subprocess, tempfile
from pathlib import Path

BINS = Path("/target/rrp")
BUILDS = ["release", "lto-fat", "stripped", "max-level-info", "static-crt", "runtime-trace"]
TOOLS = Path("/target/http-events/release")
PROBE, READER = TOOLS / "sensor-probe", TOOLS / "tower-events"
AGENT = "/target/stage2/release/librust_agent_preload.so"
TARGET = "tower_http::trace::on_response"


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def families(rows):
    c = Counter()
    for r in rows:
        t = r.get("target", "")
        c[t.split("::")[0] if t else "none"] += 1
    return dict(c)


def spans(data, role):
    out = subprocess.run([READER, "https-" + role, "fixture-" + role], input=data,
                         capture_output=True, check=True, timeout=10)
    return len(out.stdout.splitlines())


def json_rows(data):
    rows = []
    for line in data.splitlines():
        if line.startswith(b"{"):
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass
    return rows


def h2_facts(rows):
    ids, with_http = set(), 0
    for r in rows:
        if not r.get("target", "").startswith("h2"):
            continue
        text = json.dumps(r)
        ids.update(re.findall(r"StreamId\((\d+)\)", text))
        if ":path" in text or "/orders/" in text or ":status" in text:
            with_http += 1
    return dict(distinct_stream_ids=len(ids), h2_events_with_http_fields=with_http)


def task_facts(data, role):
    ids = {}
    for m in re.finditer(rb"TASKID %s (\d+) (\d+)" % role.encode(), data):
        ids[int(m.group(2))] = int(m.group(1))
    return dict(requests=len(ids), distinct_tasks=len(set(ids.values())))


def run(build, mode, proto, preload):
    app = BINS / build
    env = {"TASK_IDS": "1"}
    if preload:
        env.update(LD_PRELOAD=AGENT, RUST_AGENT_CONFIG="/src/sensors/capture/preload/tls.json")
    log = tempfile.NamedTemporaryFile(delete=False)
    server = subprocess.Popen([app, mode, "server"], stdout=subprocess.PIPE, stderr=log, env=env)
    try:
        port = server.stdout.readline().strip()
        assert port.isdigit(), port
        client = subprocess.run([app, mode, port, proto], capture_output=True, env=env, timeout=20)
        assert client.returncode == 0, client.stderr[-500:]
        assert sorted(map(int, client.stdout.splitlines())) == list(range(13))
        plan = subprocess.run([PROBE, app, "--pid", str(server.pid), "--log-sample", log.name, "--format", "json"],
                              capture_output=True, check=True, timeout=10)
    finally:
        server.terminate()
        server.wait(timeout=5)
    data = Path(log.name).read_bytes()
    srows, crows = json_rows(data), json_rows(client.stderr)
    live = json.loads(plan.stdout)
    rec = dict(build=build, mode=mode, protocol=proto, preload=preload,
               server_events=families(srows), client_events=families(crows),
               server_on_response=sum(r.get("target") == TARGET for r in srows),
               client_on_response=sum(r.get("target") == TARGET for r in crows),
               server_spans=spans(data, "server"), client_spans=spans(client.stderr, "client"),
               server_tasks=task_facts(data, "server"), client_tasks=task_facts(client.stderr, "client"),
               live=dict(tokio_workers=live["process"]["tokio_workers"],
                         agent_loaded=live["process"]["has_preload_agent"],
                         libs=len(live["process"]["maps_libs"]),
                         log_complete=live["log_sample"]["complete_http_events"],
                         recommended=live["plan"]["recommended_sensors"]))
    if proto == "h2":
        rec["h2_server"] = h2_facts(srows)
    print(json.dumps(rec, sort_keys=True))


before = {b: sha(BINS / b) for b in BUILDS}
for b in BUILDS:
    static = json.loads(subprocess.run([PROBE, BINS / b, "--format", "json"], capture_output=True,
                                       check=True).stdout)
    e = static["elf"]
    print(json.dumps(dict(build=b, kind="static", size=(BINS / b).stat().st_size, sha256=before[b][:12],
                          pt_interp=e["has_pt_interp"], dt_needed=e["dt_needed"], symtab=e["has_symtab"],
                          debug_info=e["has_debug_info"], eh_frame=e["has_eh_frame"],
                          libc_io=len(e["libc_io_imports"]), rust_symbols=e["rust_symbols"],
                          markers=[k for k, v in e["markers"].items() if v],
                          plan={s["name"]: s["status"] for s in static["plan"]["sensors"]},
                          host=static["host"]), sort_keys=True))
    for mode in ("subscriber", "tower"):
        for proto in ("h1", "h2"):
            run(b, mode, proto, False)
    run(b, "tower", "h2", True)
assert before == {b: sha(BINS / b) for b in BUILDS}
print(json.dumps(dict(kind="sha256_unchanged", builds=len(BUILDS))))
