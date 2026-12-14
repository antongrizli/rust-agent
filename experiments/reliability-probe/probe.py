"""Unprivileged reliability verification: crash handling, bounded shutdown, FIFO & dedup."""
import json, os, socket, ssl, subprocess, threading, time
from pathlib import Path

TOOLS = Path("/target/http-events/release")
RUNNER = TOOLS / "rust-agent-run"
CRASH_SRV = TOOLS / "crash-srv"
RRP_STRIPPED = Path("/target/rrp/stripped")
ENV = dict(os.environ, RUST_AGENT_BIN_DIR=str(TOOLS))


def emit(**kw):
    print(json.dumps(kw, sort_keys=True), flush=True)


def spans_of(path):
    rows = [json.loads(l) for l in Path(path).read_text().splitlines() if l.startswith("{")]
    return [r for r in rows if "span_id" in r and "kind" in r]


# 1. Crash mid-request (SIGABRT): must preserve request 1 (200) AND close request 2 as ERROR crash span!
c_spans, c_meta = Path("/tmp/rel-crash.jsonl"), Path("/tmp/rel-crash.meta")
for f in (c_spans, c_meta):
    f.unlink(missing_ok=True)
proc = subprocess.Popen(
    [RUNNER, "--role", "server", "--service", "crash-test", "--spans-out", str(c_spans),
     "--meta-out", str(c_meta), "--mode", "auto", "--", str(CRASH_SRV)],
    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV,
)
port = int(proc.stdout.readline())
ctx = ssl.create_default_context(cafile="cert.pem")
with socket.create_connection(("127.0.0.1", port), timeout=5) as tcp, \
        ctx.wrap_socket(tcp, server_hostname="localhost") as conn:
    conn.sendall(b"GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n")
    res = conn.recv(1024)
    assert b"200 OK" in res, res
    conn.sendall(b"GET /boom?token=SECRET HTTP/1.1\r\nHost: localhost\r\ntraceparent: 00-00000000000000000000000000000099-0000000000000099-01\r\n\r\n")
    try:
        conn.recv(1024)
    except OSError:
        pass
rc = proc.wait(timeout=15)
assert rc == 134, rc  # 128 + SIGABRT(6)
m = json.loads(c_meta.read_text())
sp = spans_of(c_spans)
assert len(sp) == 2 and "SECRET" not in json.dumps(sp), (sp, m)
ok_sp = next(s for s in sp if s["attributes"]["url.path"] == "/ok")
cr_sp = next(s for s in sp if s["attributes"]["url.path"] == "/boom")
assert ok_sp["status"] == "UNSET" and ok_sp["attributes"]["http.response.status_code"] == 200
assert cr_sp["status"] == "ERROR" and cr_sp["outcome"] == "crash"
assert cr_sp["attributes"]["error.type"] == "process_crash"
assert cr_sp["attributes"]["process.exit.signal"] == "SIGABRT"
assert cr_sp["parent_span_id"] == "0000000000000099"
emit(kind="crash_survival", exit_code=rc, total_spans=len(sp), crash_spans=m["crash_spans"],
     strategies=m["strategies"], notes=m["notes"])


# 2. Stalled OTLP collector: --shutdown-ms 250 must prevent hanging on exit!
stop_srv = threading.Event()
ls = socket.socket()
ls.bind(("127.0.0.1", 0))
ls.listen(4)
ls.settimeout(0.2)
stalled_port = ls.getsockname()[1]
conns = []


def blackhole():
    while not stop_srv.is_set():
        try:
            c, _ = ls.accept()
            conns.append(c)
        except TimeoutError:
            pass


t = threading.Thread(target=blackhole, daemon=True)
t.start()
st_meta = Path("/tmp/rel-stalled.meta")
st_meta.unlink(missing_ok=True)
proc2 = subprocess.Popen(
    [RUNNER, "--role", "server", "--service", "stalled-test", "--exporter", "otlp",
     "--otlp-endpoint", f"http://127.0.0.1:{stalled_port}/v1/traces",
     "--batch-size", "1", "--flush-ms", "50", "--shutdown-ms", "250",
     "--meta-out", str(st_meta), "--mode", "auto", "--", str(CRASH_SRV)],
    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV,
)
port2 = int(proc2.stdout.readline())
with socket.create_connection(("127.0.0.1", port2), timeout=5) as tcp, \
        ctx.wrap_socket(tcp, server_hostname="localhost") as conn:
    conn.sendall(b"GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n")
    conn.recv(1024)
    t0 = time.monotonic()
    conn.sendall(b"GET /boom HTTP/1.1\r\nHost: localhost\r\n\r\n")
    try:
        conn.recv(1024)
    except OSError:
        pass
rc2 = proc2.wait(timeout=10)
elapsed_ms = int((time.monotonic() - t0) * 1000)
stop_srv.set()
for c in conns:
    c.close()
ls.close()
assert rc2 == 134 and elapsed_ms < 1500, (rc2, elapsed_ms)
emit(kind="stalled_collector_shutdown", exit_code=rc2, shutdown_elapsed_ms=elapsed_ms,
     shutdown_budget_ms=250)


# 3. Anti-duplication + FIFO zero-disk-growth: tower-enabled stripped Axum/rustls (5 batches x 13 = 65 H2 requests).
d_spans, d_meta = Path("/tmp/rel-dedup.jsonl"), Path("/tmp/rel-dedup.meta")
for f in (d_spans, d_meta):
    f.unlink(missing_ok=True)
srv = subprocess.Popen(
    [RUNNER, "--role", "server", "--service", "dedup-orders", "--spans-out", str(d_spans),
     "--meta-out", str(d_meta), "--batch-size", "16", "--flush-ms", "100",
     "--mode", "auto", "--", str(RRP_STRIPPED), "tower", "server"],
    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV,
)
sport = srv.stdout.readline().strip().decode()
for _ in range(5):
    c = subprocess.run([RRP_STRIPPED, "silent", sport, "h2"], capture_output=True, timeout=20, env=ENV)
    assert c.returncode == 0
time.sleep(0.35)
subprocess.run(["pkill", "-TERM", "-f", f"^{RRP_STRIPPED} tower server$"], check=True)
srv.wait(timeout=15)
md = json.loads(d_meta.read_text())
dsp = spans_of(d_spans)
assert "tower_events" not in md["strategies"], md["strategies"]
assert len(dsp) == 65, (len(dsp), md)
emit(kind="dedup_and_sustained_h2", requests=65, spans=len(dsp), strategies=md["strategies"],
     export_stats=md["export_stats"])
