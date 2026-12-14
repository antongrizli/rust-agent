"""Empirical SERVER->CLIENT correlation study + live continuous OTLP/OneAgent/--attach-pid verification."""
import http.server, json, os, socketserver, subprocess, threading, time
from pathlib import Path

TOOLS = Path("/target/http-events/release")
RUNNER = TOOLS / "rust-agent-run"
RRP_STRIPPED = Path("/target/rrp/stripped")
CORR_BIN = Path("/target/async-corr/release/async-correlation-lab")
ENV = dict(os.environ, RUST_AGENT_BIN_DIR=str(TOOLS))


def emit(**kw):
    print(json.dumps(kw, sort_keys=True), flush=True)


# 1. Empirical SERVER -> CLIENT correlation benchmark (12 concurrent overlapping requests).
raw = subprocess.check_output([CORR_BIN], text=True, timeout=20)
events = [json.loads(l) for l in raw.splitlines() if l.startswith("{")]
enters = {e["id"]: e for e in events if e["ev"] == "server_enter"}
exits = {e["id"]: e for e in events if e["ev"] == "server_exit"}
clients = {e["id"]: e for e in events if e["ev"] == "client_start"}
assert len(enters) == len(exits) == len(clients) == 12

# Heuristic A: match client_start to most recent active server_enter on the SAME OS thread (tid).
tid_correct, tid_wrong, tid_none = 0, 0, 0
# Heuristic B: match client_start to most recent active server_enter globally (timestamp proximity).
ts_correct, ts_wrong = 0, 0
# Heuristic C: match client_start to active server_enter with SAME tokio::task::Id.
task_correct, task_wrong, task_none = 0, 0, 0
# Control D: explicit W3C traceparent.
w3c_correct = 0

for cid, c in clients.items():
    active = [e for eid, e in enters.items() if e["us"] <= c["us"] <= exits[eid]["us"]]
    # A: same OS tid
    same_tid = [e for e in active if e["tid"] == c["tid"]]
    if not same_tid:
        tid_none += 1
    else:
        guess = max(same_tid, key=lambda e: e["us"])["id"]
        if guess == cid:
            tid_correct += 1
        else:
            tid_wrong += 1
    # B: nearest active server_enter
    guess_ts = max(active, key=lambda e: e["us"])["id"]
    if guess_ts == cid:
        ts_correct += 1
    else:
        ts_wrong += 1
    # C: same tokio::task::Id
    same_task = [e for e in active if e["task"] == c["task"]]
    if not same_task:
        task_none += 1
    else:
        guess_task = max(same_task, key=lambda e: e["us"])["id"]
        if guess_task == cid:
            task_correct += 1
        else:
            task_wrong += 1
    # D: explicit W3C
    if c["tp"] == enters[cid]["tp"] and c["tp"]:
        w3c_correct += 1

emit(kind="correlation_benchmark", requests=12,
     os_tid=dict(correct=tid_correct, wrong=tid_wrong, unmatched=tid_none),
     nearest_timestamp=dict(correct=ts_correct, wrong=ts_wrong),
     tokio_task_id=dict(correct=task_correct, wrong=task_wrong, unmatched=task_none),
     explicit_w3c=dict(correct=w3c_correct, wrong=12 - w3c_correct))


# 2. Live continuous batched OTLP/HTTP JSON export WHILE server is still running!
otlp_batches = []
otlp_lock = threading.Lock()


class OtlpHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n))
        spans = body["resourceSpans"][0]["scopeSpans"][0]["spans"]
        with otlp_lock:
            otlp_batches.append((time.monotonic(), len(spans)))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


httpd = socketserver.TCPServer(("127.0.0.1", 0), OtlpHandler)
otlp_port = httpd.server_address[1]
threading.Thread(target=httpd.serve_forever, daemon=True).start()

meta_otlp = Path("/tmp/live-otlp.meta")
meta_otlp.unlink(missing_ok=True)
srv_runner = subprocess.Popen(
    [RUNNER, "--role", "server", "--service", "orders-otlp", "--exporter", "otlp",
     "--otlp-endpoint", f"http://127.0.0.1:{otlp_port}/v1/traces",
     "--batch-size", "4", "--flush-ms", "100", "--meta-out", str(meta_otlp),
     "--mode", "ebpf", "--", str(RRP_STRIPPED), "silent", "server"],
    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV,
)
srv_port = srv_runner.stdout.readline().strip().decode()
assert srv_port.isdigit(), srv_port
c = subprocess.run([RRP_STRIPPED, "silent", srv_port, "h2"], capture_output=True, timeout=20, env=ENV)
assert c.returncode == 0
# Wait 350ms while server is STILL ALIVE and verify OTLP batches already arrived continuously!
time.sleep(0.35)
with otlp_lock:
    mid_batches = len(otlp_batches)
    mid_spans = sum(n for _, n in otlp_batches)
assert mid_spans == 13 and mid_batches >= 2, (mid_batches, mid_spans, otlp_batches)
subprocess.run(["pkill", "-TERM", "-f", f"^{RRP_STRIPPED} silent server$"], check=True)
srv_runner.wait(timeout=15)
m = json.loads(meta_otlp.read_text())
emit(kind="continuous_otlp_export", mid_run_batches=mid_batches, mid_run_spans=mid_spans,
     export_stats=m["export_stats"], strategies=m["strategies"])
httpd.shutdown()


# 3. Live --attach-pid to an ALREADY RUNNING stripped silent rustls server with OneAgent SDK exporter!
oa_out, oa_meta = Path("/tmp/live-oneagent.jsonl"), Path("/tmp/live-oneagent.meta")
for p in (oa_out, oa_meta):
    p.unlink(missing_ok=True)
srv = subprocess.Popen([RRP_STRIPPED, "silent", "server"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV)
srv_port = srv.stdout.readline().strip().decode()
att = subprocess.Popen(
    [RUNNER, "--role", "server", "--service", "orders-oneagent", "--exporter", "oneagent",
     "--spans-out", str(oa_out), "--meta-out", str(oa_meta), "--batch-size", "5", "--flush-ms", "100",
     "--attach-pid", str(srv.pid)],
    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV,
)
line = att.stdout.readline().decode().strip()
assert line == f"ATTACHED {srv.pid}", line
c = subprocess.run([RRP_STRIPPED, "silent", srv_port, "h2"], capture_output=True, timeout=20, env=ENV)
assert c.returncode == 0
time.sleep(0.35)
# Verify OneAgent SDK records were already flushed continuously before server shutdown!
mid_oa_lines = len(oa_out.read_text().splitlines()) if oa_out.exists() else 0
assert mid_oa_lines == 13, mid_oa_lines
srv.terminate(); srv.wait(timeout=5)
att.wait(timeout=15)
m_oa = json.loads(oa_meta.read_text())
rows = [json.loads(l) for l in oa_out.read_text().splitlines()]
assert all(r["sdk_call"] == "onesdk_incomingwebrequesttracer_create" for r in rows)
emit(kind="attach_pid_oneagent", mid_run_records=mid_oa_lines, total_records=len(rows),
     export_stats=m_oa["export_stats"], strategies=m_oa["strategies"])
