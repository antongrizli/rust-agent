"""Unprivileged overhead benchmark: baseline vs rust-agent-run (OTLP traces + metrics, 520 HTTPS H2 requests)."""
import http.server, json, os, socketserver, subprocess, threading, time
from pathlib import Path

TOOLS = Path(os.environ.get("RUST_AGENT_BIN_DIR", "/target/http-events/release"))
RUNNER = TOOLS / "rust-agent-run"
APP = Path("/target/rrp/stripped")
ENV = dict(os.environ, RUST_AGENT_BIN_DIR=str(TOOLS))
ROUNDS = 40  # 40 x 13 = 520 direct-HTTPS HTTP/2 requests


def rss_kb(pid):
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except OSError:
        pass
    return 0


def pct(vals, p):
    s = sorted(vals)
    return round(s[min(len(s) - 1, int(len(s) * p))], 2)


def find_app_pid():
    out = subprocess.check_output(["pgrep", "-f", f"^{APP} silent server$"], text=True).strip()
    return int(out.splitlines()[0])


# Local OTLP collector accepting both /v1/traces and /v1/metrics.
lock = threading.Lock()
otlp_stats = {"trace_batches": 0, "spans": 0, "server_spans": 0, "metric_batches": 0, "metrics": 0}


class OtlpCollector(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n))
        with lock:
            if self.path == "/v1/traces":
                otlp_stats["trace_batches"] += 1
                for rs in body.get("resourceSpans", []):
                    for ss in rs.get("scopeSpans", []):
                        for span in ss["spans"]:
                            otlp_stats["spans"] += 1
                            if span["kind"] == 2:
                                otlp_stats["server_spans"] += 1
            elif self.path == "/v1/metrics":
                otlp_stats["metric_batches"] += 1
                otlp_stats["metrics"] += sum(
                    len(sm["metrics"]) for rm in body.get("resourceMetrics", []) for sm in rm.get("scopeMetrics", [])
                )
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


httpd = socketserver.TCPServer(("127.0.0.1", 0), OtlpCollector)
otlp_port = httpd.server_address[1]
threading.Thread(target=httpd.serve_forever, daemon=True).start()


def measure(mode):
    meta_p = Path("/tmp/bench.meta")
    meta_p.unlink(missing_ok=True)
    if mode == "baseline":
        proc = subprocess.Popen([str(APP), "silent", "server"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV)
    else:
        proc = subprocess.Popen(
            [str(RUNNER), "--role", "server", "--service", "bench-orders", "--exporter", "otlp",
             "--otlp-endpoint", f"http://127.0.0.1:{otlp_port}/v1/traces",
             "--otlp-metrics-endpoint", f"http://127.0.0.1:{otlp_port}/v1/metrics",
             "--batch-size", "32", "--flush-ms", "200", "--meta-out", str(meta_p),
             "--mode", "auto", "--", str(APP), "silent", "server"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV,
        )
    port = proc.stdout.readline().strip().decode()
    assert port.isdigit(), port
    # Warm-up round (13 requests)
    assert subprocess.run([str(APP), "silent", port, "h2"], capture_output=True, env=ENV).returncode == 0

    times_ms = []
    t_start = time.monotonic()
    for _ in range(ROUNDS):
        t0 = time.monotonic()
        c = subprocess.run([str(APP), "silent", port, "h2"], capture_output=True, env=ENV)
        assert c.returncode == 0
        times_ms.append((time.monotonic() - t0) * 1000.0)
    total_ms = (time.monotonic() - t_start) * 1000.0
    srv_rss = rss_kb(find_app_pid())
    agt_rss = rss_kb(proc.pid) if mode != "baseline" else 0

    if mode == "baseline":
        proc.terminate()
        proc.wait(timeout=10)
        rec = dict(mode=mode, requests=ROUNDS * 13, total_wall_ms=round(total_ms, 1),
                   throughput_rps=round((ROUNDS * 13) / (total_ms / 1000.0), 1),
                   round_p50_ms=pct(times_ms, 0.50), round_p95_ms=pct(times_ms, 0.95),
                   round_p99_ms=pct(times_ms, 0.99), server_rss_kb=srv_rss, agent_rss_kb=0)
    else:
        time.sleep(0.35)
        subprocess.run(["pkill", "-TERM", "-f", f"^{APP} silent server$"], check=True)
        proc.wait(timeout=15)
        m = json.loads(meta_p.read_text())
        with lock:
            otlp_snap = dict(otlp_stats)
        # Runtime anomalies are exported alongside the 533 SERVER spans.
        assert otlp_snap["server_spans"] == (ROUNDS + 1) * 13, otlp_snap
        assert otlp_snap["spans"] == m["export_stats"]["exported"], otlp_snap
        assert otlp_snap["metric_batches"] >= 1, otlp_snap
        assert m["export_stats"]["dropped"] == 0 and m["export_stats"]["errors"] == 0, m
        rec = dict(mode=mode, requests=ROUNDS * 13, total_wall_ms=round(total_ms, 1),
                   throughput_rps=round((ROUNDS * 13) / (total_ms / 1000.0), 1),
                   round_p50_ms=pct(times_ms, 0.50), round_p95_ms=pct(times_ms, 0.95),
                   round_p99_ms=pct(times_ms, 0.99), server_rss_kb=srv_rss, agent_rss_kb=agt_rss,
                   otlp=otlp_snap, export_stats=m["export_stats"])
    print(json.dumps(rec, sort_keys=True), flush=True)


measure("baseline")
measure("agent_otlp")
httpd.shutdown()
