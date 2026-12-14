"""100% unprivileged launch-time instrumentation verification across OpenSSL, ring, aws-lc-rs, and Axum."""
import hashlib, http.server, json, os, socket, socketserver, ssl, subprocess, sys, threading, time
from pathlib import Path

sys.path.insert(0, "/src/experiments/tls")
from messages import exchanges, scenario  # noqa: E402

TOOLS = Path("/target/http-events/release")
RUNNER = TOOLS / "rust-agent-run"
RRP_STRIPPED = Path("/target/rrp/stripped")
ENV = dict(os.environ, RUST_AGENT_BIN_DIR=str(TOOLS))

BINS = {
    "openssl": Path("/tmp/https-openssl-stripped"),
    "ring": Path("/tmp/https-rustls-stripped"),
    "aws-lc-rs": Path("/tmp/aws-lc-fixture-stripped"),
    "axum-stripped": RRP_STRIPPED,
}


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def emit(**kw):
    print(json.dumps(kw, sort_keys=True), flush=True)


def spans_of(path):
    rows = [json.loads(l) for l in Path(path).read_text().splitlines() if l.startswith("{")]
    return [r for r in rows if "span_id" in r and "kind" in r]


BEFORE = [sha(b) for b in BINS.values()]

# 1. Unprivileged --mode auto on all 3 stripped silent TLS backends (HTTP/1.1).
for backend in ("openssl", "ring", "aws-lc-rs"):
    sp_path, meta_path = f"/tmp/up-{backend}.jsonl", f"/tmp/up-{backend}.meta"
    for f in (sp_path, meta_path):
        Path(f).unlink(missing_ok=True)
    proc = subprocess.Popen(
        [RUNNER, "--role", "server", "--service", f"unpriv-{backend}", "--spans-out", sp_path,
         "--meta-out", meta_path, "--mode", "auto", "--", str(BINS[backend]), "server"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV,
    )
    port = int(proc.stdout.readline())
    ctx = ssl.create_default_context(cafile="cert.pem")
    with socket.create_connection(("127.0.0.1", port), timeout=5) as tcp, \
            ctx.wrap_socket(tcp, server_hostname="localhost") as conn:
        for req, res in exchanges():
            conn.sendall(req)
            data = b""
            while len(data) < len(res):
                data += conn.recv(len(res) - len(data))
            assert data == res
    proc.communicate(timeout=15)
    m = json.loads(Path(meta_path).read_text())
    sp = spans_of(sp_path)
    assert len(sp) == 2 and "SECRET" not in json.dumps(sp), (backend, sp, m)
    codes = sorted(s["attributes"]["http.response.status_code"] for s in sp)
    assert codes == [200, 503], codes
    assert "ld_preload_tls" in m["strategies"], m["strategies"]
    emit(kind="unprivileged_h1", backend=backend, strategies=m["strategies"], spans=len(sp),
         export_stats=m["export_stats"])

# 2. Unprivileged OpenSSL HTTP/2 (out-of-order [503, 200] via LD_PRELOAD SSL_read_ex/SSL_write_ex).
pairs_h2 = scenario("h2")
with open("exchange.bin", "wb") as script:
    for pair in pairs_h2:
        for msg in pair:
            script.write(len(msg).to_bytes(2, "big") + msg)
sp_h2, meta_h2 = "/tmp/up-openssl-h2.jsonl", "/tmp/up-openssl-h2.meta"
for f in (sp_h2, meta_h2):
    Path(f).unlink(missing_ok=True)
proc = subprocess.Popen(
    [RUNNER, "--role", "server", "--service", "unpriv-openssl-h2", "--spans-out", sp_h2,
     "--meta-out", meta_h2, "--mode", "auto", "--", str(BINS["openssl"]), "server"],
    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=dict(ENV, CASE="h2"),
)
port = int(proc.stdout.readline())
ctx = ssl.create_default_context(cafile="cert.pem")
ctx.set_alpn_protocols(["h2"])
with socket.create_connection(("127.0.0.1", port), timeout=5) as tcp, \
        ctx.wrap_socket(tcp, server_hostname="localhost") as conn:
    for req, res in pairs_h2:
        conn.sendall(req)
        data = b""
        while len(data) < len(res):
            data += conn.recv(len(res) - len(data))
        assert data == res
proc.communicate(timeout=15)
m2 = json.loads(Path(meta_h2).read_text())
sp2 = spans_of(sp_h2)
codes2 = [s["attributes"]["http.response.status_code"] for s in sp2]
assert codes2 == [503, 200], (codes2, sp2)
emit(kind="unprivileged_openssl_h2", strategies=m2["strategies"], spans=len(sp2), status_order=codes2)

# 3. Unprivileged continuous OTLP batch export on silent stripped Axum/Hyper/rustls (13 HTTPS H1 requests).
otlp_batches = []
otlp_lock = threading.Lock()


class OtlpHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n))
        spans = body["resourceSpans"][0]["scopeSpans"][0]["spans"]
        with otlp_lock:
            otlp_batches.append(len(spans))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


httpd = socketserver.TCPServer(("127.0.0.1", 0), OtlpHandler)
otlp_port = httpd.server_address[1]
threading.Thread(target=httpd.serve_forever, daemon=True).start()

meta_ax = Path("/tmp/up-axum.meta")
meta_ax.unlink(missing_ok=True)
srv = subprocess.Popen(
    [RUNNER, "--role", "server", "--service", "unpriv-axum", "--exporter", "otlp",
     "--otlp-endpoint", f"http://127.0.0.1:{otlp_port}/v1/traces",
     "--batch-size", "4", "--flush-ms", "100", "--meta-out", str(meta_ax),
     "--mode", "auto", "--", str(RRP_STRIPPED), "silent", "server"],
    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV,
)
srv_port = srv.stdout.readline().strip().decode()
assert srv_port.isdigit(), srv_port
c = subprocess.run([RRP_STRIPPED, "silent", srv_port, "h1"], capture_output=True, timeout=20, env=ENV)
assert c.returncode == 0
time.sleep(0.35)
with otlp_lock:
    mid_batches = len(otlp_batches)
    mid_spans = sum(otlp_batches)
assert mid_spans == 13 and mid_batches >= 2, (mid_batches, mid_spans, otlp_batches)
subprocess.run(["pkill", "-TERM", "-f", f"^{RRP_STRIPPED} silent server$"], check=True)
srv.wait(timeout=15)
ma = json.loads(meta_ax.read_text())
httpd.shutdown()
emit(kind="unprivileged_axum_otlp", strategies=ma["strategies"], mid_run_batches=mid_batches,
     mid_run_spans=mid_spans, export_stats=ma["export_stats"])

assert BEFORE == [sha(b) for b in BINS.values()]
emit(kind="sha256_unchanged", builds=len(BINS))
