"""Docker-only verification of rustls ring AEAD code-signature uprobes. Aggregates only."""
import hashlib, json, os, signal, socket, ssl, subprocess, sys, time
from pathlib import Path

sys.path.insert(0, "/src/experiments/tls")
from messages import exchanges  # noqa: E402

TOOLS = Path("/target/http-events/release")
PROBE = TOOLS / "sensor-probe"
RUNNER = TOOLS / "rust-agent-run"
RING_UPROBE = TOOLS / "ring-uprobe"
RING_BPF = TOOLS / "ring_uprobe.bpf.o"
RRP = Path("/target/rrp")
ENV = dict(os.environ, RUST_AGENT_BIN_DIR=str(TOOLS))

RUSTLS_BINS = {
    "release": RRP / "release",
    "lto-fat": RRP / "lto-fat",
    "stripped": RRP / "stripped",
    "static-crt": RRP / "static-crt",
    "https-rustls-stripped": Path("/tmp/https-rustls-stripped"),
}
NON_RUSTLS_BINS = {
    "https-openssl-stripped": Path("/tmp/https-openssl-stripped"),
}
ALL_BINS = list(RUSTLS_BINS.values()) + list(NON_RUSTLS_BINS.values())


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def emit(**kw):
    print(json.dumps(kw, sort_keys=True), flush=True)


def spans_of(path):
    rows = [json.loads(l) for l in Path(path).read_text().splitlines() if l.startswith("{")]
    return [r for r in rows if "span_id" in r and "kind" in r]


def check_fixture_spans(spans, kind):
    assert len(spans) == 2, spans
    spans.sort(key=lambda s: s["attributes"]["url.path"])
    for i, s in enumerate(spans, 1):
        a = s["attributes"]
        assert s["kind"] == kind and a["url.path"] == f"/TLS_TEST_ONLY/{i}", s
        assert a["agent.https.source"] == "ebpf_rustls_ring_uprobe", a
        assert a["http.response.status_code"] == (200 if i == 1 else 503), a
        assert s["status"] == ("UNSET" if i == 1 else "ERROR"), s
        assert s["trace_id"] == f"{i:032x}", s
        assert (s.get("parent_span_id") == f"{i:016x}") if kind == "SERVER" else (s["span_id"] == f"{i:016x}"), s
        assert s["duration_ns"] > 0, s
    assert "SECRET" not in json.dumps(spans)


BEFORE = [sha(b) for b in ALL_BINS]

# 1. Signature discovery across 5 rustls builds and 0 false positives on OpenSSL.
discovered = {}
for name, path in {**RUSTLS_BINS, **NON_RUSTLS_BINS}.items():
    rep = json.loads(subprocess.check_output([PROBE, path, "--format", "json"], env=ENV))
    offs = rep["elf"]["rustls_ring_offsets"]
    status = next(s["status"] for s in rep["plan"]["sensors"] if s["name"] == "ebpf_rustls_ring_sig")
    discovered[name] = offs
    emit(kind="signature_scan", binary=name, symtab=rep["elf"]["has_symtab"],
         pt_interp=rep["elf"]["has_pt_interp"], offsets={k: hex(v) for k, v in offs.items()},
         sensor_status=status)
    if name in RUSTLS_BINS:
        assert set(offs) == {"aes_gcm_enc_kernel", "aes_gcm_dec_kernel"}, (name, offs)
        assert status == "ready", (name, status)
    else:
        assert not offs and status == "unavailable", (name, offs, status)


# 2. Autonomous rust-agent-run on completely silent, stripped https-rustls (TLS 1.3 and 1.2, server & client).
def run_fixture(role, ver):
    spans_path, meta_path = f"/tmp/rf-{role}-{ver}.jsonl", f"/tmp/rf-{role}-{ver}.meta"
    for f in (spans_path, meta_path):
        Path(f).unlink(missing_ok=True)
    args = [RUNNER, "--role", role, "--service", "rustls-fixture", "--spans-out", spans_path,
            "--meta-out", meta_path, "--mode", "auto", "--", "/tmp/https-rustls-stripped"]
    pairs = list(exchanges())
    v = getattr(ssl.TLSVersion, "TLSv1_" + ver[-1])
    if role == "server":
        proc = subprocess.Popen(args + ["server"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV)
        port = int(proc.stdout.readline())
        ctx = ssl.create_default_context(cafile="cert.pem")
        ctx.minimum_version = ctx.maximum_version = v
        with socket.create_connection(("127.0.0.1", port), timeout=5) as tcp, \
                ctx.wrap_socket(tcp, server_hostname="localhost") as conn:
            for request, response in pairs:
                conn.sendall(request)
                data = b""
                while len(data) < len(response):
                    data += conn.recv(len(response) - len(data))
                assert data == response
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("cert.pem", "key.pem")
        ctx.minimum_version = ctx.maximum_version = v
        with socket.socket() as ls:
            ls.bind(("127.0.0.1", 0))
            ls.listen()
            ls.settimeout(15)
            proc = subprocess.Popen(args + [str(ls.getsockname()[1])], stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, env=ENV)
            tcp = ls.accept()[0]
            with ctx.wrap_socket(tcp, server_side=True) as conn:
                for request, response in pairs:
                    data = b""
                    while len(data) < len(request):
                        data += conn.recv(len(request) - len(data))
                    assert data == request
                    conn.sendall(response)
    proc.communicate(timeout=20)
    m = json.loads(Path(meta_path).read_text())
    sp = spans_of(spans_path)
    check_fixture_spans(sp, role.upper())
    emit(kind="runner_rustls_stripped", role=role, tls=f"1.{ver[-1]}", strategies=m["strategies"],
         spans=len(sp), notes=m["notes"], exit_code=m["exit_code"])


for ver in ("13", "12"):
    for role in ("server", "client"):
        run_fixture(role, ver)


# 3. Autonomous rust-agent-run on completely silent Axum/Hyper/Reqwest/Tokio/rustls (stripped & static-crt, HTTP/1.1).
def run_rrp(build, proto):
    spans_path, meta_path = f"/tmp/rrp-{build}-{proto}.jsonl", f"/tmp/rrp-{build}-{proto}.meta"
    for f in (spans_path, meta_path):
        Path(f).unlink(missing_ok=True)
    app = RRP / build
    proc = subprocess.Popen([RUNNER, "--role", "server", "--service", "orders", "--spans-out", spans_path,
                             "--meta-out", meta_path, "--mode", "auto", "--", app, "silent", "server"],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV)
    port = proc.stdout.readline().strip().decode()
    assert port.isdigit(), port
    client = subprocess.run([app, "silent", port, proto], capture_output=True, timeout=30, env=ENV)
    assert client.returncode == 0, client.stderr[-300:]
    assert sorted(map(int, client.stdout.splitlines())) == list(range(13))
    time.sleep(0.3)
    subprocess.run(["pkill", "-TERM", "-f", f"^{app} silent server$"], check=True)
    proc.wait(timeout=20)
    m = json.loads(Path(meta_path).read_text())
    sp = spans_of(spans_path)
    if proto == "h1":
        assert len(sp) == 13, (build, len(sp), m)
        assert "SECRET" not in json.dumps(sp)
        codes = sorted(s["attributes"]["http.response.status_code"] for s in sp)
        assert codes == [200] * 8 + [503] * 5, codes
    emit(kind="runner_axum_silent", build=build, protocol=proto, strategies=m["strategies"],
         server_spans=len(sp), ebpf_spans=m["ebpf_spans"], notes=m["notes"],
         unique_paths=len({s["attributes"]["url.path"] for s in sp}))


for build in ("stripped", "static-crt"):
    run_rrp(build, "h1")

# 4. HTTP/2 plaintext visibility check at the AEAD boundary on silent stripped Axum/Hyper/h2/rustls.
app = RRP / "stripped"
offs = discovered["stripped"]
srv = subprocess.Popen([app, "silent", "server"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV)
port = srv.stdout.readline().strip().decode()
u = subprocess.Popen([RING_UPROBE, RING_BPF, str(srv.pid), app,
                      hex(offs["aes_gcm_enc_kernel"]), hex(offs["aes_gcm_dec_kernel"])],
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=ENV)
assert u.stdout.readline().strip() == "READY"
client = subprocess.run([app, "silent", port, "h2"], capture_output=True, timeout=30, env=ENV)
assert client.returncode == 0
time.sleep(0.2)
u.send_signal(signal.SIGTERM)
out, _ = u.communicate(timeout=10)
srv.terminate(); srv.wait(timeout=5)
lines = out.splitlines()
preface = sum("PRI * HTTP/2.0" in l for l in lines)
r_events = sum(l.startswith("R ") for l in lines)
w_events = sum(l.startswith("W ") for l in lines)
assert preface == 1 and r_events > 0 and w_events > 0, (preface, r_events, w_events)
emit(kind="h2_aead_visibility", build="stripped", h2_preface_seen=preface,
     decrypt_events=r_events, encrypt_events=w_events)

assert BEFORE == [sha(b) for b in ALL_BINS]
emit(kind="sha256_unchanged", builds=len(ALL_BINS))
