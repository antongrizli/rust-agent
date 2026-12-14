"""Docker-only eBPF experiments on unmodified binaries. Persists aggregates only."""
import hashlib, json, os, re, signal, socket, ssl, subprocess, sys, time
from pathlib import Path

sys.path.insert(0, "/src/experiments/tls")
from messages import exchanges  # noqa: E402

TOOLS = Path("/target/http-events/release")
RUNNER = TOOLS / "rust-agent-run"
RRP = Path("/target/rrp")
BT = Path("/src/core/agent-runner/bpf")
ENV = dict(os.environ, RUST_AGENT_BIN_DIR=str(TOOLS), BPFTRACE_STRLEN="200")
BINS = [RRP / b for b in ("release", "lto-fat", "stripped", "static-crt")] + \
       [Path("/tmp/https-openssl"), Path("/tmp/https-openssl-stripped")]


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


BEFORE = [sha(b) for b in BINS]


def emit(**kw):
    print(json.dumps(kw, sort_keys=True), flush=True)


def bpf_start(script, tag):
    path, out = f"/tmp/{tag}.bt", f"/tmp/{tag}.out"
    Path(path).write_text(script)
    f = open(out, "wb")
    p = subprocess.Popen(["bpftrace", "-B", "line", path], stdout=f, stderr=f, env=ENV)
    for _ in range(1200):
        text = Path(out).read_text(errors="replace")
        if "Attaching" in text or p.poll() is not None:
            break
        time.sleep(0.025)
    time.sleep(1.0)  # "Attaching" is printed before the probes are live
    return p, out


def bpf_stop(p, out):
    time.sleep(0.4)
    for sig in (signal.SIGINT, signal.SIGINT, signal.SIGINT, signal.SIGKILL):
        if p.poll() is not None:
            break
        p.send_signal(sig)
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass
    p.wait(timeout=5)
    return Path(out).read_text(errors="replace")


def start_server(app, *args, env=None):
    srv = subprocess.Popen([app, *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env or ENV)
    port = srv.stdout.readline().strip()
    assert port.isdigit(), port
    return srv, port.decode()


def run_client(app, mode, port, proto):
    c = subprocess.run([app, mode, port, proto], capture_output=True, timeout=30, env=ENV)
    assert c.returncode == 0, c.stderr[-300:]
    assert sorted(map(int, c.stdout.splitlines())) == list(range(13))


# Experiment 1: kernel TCP kprobes, independent of binary build.
for build in ("release", "lto-fat", "stripped", "static-crt"):
    for proto in ("h1", "h2"):
        srv, port = start_server(RRP / build, "silent", "server")
        script = (BT / "tcp_kprobe.bt").read_text().replace("__PID__", str(srv.pid))
        p, out = bpf_start(script, "tcp")
        run_client(RRP / build, "silent", port, proto)
        text = bpf_stop(p, out)
        srv.terminate(); srv.wait(timeout=5)
        n = {k: len(re.findall(rf"^{c} ", text, re.M)) for k, c in (("accept", "A"), ("close", "X"))}
        emit(kind="tcp_kprobe", build=build, protocol=proto, **n)
        assert n["accept"] >= 1 and (proto == "h1" or n["accept"] == 1), n


# Experiment 2: runner on a silent stripped OpenSSL fixture, both roles.
def spans_of(path):
    rows = [json.loads(l) for l in Path(path).read_text().splitlines() if l.startswith("{")]
    return [r for r in rows if "span_id" in r and "kind" in r]


def check_spans(spans, kind):
    assert len(spans) == 2, spans
    spans.sort(key=lambda s: s["attributes"]["url.path"])
    for i, s in enumerate(spans, 1):
        a = s["attributes"]
        assert s["kind"] == kind and a["url.path"] == f"/TLS_TEST_ONLY/{i}", s
        assert a["http.response.status_code"] == (200 if i == 1 else 503)
        assert s["status"] == ("UNSET" if i == 1 else "ERROR")
        assert s["trace_id"] == f"{i:032x}"
        assert (s.get("parent_span_id") == f"{i:016x}") if kind == "SERVER" else (s["span_id"] == f"{i:016x}")
        assert s["duration_ns"] > 0
    assert "SECRET" not in json.dumps(spans)


def openssl_run(role, mode):
    spans, meta = f"/tmp/ssl-{role}-{mode}.jsonl", f"/tmp/ssl-{role}-{mode}.meta"
    for f in (spans, meta):
        Path(f).unlink(missing_ok=True)
    args = [RUNNER, "--role", role, "--service", "fixture", "--spans-out", spans, "--meta-out", meta,
            "--mode", mode, "--", "/tmp/https-openssl-stripped"]
    pairs = list(exchanges())
    if role == "server":
        proc = subprocess.Popen(args + ["server"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV)
        port = int(proc.stdout.readline())
        ctx = ssl.create_default_context(cafile="cert.pem")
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
        with socket.socket() as ls:
            ls.bind(("127.0.0.1", 0)); ls.listen(); ls.settimeout(15)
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
    m = json.loads(Path(meta).read_text())
    return m, spans_of(spans)


for role in ("server", "client"):
    for mode in ("auto", "ebpf"):
        m, spans = openssl_run(role, mode)
        check_spans(spans, role.upper())
        emit(kind="runner_openssl_stripped", role=role, mode=mode, strategies=m["strategies"],
             spans=len(spans), notes=m["notes"], exit_code=m["exit_code"])

# Experiment 3: runner on the silent-or-Tower Rust binaries.
def rust_run(build, mode, proto, rmode="auto"):
    spans, meta = f"/tmp/rust-{build}-{mode}.jsonl", f"/tmp/rust-{build}-{mode}.meta"
    for f in (spans, meta):
        Path(f).unlink(missing_ok=True)
    proc = subprocess.Popen([RUNNER, "--role", "server", "--service", "orders", "--spans-out", spans,
                             "--meta-out", meta, "--mode", rmode, "--", RRP / build, mode, "server"],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV)
    port = proc.stdout.readline().strip().decode()
    run_client(RRP / build, mode, port, proto)
    time.sleep(0.3)
    # Stop the application, not the runner, so the runner can flush spans and metadata.
    subprocess.run(["pkill", "-TERM", "-f", f"^{RRP / build} {mode} server$"], check=True)
    proc.wait(timeout=20)
    return json.loads(Path(meta).read_text()), spans_of(spans)


for build, mode in (("stripped", "tower"), ("stripped", "silent"), ("static-crt", "silent"), ("static-crt", "tower")):
    m, spans = rust_run(build, mode, "h2")
    emit(kind="runner_rust", build=build, app_mode=mode, strategies=m["strategies"], server_spans=len(spans),
         ebpf_tcp=m["ebpf_tcp"], notes=m["notes"])

# Experiment 4: uprobes on Rust symbols, server pid only.
for build in ("release", "lto-fat", "stripped", "static-crt"):
    for pattern in ("*process_new_packets*", "*write_head*"):
        srv, port = start_server(RRP / build, "silent", "server")
        script = f'uprobe:{RRP / build}:{pattern} /pid == {srv.pid}/ {{ printf("H %s\\n", probe); }}'
        p, out = bpf_start(script, "uprobe")
        attached = p.poll() is None
        text = open(out, errors="replace").read()
        m = re.search(r"Attaching (\d+) probe", text)
        if attached:
            run_client(RRP / build, "silent", port, "h1")
            text = bpf_stop(p, out)
        srv.terminate(); srv.wait(timeout=5)
        emit(kind="rust_uprobe", build=build, pattern=pattern.strip("*"), attached_probes=int(m.group(1)) if m else 0,
             server_hits=len(re.findall(r"^H ", text, re.M)), error=(text.strip().splitlines() or [""])[-1][:120] if not m else "")

assert BEFORE == [sha(b) for b in BINS]
emit(kind="sha256_unchanged", builds=len(BINS))
