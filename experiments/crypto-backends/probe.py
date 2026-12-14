"""Docker-only verification across 3 stripped silent TLS backends: aws-lc-rs, ring, OpenSSL (H1 & H2)."""
import hashlib, json, os, socket, ssl, subprocess, sys
from pathlib import Path

sys.path.insert(0, "/src/experiments/tls")
from messages import exchanges, scenario  # noqa: E402

TOOLS = Path("/target/http-events/release")
PROBE = TOOLS / "sensor-probe"
RUNNER = TOOLS / "rust-agent-run"
ENV = dict(os.environ, RUST_AGENT_BIN_DIR=str(TOOLS))

BINS = {
    "aws-lc-rs": Path("/tmp/aws-lc-fixture-stripped"),
    "ring": Path("/tmp/https-rustls-stripped"),
    "openssl": Path("/tmp/https-openssl-stripped"),
}


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def emit(**kw):
    print(json.dumps(kw, sort_keys=True), flush=True)


def spans_of(path):
    rows = [json.loads(l) for l in Path(path).read_text().splitlines() if l.startswith("{")]
    return [r for r in rows if "span_id" in r and "kind" in r]


def check_h1_spans(spans, kind, expected_source):
    assert len(spans) == 2, spans
    spans.sort(key=lambda s: s["attributes"]["url.path"])
    for i, s in enumerate(spans, 1):
        a = s["attributes"]
        assert s["kind"] == kind and a["url.path"] == f"/TLS_TEST_ONLY/{i}", s
        assert a["agent.https.source"] == expected_source, a
        assert a["http.response.status_code"] == (200 if i == 1 else 503), a
        assert s["status"] == ("UNSET" if i == 1 else "ERROR"), s
        assert s["trace_id"] == f"{i:032x}", s
        assert (s.get("parent_span_id") == f"{i:016x}") if kind == "SERVER" else (s["span_id"] == f"{i:016x}"), s
        assert s["duration_ns"] > 0, s
    assert "SECRET" not in json.dumps(spans)


BEFORE = [sha(b) for b in BINS.values()]

# 1. Verify sensor-probe detects all 3 stripped silent backends accurately.
for name, path in BINS.items():
    rep = json.loads(subprocess.check_output([PROBE, path, "--format", "json"], env=ENV))
    offs = rep["elf"]["rustls_ring_offsets"]
    emit(kind="probe", backend=name, symtab=rep["elf"]["has_symtab"],
         dt_needed=rep["elf"]["dt_needed"],
         aead_offsets={k: hex(v) for k, v in offs.items()})
    assert not rep["elf"]["has_symtab"]
    if name in ("aws-lc-rs", "ring"):
        assert {"aes_gcm_enc_kernel", "aes_gcm_dec_kernel", "gcm_gmult_clmul"} <= set(offs), (name, offs)
    else:
        assert any(n.startswith("libssl") for n in rep["elf"]["dt_needed"])


def run_h1(backend, role, ver, expected_source):
    spans_p, meta_p = f"/tmp/cb-{backend}-{role}-{ver}.jsonl", f"/tmp/cb-{backend}-{role}-{ver}.meta"
    for f in (spans_p, meta_p):
        Path(f).unlink(missing_ok=True)
    args = [RUNNER, "--role", role, "--service", f"svc-{backend}", "--spans-out", spans_p,
            "--meta-out", meta_p, "--mode", "auto", "--", str(BINS[backend])]
    pairs = list(exchanges())
    v = getattr(ssl.TLSVersion, "TLSv1_" + ver[-1])
    if role == "server":
        proc = subprocess.Popen(args + ["server"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV)
        port = int(proc.stdout.readline())
        ctx = ssl.create_default_context(cafile="cert.pem")
        ctx.minimum_version = ctx.maximum_version = v
        with socket.create_connection(("127.0.0.1", port), timeout=5) as tcp, \
                ctx.wrap_socket(tcp, server_hostname="localhost") as conn:
            for req, res in pairs:
                conn.sendall(req)
                data = b""
                while len(data) < len(res):
                    data += conn.recv(len(res) - len(data))
                assert data == res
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
                for req, res in pairs:
                    data = b""
                    while len(data) < len(req):
                        data += conn.recv(len(req) - len(data))
                    assert data == req
                    conn.sendall(res)
    proc.communicate(timeout=20)
    m = json.loads(Path(meta_p).read_text())
    sp = spans_of(spans_p)
    check_h1_spans(sp, role.upper(), expected_source)
    emit(kind="tls_h1", backend=backend, role=role, tls=f"1.{ver[-1]}",
         strategies=m["strategies"], spans=len(sp), exit_code=m["exit_code"])


# 2. Test aws-lc-rs (TLS 1.3 & 1.2), ring (TLS 1.3), and OpenSSL (TLS 1.3) over HTTP/1.1.
for ver in ("13", "12"):
    for role in ("server", "client"):
        run_h1("aws-lc-rs", role, ver, "ebpf_rustls_ring_uprobe")
for role in ("server", "client"):
    run_h1("ring", role, "13", "ebpf_rustls_ring_uprobe")
    run_h1("openssl", role, "13", "ebpf_ssl_uprobe")


# 3. Test silent stripped OpenSSL over HTTP/2 (out-of-order: stream 3 -> 503 before stream 1 -> 200) via native libbpf!
pairs_h2 = scenario("h2")
with open("exchange.bin", "wb") as script:
    for pair in pairs_h2:
        for msg in pair:
            script.write(len(msg).to_bytes(2, "big") + msg)

for role in ("server", "client"):
    spans_p, meta_p = f"/tmp/cb-openssl-h2-{role}.jsonl", f"/tmp/cb-openssl-h2-{role}.meta"
    for f in (spans_p, meta_p):
        Path(f).unlink(missing_ok=True)
    env = dict(ENV, CASE="h2")
    args = [RUNNER, "--role", role, "--service", "svc-openssl-h2", "--spans-out", spans_p,
            "--meta-out", meta_p, "--mode", "auto", "--", str(BINS["openssl"])]
    if role == "server":
        proc = subprocess.Popen(args + ["server"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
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
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("cert.pem", "key.pem")
        ctx.set_alpn_protocols(["h2"])
        with socket.socket() as ls:
            ls.bind(("127.0.0.1", 0))
            ls.listen()
            ls.settimeout(15)
            proc = subprocess.Popen(args + [str(ls.getsockname()[1])], stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, env=env)
            tcp = ls.accept()[0]
            with ctx.wrap_socket(tcp, server_side=True) as conn:
                for req, res in pairs_h2:
                    data = b""
                    while len(data) < len(req):
                        data += conn.recv(len(req) - len(data))
                    assert data == req
                    conn.sendall(res)
    proc.communicate(timeout=20)
    m = json.loads(Path(meta_p).read_text())
    sp = spans_of(spans_p)
    assert len(sp) == 2, (role, sp, m)
    codes = [s["attributes"]["http.response.status_code"] for s in sp]
    assert codes == [503, 200], (role, codes)  # stream 3 replied 503 before stream 1 replied 200!
    assert all(s["attributes"]["network.protocol.version"] == "2" for s in sp)
    assert all(s["attributes"]["agent.https.source"] == "ebpf_ssl_uprobe" for s in sp)
    emit(kind="tls_h2", backend="openssl", role=role, strategies=m["strategies"],
         spans=len(sp), status_order=codes, exit_code=m["exit_code"])

assert BEFORE == [sha(b) for b in BINS.values()]
emit(kind="sha256_unchanged", builds=len(BINS))
