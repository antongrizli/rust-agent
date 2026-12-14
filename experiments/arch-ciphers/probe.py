"""Unprivileged verification of ChaCha20-Poly1305 (ARM64 & x86_64) and AES-GCM (x86_64) on stripped rustls."""
import hashlib, json, os, socket, ssl, subprocess, sys
from pathlib import Path

sys.path.insert(0, "/src/experiments/tls")
from messages import exchanges  # noqa: E402

ARCH = sys.argv[1]
BIN = Path("/tmp/https-rustls-stripped")
TOOLS = Path("/target/http-events/release")
PRELOAD = TOOLS / "libtls_preload.so"
RUNNER = TOOLS / "rust-agent-run"
ENV = dict(os.environ, RUST_AGENT_BIN_DIR=str(TOOLS))

BEFORE = hashlib.sha256(BIN.read_bytes()).hexdigest()


def emit(**kw):
    print(json.dumps(kw, sort_keys=True), flush=True)


def run_chacha_preload(cipher_suite, label):
    ev = Path(f"/tmp/{ARCH}-{label}.ev")
    ev.unlink(missing_ok=True)
    env = dict(ENV, LD_PRELOAD=str(PRELOAD), RUST_AGENT_TLS_EVENTS=str(ev))
    p = subprocess.Popen([str(BIN), "server"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    port = int(p.stdout.readline())
    ctx = ssl.create_default_context(cafile="cert.pem")
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers(cipher_suite)
    with socket.create_connection(("127.0.0.1", port), timeout=10) as t, \
            ctx.wrap_socket(t, server_hostname="localhost") as c:
        negotiated = c.cipher()[0]
        for rq, rs in exchanges():
            c.sendall(rq)
            d = b""
            while len(d) < len(rs):
                d += c.recv(len(rs) - len(d))
            assert d == rs
    p.wait(10)
    assert p.returncode == 0, p.stderr.read()
    lines = ev.read_text().splitlines()
    reqs = [l for l in lines if "GET /TLS_TEST_ONLY/" in l]
    resps = [l for l in lines if "HTTP/1.1 200 OK" in l or "HTTP/1.1 503 Busy" in l]
    emit(arch=ARCH, label=label, negotiated_cipher=negotiated, total_events=len(lines),
         captured_requests=len(reqs), captured_responses=len(resps))
    assert len(reqs) == 2 and len(resps) == 2, (ARCH, label, negotiated, lines)


run_chacha_preload("ECDHE-RSA-CHACHA20-POLY1305", "chacha20_poly1305")
if ARCH == "arm64":
    # Also verify full rust-agent-run --mode auto span generation on ChaCha20-Poly1305!
    sp, mp = Path("/tmp/arm64-cc.jsonl"), Path("/tmp/arm64-cc.meta")
    for f in (sp, mp):
        f.unlink(missing_ok=True)
    p = subprocess.Popen([str(RUNNER), "--role", "server", "--service", "cc-svc",
                          "--spans-out", str(sp), "--meta-out", str(mp),
                          "--mode", "auto", "--", str(BIN), "server"],
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV)
    port = int(p.stdout.readline())
    ctx = ssl.create_default_context(cafile="cert.pem")
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("ECDHE-RSA-CHACHA20-POLY1305")
    with socket.create_connection(("127.0.0.1", port), timeout=10) as t, \
            ctx.wrap_socket(t, server_hostname="localhost") as c:
        negotiated = c.cipher()[0]
        for rq, rs in exchanges():
            c.sendall(rq)
            d = b""
            while len(d) < len(rs):
                d += c.recv(len(rs) - len(d))
            assert d == rs
    p.communicate(timeout=15)
    spans = [json.loads(l) for l in sp.read_text().splitlines() if l.startswith("{")]
    assert len(spans) == 2 and "SECRET" not in json.dumps(spans), spans
    codes = sorted(s["attributes"]["http.response.status_code"] for s in spans)
    assert codes == [200, 503], codes
    emit(arch="arm64", label="runner_chacha20_spans", negotiated_cipher=negotiated,
         spans=len(spans), strategies=json.loads(mp.read_text())["strategies"])
else:
    # On x86_64, also verify AES-GCM (requests >= 96B captured by aesni_gcm_decrypt, responses by aesni_gcm_encrypt).
    run_chacha_preload("ECDHE-RSA-AES128-GCM-SHA256", "aes128_gcm")
    # Also verify x86_64 AES-GCM CLIENT receiving short <96B responses (captured by aes_hw_ctr32_encrypt_blocks!).
    import threading
    ev = Path("/tmp/amd64-aes128_gcm_short_read.ev")
    ev.unlink(missing_ok=True)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.minimum_version = sctx.maximum_version = ssl.TLSVersion.TLSv1_2
    sctx.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256")
    sctx.load_cert_chain("cert.pem", "key.pem")
    srv_sock = socket.create_server(("127.0.0.1", 0))
    srv_port = srv_sock.getsockname()[1]
    neg_holder = []

    def serve():
        conn, _ = srv_sock.accept()
        with conn, sctx.wrap_socket(conn, server_side=True) as tls:
            neg_holder.append(tls.cipher()[0])
            for rq, rs in exchanges():
                d = b""
                while len(d) < len(rq):
                    d += tls.recv(len(rq) - len(d))
                assert d == rq
                tls.sendall(rs)
        srv_sock.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    env = dict(ENV, LD_PRELOAD=str(PRELOAD), RUST_AGENT_TLS_EVENTS=str(ev))
    p = subprocess.run([str(BIN), str(srv_port)], capture_output=True, env=env, timeout=15)
    t.join(10)
    assert p.returncode == 0, p.stderr
    lines = ev.read_text().splitlines()
    reqs = [l for l in lines if "GET /TLS_TEST_ONLY/" in l]
    resps = [l for l in lines if "HTTP/1.1 200 OK" in l or "HTTP/1.1 503 Busy" in l]
    emit(arch=ARCH, label="aes128_gcm_short_read_client", negotiated_cipher=neg_holder[0],
         total_events=len(lines), captured_requests=len(reqs), captured_responses=len(resps))
    assert len(reqs) == 2 and len(resps) == 2, (ARCH, "short_read", lines)

assert BEFORE == hashlib.sha256(BIN.read_bytes()).hexdigest()
emit(arch=ARCH, kind="sha256_unchanged")
