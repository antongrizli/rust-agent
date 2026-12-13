"""Loopback HTTPS comparison. Peer pins the protocol and checks both messages."""
import json
import socket
import ssl
import subprocess

REQUEST = b"GET /TLS_TEST_ONLY HTTP/1.1\r\nHost: localhost\r\n\r\n"
RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


def check(backend, role, version, mode, invalid=False):
    server = role == "server"
    # This pinned native-tls TlsAcceptor uses mozilla_intermediate (NO_TLSV1_3).
    incompatible = backend == "native" and server and version == "13"
    rejected = invalid or incompatible
    if server:
        ctx = ssl.create_default_context(cafile="cert.pem")
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("cert.pem", "key.pem")
    ctx.minimum_version = ctx.maximum_version = getattr(ssl.TLSVersion, "TLSv1_" + version[-1])
    env = {}
    if mode != "control":
        library = "libagent_openssl.so" if mode == "openssl" else "release/librust_agent_preload.so"
        env.update(LD_PRELOAD="/target/stage2/" + library, RUST_AGENT_CONFIG="/src/preload/tls.json")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(4)
        args = ["/target/stage2/https-" + backend,
                "server" if server else str(listener.getsockname()[1])]
        if invalid:
            args.append("mismatch.invalid")
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        try:
            if server:
                port = int(proc.stdout.readline())
                tcp = socket.create_connection(("127.0.0.1", port), timeout=4)
            else:
                tcp = listener.accept()[0]
            tcp.settimeout(4)
            try:
                with ctx.wrap_socket(tcp, server_side=not server,
                                     server_hostname="localhost" if server else None) as conn:
                    assert conn.version() == "TLSv1." + version[-1]
                    for _ in range(2):
                        if server:
                            conn.sendall(REQUEST)
                        expected = RESPONSE if server else REQUEST
                        data = bytearray()
                        while len(data) < len(expected):
                            part = conn.recv(len(expected) - len(data))
                            assert part
                            data.extend(part)
                        assert bytes(data) == expected
                        if not server:
                            conn.sendall(RESPONSE)
            except ssl.SSLError as exc:
                if incompatible:
                    assert exc.reason == "TLSV1_ALERT_PROTOCOL_VERSION", exc
                if not rejected:
                    raise
            stdout, stderr = proc.communicate(timeout=5)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    assert proc.returncode == 0, (args, stdout, stderr[:250])
    assert stdout.split()[0] == (b"rejected" if rejected else b"ok"), stdout
    if mode == "control":
        assert not stderr
        return
    assert b"TLS_TEST_ONLY" not in stderr
    rows = [json.loads(line) for line in stderr.splitlines()]
    assert len(rows) == 1 and rows[0]["final"], rows
    row = rows[0]
    assert row["agent"]["created"] == row["agent"]["parse_stops"] == 0
    tls = row["tls." + role]
    print(backend, role, version, mode, stdout.split()[0].decode(),
          "hellos", tls["client_hello"], tls["tls" + version],
          "openssl", tls["openssl_success"], tls["openssl_non_success"], flush=True)
    assert tls["client_hello"] == 1
    assert tls["tls" + version] == tls["server_hello_ns"]["count"] == int(not incompatible)
    assert tls["early_alerts"] == int(incompatible)
    assert tls["openssl_success"] == int(mode == "openssl" and not rejected)
    assert tls["openssl_non_success"] == int(mode == "openssl" and rejected)


for backend in ("openssl", "native", "rustls"):
    for mode in ("control", "passive", "openssl"):
        if mode == "openssl" and backend == "rustls":
            continue
        for role in ("client", "server"):
            for version in ("12", "13"):
                check(backend, role, version, mode)
        check(backend, "client", "13", mode, invalid=True)
print("ok 40 cases, 29 successes, eight hostname mismatches, three version rejections")
