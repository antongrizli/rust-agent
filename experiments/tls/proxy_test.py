"""Loopback only. TLS terminates at the fixture proxy, agent runs on the HTTP leg."""
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import ssl
import subprocess

from messages import exchanges

ROOT = "/target/stage2/"
HOST = "127.0.0.1"


def transfer(src, dst, expected):
    data = bytearray()
    while len(data) < len(expected):
        part = src.recv(len(expected) - len(data))
        assert part
        data.extend(part)
    assert data == expected
    dst.sendall(data)


def check(backend, role, version):
    ingress = role == "server"
    if ingress:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("cert.pem", "key.pem")
    else:
        ctx = ssl.create_default_context(cafile="cert.pem")
    ctx.minimum_version = ctx.maximum_version = getattr(ssl.TLSVersion, "TLSv1_" + version[-1])
    cfg = Path("proxy.json").resolve()
    env = dict(LD_PRELOAD=ROOT + "release/librust_agent_preload.so", RUST_AGENT_CONFIG=str(cfg))
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket())
        listener.bind((HOST, 0))
        listener.listen()
        listener.settimeout(4)
        proxy_port = listener.getsockname()[1]
        server = subprocess.Popen([ROOT + "https-" + ("plain" if ingress else backend), "server"],
                                  env=env if ingress else {}, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stack.callback(server.kill)
        server_port = int(server.stdout.readline())
        endpoint = server_port if ingress else proxy_port
        cfg.write_text(json.dumps(dict(enabled=True, service_name="loopback",
            runtime=dict(metrics_interval_ms=10000, shutdown_ms=500),
            sensors={"http_" + role: dict(enabled=True, https_proxy_endpoints=[f"{HOST}:{endpoint}"])})))
        client = subprocess.Popen([ROOT + "https-" + (backend if ingress else "plain"), str(proxy_port)],
                                  env={} if ingress else env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stack.callback(client.kill)
        incoming = stack.enter_context(listener.accept()[0])
        incoming.settimeout(4)
        outgoing = stack.enter_context(socket.create_connection((HOST, server_port), timeout=4))
        if ingress:
            incoming = stack.enter_context(ctx.wrap_socket(incoming, server_side=True))
        else:
            outgoing = stack.enter_context(ctx.wrap_socket(outgoing, server_hostname="localhost"))
        assert (incoming if ingress else outgoing).version() == "TLSv1." + version[-1]
        for request, response in exchanges():
            transfer(incoming, outgoing, request)
            transfer(outgoing, incoming, response)
        for proc in (server, client):
            out, err = proc.communicate(timeout=5)
            assert proc.returncode == 0 and out.startswith(b"ok "), (out, err[:250])
            if proc is (server if ingress else client):
                assert b"SECRET" not in err
                rows = [json.loads(line) for line in err.splitlines()]
            else:
                assert not err
    assert len(rows) == 3 and rows[-1]["final"]
    agent = rows[-1]["agent"]
    assert agent["created"] == agent["exported"] == 2 and agent["queue_lost"] == 0
    assert rows[0]["span_id"] != rows[1]["span_id"]
    for i, span in enumerate(rows[:2], 1):
        a = span["attributes"]
        assert span["kind"] == role.upper() and span["duration_ns"] > 0
        assert span["status"] == ("UNSET" if i == 1 else "ERROR")
        assert a["http.response.status_code"] == (200 if i == 1 else 503)
        assert a["agent.http.connection_reused"] == (i == 2)
        assert a["url.scheme"] == "https" and "server.port" not in a
        assert a["agent.https.source"] == "configured_loopback_proxy"
        if ingress:
            assert a["url.path"] == f"/TLS_TEST_ONLY/{i}"
            assert span["trace_id"] == f"{i:032x}" and span["parent_span_id"] == f"{i:016x}"
        else:
            assert a["url.full"] == f"https://localhost/TLS_TEST_ONLY/{i}"
            assert "parent_span_id" not in span
    print("ok", backend, role, version, "2 spans")


for backend in ("openssl", "native", "rustls"):
    for role in ("server", "client"):
        for version in ("12", "13"):
            if backend == "native" and role == "client" and version == "13":
                continue  # native-tls is the TLS server on this leg, covered by direct rejection tests.
            check(backend, role, version)
