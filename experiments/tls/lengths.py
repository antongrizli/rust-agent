"""Loopback peer only. Compare record lengths with known synthetic ground truth."""
import socket
import ssl
import subprocess
from pathlib import Path

from messages import scenario


def measure(backend, version, case):
    [(request, response)] = scenario(case)
    Path("exchange.bin").write_bytes(b"".join(len(m).to_bytes(2, "big") + m for m in (request, response)))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = getattr(ssl.TLSVersion, "TLSv1_" + version[-1])
    ctx.load_cert_chain("cert.pem", "key.pem")
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.num_tickets = 0
    rx, tx = ssl.MemoryBIO(), ssl.MemoryBIO()
    peer = ctx.wrap_bio(rx, tx, server_side=True)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(4)
        cmd = ["/target/stage2/https-" + backend, str(listener.getsockname()[1])]
        proc = subprocess.Popen(cmd, env={"CASE": case}, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            with listener.accept()[0] as tcp:
                tcp.settimeout(4)

                def receive():
                    head = tcp.recv(5, socket.MSG_WAITALL)
                    assert len(head) == 5
                    size = int.from_bytes(head[3:], "big")
                    payload = tcp.recv(size, socket.MSG_WAITALL)
                    assert len(payload) == size
                    rx.write(head + payload)
                    return len(head) + size

                while True:
                    try:
                        peer.do_handshake()
                        tcp.sendall(tx.read())
                        break
                    except ssl.SSLWantReadError:
                        tcp.sendall(tx.read())
                        receive()
                assert peer.selected_alpn_protocol() == "http/1.1"
                incoming = []
                data = bytearray()
                while len(data) < len(request):
                    try:
                        data.extend(peer.read())
                    except ssl.SSLWantReadError:
                        incoming.append(receive())
                assert data == request
                assert peer.write(response) == len(response)
                output = tx.read()
                assert int.from_bytes(output[3:5], "big") + 5 == len(output)
                tcp.sendall(output)
                out, err = proc.communicate(timeout=4)
                assert proc.returncode == 0 and out.startswith(b"ok ") and not err
                return incoming, [len(output)]
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


for backend in ("openssl", "native", "rustls"):
    for version in ("12", "13"):
        single = measure(backend, version, "single")
        pair = measure(backend, version, "pipeline")
        assert single == pair, (backend, version, single, pair)
        print("same record lengths", backend, version, single)
