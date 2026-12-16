"""One loopback connection per pair. Require two requests on it."""
import os
import select
import socket
import ssl
from pathlib import Path


def forward():
    tls = os.getenv("WEB_TLS") == "1"
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("/tmp/web.crt", "/tmp/web.key")
    with socket.create_server(("127.0.0.1", 18766)) as listener:
        listener.settimeout(12)
        Path("/tmp/ready").touch()
        sock, _ = listener.accept()
        listener.close()
        if tls:
            sock = ctx.wrap_socket(sock, server_side=True)
        with sock, socket.create_connection(("127.0.0.1", 18765)) as upstream:
            requests = bytearray()
            while True:
                readable, _, _ = select.select([sock, upstream], [], [], 10)
                assert readable, "idle connection"
                for source in readable:
                    data = source.recv(8192)
                    if not data:
                        assert requests.count(b"GET /") == 2
                        assert requests.lower().count(b"traceparent:") == 2
                        return
                    if source is sock:
                        requests.extend(data)
                        upstream.sendall(data)
                    else:
                        sock.sendall(data)


if __name__ == "__main__":
    forward()
