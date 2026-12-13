"""Both roles in one unmodified socket process, with a FIFO and split bodies."""
from collections import Counter
import json
import socket
import subprocess
import sys

REQUEST = (b"POST /orders/222?page=SECRET&key=SECRET HTTP/1.1\r\nHost: local\r\n"
           b"Content-Length: 6\r\nUser-Agent: test\r\nX-Request-ID: SECRET\r\n"
           b"Authorization: SECRET\r\n\r\nSECRET")
RESPONSE = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n"
            b"Set-Cookie: SECRET\r\n\r\n6\r\nSECRET\r\n0\r\n\r\n")


def transfer(sender, receiver, data):
    sender.sendall(data)
    actual = bytearray()
    while len(actual) < len(data):
        part = receiver.recv(len(data) - len(actual))
        assert part
        actual.extend(part)
    assert actual == data


def fixture():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        with socket.create_connection(listener.getsockname()) as client, listener.accept()[0] as server:
            transfer(client, server, REQUEST[:-3])
            transfer(client, server, REQUEST[-3:] +
                     b"GET /health HTTP/1.1\r\nHost: local\r\n\r\n"
                     b"GET /items/33 HTTP/1.1\r\nHost: local\r\n\r\n")
            transfer(server, client, RESPONSE[:-4])
            transfer(server, client, RESPONSE[-4:] +
                     b"HTTP/1.1 204 OK\r\n\r\n"
                     b"HTTP/1.1 503 Busy\r\nRetry-After: 2\r\nContent-Length: 0\r\n\r\n")
    input()


def check():
    env = {"RUST_AGENT_CONFIG": "/src/preload/http.json",
           "LD_PRELOAD": "/target/stage2/release/librust_agent_preload.so"}
    with subprocess.Popen([sys.executable, __file__, "fixture"], env=env,
                          stdin=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        rows = [proc.stderr.readline() for _ in range(4)]
        _, rest = proc.communicate(b"\n", timeout=5)
        assert not rest and proc.returncode == 0, rest
        assert all(line and b"SECRET" not in line for line in rows), rows
        records = [json.loads(line) for line in rows]
    assert Counter((r["kind"], r["attributes"]["http.response.status_code"]) for r in records) == Counter(
        (role, code) for role in ("SERVER", "CLIENT") for code in (200, 503))
    for r in records:
        a = r["attributes"]
        assert a["network.local.address"] == a["network.peer.address"] == "127.0.0.1"
        assert a["network.local.port"] != a["network.peer.port"]
        if a["http.response.status_code"] == 200:
            assert a["http.request.size"] == len(REQUEST)
            assert a["http.response.size"] == len(RESPONSE)
            assert a["http.request.body.size"] == a["http.response.body.size"] == 6
            if r["kind"] == "SERVER":
                assert a["http.route"] == a["url.path"] == "/orders/{id}"
                assert a["url.query"] == "page=[REDACTED]"
                assert a["http.request.header.x-request-id"] == ["[REDACTED]"]
            else:
                assert "url.query" not in a and "http.request.header.x-request-id" not in a
        elif r["kind"] == "CLIENT":
            assert a["http.response.header.retry-after"] == ["2"]
        else:
            assert a["url.path"] == "/items/{id}" and "http.route" not in a
    print("ok HTTP/1.1 body boundaries, pipeline, role policies, redaction and addresses")


if __name__ == "__main__":
    fixture() if len(sys.argv) > 1 else check()
