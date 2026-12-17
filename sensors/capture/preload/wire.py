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


def unique(pairs):
    obj = dict(pairs)
    assert len(obj) == len(pairs), pairs
    return obj


def check(library="/target/stage2/release/librust_agent_preload.so"):
    env = {"RUST_AGENT_CONFIG": "/src/sensors/capture/preload/http.json",
           "LD_PRELOAD": library}
    with subprocess.Popen([sys.executable, __file__, "fixture"], env=env,
                          stdin=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        rows = [proc.stderr.readline() for _ in range(4)]
        _, rest = proc.communicate(b"\n", timeout=5)
        assert not rest and proc.returncode == 0, rest
        assert all(line and b"SECRET" not in line for line in rows), rows
        records = [json.loads(line, object_pairs_hook=unique) for line in rows]
    assert Counter((r["kind"], r["attributes"]["http.response.status_code"]) for r in records) == Counter(
        (role, code) for role in ("SERVER", "CLIENT") for code in (200, 503))
    for r in records:
        a = r["attributes"]
        assert a["network.local.address"] == a["network.peer.address"] == "127.0.0.1"
        assert a["network.local.port"] != a["network.peer.port"]
        if a["http.response.status_code"] == 503:
            assert not {"user_agent.original", "http.request.header.user-agent",
                        "http.request.header.x-request-id", "http.response.header.content-type"} & a.keys()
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
    return records


def compare(records):
    normalized = {}
    for r in records:
        for k in ("trace_id", "span_id", "duration_ns", "start_unix_ns"):
            r[k] = type(r[k]).__name__
        a = r["attributes"]
        for k in a:
            if k.endswith(("_ns", ".port")):
                a[k] = type(a[k]).__name__
        normalized[r["kind"], a["http.response.status_code"]] = r
    return normalized


def main():
    current = check()
    if len(sys.argv) == 3 and sys.argv[1] == "--compare":
        assert compare(current) == compare(check(sys.argv[2]))
        print("ok equivalent JSON fields and types")
    print("ok HTTP/1.1 body boundaries, pipeline, role policies, redaction and addresses")


if __name__ == "__main__":
    fixture() if sys.argv[1:] == ["fixture"] else main()
