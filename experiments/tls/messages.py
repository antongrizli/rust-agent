def exchanges():
    for i, status in [(1, "200 OK"), (2, "503 Busy")]:
        request = (f"GET /TLS_TEST_ONLY/{i}?token=SECRET HTTP/1.1\r\nHost: localhost:443\r\n"
                   f"traceparent: 00-{i:032x}-{i:016x}-01\r\nAuthorization: SECRET\r\n\r\n")
        response = f"HTTP/1.1 {status}\r\nContent-Length: 2\r\nSet-Cookie: SECRET\r\n\r\nok"
        yield request.encode(), response.encode()


def frame(kind, flags, stream, payload=b""):
    return (len(payload).to_bytes(3, "big") + bytes((kind, flags))
            + stream.to_bytes(4, "big") + payload)


def scenario(case):
    if case == "h2":
        # RFC 9113 prefaces and SETTINGS, then two open streams.
        # HPACK static indexes for GET, https, / and literal :authority.
        settings = frame(4, 0, 0)
        ack = frame(4, 1, 0)
        get = b"\x82\x87\x84\x01\x09localhost"
        requests = frame(1, 5, 1, get) + frame(1, 5, 3, get)
        # END_HEADERS | END_STREAM. Reply to stream 3 before stream 1.
        responses = frame(1, 5, 3, b"\x08\x03503") + frame(1, 5, 1, b"\x88")
        return [(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + settings, settings),
                (ack + requests, ack + responses)]
    first, second = exchanges()
    pipeline = tuple(a + b for a, b in zip(first, second))
    if case == "pipeline":
        return [pipeline]
    # One exchange has the same byte lengths as two pipelined exchanges.
    def pad(data, target):
        header = b"X-Pad: " + b"a" * (len(target) - len(data) - 9) + b"\r\n"
        padded = data.replace(b"\r\n\r\n", b"\r\n" + header + b"\r\n", 1)
        assert len(padded) == len(target)
        return padded
    req, res = (pad(a, b) for a, b in zip(first, pipeline))
    if case == "split":
        return [(req[:10], b""), (req[10:], res[:10]), (b"", res[10:])]
    assert case == "single"
    return [(req, res)]
