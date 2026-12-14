def exchanges():
    for i, status in [(1, "200 OK"), (2, "503 Busy")]:
        request = (f"GET /TLS_TEST_ONLY/{i}?token=SECRET HTTP/1.1\r\nHost: localhost:443\r\n"
                   f"traceparent: 00-{i:032x}-{i:016x}-01\r\nAuthorization: SECRET\r\n\r\n")
        response = f"HTTP/1.1 {status}\r\nContent-Length: 2\r\nSet-Cookie: SECRET\r\n\r\nok"
        yield request.encode(), response.encode()
