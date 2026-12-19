"""Exercise both directions with independent, stripped Tokio services."""
from collections import Counter
from itertools import permutations
import concurrent.futures
import http.client
import json
import os
from pathlib import Path
import struct
import subprocess

OUT = Path("/out")
REQUEST_ONLY = os.environ.get("PAIR_REQUEST_ONLY") == "1"
STOP = Path("/tmp/stop")
WORKERS = 32
ROUNDS = 8
TRACE = "33333333333333333333333333333303"
H3_SLOTS = (0, 1, 2, 3)
H3_CODES = (200, 404, 503, 304)


def h2(stream, block):
    return len(block).to_bytes(3, "big") + b"\x01\x05" + stream.to_bytes(4, "big") + block


def multiplex(channel):
    requests = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    replies = b""
    for stream in range(1, 16, 2):
        path = f"/mux/{channel}/{stream}".encode()
        tp = f"00-{TRACE}-{channel * 100 + stream:016x}-01".encode()
        block = b"\x82\x86\x04" + bytes([len(path)]) + path + b"\x00\x0btraceparent\x37" + tp
        requests += h2(stream, block)
        # Reversed response order and alternating HTTP 200 / 404.
        replies = h2(stream, b"\x88" if (channel + stream // 2) % 2 else b"\x8d") + replies
    return requests, replies


def packets():
    with open("/tmp/packets") as source, open("/tmp/pair.bin", "wb") as target:
        for fd in (22, 23):
            for direction, data in zip((b"W", b"R"), multiplex(fd)):
                target.write(struct.pack("!BcH", fd, direction, len(data)) + data)
        for fd, direction, payload in map(json.loads, source):
            data = bytes(payload).replace(b"44444444444444444444444444444404", TRACE.encode())
            if fd in (42, 52, 54):
                # The peer fetches deliveries from the publishing side.
                direction = "W" if direction == "R" else "R"
            if direction == "W":
                tp = f"00-{TRACE}-{fd:016x}-01".encode()
                if fd == 21:
                    field = b"\x00\x0btraceparent\x37" + tp
                    n = int.from_bytes(data[24:27], "big")
                    data = data[:24] + (n + len(field)).to_bytes(3, "big") + data[27:33+n] + field + data[33+n:]
                elif data.startswith((b"GET ", b"POST ", b"PUT ")):
                    data = data.replace(b"\r\n\r\n", b"\r\ntraceparent: " + tp + b"\r\n\r\n", 1)
            target.write(struct.pack("!BcH", fd, direction.encode(), len(data)) + data)


def traffic(worker, route="start"):
    side = worker % 2
    conn = http.client.HTTPConnection("127.0.0.1", 19000 + side, timeout=5)
    try:
        for i in range(ROUNDS if route == "start" else 2):
            key = i * WORKERS + worker
            conn.request("GET", f"/{route}/{key}")
            response = conn.getresponse()
            assert response.status == 200 and response.read() == str(key).encode()
    finally:
        conn.close()


def run(label, origin=None):
    STOP.unlink(missing_ok=True)
    config = Path("/tmp/config.json")
    config.write_text(json.dumps({"sensors": {"traceparent_inject": origin is None}}))
    runners = []
    try:
        for side, name in enumerate("AB"):
            base = OUT / (label + name)
            env = os.environ.copy()
            if origin is not None and origin != side:
                env["SERVE_WIRE"] = "1"
            with base.with_suffix(".log").open("w") as log:
                proc = subprocess.Popen([
                    "/agent/rust-agent-run", "--config", str(config), "--service", name,
                    "--tokio-corr", "auto", "--exporter", "jsonl",
                    "--spans-out", str(base.with_suffix(".jsonl")),
                    "--meta-out", str(base.with_suffix(".json")), "--", "/tmp/pair", str(19000 + side),
                ], env=env, stdout=subprocess.PIPE, stderr=log)
            runners.append(proc)
            assert proc.stdout.readline().strip() == b"ready"
        if origin is None:
            with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
                list(pool.map(lambda i: traffic(i, "retry" if label == "retry" else "start"), range(WORKERS)))
        else:
            conn = http.client.HTTPConnection("127.0.0.1", 19000 + origin, timeout=5)
            conn.request("GET", "/matrix", headers={"traceparent": f"00-{TRACE}-aaaaaaaaaaaaaaaa-01"})
            reply = conn.getresponse()
            assert reply.status == 200 and reply.read() == b"ok"
            conn.close()
    finally:
        STOP.touch()
        codes = [p.wait(timeout=10) for p in runners]
        assert not any(codes), codes

    result = []
    for name in "AB":
        base = OUT / (label + name)
        meta = json.loads(base.with_suffix(".json").read_text())
        assert meta["sensors"]["tokio_corr"] == "enabled"
        assert meta["capture_stats"]["ring_dropped"] == meta["export_stats"]["dropped"] == 0
        with base.with_suffix(".jsonl").open() as stream:
            result.extend(map(json.loads, stream))
    print(label, len(result))
    return result


def path(span):
    return span["attributes"].get("url.path", "")


def verify_ids(spans):
    assert "TEST_SECRET" not in json.dumps(spans)
    assert len({(s["trace_id"], s["span_id"]) for s in spans}) == len(spans)
    for s in spans:
        assert int(s["trace_id"], 16) and int(s["span_id"], 16)


def link(child, parent):
    assert child["trace_id"] == parent["trace_id"], (child["name"], path(child))
    assert child.get("parent_span_id") == parent["span_id"], (child["name"], path(child))


def verify_async(spans):
    verify_ids(spans)
    index = {(s["service.name"], s["kind"], path(s)): s for s in spans}
    count = WORKERS * ROUNDS
    assert len(index) == len(spans) == count * 5
    assert len({s["trace_id"] for s in spans}) == count
    reversed_pairs = 0
    for key in range(count):
        local = "AB"[key % 2]
        remote = "BA"[key % 2]
        root = index[local, "SERVER", f"/start/{key}"]
        assert not root.get("parent_span_id")
        ends = []
        for leg in range(2):
            url = f"/hop/{key}/{leg}"
            client = index[local, "CLIENT", url]
            server = index[remote, "SERVER", url]
            link(client, root)
            link(server, client)
            status = 503 if leg == 1 and key % 7 == 0 else 200
            for span in (client, server):
                assert span["attributes"]["http.response.status_code"] == status
            ends.append(client["start_unix_ns"] + client["duration_ns"])
        reversed_pairs += ends[1] < ends[0]
    assert reversed_pairs > 0
    print("ASYNC_OK", count, "traces,", reversed_pairs, "second branches finished first")


def verify_retry(spans):
    verify_ids(spans)
    index = {(s["service.name"], s["kind"], path(s)): s for s in spans}
    count = WORKERS * 2
    assert len(index) == len(spans) == count * 7
    assert len({s["trace_id"] for s in spans}) == count
    for key in range(count):
        local = "AB"[key % 2]
        remote = "BA"[key % 2]
        root = index[local, "SERVER", f"/retry/{key}"]
        assert not root.get("parent_span_id")
        assert root["attributes"]["http.response.status_code"] == 200
        ends = []
        for leg, status in [(3, 503), (4, 200), (2, 504)]:
            url = f"/hop/{key}/{leg}"
            client = index[local, "CLIENT", url]
            server = index[remote, "SERVER", url]
            link(client, root)
            link(server, client)
            for span in (client, server):
                assert span["attributes"]["http.response.status_code"] == status
            ends.append(client["start_unix_ns"] + client["duration_ns"])
        assert ends[0] < ends[1] < ends[2], (key, ends)
    print("RETRY_OK", count, "timeouts, cancelled waiters and late responses")


def verify_matrix(spans, origin):
    verify_ids(spans)
    assert len(spans) == 73
    local = [s for s in spans if s["service.name"] == "AB"[origin]]
    remote = [s for s in spans if s["service.name"] == "BA"[origin]]
    root, = [s for s in local if s["kind"] == "SERVER"]
    assert path(root) == "/matrix" and root["trace_id"] == TRACE
    assert root["parent_span_id"] == "aaaaaaaaaaaaaaaa"
    chat_http, = [s for s in local if s["name"] == "POST" and s["kind"] == "CLIENT"]
    for s in local:
        if s is not root:
            link(s, chat_http if s["name"] == "chat gpt-4o" else root)

    # Every pair of multiplexed streams uses the same IDs on two sockets.
    for fd in (22, 23):
        for stream in range(1, 16, 2):
            url = f"/mux/{fd}/{stream}"
            client, = [s for s in local if path(s) == url]
            server, = [s for s in remote if path(s) == url]
            assert client["kind"] == "CLIENT" and server["kind"] == "SERVER"
            assert client["span_id"] == f"{fd * 100 + stream:016x}"
            link(server, client)
            for s in (client, server):
                assert s["attributes"]["network.protocol.version"] == "2"
                assert s["attributes"]["http.response.status_code"] == (200 if (fd + stream // 2) % 2 else 404)
    local = [s for s in local if not path(s).startswith("/mux/") and s is not root]
    remote = [s for s in remote if not path(s).startswith("/mux/")]
    expected = Counter([
        "DNS peer.test", "qdrant.Points/Search", "orders.events publish", "alerts.new publish", "jobs.ex publish",
        "SELECT products", "SELECT orders", "GET", "SET", "SELECT accounts", "find reviews",
        "SELECT metrics", "SELECT system.local", "MEMCACHED GET", "POST", "chat gpt-4o", "GET", "ws send /ws/stream",
        "ws receive /ws/stream", "S3.PutObject", "PubSub.publish", "AzureBlob.PUT",
        "graphql mutation CreateOrder",
    ])
    assert Counter(s["name"] for s in local) == expected
    assert len(remote) == 17
    # The uncompressed Kafka fetch uses a topic ID without a local metadata mapping.
    for topic, expected_deliveries in [
        ("orders.events", Counter({
            "orders.events receive": 3,
            "topic-42424242424242424242424242424242 receive": 1,
        })),
        ("alerts.new", Counter({"alerts.new receive": 2})),
        ("jobs.ex", Counter({"jobs.ex receive": 2})),
    ]:
        producer, = [s for s in local if s["name"] == topic + " publish"]
        assert producer["kind"] == "PRODUCER"
        deliveries = [s for s in remote if s["name"] in expected_deliveries]
        assert Counter(s["name"] for s in deliveries) == expected_deliveries
        for delivery in deliveries:
            assert delivery["kind"] == "CONSUMER"
            link(delivery, producer)
    for fd in (21, 71, 72, 73, 74, 75, 76):
        client, = [s for s in local if s["span_id"] == f"{fd:016x}"]
        server, = [s for s in remote if s["kind"] == "SERVER" and path(s) == path(client)]
        link(server, client)
        if fd == 21:
            assert server["name"] == client["name"] == "qdrant.Points/Search"
        if fd == 72:
            for op in ("send", "receive"):
                frame, = [s for s in remote if s["name"] == f"ws {op} /ws/stream"]
                link(frame, server)
    print("MATRIX_OK", "AB"[origin], "->", "BA"[origin], len(spans), "spans")


def check_h3_duration(url, duration_ns, *, partial, otlp, slots=H3_SLOTS):
    if partial:
        # The OTLP exporter clamps a zero-length event to one nanosecond.
        assert duration_ns == int(otlp), (url, "unobserved response", duration_ns)
        return
    # secure.rs waits 20/15/10/5 ms after all four requests have arrived.
    # Allow one timer tick of slack. Never infer the status from the delay.
    lane = int(url.rsplit("/", 1)[1])
    minimum_ns = ((4 - slots[lane]) * 5 - 1) * 1_000_000
    assert duration_ns >= minimum_ns, (url, "too short", duration_ns, minimum_ns)


def expected_h3(group: int, slots: tuple[int, ...]) -> dict[str, tuple[str, int]]:
    if sorted(slots) != list(H3_SLOTS):
        raise ValueError("expected one file slot per HTTP/3 request")
    return {f"{100+i+group*10:032x}": (f"/lane/{i}", H3_CODES[slot])
            for i, slot in enumerate(slots)}


def h3_requests(group, slots=H3_SLOTS, *, wire_size=0):
    # secure assigns status and delay by file number. Only move entire frames.
    expected = expected_h3(group, slots)
    traceparent_first = os.environ.get("PAIR_H3_HEADER_ORDER") == "traceparent_first"
    for i, (trace, (url, _)) in enumerate(expected.items()):
        slot = slots[i]
        # Lane 1 uses Huffman for both /lane/1 and the traceparent field name.
        path_field = bytes([len(url)]) + url.encode()
        trace_name = b"\x27\x04traceparent"
        if i == 1:
            path_field = bytes.fromhex("85 62 81 d4 56 03")
            trace_name = bytes.fromhex("2f 01 4d 83 21 6b 1d 85 a9 3f")
        authority = b"\x50\x09localhost"
        trace_field = trace_name + b"\x37" + f"00-{trace}-{200+i:016x}-01".encode()
        tail = (trace_field + authority) if traceparent_first else (authority + trace_field)
        block = b"\x00\x00\xd1\xd7\x51" + path_field + tail
        if wire_size:
            # Only the test workload varies. Keep the path and W3C context intact.
            if not 256 <= wire_size <= 4096:
                raise ValueError("outside secure request bounds")
            block += b"\x26x-test"
            room = wire_size - 3 - len(block)
            # Non-Huffman literal with a 7-bit prefix (RFC 9204, section 4.1).
            for width in (2, 3):
                length = room - width
                extra = length - 127
                if width == 2 and 0 <= extra < 128:
                    block += bytes([127, extra])
                    break
                if width == 3 and extra >= 128:
                    block += bytes([127, (extra & 127) | 128, extra >> 7])
                    break
            else:
                raise ValueError("unrepresentable padding length")
            block += b"x" * length
        Path(f"request-{slot}.h3").write_bytes(b"\x01" + (0x4000 + len(block)).to_bytes(2, "big") + block)
    return expected


def match_peer(records, lines, role, expected):
    """Keep local spans and the other endpoint's measurements distinct."""
    peer = "server" if role == "client" else "client"
    observations = {}
    for line in lines:
        tid, parent, code, elapsed = line.split()
        assert tid not in observations, ("duplicate peer observation", tid)
        observations[tid] = (parent, int(code), int(elapsed))
    assert observations.keys() == expected.keys()
    assert Counter(s["trace_id"] for s in records) == Counter(expected.keys())
    result = []
    for span in records:
        tid = span["trace_id"]
        parent, code, elapsed = observations[tid]
        url, status = expected[tid]
        assert span["kind"] == role.upper() and path(span) == url
        link_id = span["span_id"] if role == "client" else span["parent_span_id"]
        assert link_id == parent and status == code
        assert span["outcome"] == "response_unobserved"
        assert span["attributes"]["agent.response_observed"] is False
        assert "http.response.status_code" not in span["attributes"]
        assert span["duration_ns"] == 0
        if peer == "client":
            check_h3_duration(url, elapsed, partial=False, otlp=False)
        else:
            assert elapsed >= 5_000_000, (tid, elapsed)
        result.append({"trace_id": tid, "client_span_id": parent, "path": url,
                       "agent_role": role, "peer_role": peer, "peer_status": code,
                       "peer_duration_ns": elapsed})
    return result


def peer_check(role):
    label = "peer-" + role
    expected = h3_requests(5 if role == "client" else 6)
    base = OUT / label
    jobs = []
    with base.with_suffix(".log").open("w") as log:
        try:
            for endpoint in ("server", "client"):
                if endpoint == role:
                    args = ["/agent/rust-agent-run", "--service", label, "--exporter", "jsonl",
                            "--spans-out", str(base.with_suffix(".jsonl")),
                            "--meta-out", str(base.with_suffix(".json")),
                            "--", "/tmp/secure", role, "h3"]
                else:
                    args = ["/tmp/quinn_peer", endpoint]
                proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=log, text=True)
                jobs.append(proc)
                if endpoint != role:
                    peer = proc
                if endpoint == "server":
                    assert proc.stdout.readline().strip() == "ready"
            for proc in reversed(jobs):
                assert proc.wait(timeout=10) == 0, label
            lines = peer.stdout.readlines()
        finally:
            for proc in jobs:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
                proc.stdout.close()
    with base.with_suffix(".jsonl").open() as stream:
        records = list(map(json.loads, stream))
    verify_ids(records)
    meta = json.loads(base.with_suffix(".json").read_text())
    assert meta["capture_stats"]["ring_dropped"] == meta["export_stats"]["dropped"] == 0
    assert all(s["service.name"] == label and s["attributes"]["network.protocol.version"] == "3"
               for s in records)
    result = match_peer(records, lines, role, expected)
    (OUT / (label + "-comparison.json")).write_text(json.dumps(result, indent=2))
    print("PEER_MATCH_OK", role, len(result), "traces")


def secure(label, sender, receiver, protocol, jaeger=False, *, slots=H3_SLOTS, wire_size=0):
    expected = {TRACE: ("/secure", 200)}
    if protocol == "h3":
        group = (2 * int(os.environ["PAIR_AES_GCM"]) + int(sender == "B")) if jaeger else 0
        expected = h3_requests(group, slots, wire_size=wire_size)
    exporter = ["--exporter", "otlp", "--otlp-endpoint", "http://127.0.0.1:4318/v1/traces"] if jaeger else ["--exporter", "jsonl"]
    jobs = []
    for name, role in [(receiver, "server"), (sender, "client")]:
        base = OUT / (label + name)
        with base.with_suffix(".log").open("w") as log:
            proc = subprocess.Popen([
                "/agent/rust-agent-run", "--service", name, *exporter,
                "--spans-out", str(base.with_suffix(".jsonl")), "--meta-out", str(base.with_suffix(".json")),
                "--", "/tmp/secure", role, protocol,
            ], stdout=subprocess.PIPE, stderr=log)
        jobs.append(proc)
        if role == "server":
            assert proc.stdout.readline().strip() == b"ready"
    assert [job.wait(timeout=10) for job in reversed(jobs)] == [0, 0]
    cipher = "AES-128-GCM" if os.environ.get("PAIR_AES_GCM") == "1" else "ChaCha20-Poly1305"
    print(label, "TRANSPORT_OK", cipher, len(expected), "connections")
    partial = REQUEST_ONLY and protocol == "h3"
    if protocol == "h3":
        mismatches = []
        for name in (sender, receiver):
            meta = json.loads((OUT / (label + name + ".json")).read_text())
            stats = meta["capture_stats"]["http3"]
            print(label, name, "HTTP3_STATS", {key: value for key, value in stats.items() if value})
            assert meta["capture_stats"]["ring_dropped"] == meta["export_stats"]["dropped"] == 0
            assert stats["pending"] == 0
            classified = sum(stats[key] for key in (
                "completed", "ambiguous_responses", "guarded_responses", "unmatched_responses"
            ))
            assert stats["responses"] == classified, (name, "unclassified HTTP/3 responses", stats)
            counts = (stats["completed"], stats["incomplete"])
            wanted = (0, len(expected)) if partial else (len(expected), 0)
            if counts != wanted:
                mismatches.append((name, "completed/incomplete", counts, "expected", wanted))
        assert not mismatches, mismatches
    if jaeger:
        return expected
    spans = []
    for name in (sender, receiver):
        base = OUT / (label + name)
        meta = json.loads(base.with_suffix(".json").read_text())
        assert meta["capture_stats"]["ring_dropped"] == meta["export_stats"]["dropped"] == 0
        with base.with_suffix(".jsonl").open() as stream:
            records = list(map(json.loads, stream))
        actual = Counter(s["trace_id"] for s in records)
        assert actual == Counter(expected.keys()), (name, "expected", len(expected), "received", len(records))
        for span in records:
            url, status = expected[span["trace_id"]]
            assert span["service.name"] == name and path(span) == url
            if protocol == "h3":
                assert span["attributes"]["network.protocol.version"] == "3"
                check_h3_duration(url, span["duration_ns"], partial=partial, otlp=False, slots=slots)
            if partial:
                assert span["attributes"]["agent.response_observed"] is False
                assert "http.response.status_code" not in span["attributes"]
                assert span["outcome"] == "response_unobserved"
                assert span["status"] == "UNSET" and span["duration_ns"] == 0
            else:
                assert span["attributes"].get("http.response.status_code") == status, (url, span)
            spans.append(span)
    verify_ids(spans)
    for i, trace in enumerate(expected):
        client, server = [s for s in spans if s["trace_id"] == trace]
        assert client["kind"] == "CLIENT" and not client.get("parent_span_id")
        assert server["kind"] == "SERVER"
        if protocol == "h3":
            assert client["span_id"] == f"{200+i:016x}"
        link(server, client)
    print(label, "REQUEST_ONLY_OK" if partial else "SECURE_OK", sender, "->", receiver, len(expected), "connections")


def verify_jaeger(expected):
    import datetime
    import time
    import urllib.parse
    import urllib.request
    from verify_jaeger_v2 import normalize_kind

    now = datetime.datetime.now(datetime.timezone.utc)
    for service in ("A", "B"):
        query = urllib.parse.urlencode({
            "query.service_name": service,
            "query.start_time_min": (now - datetime.timedelta(minutes=5)).isoformat(),
            "query.start_time_max": (now + datetime.timedelta(minutes=1)).isoformat(),
            "query.search_depth": 100,
        })
        deadline = time.monotonic() + 8
        while True:
            with urllib.request.urlopen("http://127.0.0.1:16686/api/v3/traces?" + query, timeout=3) as response:
                raw = response.read().decode()
            spans = {}
            for line in raw.splitlines():
                for rs in json.loads(line)["result"]["resourceSpans"]:
                    name = next(a["value"]["stringValue"] for a in rs["resource"]["attributes"]
                                if a["key"] == "service.name")
                    for scope in rs["scopeSpans"]:
                        for span in scope["spans"]:
                            spans.setdefault(span["traceId"], []).append((name, span))
            if sum(map(len, spans.values())) >= 2 * len(expected) or time.monotonic() >= deadline:
                break
            time.sleep(0.2)
        (OUT / f"jaeger-{service}.ndjson").write_text(raw)
        assert "is not in the trace" not in raw and "TEST_SECRET" not in raw
        assert spans.keys() == expected.keys(), (service, spans.keys(), expected.keys())
        for tid, (sender, receiver, path, status, client_id) in expected.items():
            pair = spans[tid]
            assert len(pair) == 2, (tid, pair)
            by_kind = {normalize_kind(s["kind"]): (name, s) for name, s in pair}
            source, client = by_kind["CLIENT"]
            dest, server = by_kind["SERVER"]
            assert (source, dest) == (sender, receiver)
            assert not client.get("parentSpanId") and client["spanId"] == client_id
            assert server["parentSpanId"] == client_id and server["spanId"] != client_id
            for _, span in pair:
                attrs = {a["key"]: next(iter(a["value"].values())) for a in span["attributes"]}
                assert attrs["url.path"] == path
                elapsed = int(span["endTimeUnixNano"]) - int(span["startTimeUnixNano"])
                check_h3_duration(path, elapsed, partial=REQUEST_ONLY, otlp=True)
                if REQUEST_ONLY:
                    assert attrs["agent.response_observed"] is False
                    assert "http.response.status_code" not in attrs
                else:
                    assert int(attrs["http.response.status_code"]) == status
                assert str(attrs["network.protocol.version"]) == "3"
        print("JAEGER_H3_REQUEST_ONLY_OK" if REQUEST_ONLY else "JAEGER_H3_OK", service, len(spans), "traces")


if __name__ == "__main__":
    if os.environ.get("PAIR_H3_PERMUTATIONS") == "1":
        if REQUEST_ONLY or os.environ.get("PAIR_AES_GCM") != "1":
            raise SystemExit("Permutation checks require strict AES-GCM mode")
        if os.environ.get("PAIR_H3_PASSIVE_STATS") == "1":
            from passive_http3 import measure
            measure(secure, OUT, H3_SLOTS, expected_h3)
            raise SystemExit(0)
        failed = []
        for i, slots in enumerate(permutations(H3_SLOTS)):
            label = f"h3-permutation-{i:02d}"
            try:
                secure(label, "A", "B", "h3", slots=slots)
            except AssertionError as error:
                print("SECURE_FAILED", label, slots, error)
                failed.append(label)
        if failed:
            raise SystemExit(f"HTTP/3 AES-GCM failed {len(failed)}/24 permutations")
        print("HTTP3_PERMUTATIONS_OK 24 permutations, 96 exchanges")
        raise SystemExit(0)
    packets()
    verify_async(run("async"))
    verify_retry(run("retry"))
    verify_matrix(run("forward", 0), 0)
    verify_matrix(run("reverse", 1), 1)
    failures = []
    modes = ["1"] if os.environ.get("PAIR_AES_GCM") == "1" else ["0", "1"]
    for mode in modes:
        os.environ["PAIR_AES_GCM"] = mode
        for protocol in ("https", "h3"):
            for direction, sender, receiver in [("forward", "A", "B"), ("reverse", "B", "A")]:
                label = ("aes-" if mode == "1" else "") + protocol + "-" + direction
                try:
                    secure(label, sender, receiver, protocol)
                except AssertionError as error:
                    print("SECURE_FAILED", label, error)
                    failures.append(label)
    if failures:
        raise SystemExit("Failed trace checks: " + ", ".join(failures))

    if os.environ.get("PAIR_PEER_CHECK") == "1":
        for role in ("client", "server"):
            peer_check(role)

    if os.environ.get("PAIR_JAEGER") == "1":
        expected = {}
        for mode in modes:
            os.environ["PAIR_AES_GCM"] = mode
            for sender, receiver in [("A", "B"), ("B", "A")]:
                batch = secure(f"otlp-{mode}-{sender}", sender, receiver, "h3", jaeger=True)
                for i, (tid, (url, status)) in enumerate(batch.items()):
                    assert tid not in expected
                    expected[tid] = (sender, receiver, url, status, f"{200+i:016x}")
        verify_jaeger(expected)
