"""Direct loopback tests. Only the server and test oracle see the permutation."""
from collections import Counter
import datetime
import hashlib
from itertools import permutations
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

from check_pair import H3_CODES, H3_SLOTS, check_h3_duration, h3_requests, verify_ids
from verify_jaeger_v2 import normalize_kind, parse_jaeger_v3_ndjson

CLIENT = Path("/tmp/probe")
OUT = Path("/out")
AGENT = "/out/rust-agent-run"


def probe(output, otlp=False):
    args = [AGENT, "--probe-secure-h3", str(CLIENT), "--service", "secure-probe",
            "--meta-out", str(output.with_suffix(".json"))]
    if otlp:
        return args + ["--exporter", "otlp", "--otlp-endpoint", "http://127.0.0.1:4318/v1/traces"]
    return args + ["--exporter", "jsonl", "--spans-out", str(output)]


def check_jaeger(expected, slots):
    now = datetime.datetime.now(datetime.timezone.utc)
    query = urllib.parse.urlencode({
        "query.service_name": "secure-probe",
        "query.start_time_min": (now - datetime.timedelta(minutes=5)).isoformat(),
        "query.start_time_max": (now + datetime.timedelta(minutes=1)).isoformat(),
        "query.search_depth": 10,
    })
    deadline = time.monotonic() + 8
    while True:
        try:
            with urllib.request.urlopen("http://127.0.0.1:16686/api/v3/traces?" + query, timeout=3) as resp:
                raw = resp.read().decode()
        except urllib.error.HTTPError as error:
            if error.code != 404 or time.monotonic() >= deadline:
                raise RuntimeError(error.read().decode()) from error
            time.sleep(0.2)
            continue
        traces = parse_jaeger_v3_ndjson(raw)
        if len(traces) >= len(expected) or time.monotonic() >= deadline:
            break
        time.sleep(0.2)
    (OUT / "probe-jaeger.ndjson").write_text(raw)
    assert traces.keys() == expected.keys()
    for tid, (url, code) in expected.items():
        span, = traces[tid]
        assert normalize_kind(span["kind"]) == "CLIENT" and not span.get("parentSpanId")
        attrs = {a["key"]: next(iter(a["value"].values())) for a in span["attributes"]}
        assert attrs["agent.https.source"] == "quinn_active_probe"
        assert attrs["url.path"] == url and int(attrs["http.response.status_code"]) == code
        duration = int(span["endTimeUnixNano"]) - int(span["startTimeUnixNano"])
        check_h3_duration(url, duration, partial=False, otlp=True, slots=slots)
    print("SECURE_ACTIVE_JAEGER_OK 4 CLIENT responses")


def exercise(index, slots, otlp=False):
    expected = h3_requests(0, slots)
    output = OUT / f"active-{index:02}.jsonl"
    # Run the unmodified server directly. No observer, preload or proxy.
    server = subprocess.Popen(["/fixture/secure", "server", "h3"], stdout=subprocess.PIPE)
    try:
        assert server.stdout.readline().strip() == b"ready"
        subprocess.run(probe(output, otlp), cwd=CLIENT, check=True, timeout=9)
        assert server.wait(timeout=4) == 0
    finally:
        if server.poll() is None:
            server.kill()
            server.wait()
        server.stdout.close()
    meta = json.loads(output.with_suffix(".json").read_text())
    assert meta["strategies"] == ["quinn_active_probe"]
    assert meta["export_stats"] == dict(enqueued=4, exported=4, dropped=0, errors=0)
    if otlp:
        return check_jaeger(expected, slots)
    spans = list(map(json.loads, output.read_text().splitlines()))
    verify_ids(spans)
    assert Counter(s["trace_id"] for s in spans) == Counter(expected.keys())
    observed = []
    for s in spans:
        url, code = expected[s["trace_id"]]
        lane = int(url.rsplit("/", 1)[1])
        assert s["span_id"] == f"{200+lane:016x}"
        assert s["kind"] == "CLIENT" and not s.get("parent_span_id")
        assert s["service.name"] == "secure-probe" and s["outcome"] == "response"
        a = s["attributes"]
        assert a["agent.https.source"] == "quinn_active_probe"
        assert a["user_agent.synthetic.type"] == "test"
        assert a["network.protocol.version"] == "3" and a["network.transport"] == "udp"
        assert a["tls.cipher"] == "TLS_AES_128_GCM_SHA256"
        assert a["url.path"] == url and a["http.response.status_code"] == code, (slots, url, code, s)
        check_h3_duration(url, s["duration_ns"], partial=False, otlp=False, slots=slots)
        observed.append((url, a["http.response.status_code"]))
    return observed


def main():
    CLIENT.mkdir()
    shutil.copyfile("cert.der", CLIENT / "cert.der")
    h3_requests(0)
    for i in H3_SLOTS:
        name = f"request-{i}.h3"
        shutil.copyfile(name, CLIENT / name)
    # Negative test without starting a server. Duplicate identities must fail locally.
    first, last = CLIENT / "request-0.h3", CLIENT / "request-3.h3"
    saved = last.read_bytes()
    last.write_bytes(first.read_bytes())
    bad = OUT / "duplicate.jsonl"
    result = subprocess.run(probe(bad), cwd=CLIENT, capture_output=True, timeout=3)
    assert result.returncode and b"duplicate probe traceparent" in result.stderr and not bad.exists()
    last.write_bytes(saved)

    def inputs():
        return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in CLIENT.iterdir()}

    fixed = inputs()
    observed = Counter()
    for i, slots in enumerate(permutations(H3_SLOTS)):
        observed.update(exercise(i, slots))
        assert inputs() == fixed
    assert observed == Counter({(f"/lane/{i}", code): 6 for i in H3_SLOTS for code in H3_CODES})
    print("SECURE_ACTIVE_PROBE_OK 24 permutations, 96 CLIENT responses, AES-128-GCM")
    if os.environ.get("PAIR_JAEGER") == "1":
        exercise(24, (2, 0, 3, 1), otlp=True)


if __name__ == "__main__":
    main()
