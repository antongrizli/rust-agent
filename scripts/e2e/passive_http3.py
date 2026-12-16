"""Loopback counters only, in the isolated two-secure test. No packet data or sockets."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from itertools import permutations
from pathlib import Path
import json
import re
import time

SIZES = (0, 256, 512, 1024, 1152, 1280, 1450, 2048, 3072, 4096)


def snapshot(dev):
    dev.seek(0)
    for row in dev.read().splitlines():
        if row.lstrip().startswith(b"lo:"):
            size, packets = row.split()[1:3]
            return int(packets), int(size)
    raise RuntimeError("no loopback counters")


def tail_groups(rows):
    # Descriptive only. No direction, stream number or HTTP code can be inferred.
    # Exclude setup using the last >=1200-byte increment and the next 1 ms gap.
    last = max((i for i, (_, _, size) in enumerate(rows) if size >= 1200), default=-1)
    if last < 0:
        return None
    groups = []
    for i in range(last + 1, len(rows)):
        timestamp, packets, size = rows[i]
        if timestamp - rows[i - 1][0] >= 1_000_000:
            groups.append([])
        if groups:
            if packets != 1 or size <= 0:
                return None  # Never treat combined byte counts as one datagram.
            groups[-1].append(size)
    return groups if len(groups) == 4 else None


def _spans(out, label, side):
    # A strict assertion can fail before the corresponding exporter starts.
    try:
        rows = (out / f"{label}{side}.jsonl").read_text().splitlines()
    except FileNotFoundError:
        return
    for row in rows:
        yield json.loads(row)


def linked_requests(out, label):
    """Count matching W3C identities independently of the strict status check."""
    def keys(side, kind, key):
        spans = _spans(out, label, side)
        return Counter((s["trace_id"], s.get(key), s["attributes"].get("url.path"))
                       for s in spans if s["kind"] == kind
                       and s["attributes"].get("network.protocol.version") == "3")

    clients = keys("A", "CLIENT", "span_id")
    servers = keys("B", "SERVER", "parent_span_id")
    return sum(bool(k[1]) and clients[k] == servers[k] == 1 for k in clients)


def side_counts(out: Path, label: str, expected: dict[str, tuple[str, int]]) -> dict[str, int]:
    """Score each expected side once, even when the strict pair check failed."""
    counts = dict(client_correct=0, server_correct=0, both_correct=0, missing=0, wrong=0, duplicates=0)
    correct = []
    for side, kind in (("A", "CLIENT"), ("B", "SERVER")):
        by_trace = defaultdict(list)
        for span in _spans(out, label, side):
            tid = span["trace_id"]
            if tid not in expected:
                counts["wrong"] += 1
            else:
                by_trace[tid].append(span)

        matched = set()
        for tid, (path, code) in expected.items():
            spans = by_trace[tid]
            if len(spans) != 1:
                counts["duplicates" if spans else "missing"] += 1
                continue
            span = spans[0]
            attrs = span["attributes"]
            client_id = f"{200 + int(path.rsplit('/', 1)[1]):016x}"
            parent = span.get("parent_span_id")
            sid = span.get("span_id")
            if kind == "CLIENT":
                identity = sid == client_id and not parent
            else:
                identity = (parent == client_id and isinstance(sid, str)
                            and re.fullmatch(r"[a-fA-F0-9]{16}", sid)
                            and int(sid, 16) != 0 and sid.lower() != client_id)
            if (not identity or span.get("service.name") != side or span["kind"] != kind
                    or attrs.get("network.protocol.version") != "3" or attrs.get("url.path") != path):
                counts["wrong"] += 1
            elif "http.response.status_code" not in attrs:
                counts["missing"] += 1
            elif attrs["http.response.status_code"] != code:
                counts["wrong"] += 1
            else:
                matched.add(tid)
        counts[kind.lower() + "_correct"] = len(matched)
        correct.append(matched)
    counts["both_correct"] = len(correct[0] & correct[1])
    return counts


def measure(secure, out, slots, expected_h3):
    trials = [(order, 0) for order in permutations(slots)]
    split = len(trials)
    trials.extend((slots, size) for size in SIZES for _ in range(3))
    reports = []
    with ThreadPoolExecutor(max_workers=1) as pool, open("/proc/net/dev", "rb", buffering=0) as dev:
        for i, (order, size) in enumerate(trials):
            label = f"passive-{i:02d}"
            rows = []
            n, b = snapshot(dev)
            start = time.monotonic_ns()
            job = pool.submit(secure, label, "A", "B", "h3", slots=order, wire_size=size)
            while not job.done():
                packets, total = snapshot(dev)
                if (packets, total) != (n, b):
                    rows.append((time.monotonic_ns() - start, packets - n, total - b))
                    n, b = packets, total
            error = None
            try:
                job.result()
            except AssertionError as exc:
                error = str(exc) or "failed strict assertion"
                print("SECURE_FAILED", label, order, size, error)
            reports.append(dict(label=label, slots=order, request_bytes=size or None,
                                linked_requests=linked_requests(out, label),
                                **side_counts(out, label, expected_h3(0, order)),
                                strict_error=error, tail=tail_groups(rows), deltas=rows))
    (out / "passive.json").write_text(json.dumps(reports, indent=2))
    for name, subset in [("permutations", reports[:split]), ("sizes", reports[split:])]:
        valid = [r["tail"] for r in subset if r["tail"] is not None]
        shapes = Counter(tuple(g) for groups in valid for g in groups)
        print("HTTP3_COVERAGE", name, {key: sum(r[key] for r in subset) for key in
              ("client_correct", "server_correct", "both_correct", "missing", "wrong", "duplicates")})
        print("LO_COUNTERS", name, "linked", sum(r["linked_requests"] for r in subset),
              "excluded", len(subset) - len(valid), "groups", shapes)
    failed = sum(r["strict_error"] is not None for r in reports)
    if failed:
        raise SystemExit(f"HTTP/3 passive strict checks failed {failed}/{len(trials)}")
