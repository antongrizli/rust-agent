"""Loopback counters only, in the isolated two-secure test. No packet data or sockets."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from itertools import permutations
import json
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


def linked_requests(out, label):
    """Count matching W3C identities independently of the strict status check."""
    def keys(side, kind, key):
        spans = (json.loads(row) for row in (out / f"{label}{side}.jsonl").read_text().splitlines())
        return Counter((s["trace_id"], s.get(key), s["attributes"].get("url.path"))
                       for s in spans if s["kind"] == kind
                       and s["attributes"].get("network.protocol.version") == "3")

    clients = keys("A", "CLIENT", "span_id")
    servers = keys("B", "SERVER", "parent_span_id")
    return sum(bool(k[1]) and clients[k] == servers[k] == 1 for k in clients)


def measure(secure, out, slots):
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
                                strict_error=error, tail=tail_groups(rows), deltas=rows))
    (out / "passive.json").write_text(json.dumps(reports, indent=2))
    for name, subset in [("permutations", reports[:split]), ("sizes", reports[split:])]:
        valid = [r["tail"] for r in subset if r["tail"] is not None]
        shapes = Counter(tuple(g) for groups in valid for g in groups)
        print("LO_COUNTERS", name, "linked", sum(r["linked_requests"] for r in subset),
              "excluded", len(subset) - len(valid), "groups", shapes)
    failed = sum(r["strict_error"] is not None for r in reports)
    if failed:
        raise SystemExit(f"HTTP/3 passive strict checks failed {failed}/{len(trials)}")
