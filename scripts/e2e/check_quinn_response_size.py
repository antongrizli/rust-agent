"""Loopback controls. Only the verifier knows the expected HTTP status."""
import itertools
import json
import os
import subprocess
from collections import Counter
from pathlib import Path


def exchange(code, status, delay, length):
    label = f"{status}-{delay}-{length}"
    jobs = {}
    try:
        for role in ("server", "client"):
            base = Path("/out") / f"{label}-{role}"
            with base.with_suffix(".log").open("w") as log:
                proc = subprocess.Popen([
                    "/agent/rust-agent-run", "--service", role, "--exporter", "jsonl",
                    "--spans-out", str(base.with_suffix(".jsonl")),
                    "--meta-out", str(base.with_suffix(".json")),
                    "--", "/tmp/quinn_response_size", role, str(length), str(code), str(delay),
                ], stdout=subprocess.PIPE, stderr=log, text=True)
            jobs[role] = proc, base
            if role == "server":
                assert proc.stdout.readline().strip() == "ready", label
        row = dict(status=status, delay_ms=delay, headers=length)
        for role in ("client", "server"):
            proc, base = jobs[role]
            stdout, _ = proc.communicate(timeout=5)
            assert proc.returncode == 0, base
            if role == "server":
                packets, size, acks, streams, datagram_frames = map(int, stdout.split())
                row.update(datagrams=packets, udp_bytes=size, acks=acks, streams=streams,
                           datagram_frames=datagram_frames)
            meta = json.loads(base.with_suffix(".json").read_text())
            assert meta["exit_code"] == meta["export_stats"]["dropped"] == 0, base
            assert meta["capture_stats"]["ring_dropped"] == meta["export_stats"]["errors"] == 0, base
            spans = map(json.loads, base.with_suffix(".jsonl").read_text().splitlines())
            span, = (s for s in spans if s["kind"] in ("CLIENT", "SERVER"))
            assert span["kind"] == role.upper() and span["trace_id"] == "1" * 32, base
            assert span["span_id" if role == "client" else "parent_span_id"] == "2" * 16, base
            assert span["attributes"]["network.protocol.version"] == "3", base
            observed = span["attributes"].get("http.response.status_code")
            if observed is None:
                assert span["outcome"] == "response_unobserved", base
            else:
                assert observed == status and span["duration_ns"] > 0, base
            row[role] = observed
        return row
    finally:
        for proc, _ in jobs.values():
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def main():
    statuses = [(0xd9, 200), (0xda, 304), (0xdb, 404), (0xdc, 503)]
    datagram = os.getenv("PAIR_QUINN_DATAGRAM") == "1"
    lengths = (5,) if datagram else (5, 12, 13)
    rows = []
    groups = Counter()
    for (code, status), delay, length in itertools.product(statuses, (5, 10, 15, 20, 55), lengths):
        row = exchange(code, status, delay, length)
        rows.append(row)
        single = row["datagrams"] == row["streams"] == 1
        groups[length, row["udp_bytes"] if single else None, row["acks"],
               row["client"] == status, row["server"] == status] += 1
    Path("/out/coverage.json").write_text(json.dumps(rows, indent=2))
    print("HEADERS UDP_bytes ACKs CLIENT_ok SERVER_ok count")
    for key, count in groups.items():
        print(*key, count)
    if datagram and any(row["datagrams"] != 1 or row["streams"] != 1
                        or row["datagram_frames"] != 1 for row in rows):
        raise SystemExit("QUINN_DATAGRAM_NOT_COALESCED")
    if any(row[side] != row["status"] for row in rows for side in ("client", "server")):
        raise SystemExit("QUINN_RESPONSE_SIZE_INCOMPLETE")


if __name__ == "__main__":
    main()
