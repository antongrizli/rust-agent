"""Measure server CPU separately from the external closed-loop HTTP client."""
from collections import Counter
import os
import subprocess
from statistics import median
import sys
import tempfile
import time
from pathlib import Path


def cpu(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().split()
    return (int(fields[13]) + int(fields[14])) / os.sysconf("SC_CLK_TCK")


def validate(events, total):
    roots, links = {}, {}
    reads = fast = 0
    missing = Counter()
    fallback = Counter()
    incoming_b = 0
    for line in events:
        direction, path, root, parent, fd, task, reason, calls = line.split()
        if direction == b"in" and path.startswith(b"/a/"):
            assert path[3:] not in roots and int(root)
            roots[path[3:]] = root
        if direction == b"in" and path.startswith(b"/b/"):
            incoming_b += 1
        if direction == b"out" and path.startswith(b"/b/"):
            assert path[3:] not in links
            links[path[3:]] = parent
            reads += int(calls)
            fast += int(calls == b"0")
            if calls != b"0":
                fallback[reason.decode()] += 1
            if parent == b"0":
                missing[reason.decode()] += 1
    assert incoming_b == total, (incoming_b, total)
    assert len(roots) == len(links) == total, (len(roots), len(links), total)
    assert roots.keys() == links.keys()
    wrong = sum(parent not in (b"0", roots[key]) for key, parent in links.items())
    missed = sum(parent == b"0" for parent in links.values())
    print(f"missing={missed} wrong={wrong} fast={fast} reads={reads/total:.5f} {dict(missing)} fallback={dict(fallback)}", flush=True)
    assert not wrong and missed <= total / 20
    return missed, reads, fast


def run(mode, seconds):
    env = os.environ.copy()
    if mode not in {"baseline", "idle", "queue", "sync", "wake", "index", "quiet", "rings", "binary", "pipe"}:
        raise ValueError(mode)
    if mode != "baseline":
        env["LD_PRELOAD"] = f"/tmp/{'binary' if mode == 'pipe' else mode}.so"
    with tempfile.TemporaryFile() as events:
        binary = mode in ("binary", "pipe")
        live_pipe = mode == "pipe"
        reader = None
        w_fd = None
        if live_pipe:
            r_fd, w_fd = os.pipe()
            reader = subprocess.Popen(["/tmp/reader"], stdin=r_fd, stdout=events)
            os.close(r_fd)
            env["TOKIO_LAB_FD"] = str(w_fd)
            pass_fds = (w_fd,)
        elif binary:
            env["TOKIO_LAB_FD"] = str(events.fileno())
            pass_fds = (events.fileno(),)
        else:
            pass_fds = ()
        server = subprocess.Popen(["/tmp/app"], env=env, stdout=subprocess.PIPE,
                                  pass_fds=pass_fds,
                                  stderr=subprocess.PIPE if binary else events)
        if w_fd is not None:
            os.close(w_fd)
        try:
            assert server.stdout.readline() == b"ready\n"
            warmup = subprocess.check_output(["/tmp/app", "1", concurrency], timeout=10)
            warmup_n = int(warmup.decode().split()[0])
            time.sleep(.1)
            offset = events.tell()
            before = cpu(server.pid)
            reader_before = cpu(reader.pid) if live_pipe else 0.0
            result = subprocess.check_output(["/tmp/app", str(seconds), concurrency], timeout=seconds+15)
            used = cpu(server.pid) - before
            reader_used = (cpu(reader.pid) - reader_before) if live_pipe else 0.0
            n, elapsed, p50, p99 = result.decode().split()
            n = int(n)
            extra = f" reader_cpu_us={1e6*reader_used/n:.2f}" if live_pipe else ""
            print(f"{mode} n={n} rps={n/float(elapsed):.0f} p50_us={p50} "
                  f"p99_us={p99} cpu_us={1e6*used/n:.2f}{extra}", flush=True)
            time.sleep(.1)
        finally:
            server.terminate()
            server.wait(timeout=5)
            if reader is not None:
                assert reader.wait(timeout=5) == 0
        if mode == "quiet":
            events.seek(0)
            assert events.readline().startswith(b"tables ")
        if mode not in ("baseline", "quiet"):
            if live_pipe:
                diagnostics = server.stderr.read()
                assert diagnostics.startswith(b"tables ") and diagnostics.count(b"\n") == 1, diagnostics
                events.seek(0)
                lines = events.readlines()
                assert len(lines) == 3 * (warmup_n + n), (len(lines), warmup_n, n)
                missed, reads, fast = validate(lines[3 * warmup_n:], n)
            elif binary:
                events.seek(offset)
                diagnostics = server.stderr.read()
                assert diagnostics.startswith(b"tables ") and diagnostics.count(b"\n")==1, diagnostics
                with subprocess.Popen(["/tmp/reader"], stdin=events, stdout=subprocess.PIPE) as dec:
                    missed, reads, fast = validate(dec.stdout, n)
                    assert dec.wait()==0
            else:
                events.seek(offset)
                missed, reads, fast = validate(events, n)
        else:
            missed, reads, fast = 0, 0, 0
        return n / float(elapsed), int(p50), int(p99), 1e6*used/n, n, missed, reads, fast


modes = sys.argv[2:]
rounds = int(os.environ.get("ROUNDS", 1))
assert rounds > 0 and int(sys.argv[1]) > 0
for concurrency in os.environ.get("CONCURRENCY", "16").split():
    print(f"concurrency={concurrency}", flush=True)
    results = {mode: [] for mode in modes}
    for i in range(rounds):
        start = i % len(modes)
        for mode in modes[start:] + modes[:start]:
            results[mode].append(run(mode, int(sys.argv[1])))

    for mode, samples in results.items():
        rps, p50, p99, cpu_time, n, missed, reads, fast = zip(*samples)
        details = (f"missing={sum(missed)} fast={sum(fast)} reads={sum(reads)/sum(n):.5f}"
                   if mode not in ("baseline", "quiet") else "links=unmeasured")
        print(f"summary {mode} rps={median(rps):.0f} p50_us={median(p50)} "
              f"p99_us={median(p99)} cpu_us={median(cpu_time):.2f} "
              f"n={sum(n)} {details}")
