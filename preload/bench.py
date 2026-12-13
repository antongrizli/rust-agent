"""Offline loopback harness. A has no tracing code. B observes wire headers independently."""
import asyncio as aio
from collections import Counter
import json
import math
import os
from pathlib import Path
import statistics
import sys
import time

LIB = "/target/stage2/release/librust_agent_preload.so"
VARIANTS = ["ordinary", "debug-bin", "dynamic", "lto", "stripped", "static"]


def usage(pid):
    proc = Path("/proc") / str(pid)
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    cpu_ms = (int(fields[11]) + int(fields[12])) * 1000 / os.sysconf("SC_CLK_TCK")
    rss = int((proc / "status").read_text().split("VmHWM:")[1].split()[0])
    return cpu_ms, rss


async def run(variant, preload, size, high=False, bench=False, pressure=False):
    calls, lines = [], []
    recorded = aio.Event()
    release = aio.Event()
    if not pressure:
        release.set()
    expected = preload and variant != "static"
    warm = 20 if bench else 0
    count = size + warm

    async def dependency(reader, writer):
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                path = head.split()[1].decode()
                calls.append((path, b"\r\ntraceparent:" in head.lower()))
                code = b"503 Error" if path.startswith("/price/") else b"200 OK"
                writer.write(b"HTTP/1.1 " + code + b"\r\nContent-Length: 0\r\n"
                             b"Content-Type: text/plain\r\nSet-Cookie: SECRET\r\n\r\n")
                await writer.drain()
        except (aio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    async with await aio.start_server(dependency, "127.0.0.1", 0, backlog=512) as server:
        base = "http://127.0.0.1:" + str(server.sockets[0].getsockname()[1])
        env = dict(DOWNSTREAM=base, TOKIO_WORKER_THREADS="2")
        if preload:
            env.update(LD_PRELOAD=LIB, RUST_AGENT_ENABLED="1", RUST_AGENT_SERVICE_NAME="service-a")
        args = ["/target/" + variant]
        if high:
            args = [sys.executable, "-c", """
import os,sys
for i in range(1100):
    os.set_inheritable(os.open('/dev/null',os.O_RDONLY),True)
os.execv(sys.argv[1],sys.argv[1:])
""", *args]
        proc = await aio.create_subprocess_exec(*args, env=env, stdout=aio.subprocess.PIPE,
                                               stderr=aio.subprocess.PIPE)

        async def drain():
            await release.wait()
            async for line in proc.stderr:
                if line.startswith(b"rust-agent queue_lost=") and pressure:
                    assert int(line.split(b"=")[1]) > 0
                    recorded.set()
                    continue
                if line.startswith(b"{"):
                    lines.append(line)
                    if len(lines) == 3 * count:
                        recorded.set()
                else:
                    print(line[:200], file=sys.stderr)

        reader_task = aio.create_task(drain())
        try:
            address = (await proc.stdout.readline()).decode().strip()
            port = int(address.split(":")[1])
            maps = Path(f"/proc/{proc.pid}/maps").read_text()
            assert ("librust_agent_preload.so" in maps) == expected
            if high:
                sockets = [int(f.name) for f in Path(f"/proc/{proc.pid}/fd").iterdir()
                           if os.readlink(f).startswith("socket:")]
                assert sockets and min(sockets) > 1023, sockets

            async def get(i):
                started = time.perf_counter_ns()
                r, w = await aio.open_connection("127.0.0.1", port)
                parent = f"00-{max(i,1):032x}-{i+1:016x}-01"
                w.write((f"GET /orders/{i}?token=SECRET HTTP/1.1\r\nHost: {address}\r\n"
                         f"traceparent: {parent}\r\nContent-Type: text/plain\r\n"
                         "Cookie: SECRET\r\nAuthorization: SECRET\r\nConnection: close\r\n\r\n").encode())
                await w.drain()
                headers = await r.readuntil(b"\r\n\r\n")
                assert headers.startswith(b"HTTP/1.1 200 ") and await r.readexactly(7) == b"200,503"
                elapsed = (time.perf_counter_ns() - started) / 1e6
                w.close()
                await w.wait_closed()
                return elapsed

            for i in range(warm):
                await get(i)
            cpu0, _ = usage(proc.pid)
            times = []
            batch = 10 if bench or pressure else size
            for offset in range(warm, count, batch):
                times.extend(await aio.gather(*(get(i) for i in range(offset, offset + batch))))
            release.set()
            if expected:
                await aio.wait_for(recorded.wait(), 5)
            cpu, rss = usage(proc.pid)
        finally:
            release.set()
            if proc.returncode is None:
                proc.terminate()
            await proc.wait()
            await reader_task
    paths = [f"/{branch}/{i}" for i in range(count) for branch in ("stock", "price")]
    assert Counter(calls) == Counter((p, False) for p in paths)
    if pressure:
        assert 0 < len(lines) < 3 * count
        return
    assert len(lines) == (3 * count if expected else 0), len(lines)
    assert not any(b"SECRET" in line for line in lines)
    if expected:
        rows = [json.loads(line) for line in lines]
        assert len({r["span_id"] for r in rows}) == len(rows)
        seen = []
        for r in rows:
            a = r["attributes"]
            assert r["service.name"] == "service-a" and r["outcome"] == "response"
            assert a["http.request.method"] == "GET"
            if r["kind"] == "SERVER":
                path = a["url.path"]
                i = int(path.split("/")[-1])
                assert r["trace_id"] == f"{max(i,1):032x}" and r["parent_span_id"] == f"{i+1:016x}"
                assert a["http.request.header.content-type"] == ["text/plain"]
            else:
                assert r["kind"] == "CLIENT" and "parent_span_id" not in r
                assert a["url.full"].startswith(base + "/")
                path = a["url.full"][len(base):]
                assert a["http.response.header.content-type"] == ["text/plain"]
            error = path.startswith("/price/")
            assert a["http.response.status_code"] == (503 if error else 200)
            assert r["status"] == ("ERROR" if error else "UNSET")
            seen.append(path)
        assert Counter(seen) == Counter(paths + [f"/orders/{i}" for i in range(count)])
    times.sort()
    measures = [times[math.ceil(size * p / 100) - 1] for p in (50, 95, 99)]
    return [*measures, cpu - cpu0, rss]


async def main():
    for variant in VARIANTS:
        for size in (1, 100):
            for enabled in (False, True):
                await aio.wait_for(run(variant, enabled, size), 35)
            print("ok", variant, size, "control + preload")
    await run("ordinary", True, 1, high=True)
    print("ok high fd")
    await aio.wait_for(run("ordinary", True, 1100, pressure=True), 30)
    print("ok blocked stderr, 1100 responses, overflow reported")
    samples = {False: [], True: []}
    for trial in range(6):
        for enabled in (bool(trial % 2), not bool(trial % 2)):
            result = await aio.wait_for(run("ordinary", enabled, 3000, bench=True), 60)
            samples[enabled].append(result)
            print("trial", trial, enabled, result)
    for enabled, rows in samples.items():
        print("median", enabled, [statistics.median(c) for c in zip(*rows)])


if __name__ == "__main__":
    aio.run(main())
