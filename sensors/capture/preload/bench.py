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
import tempfile
from sessions import Session

LIB = "/target/stage2/release/librust_agent_preload.so"
VARIANTS = ["ordinary", "debug-bin", "dynamic", "lto", "stripped", "static"]


def usage(pid):
    proc = Path("/proc") / str(pid)
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    cpu_ms = (int(fields[11]) + int(fields[12])) * 1000 / os.sysconf("SC_CLK_TCK")
    rss = int((proc / "status").read_text().split("VmHWM:")[1].split()[0])
    return cpu_ms, rss


async def run(variant, preload, size, high=False, bench=False, pressure=False,
              profile=None, config=None, overrides=None, check_logs=False, reader_delay=0, export_stats=None, library=LIB, soak=False):
    calls, lines, diagnostics = [], [], []
    cfg = json.loads(Path(__file__).with_name("agent.json").read_text())
    if config:
        cfg.update(config)
    sensors = cfg["sensors"]
    wants_metrics = cfg["runtime"]["metrics_interval_ms"] > 0
    snapshots = []
    active = cfg["enabled"] and cfg["sample_rate"] > 0
    units = (int(sensors["http_server"]) + 2 * sensors["http_client"]) if active else 0
    partial = 0 < cfg["sample_rate"] < 1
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
            env.update(LD_PRELOAD=library, RUST_AGENT_CONFIG="/src/sensors/capture/preload/agent.json")
            if pressure:
                env.update(RUST_AGENT_LOGGING="exporter", RUST_AGENT_LOG_OUTPUT="stderr")
            if config:
                f = tempfile.NamedTemporaryFile(mode="w")
                json.dump(cfg, f)
                f.flush()
                env["RUST_AGENT_CONFIG"] = f.name
            env.update(overrides or {})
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
                if b"event=queue_lost " in line and pressure:
                    recorded.set()
                    continue
                if line.startswith(b"{"):
                    if wants_metrics and b'"type":"metrics"' in line:
                        snapshots.append(json.loads(line))
                        continue
                    lines.append(line)
                    if reader_delay and len(lines) % 32 == 0:
                        await aio.sleep(reader_delay)
                    if len(lines) == units * count:
                        recorded.set()
                else:
                    diagnostics.append(line)

        reader_task = aio.create_task(drain())
        session = Session(profile, proc.pid) if profile else None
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
            if session:
                await session.start()
            cpu0, _ = usage(proc.pid)
            times = []
            batch = 10 if bench or pressure else size
            checkpoint = 0
            for offset in range(warm, count, batch):
                times.extend(await aio.gather(*(get(i) for i in range(offset, offset + batch))))
                done = offset + batch
                if soak and (done - warm) % 10000 == 0:
                    # Sample only after the exporter has drained. Bound the reader's memory.
                    for _ in range(250):
                        if snapshots:
                            agent = snapshots[-1]["agent"]
                            if agent["exported"] == 3 * done and len(lines) == 3 * (done - checkpoint):
                                break
                        await aio.sleep(.02)
                    else:
                        raise TimeoutError(f"export stalled at {done}")
                    assert agent["created"] == agent["exported"]
                    assert not any(agent[k] for k in ("queue_lost", "queue_size", "field_bytes",
                                                       "export_failed", "parse_stops"))
                    assert not any(b"SECRET" in line for line in lines)
                    assert len(calls) == 2 * (done - checkpoint)
                    status = Path(f"/proc/{proc.pid}/status").read_text()
                    rss_now = int(status.split("VmRSS:")[1].split()[0])
                    print(json.dumps(dict(requests=done, rss_kib=rss_now, tracked=agent["tracked"],
                                          live_bytes=agent["alloc_profile"]["live"],
                                          exported=agent["exported"])), flush=True)
                    checkpoint = done
                    lines.clear()
                    calls.clear()
                    snapshots.clear()
            if soak:
                assert checkpoint == count and not diagnostics
                return
            release.set()
            if expected and units and not partial:
                await aio.wait_for(recorded.wait(), 5)
            if session:
                session.stop()
            cpu, rss = usage(proc.pid)
            if wants_metrics:
                for _ in range(100):
                    if (snapshots and snapshots[-1]["http.server"]["request.duration_ns"]["count"] == count
                            and (export_stats is None or snapshots[-1]["agent"]["exported"] == len(lines))):
                        break
                    await aio.sleep(.02)
            if config or check_logs:
                await aio.sleep(.15)
        finally:
            release.set()
            if session:
                await session.finish()
            if proc.returncode is None:
                proc.terminate()
            await proc.wait()
            await reader_task
            if check_logs == "stdout":
                diagnostics.extend((await proc.stdout.read()).splitlines())
            if config and preload:
                f.close()
    if check_logs:
        assert diagnostics and all(b"component=http_server " in l and b"SECRET" not in l for l in diagnostics)
    else:
        assert not diagnostics, diagnostics[:2]
    if wants_metrics:
        last = snapshots[-1]
        assert last["http.server"]["request.duration_ns"]["count"] == count
        assert last["http.client"]["request.duration_ns"]["count"] == 2 * count
        assert last["http.client"]["errors"] == count
        assert last["agent"]["queue_lost"] == 0
        if export_stats is not None:
            assert last["agent"]["exported"] == len(lines)
            export_stats.update(last["agent"])
        if profile:
            (profile / "metrics.json").write_text(json.dumps(last, indent=2) + "\n")
    paths = [f"/{branch}/{i}" for i in range(count) for branch in ("stock", "price")]
    assert Counter(calls) == Counter((p, False) for p in paths)
    if pressure:
        assert 0 < len(lines) < 3 * count
        return
    if partial:
        assert 0 < len(lines) < units * count
    else:
        assert len(lines) == (units * count if expected else 0), len(lines)
    assert not any(b"SECRET" in line for line in lines)
    if expected:
        rows = [json.loads(line) for line in lines]
        assert len({r["span_id"] for r in rows}) == len(rows)
        seen = []
        for r in rows:
            a = r["attributes"]
            assert r["service.name"] == "service-a" and r["outcome"] == "response"
            assert a["http.request.method"] == "GET"
            assert a["http.request.body.size"] == 0
            assert a["http.response.body.size"] == (7 if r["kind"] == "SERVER" else 0)
            assert a["network.local.address"] == a["network.peer.address"] == "127.0.0.1"
            assert a["network.protocol.name"] == "http" and a["network.transport"] == "tcp"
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
        wanted = (paths if sensors["http_client"] else []) + (
            [f"/orders/{i}" for i in range(count)] if sensors["http_server"] else [])
        if partial:
            assert Counter(seen) <= Counter(wanted)
        elif active:
            assert Counter(seen) == Counter(wanted)
    times.sort()
    measures = [times[math.ceil(size * p / 100) - 1] for p in (50, 95, 99)]
    if profile:
        summary = dict(requests=size, warmup=warm, total_spans=len(lines), peak_rss_kib=rss,
                       cpu_ms=cpu-cpu0, p50_ms=measures[0], p95_ms=measures[1], p99_ms=measures[2])
        (profile / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return [*measures, cpu - cpu0, rss]


async def main():
    if sys.argv[1:] == ["--soak"]:
        await run("ordinary", True, 600000, bench=True, soak=True,
                  library="/target/alloc-profile/release/librust_agent_preload.so",
                  config={"runtime": {"metrics_interval_ms": 100}})
        return
    if sys.argv[1:] in (["--io-profile"], ["--alloc-profile"]):
        feature = sys.argv[1][2:]
        for rate in (1, .1, 0):
            stats = {}
            await run("ordinary", True, 6000, bench=True, export_stats=stats,
                      library=f"/target/{feature}/release/librust_agent_preload.so",
                      config={"sample_rate": rate, "runtime": {"metrics_interval_ms": 100}})
            print(json.dumps(dict(rate=rate, **stats[feature.replace("-", "_")])))
        return
    if len(sys.argv) == 3 and sys.argv[1] in ("--compare", "--compare-sample10"):
        cfg = {"sample_rate": .1} if sys.argv[1] == "--compare-sample10" else None
        modes = [("control", None), ("before", sys.argv[2]), ("after", LIB)]
        for trial in range(6):
            order = modes[trial % 3:] + modes[:trial % 3]
            for label, library in (order if trial < 3 else reversed(order)):
                measures = await run("ordinary", bool(library), 3000, bench=True,
                                     library=library, config=cfg if library else None)
                print(json.dumps(dict(trial=trial, mode=label, measures=measures)))
        return
    if sys.argv[1:] == ["--transport"]:
        # Bound the entire burst below queue capacity to isolate writer stalls.
        for delay in (0, .01):
            stats = {}
            measures = await run("ordinary", True, 600, bench=True, reader_delay=delay,
                                 config={"runtime": {"metrics_interval_ms": 100, "profile_export": True}},
                                 export_stats=stats)
            print(json.dumps(dict(delay_ms_per_32=delay * 1000, measures=measures, agent=stats)))
        return
    if len(sys.argv) > 1:
        for mode in ("control", "full", "sample10", "metrics_only", "metrics10", "export_profile"):
            cfg = {"sample_rate": .1} if mode == "sample10" else None
            if mode.startswith("metrics"):
                cfg = {"sample_rate": 0 if mode == "metrics_only" else .1,
                       "runtime": {"metrics_interval_ms": 250}}
            if mode == "export_profile":
                cfg = {"runtime": {"metrics_interval_ms": 250, "profile_export": True}}
            print(mode, await run("ordinary", mode != "control",
                                  int(os.getenv("PROFILE_REQUESTS", "6000")), bench=True,
                                  profile=Path(sys.argv[1]) / mode,
                                  config=cfg))
        return
    for variant in VARIANTS:
        for size in (1, 100):
            for enabled in (False, True):
                await aio.wait_for(run(variant, enabled, size), 35)
            print("ok", variant, size, "control + preload")
    await run("ordinary", True, 100, config={"sample_rate": 0, "runtime": {"metrics_interval_ms": 100}})
    print("ok 100 SERVER + 200 CLIENT with zero spans")
    await run("ordinary", True, 1, high=True)
    print("ok high fd")
    await aio.wait_for(run("ordinary", True, 1100, pressure=True), 30)
    print("ok blocked stderr, 1100 responses, overflow reported")
    for cfg in [{"enabled": False}, {"sample_rate": 0}, {"sample_rate": .5},
                {"sensors": {"http_client": False, "http_server": True}},
                {"sensors": {"http_client": True, "http_server": False}}]:
        await run("ordinary", True, 50, config=cfg)
    await run("ordinary", True, 3, overrides={"RUST_AGENT_LOGGING": "http_server, exporter",
              "RUST_AGENT_LOG_OUTPUT": "stderr"}, check_logs=True)
    await run("ordinary", True, 3, config={"logging": {"components": ["http_server"],
              "output": "stdout"}}, check_logs="stdout")
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "sensor.log"
        cfg = {"logging": {"components": ["http_client"], "path": str(path),
                           "max_bytes": 320, "max_files": 3}}
        await run("ordinary", True, 10, config=cfg)
        first = path.read_bytes()
        await run("ordinary", True, 10, config=cfg)
        assert first == path.read_bytes() and len(list(Path(td).iterdir())) == 3
        for file in Path(td).iterdir():
            data = file.read_bytes()
            assert 0 < len(data) <= 320 and b"SECRET" not in data
            assert all(b"component=http_client " in line for line in data.splitlines())
    print("ok config, sensor selection, sampling, stdout/stderr and file rotation")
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
