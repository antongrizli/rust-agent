"""Profile only the fixture child. No changes to the host's perf policy."""
import asyncio as aio
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import time


def snapshot(pid):
    proc = Path("/proc") / str(pid)
    stat = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    threads = {}
    for task in (proc / "task").iterdir():
        cpu, wait, slices = map(int, (task / "schedstat").read_text().split())
        threads[task.name] = ((task / "comm").read_text().strip(), cpu, wait, slices)
    return time.monotonic_ns(), int(stat[7]), int(stat[9]), threads


class Session:
    def __init__(self, path, pid):
        self.path, self.pid = path, pid
        self.proc = None
        self.path.mkdir(parents=True, exist_ok=False)

    async def start(self):
        if shutil.which("perf"):
            with (self.path / "perf.log").open("w") as log:
                self.proc = await aio.create_subprocess_exec(
                    "perf", "record", "-e", "cpu-clock:u", "-F", os.getenv("PROFILE_HZ", "99"),
                    "--call-graph", "dwarf,4096", "-p", str(self.pid),
                    "-o", str(self.path / "perf.data"), stderr=log)
            await aio.sleep(.25)
        self.initial = snapshot(self.pid)

    def stop(self):
        end, minor, major, threads = snapshot(self.pid)
        start, minor0, major0, before = self.initial
        rows = []
        for tid, (name, cpu, wait, slices) in threads.items():
            _, c, w, n = before.get(tid, ("", 0, 0, 0))
            rows.append(dict(name=name, cpu_ms=(cpu-c)/1e6, runnable_wait_ms=(wait-w)/1e6,
                             slices=slices-n))
        result = dict(elapsed_ms=(end-start)/1e6, minor_faults=minor-minor0,
                      major_faults=major-major0, threads=rows)
        (self.path / "sched.json").write_text(json.dumps(result, indent=2) + "\n")

    async def finish(self):
        if self.proc is None:
            print(self.path, "perf unavailable")
            return
        if self.proc.returncode is None:
            self.proc.send_signal(signal.SIGINT)
        await self.proc.wait()
        data = self.path / "perf.data"
        if data.is_file() and data.stat().st_size:
            with (self.path / "report.txt").open("w") as report:
                subprocess.run(["perf", "report", "--stdio", "--no-children", "-i", data],
                               stdout=report, check=True)
        else:
            print(self.path, "no perf samples", (self.path / "perf.log").read_text().strip())
