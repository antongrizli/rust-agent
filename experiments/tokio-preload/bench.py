"""Interleaved process-level benchmark on the cancellation fixture."""
import os
import random
import resource
import statistics
import subprocess
import time

modes = ["baseline", "scalar", "batch"]
samples = {mode: [] for mode in modes}
rng = random.Random(7)


def cpu():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


for iteration in range(32):
    rng.shuffle(modes)
    for mode in modes:
        env = os.environ.copy()
        env.pop("LD_PRELOAD", None)
        if mode != "baseline":
            env["LD_PRELOAD"] = f"/tmp/{mode}.so"
        start = time.perf_counter()
        before = cpu()
        result = subprocess.run(["/tmp/app"], env=env, stderr=subprocess.PIPE,
                                check=True, timeout=15)
        wall = time.perf_counter() - start
        used = cpu() - before
        events = [line.split() for line in result.stderr.splitlines()
                  if line.startswith((b"out /slow/", b"out /retry/"))]
        if mode != "baseline":
            assert len(events) == 240
            subprocess.run(["python3", "check.py", "release", "cancel"],
                           input=result.stderr, check=True, stdout=subprocess.DEVNULL)
        if iteration >= 2:
            samples[mode].append((1000 * wall, 1000 * used,
                                  sum(int(e[-1]) for e in events) / 240))

for mode in ("baseline", "scalar", "batch"):
    wall, used, reads = map(statistics.median, zip(*samples[mode]))
    print(f"{mode}: wall_ms={wall:.2f} cpu_ms={used:.2f} reads_per_attempt={reads:.2f}")
