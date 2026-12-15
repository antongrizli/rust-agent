"""Exercise the steady fixture with a disposable loopback OTLP collector."""
import csv
import http.client
import http.server
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time

OUT = Path("/out")
MODE = sys.argv[1]
RATE = int(sys.argv[2])
SECONDS = {"baseline": 300, "instrumented": 300, "soak": 300, "smoke": 12}.get(MODE, 5)
OUTAGES = {"soak": [(45, 5), (105, 15), (180, 60)], "smoke": [(3, 2)]}
START = time.monotonic()
EVENTS = (OUT / "events.jsonl").open("w", buffering=1)


def elapsed():
    return round(time.monotonic() - START, 4)


def log(name, **fields):
    event = json.dumps(dict(t=elapsed(), event=name, **fields))
    print(event, file=EVENTS)
    print(event)


class Receiver(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/v1/traces":
            if self.server.delay:
                self.server.delay = False
                log("hold_response")
                time.sleep(0.5)
            self.server.spans += data.count(b'"spanId":')
            self.server.http += data.count(b'"kind":2,') + data.count(b'"kind":3,')
            self.server.requests += 1
            if self.server.first:
                self.server.first = False
                log("first_batch", http=self.server.http)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


def listen(previous=None):
    server = http.server.HTTPServer(("127.0.0.1", 14318), Receiver)
    server.requests = previous.requests if previous else 0
    server.http = previous.http if previous else 0
    server.spans = previous.spans if previous else 0
    server.first = True
    server.delay = False
    if previous:
        log("up", http=server.http)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    return server


def stop(server):
    server.shutdown()
    server.server_close()
    log("down", http=server.http)


def sample(pid):
    directory = Path("/proc") / str(pid)
    status = (directory / "status").read_text()
    ticks = sum(map(int, (directory / "stat").read_text().split()[13:15]))
    return [
        int(status.split("VmRSS:")[1].split()[0]),
        int(status.split("Threads:")[1].split()[0]),
        len(list((directory / "fd").iterdir())),
        ticks / os.sysconf("SC_CLK_TCK"),
    ]


def probe(tick):
    key = str(1_000_000_000 + tick)
    conn = http.client.HTTPConnection("127.0.0.1", 19081, timeout=1)
    try:
        conn.request("GET", "/a/" + key)
        response = conn.getresponse()
        return response.status == 200 and response.read() == key.encode()
    except (OSError, http.client.HTTPException) as exc:
        log("probe_error", error=str(exc))
        return False
    finally:
        conn.close()


def main():
    global START
    schedule = list(OUTAGES.get(MODE, []))
    if MODE == "offline":
        schedule.append((SECONDS - 2, 60))
    sink = listen()
    env = os.environ.copy()
    if MODE != "soak":
        env["STEADY_SHUTDOWN_FILE"] = "/tmp/stop"
    baseline = MODE == "baseline"
    command = [
        "/agent/rust-agent-run", "--service", "steady", "--meta-out", "/out/meta.json",
        "--tokio-corr", "auto", "--exporter", "otlp", "--otlp-endpoint",
        "http://127.0.0.1:14318/v1/traces", "--", "/tmp/steady",
    ]
    runner = subprocess.Popen(command[-1:] if baseline else command, stdout=subprocess.PIPE, stderr=(OUT / "runner.err").open("w"), env=env)
    assert runner.stdout.readline().strip() == b"ready"
    pid = int(subprocess.check_output(["pgrep", "-fx", "/tmp/steady"]))
    monitor = (OUT / "monitor.csv").open("w", buffering=1)
    writer = csv.writer(monitor)
    writer.writerow(["t", "online", "http", "spans", "batches", "probe_ms", "probe_ok"] +
                    [p + "_" + k for p in ["app", "runner"]
                     for k in ["rss_kib", "threads", "fds", "cpu_s"]])
    START = time.monotonic()
    log("start", app=pid, runner=runner.pid, seconds=SECONDS, rate=RATE, mode=MODE)
    log("up", http=0)
    load = subprocess.Popen(["/tmp/paced", str(SECONDS), "16", str(RATE)],
                            stdout=(OUT / "load.csv").open("w"))
    resume = None
    delay_pending = MODE == "delayed"
    checks = errors = 0
    while load.poll() is None:
        if elapsed() > SECONDS + 15:
            raise TimeoutError("load generator did not stop")
        if schedule and elapsed() >= schedule[0][0]:
            _, delay = schedule.pop(0)
            stop(sink)
            resume = elapsed() + delay
        if resume is not None and elapsed() >= resume:
            sink = listen(sink)
            resume = None
        if delay_pending and elapsed() >= SECONDS - 0.1:
            sink.delay = True
            delay_pending = False
        if elapsed() >= checks:
            stamp = elapsed()
            ok = probe(checks)
            checks += 1
            errors += int(not ok)
            writer.writerow([stamp, int(resume is None), sink.http, sink.spans, sink.requests,
                             round((elapsed() - stamp) * 1000, 2), int(ok)] +
                            sample(pid) + ([0] * 4 if baseline else sample(runner.pid)))
        time.sleep(0.01)
    log("load_end", rc=load.returncode, checks=checks, probe_errors=errors)
    if MODE == "soak":
        time.sleep(1)
    end = elapsed()
    if MODE == "soak":
        os.kill(pid, signal.SIGTERM)
    else:
        Path("/tmp/stop").touch()
    rc = runner.wait(timeout=12)
    log("exit", rc=rc, shutdown_s=round(elapsed() - end, 4), http=sink.http, spans=sink.spans)
    assert load.returncode == 0 and rc == (143 if MODE == "soak" else 0)
    assert errors == 0
    with (OUT / "load.csv").open() as stream:
        rows = list(csv.reader(stream))
    assert rows and sum(int(row[3]) for row in rows) == 0
    if baseline:
        assert sink.requests == 0
        log("summary", requests=sum(int(row[2]) for row in rows))
        return
    meta = json.loads((OUT / "meta.json").read_text())
    assert meta["sensors"]["tokio_corr"] == "enabled"
    assert not schedule and (MODE == "offline" or resume is None)
    assert sink.requests > 0 and not sink.first
    if MODE == "delayed":
        assert not sink.delay and not delay_pending
    requests = sum(int(row[2]) for row in rows)
    expected = 3 * (requests + checks)
    log("summary", requests=requests, expected_http=expected, http_gap=expected - sink.http,
        export=meta["export_stats"], capture=meta["capture_stats"])
    if MODE in ("clean", "delayed"):
        assert expected == sink.http, "incomplete HTTP drain"
        assert meta["export_stats"]["enqueued"] == sink.spans


if __name__ == "__main__":
    main()
