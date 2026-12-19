"""Loopback Chat Completions with a real Goose developer shell."""
import json
import os
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from verify_jaeger_v2 import parse_jaeger_v3_ndjson

service = "goose-chat-" + str(time.time_ns())
collector = os.environ.get("COLLECTOR", "127.0.0.1")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"data":[{"id":"gpt-4o","object":"model"}]}')

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert self.path == "/v1/chat/completions" and req["stream"]
        self.server.requests += 1
        names = [tool["function"]["name"] for tool in req.get("tools", [])]
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()

        def event(choices, **extra):
            chunk = dict(id="chatcmpl-lab", object="chat.completion.chunk", created=1,
                         model="gpt-4o", choices=choices, **extra)
            self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
            self.wfile.flush()

        time.sleep(0.025)
        if "shell" in names and not self.server.called:
            self.server.called = True
            args = json.dumps({"command": "sleep 0.4; printf GOOSE_LAB_OK; exit 7"})
            call = dict(index=0, id="call_lab", type="function",
                        function=dict(name="shell", arguments=args))
            delta = dict(role="assistant", tool_calls=[call])
            reason = "tool_calls"
        else:
            delta = dict(role="assistant", content="GOOSE_FINAL_OK")
            reason = "stop"
        event([dict(index=0, delta=delta, finish_reason=None)])
        event([dict(index=0, delta={}, finish_reason=reason)])
        event([], usage=dict(prompt_tokens=14, completion_tokens=5, total_tokens=19))
        self.wfile.write(b"data: [DONE]\n\n")


server = HTTPServer(("127.0.0.1", 8765), Handler)
server.requests = 0
server.called = False
threading.Thread(target=server.serve_forever, daemon=True).start()
print("Service", service)
run = subprocess.run([
    "/agent/rust-agent-run", "--service", service, "--meta-out", "/results/meta.json",
    "--exporter", "otlp", "--otlp-endpoint", f"http://{collector}:4318/v1/traces",
    "--", "/usr/local/bin/goose", "run", "--no-session", "--no-profile",
    "--with-builtin", "developer", "--text", "Run the shell command and report the result.",
], env=dict(os.environ, OPENAI_HOST="http://127.0.0.1:8765", OPENAI_API_KEY="fixture-key",
            GOOSE_PROVIDER="openai", GOOSE_MODEL="gpt-4o", GOOSE_MODE="auto"),
    capture_output=True, timeout=60, check=True)
assert server.called and b"GOOSE_FINAL_OK" in run.stdout
assert b"Command exited with code 7" in run.stdout
meta = json.loads(Path("/results/meta.json").read_text())
assert not meta["export_stats"]["dropped"] and not meta["export_stats"]["errors"]
now = datetime.now(UTC)
query = urllib.parse.urlencode({
    "query.service_name": service, "query.search_depth": 500,
    "query.start_time_min": (now - timedelta(minutes=2)).isoformat(),
    "query.start_time_max": (now + timedelta(minutes=1)).isoformat(),
})
for _ in range(40):
    with urllib.request.urlopen(f"http://{collector}:16686/api/v3/traces?{query}", timeout=3) as response:
        raw = response.read().decode()
    assert all(s not in raw for s in ("fixture-key", "GOOSE_LAB_OK", "GOOSE_FINAL_OK", "sleep 0.4"))
    traces = parse_jaeger_v3_ndjson(raw) if raw.strip() else {}
    if sum(map(len, traces.values())) >= meta["spans_exported"]:
        break
    time.sleep(0.25)
Path("/results/jaeger.json").write_text(json.dumps(traces, indent=2))
(spans,) = traces.values()
index = {s["spanId"]: s for s in spans}
assert len(index) == len(spans) == meta["spans_exported"]
(root,) = [s for s in spans if not s.get("parentSpanId")]
assert root["name"] == "cli.run"


def attrs(span):
    return {a["key"]: next(iter(a["value"].values())) for a in span["attributes"]}


def parent(span):
    return index[span["parentSpanId"]]


for span in spans:
    current = span
    for _ in range(len(spans)):
        if current is root:
            break
        current = parent(current)
    assert current is root
chats = [s for s in spans if s["name"] == "chat gpt-4o"]
assert len(chats) == server.requests
for chat in chats:
    assert parent(chat)["name"] == "POST /v1/chat/completions"
    assert parent(parent(chat)) is root
    a = attrs(chat)
    assert "error.type" not in a and a["gen_ai.request.model"] == a["gen_ai.response.model"] == "gpt-4o"
    assert [int(a["gen_ai.usage." + k + "_tokens"]) for k in ("input", "output", "total")] == [14, 5, 19]
    if not int(a["agent.gen_ai.tool_calls"]):
        assert float(a["agent.gen_ai.ttft_ms"]) >= 20
    print("Chat", a)
(tool,) = [s for s in spans if s["name"] == "tool.call shell"]
(command,) = [s for s in spans if s["name"] == "command.exec"]
assert parent(command) is tool and parent(tool) in chats
ms = (int(command["endTimeUnixNano"]) - int(command["startTimeUnixNano"])) / 1e6
assert ms >= 390 and int(attrs(command)["process.exit.code"]) == 7
assert command["status"]["code"] == 2 and int(attrs(root)["process.exit.code"]) == 0
print("Execution", ms, attrs(command))
print("Verified", next(iter(traces)), len(spans), "spans")
