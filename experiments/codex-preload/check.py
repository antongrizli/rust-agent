"""Exercise the real CLI against a loopback Responses API fixture."""
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Responses(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/v1/responses":
            self.send_error(404)
            return
        self.rfile.read(int(self.headers["Content-Length"]))
        self.server.traceparent = self.headers.get("traceparent")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        message = {
            "id": "msg_1", "role": "assistant", "type": "message",
            "content": [{"type": "output_text", "text": "LOCAL_OK"}],
        }
        response = {
            "id": "resp_1", "status": "completed", "output": [message],
            "usage": {"input_tokens": 7, "output_tokens": 2, "total_tokens": 9},
        }
        for event in [
            {"type": "response.created", "response": {"id": "resp_1"}},
            {"type": "response.output_item.done", "output_index": 0, "item": message},
            {"type": "response.completed", "response": response},
        ]:
            self.wfile.write(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode())


server = ThreadingHTTPServer(("127.0.0.1", 8765), Responses)
threading.Thread(target=server.serve_forever, daemon=True).start()
Path("rust-agent.json").write_text(json.dumps({
    "exporter": {"kind": "jsonl", "jsonl_path": "/results/spans.jsonl"}
}))
static = sys.argv[1] == "static"
env = dict(os.environ, OTEL_SERVICE_NAME="codex")
launcher = []
if static:
    launcher = ["/opt/rust-agent/rust-agent-run", "--"]
else:
    env["LD_PRELOAD"] = "/opt/rust-agent/libagent_auto.so"
result = subprocess.run(
    launcher + [
        "/usr/local/bin/codex", "exec", "--ephemeral", "--skip-git-repo-check", "-m", "gpt-5.4",
        "-c", 'model_provider="lab"',
        "-c", 'model_providers.lab={name="Lab",base_url="http://127.0.0.1:8765/v1",wire_api="responses"}',
        "Say LOCAL_OK",
    ],
    env=env,
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=45,
)
Path("codex.stderr.log").write_text(result.stderr)
if result.returncode:
    raise RuntimeError(result.stderr)
print(result.stdout)
if "LOCAL_OK" not in result.stdout:
    raise RuntimeError("Missing fixture response")

reports = [json.loads(line) for line in result.stderr.splitlines() if line.startswith('{"agent_runner":')]
strategy = "static_memfd" if static else "ld_preload"
if not any(strategy in report["strategies"] and
           (static or report["startup"] == "ld_preload") for report in reports):
    raise RuntimeError(f"Missing {strategy} startup report")
spans = [json.loads(line) for line in Path("spans.jsonl").read_text().splitlines()]
for span in spans:
    attrs = span["attributes"]
    if (span["kind"] == "CLIENT" and attrs.get("http.request.method") == "POST"
            and attrs.get("url.path") == "/v1/responses"
            and attrs.get("http.response.status_code") == 200):
        print(json.dumps(span))
        break
else:
    raise RuntimeError("Missing successful POST /v1/responses client span")

expected = f"00-{span['trace_id']}-{span['span_id']}-01"
if server.traceparent != expected:
    raise RuntimeError(f"Expected {expected}, received {server.traceparent}")
root, = [s for s in spans if not s.get("parent_span_id")]
if root["name"] != "cli.run" or any(
    s["trace_id"] != root["trace_id"] or s["parent_span_id"] != root["span_id"]
    for s in spans if s is not root
):
    raise RuntimeError("Unexpected CLI hierarchy")
print(f"Verified {len(spans)} spans and matching traceparent")
