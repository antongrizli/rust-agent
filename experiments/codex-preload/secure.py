"""Loopback TLS Responses API for the unmodified Linux Codex CLI."""

import base64
import hashlib
import json
import os
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import zlib
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from verify_jaeger_v2 import parse_jaeger_v3_ndjson

mode = sys.argv[1]
commands = mode == "commands"
count = 0
compress = mode == "deflate" or commands
ws = mode == "wss" or compress
sent, received = [], []


def events(warmup=False):
    global count
    if commands and not warmup and count < 2:
        count += 1
        args = {"cmd": f"sleep 0.45; printf TEST_SECRET; exit {7 if count == 2 else 0}"}
        item = {
            "type": "custom_tool_call", "name": "exec",
            "call_id": f"cid_{count}", "id": f"ct_{count}",
            "input": f"text(await tools.exec_command({json.dumps(args)}))",
        }
        response = {"id": f"resp_cmd_{count}", "status": "completed", "output": [item]}
        yield {"type": "response.created", "response": {"id": response["id"]}}
        yield {"type": "response.output_item.done", "output_index": 0, "item": item}
        yield {"type": "response.completed", "response": response}
        return
    message = {
        "id": "msg_1",
        "role": "assistant",
        "type": "message",
        "content": [{"type": "output_text", "text": "LOCAL_OK"}],
    }
    response = {
        "id": "resp_warm" if warmup else "resp_1",
        "model": "gpt-5.4-test",
        "status": "completed",
        "output": [] if warmup else [message],
        "usage": {"input_tokens": 7, "output_tokens": 2, "total_tokens": 9},
    }
    yield {"type": "response.created", "response": {"id": response["id"]}}
    if not warmup:
        time.sleep(0.025)
        yield {
            "type": "response.output_text.delta",
            "delta": "LOCAL_OK",
            "item_id": "msg_1",
            "output_index": 0,
            "content_index": 0,
        }
        if not commands:
            yield {
                "type": "response.output_item.added",
                "output_index": 1,
                "item": {
                    "id": "fc_test",
                    "type": "function_call",
                    "call_id": "call_test",
                    "name": "lookup",
                    "arguments": "TEST_SECRET",
                },
            }
        yield {"type": "response.output_item.done", "output_index": 0, "item": message}
    yield {"type": "response.completed", "response": response}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        print("POST", self.path, self.connection.cipher())
        if ws or self.path != "/v1/responses":
            return self.send_error(400)
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Connection", "close")
        self.end_headers()
        for event in events():
            self.wfile.write(
                f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode()
            )

    def do_GET(self):
        print("GET", self.path, self.connection.cipher())
        key = self.headers["Sec-WebSocket-Key"]
        if not key:
            self.send_response(200)
            self.send_header("Content-Length", "13")
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"models":[]}')
            return
        accept = hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
        ).digest()
        self.send_response(101)
        if compress:
            assert "permessage-deflate" in self.headers["Sec-WebSocket-Extensions"]
            self.send_header("Sec-WebSocket-Extensions", "permessage-deflate")
            decoder = zlib.decompressobj(-15)
            encoder = zlib.compressobj(wbits=-15)
        self.send_header("Connection", "Upgrade")
        self.send_header("Upgrade", "websocket")
        self.send_header("Sec-WebSocket-Accept", base64.b64encode(accept).decode())
        self.end_headers()
        self.close_connection = True
        while True:
            header = self.rfile.read(2)
            if not header or header[0] & 15 == 8:
                return
            size = header[1] & 127
            if size > 125:
                size = int.from_bytes(self.rfile.read(2 if size == 126 else 8), "big")
            assert size < 2**22 and header[1] & 128
            mask = self.rfile.read(4)
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(size)))
            if compress:
                assert header[0] & 64
                data = decoder.decompress(data + b"\x00\x00\xff\xff")
            req = json.loads(data)
            sent.append(size)
            for event in events(req.get("generate") is False):
                data = json.dumps(event).encode()
                if compress:
                    data = (encoder.compress(data) + encoder.flush(zlib.Z_SYNC_FLUSH))[
                        :-4
                    ]
                received.append(len(data))
                length = (
                    bytes([len(data)])
                    if len(data) < 126
                    else struct.pack("!BH", 126, len(data))
                )
                self.wfile.write(bytes([0xC1 if compress else 0x81]) + length + data)


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, stderr=subprocess.DEVNULL)


openssl(
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-days",
    "1",
    "-subj",
    "/CN=Lab",
    "-keyout",
    "ca.key",
    "-out",
    "ca.pem",
)
openssl(
    "req",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-subj",
    "/CN=localhost",
    "-keyout",
    "server.key",
    "-out",
    "server.csr",
)
Path("ext").write_text(
    "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n"
)
openssl(
    "x509",
    "-req",
    "-in",
    "server.csr",
    "-CA",
    "ca.pem",
    "-CAkey",
    "ca.key",
    "-days",
    "1",
    "-extfile",
    "ext",
    "-out",
    "server.pem",
)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("server.pem", "server.key")
server = ThreadingHTTPServer(("127.0.0.1", 8765), Handler)
server.socket = ctx.wrap_socket(server.socket, server_side=True)
threading.Thread(target=server.serve_forever, daemon=True).start()
provider = (
    'model_providers.lab={name="Lab",base_url="https://127.0.0.1:8765/v1",wire_api="responses",supports_websockets='
    + str(ws).lower()
    + ",request_max_retries=0,stream_max_retries=0}"
)
out = Path("/results") / mode
out.mkdir(exist_ok=True)
cmd = [
    "/opt/rust-agent/rust-agent-run",
    "--service",
    "codex-" + mode,
    "--meta-out",
    str(out / "meta.json"),
    "--exporter",
    "otlp",
    "--otlp-endpoint",
    "http://127.0.0.1:4318/v1/traces",
    "--",
    "/usr/local/bin/trace-client",
    "exec",
    "--ephemeral",
    "--skip-git-repo-check",
    "-m",
    "gpt-5.4",
    "-c",
    'model_provider="lab"',
    "-c",
    provider,
    "Reply LOCAL_OK",
]
if commands:
    cmd[cmd.index("-m"):cmd.index("-c")] = [
        "--json", "-s", "danger-full-access", "-m", "gpt-6.3-astra",
        "--enable", "code_mode", "--enable", "code_mode_only",
        "--enable", "code_mode_only_strict_3p_tools",
    ]
result = subprocess.run(
    cmd,
    env=dict(
        os.environ, CODEX_CA_CERTIFICATE="/tmp/ca.pem", SSL_CERT_FILE="/tmp/ca.pem"
    ),
    capture_output=True,
    timeout=60,
    check=True,
)
if commands:
    events_seen = [json.loads(line) for line in result.stdout.splitlines()]
    completed = [e["item"] for e in events_seen if e["type"] == "item.completed"]
    assert completed[-1]["text"] == "LOCAL_OK"
    assert [i["exit_code"] for i in completed if i["type"] == "command_execution"] == [0, 7], completed
else:
    assert result.stdout.strip() == b"LOCAL_OK"
if ws:
    assert sent and received
(out / "frames.json").write_text(json.dumps({"sent": sent, "received": received}))
report = json.loads((out / "meta.json").read_text())
print(report["export_stats"], sent, received)
assert report["spans_exported"] > 1 and not report["export_stats"]["errors"]
assert not report["export_stats"]["dropped"]
now = datetime.now(UTC)
query = urllib.parse.urlencode(
    {
        "query.service_name": "codex-" + mode,
        "query.start_time_min": (now - timedelta(minutes=2)).isoformat(),
        "query.start_time_max": (now + timedelta(minutes=1)).isoformat(),
        "query.search_depth": 10,
    }
)
for _ in range(40):
    with urllib.request.urlopen(
        "http://127.0.0.1:16686/api/v3/traces?" + query, timeout=3
    ) as response:
        raw = response.read().decode()
    assert all(
        secret not in raw.lower()
        for secret in (
            "test_secret",
            "authorization",
            "bearer ",
            "local_ok",
            "?client_version",
            "sec-websocket-key",
        )
    )
    traces = parse_jaeger_v3_ndjson(raw) if raw.strip() else {}
    if sum(map(len, traces.values())) >= report["spans_exported"]:
        break
    time.sleep(0.25)
(out / "jaeger.json").write_text(json.dumps(traces, indent=2))
(spans,) = traces.values()
assert len(spans) == report["spans_exported"]
assert len({s["spanId"] for s in spans}) == len(spans)
(root,) = [s for s in spans if not s.get("parentSpanId")]
assert root["name"] == "cli.run"
operation = ("GET" if ws else "POST") + " /v1/responses"
(request,) = [s for s in spans if s["name"] == operation]
frames = {"send": [], "receive": []}
if commands:
    by_id = {s["spanId"]: s for s in spans}
    assert all(s is root or s["parentSpanId"] in by_id for s in spans)
    runs = [s for s in spans if s["name"] == "command.exec"]
    assert len(runs) == 2 and len({s["parentSpanId"] for s in runs}) == 2
    codes = []
    for run in runs:
        tool = by_id[run["parentSpanId"]]
        assert tool["name"] == "tool.call exec"
        inference = by_id[tool["parentSpanId"]]
        assert inference["name"].startswith("responses ")
        assert inference["parentSpanId"] == request["spanId"]
        attrs = {a["key"]: next(iter(a["value"].values())) for a in run["attributes"]}
        ms = (int(run["endTimeUnixNano"]) - int(run["startTimeUnixNano"])) / 1e6
        print("Execution", ms, attrs, run.get("status"))
        assert attrs["agent.command.timing"] == "proc_start_to_cli_end" and ms >= 440
        assert attrs["gen_ai.operation.name"] == "execute_tool"
        code = int(attrs["process.exit.code"])
        assert (run.get("status", {}).get("code") == 2) == (code != 0)
        codes.append(code)
    assert sorted(codes) == [0, 7]
    print("Verified Jaeger trace", next(iter(traces)), len(spans), "spans")
    sys.exit(0)
(inference,) = [s for s in spans if s["name"].startswith("responses ")]
(tool,) = [s for s in spans if s["name"] == "tool.call lookup"]
for span in spans:
    if span is root:
        continue
    attrs = {a["key"]: next(iter(a["value"].values())) for a in span["attributes"]}
    if span is inference:
        print("Inference", attrs)
        assert "agent.gen_ai.capture_partial" not in attrs
        assert span["parentSpanId"] == request["spanId"]
        assert attrs["gen_ai.request.model"] == "gpt-5.4"
        assert int(attrs["gen_ai.usage.total_tokens"]) == 9
        assert attrs["gen_ai.response.model"] == "gpt-5.4-test"
        assert int(attrs["gen_ai.usage.input_tokens"]) == 7
        assert int(attrs["gen_ai.usage.output_tokens"]) == 2
        assert float(attrs["agent.gen_ai.ttft_ms"]) >= 20
    elif span is tool:
        assert span["parentSpanId"] == inference["spanId"]
    elif span["name"].startswith("ws "):
        assert bool(attrs.get("ws.frame.rsv1")) == compress
        assert ws and span["parentSpanId"] == request["spanId"]
        frames[attrs["messaging.operation.name"]].append(
            int(attrs["messaging.message.body.size"])
        )
    else:
        assert span["parentSpanId"] == root["spanId"]
        assert attrs["url.scheme"] == "https"
        assert int(attrs["http.response.status_code"]) == (
            101 if ws and span is request else 200
        )
assert sorted(frames["send"]) == sorted(sent)
assert sorted(frames["receive"]) == sorted(received)
print("Verified Jaeger trace", next(iter(traces)), len(spans), "spans")
