"""Require one complete loopback health RPC with a client root."""
import os
import sys

sys.path.insert(0, "..")
from verify import load

if sys.argv[1:] == ["pair"]:
    spans = load("tonic-client")[0] + load("tonic-server")[0]
    assert [s["kind"] for s in spans] == ["CLIENT", "SERVER"], spans
else:
    spans, _ = load("tonic-app")
rpc = [s for s in spans if s["attributes"].get("rpc.system") == "grpc"]
assert len(spans) == len(rpc) == 2, spans
client, server = sorted(rpc, key=lambda span: span["kind"])
assert (client["kind"], server["kind"]) == ("CLIENT", "SERVER"), rpc
assert not client.get("parent_span_id"), client
assert client["trace_id"] == server["trace_id"] != "0" * 32, rpc
assert client["span_id"] == server.get("parent_span_id") != server["span_id"], rpc
if os.getenv("TONIC_AUTO_CONTEXT") == "0":
    assert client["trace_id"] == "0123456789abcdef0123456789abcdef", client
    assert client["span_id"] == "1234567890abcdef", client
for span in rpc:
    assert span["name"] == "grpc.health.v1.Health/Check", span
    attrs = span["attributes"]
    assert attrs["rpc.service"] == "grpc.health.v1.Health", span
    assert attrs["rpc.method"] == "Check", span
    assert attrs["rpc.grpc.status_code"] == 0, span
    assert not attrs.get("rpc.grpc.streaming"), span
print("PASS tonic-app Health/Check CLIENT -> SERVER")
