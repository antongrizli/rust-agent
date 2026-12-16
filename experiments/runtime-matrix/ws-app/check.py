"""Check the real upgrade and both directions of the WebSocket exchange."""
import sys

sys.path.insert(0, "..")
from verify import load

spans, _ = load("ws-app")
upgrade = [s for s in spans if s["attributes"].get("url.path") == "/chat"]
frames = [s for s in spans if s["attributes"].get("messaging.system") == "websocket"]
assert len(spans) == 6 and len(upgrade) == 2 and len(frames) == 4, spans
client, server = sorted(upgrade, key=lambda s: s["kind"])
assert (client["kind"], server["kind"]) == ("CLIENT", "SERVER"), upgrade
assert not client.get("parent_span_id"), client
assert all(s["attributes"]["http.response.status_code"] == 101 for s in upgrade), upgrade
assert server["parent_span_id"] == client["span_id"], upgrade
assert len({s["span_id"] for s in upgrade + frames}) == 6
for span in upgrade + frames:
    assert span["trace_id"] == client["trace_id"], (client, span)
for opcode, size in (("text", 11), ("binary", 13)):
    pair = [s for s in frames if s["attributes"]["ws.frame.opcode"] == opcode]
    receiver, sender = sorted(pair, key=lambda s: s["kind"])
    for span, kind, op in ((sender, "PRODUCER", "send"), (receiver, "CONSUMER", "receive")):
        attrs = span["attributes"]
        assert span["kind"] == kind and attrs["messaging.operation.name"] == op, span
        assert attrs["messaging.destination.name"] == "/chat", span
        assert attrs["messaging.message.body.size"] == size, span
        local_client = (opcode == "text") == (kind == "PRODUCER")
        assert span["parent_span_id"] == (client if local_client else server)["span_id"], span
print("ws-app passed")
