"""Require a separate HTTP trace for every Redis GET."""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from verify import assert_http, load


def verify_redis(spans):
    assert len(spans) == 9, spans
    ids = {s["span_id"] for s in spans}
    assert len(ids) == 9 and all(re.fullmatch("[0-9a-f]{16}", i) and int(i, 16) for i in ids)
    traces = set()
    for case in ("hit", "miss", "error"):
        server, client = assert_http(spans, "/redis/" + case)
        trace = client["trace_id"]
        assert re.fullmatch("[0-9a-f]{32}", trace) and trace not in traces
        traces.add(trace)
        assert not client.get("parent_span_id")
        for http in (client, server):
            assert http["attributes"]["http.response.status_code"] == 200
        children = [s for s in spans if s.get("parent_span_id") == server["span_id"]]
        assert len(children) == 1, (case, children)
        child = children[0]
        assert child["trace_id"] == trace and child["kind"] == "CLIENT", child
        attrs = child["attributes"]
        assert attrs["db.system"] == "redis" and attrs["db.operation.name"] == "GET"
        assert attrs["db.query.text"] == "GET matrix:" + case
        if case == "error":
            assert child["status"] == "ERROR" and attrs["error.type"] == "WRONGTYPE"
        else:
            assert child["status"] == "UNSET" and "error.type" not in attrs


if __name__ == "__main__":
    verify_redis(load("redis-app")[0])
    print("PASS redis-app")
