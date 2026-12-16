"""Require an exact MongoDB operation sequence beneath each HTTP server."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from verify import assert_http, load


def verify(spans, single=False):
    lanes = ("alpha",) if single else ("alpha", "beta")
    assert len({s["span_id"] for s in spans}) == len(spans)
    traces = set()
    for lane in lanes:
        server, client = assert_http(spans, f"/mongo/{lane}")
        assert not client.get("parent_span_id")
        trace = server["trace_id"]
        traces.add(trace)
        children = [s for s in spans if s["trace_id"] == trace
                    and s.get("parent_span_id") == server["span_id"]]
        ops = [(s["attributes"].get("db.operation.name"), s["status"]) for s in children]
        assert ops == [("insert", "UNSET"), ("find", "UNSET"), ("find", "ERROR")], (lane, ops, spans)
        for span in children:
            attrs = span["attributes"]
            assert span["kind"] == "CLIENT" and attrs["db.system"] == "mongodb"
            assert attrs["db.namespace"] == "matrix" and attrs["db.collection.name"] == lane
        error = children[-1]["attributes"]
        assert error["db.response.status_code"] == "2" and error["error.type"] == "BadValue"
    assert len(traces) == len(lanes)
    assert len(spans) == 5 * len(lanes), spans


if __name__ == "__main__":
    verify(load("mongo-app")[0], os.getenv("MONGO_SINGLE") == "1")
    print("PASS mongo-app")
