"""Require every CQL request, including discovery, to have its HTTP parent."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from verify import assert_http, load


def verify(spans, shared=True):
    assert len({s["span_id"] for s in spans}) == len(spans)
    traces = set()
    lanes = ("alpha", "beta", "warmup") if shared else ("alpha", "beta")
    for lane in lanes:
        server, client = assert_http(spans, f"/scylla/{lane}")
        assert not client.get("parent_span_id")
        trace = server["trace_id"]
        assert trace not in traces
        traces.add(trace)
        children = [s for s in spans if s["trace_id"] == trace
                    and s.get("parent_span_id") == server["span_id"]]
        for s in children:
            assert s["kind"] == "CLIENT" and s["attributes"]["db.system"] == "cassandra"
        if not shared or lane == "warmup":
            discovery = sorted((s["attributes"]["db.collection.name"],
                                s["attributes"]["db.operation.name"], s["status"])
                               for s in children[:4])
            assert discovery == [(table, op, "UNSET")
                                 for table in ("system.local", "system.peers")
                                 for op in ("PREPARE", "SELECT")], discovery
            children = children[4:]
        if lane == "warmup":
            assert not children
            continue
        ops = [(s["attributes"]["db.operation.name"], s["status"]) for s in children]
        assert ops == [("SELECT", "UNSET"), ("PREPARE", "UNSET"),
                       ("SELECT", "UNSET"), ("SELECT", "ERROR")], (lane, ops)
        queries = [s["attributes"]["db.query.text"] for s in children]
        assert all(lane in q and "system.local" in q for q in queries)
        assert queries[1] == queries[2] and "?" in queries[1]
        assert children[-1]["attributes"]["db.response.status_code"] == "0x2200"
    assert len(spans) == (18 if shared else 20)


if __name__ == "__main__":
    spans, _ = load("scylla-app")
    verify(spans, os.getenv("SCYLLA_SHARED") == "1")
    print("PASS scylla-app")
