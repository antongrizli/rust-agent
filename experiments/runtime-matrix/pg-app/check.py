"""Check both concurrent requests, including the failed statement and rollback."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from verify import assert_http, load


def verify(spans, driver):
    assert len({s["span_id"] for s in spans}) == len(spans)
    traces = set()
    lanes = ("alpha",) if os.getenv("PG_SINGLE") == "1" else ("alpha", "beta")
    for lane in lanes:
        server, client = assert_http(spans, f"/pg/{lane}")
        assert not client.get("parent_span_id")
        trace = server["trace_id"]
        traces.add(trace)
        children = [s for s in spans if s["trace_id"] == trace and s.get("parent_span_id") == server["span_id"]]
        ops = [(s["attributes"].get("db.operation.name"), s["status"]) for s in children]
        assert ops == [("BEGIN", "UNSET"), ("SELECT", "UNSET"), ("SELECT", "ERROR"), ("ROLLBACK", "UNSET")], (lane, ops)
        assert lane in children[1]["attributes"]["db.query.text"]
        for span in children:
            assert span["kind"] == "CLIENT" and span["attributes"]["db.system"] == "postgresql"
    assert len(traces) == len(lanes)
    if driver == "diesel":
        server, client = assert_http(spans, "/pg/warmup")
        assert not client.get("parent_span_id") and client["trace_id"] not in traces
        setup = [s for s in spans if s.get("parent_span_id") == server["span_id"]]
        assert len(setup) == 4, spans
        for span in setup:
            assert span["kind"] == "CLIENT" and span["trace_id"] == server["trace_id"]
            assert span["attributes"]["db.operation.name"] == "SET" and span["status"] == "UNSET"
    if driver == "diesel-eager":
        roots = [s for s in spans if s["name"] == "postgresql.connect"]
        assert len(roots) == 2, spans
        assert len({r["trace_id"] for r in roots} | traces) == len(traces) + 2
        for root in roots:
            assert root["kind"] == "CLIENT" and not root.get("parent_span_id")
            setup = [s for s in spans if s.get("parent_span_id") == root["span_id"]]
            assert len(setup) == 2
            for s in setup:
                assert s["trace_id"] == root["trace_id"] and s["name"] == "SET"
    assert len(spans) == 6 * (len(lanes) + driver.startswith("diesel")), spans


if __name__ == "__main__":
    verify(load("pg-app")[0], sys.argv[1])
    print("PASS pg-app", sys.argv[1])
