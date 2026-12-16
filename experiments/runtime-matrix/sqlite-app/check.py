"""Require both SQLite drivers to produce one redacted SELECT each."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from verify import assert_http, load


def verify_sqlite(spans):
    server, client = assert_http(spans, "/sqlite")
    assert not client.get("parent_span_id"), client
    assert len({span["span_id"] for span in spans}) == len(spans), spans
    queries = [s for s in spans if s["attributes"].get("db.system") == "sqlite"]
    assert len(queries) + 2 == len(spans), spans
    # SQLx can also issue connection setup PRAGMAs.
    selects = [s for s in queries if s["attributes"]["db.operation.name"] == "SELECT"]
    assert len(selects) == 2, queries
    for driver in ("rusqlite", "sqlx"):
        matches = [s for s in selects if f"SELECT ? AS via_{driver}" == s["attributes"]["db.query.text"]]
        assert len(matches) == 1, (driver, selects)
    for span in queries:
        assert span["attributes"]["db.operation.name"] in {"SELECT", "PRAGMA"}, span
        assert span["kind"] == "CLIENT" and span["status"] == "UNSET", span
        assert span["trace_id"] == server["trace_id"], (server, span)
        assert span.get("parent_span_id") == server["span_id"], (server, span)


if __name__ == "__main__":
    spans, _ = load("sqlite-app")
    traces = {s["trace_id"] for s in spans}
    count = 2 if os.getenv("SQLITE_BLOCKING") == "1" else (3 if os.getenv("SQLITE_REUSE") == "1" else 1)
    assert traces == {f"{i:032x}" for i in range(1, count + 1)}, spans
    for tid in traces:
        verify_sqlite([s for s in spans if s["trace_id"] == tid])
    print("PASS sqlite-app (rusqlite, sqlx)")
