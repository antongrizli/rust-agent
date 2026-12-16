import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify import assert_http, load


def verify(spans):
    server, client = assert_http(spans, "/analytics")
    assert not client.get("parent_span_id") and len(spans) == 4, spans
    queries = [s for s in spans if s["attributes"].get("db.system") == "clickhouse"]
    assert len(queries) == 2, spans
    for query, status in zip(queries, ["UNSET", "ERROR"]):
        assert query["kind"] == "CLIENT" and query["status"] == status, query
        assert query["trace_id"] == server["trace_id"], query
        assert query.get("parent_span_id") == server["span_id"], query
        attrs = query["attributes"]
        assert attrs["http.response.status_code"] == (400 if status == "ERROR" else 200), attrs
        if status == "ERROR":
            assert attrs["error.type"] == "400", attrs
        assert attrs["db.operation.name"] == "SELECT" and attrs["db.namespace"] == "default", query
        assert attrs["db.query.text"].startswith("SELECT "), attrs


if __name__ == "__main__":
    verify(load("clickhouse-app")[0])
    print("PASS clickhouse-app")
