"""Require a complete transaction per HTTP request, including driver setup."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from verify import assert_http, load

SETUP = {"mysql": "SELECT @@max_allowed_packet", "mysql_async": "SELECT @@max_allowed_packet,@@wait_timeout"}


def verify(spans, driver):
    assert len({s["span_id"] for s in spans}) == len(spans)
    traces = set()
    lanes = ("alpha",) if os.getenv("MYSQL_SINGLE") == "1" else ("alpha", "beta")
    for lane in lanes:
        server, client = assert_http(spans, f"/mysql/{lane}")
        assert not client.get("parent_span_id")
        trace = server["trace_id"]
        traces.add(trace)
        children = [s for s in spans if s["trace_id"] == trace and s.get("parent_span_id") == server["span_id"]]
        expected = [SETUP[driver], "BEGIN", f"SELECT ? AS {lane}",
                    "SIGNAL SQLSTATE '?' SET MESSAGE_TEXT = '?'", "ROLLBACK"]
        actual = [s["attributes"].get("db.query.text") for s in children]
        assert actual == expected, (lane, actual, expected)
        for span, query in zip(children, expected):
            attrs = span["attributes"]
            op = query.split()[0].upper()
            assert span["kind"] == "CLIENT" and attrs["db.system"] == "mysql"
            assert attrs["db.operation.name"] == op
            if op == "SIGNAL":
                assert span["status"] == "ERROR"
                assert attrs["db.response.status_code"] == attrs["error.type"] == "45000"
            else:
                assert span["status"] == "UNSET"
    assert len(traces) == len(lanes)
    assert len(spans) == 7 * len(lanes), len(spans)


if __name__ == "__main__":
    verify(load("mysql-app")[0], sys.argv[1])
    print("PASS mysql-app", sys.argv[1])
