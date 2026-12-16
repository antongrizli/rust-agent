"""Require two independent traces on a single keep-alive connection."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify import assert_http, load


def verify(spans):
    assert len(spans) == 4, spans
    assert len({s["span_id"] for s in spans}) == 4
    for path, code in [("/ok", 200), ("/fail", 503)]:
        server, client = assert_http(spans, path)
        assert not client.get("parent_span_id")
        for span in (server, client):
            assert span["attributes"]["http.response.status_code"] == code, span
            assert span["status"] == ("ERROR" if code == 503 else "UNSET"), span
    assert len({s["trace_id"] for s in spans}) == 2


if __name__ == "__main__":
    verify(load("web-app")[0])
    print("PASS", *sys.argv[1:])
