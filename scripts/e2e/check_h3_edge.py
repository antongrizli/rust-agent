"""Validate the loopback HTTP/3 gateway experiment. Never infer a missing status."""
import json
from pathlib import Path
import sys


def compare(edge, backend):
    links = {}
    for entry in edge:
        assert entry["protocol"] == "h3" and entry["cipher"] == "TLS_AES_128_GCM_SHA256"
        version, trace, parent, flags = entry["traceparent"].split("-")
        assert (version, flags) == ("00", "01")
        key = trace, parent
        assert key not in links, ("duplicate gateway record", key)
        links[key] = entry
    assert len(links) == 16
    result = []
    for span in backend:
        if span["kind"] != "SERVER":
            continue
        key = span["trace_id"], span["parent_span_id"]
        assert key in links, ("unmatched backend span", key)
        record = links.pop(key)
        lane = int(key[1], 16)
        assert 1 <= lane <= 16 and key[0] == f"{1 + (lane - 1) // 4:032x}"
        attrs = span["attributes"]
        assert attrs["network.protocol.version"] == "1.1"
        assert attrs["url.path"] == f"/hop/{lane}/{0 if lane % 2 == 0 else 3}"
        assert record["status"] == attrs["http.response.status_code"] == (200 if lane % 2 == 0 else 503)
        assert record["seconds"] > 0 and span["duration_ns"] > 0
        result.append({"trace_id": key[0], "client_span_id": key[1],
                       "backend_span_id": span["span_id"], "status": record["status"],
                       "edge_request_ms": round(record["seconds"] * 1000),
                       "backend_duration_ns": span["duration_ns"]})
    assert not links, ("missing backend spans", list(links))
    return result


if __name__ == "__main__":
    root = Path(sys.argv[1])
    with (root / "edge.jsonl").open() as edge, (root / "backend.jsonl").open() as backend:
        result = compare(map(json.loads, edge), map(json.loads, backend))
    (root / "matched.json").write_text(json.dumps(result, indent=2))
    print("H3_EDGE_OK", len(result), "requests, 4 traces, AES-128-GCM")
