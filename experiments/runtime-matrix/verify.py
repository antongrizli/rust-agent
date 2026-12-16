"""Verify zero-code JSONL spans & inside-process Tokio correlation across all runtime matrix apps."""
import json
import sys


def load(app):
    raw = open(f"/tmp/{app}.spans.jsonl").read()
    assert "SECRET_" not in raw, f"{app}: secret leaked into spans!"
    spans = [json.loads(line) for line in raw.splitlines() if line.strip()]
    meta = json.load(open(f"/tmp/{app}.meta.json"))
    assert meta["exit_code"] == 0, (app, meta["exit_code"])
    assert "ld_preload_tls" in meta["strategies"], (app, meta["strategies"])
    return spans, meta


def assert_http(spans, path):
    srv = [s for s in spans if s["kind"] == "SERVER" and s["attributes"].get("url.path") == path]
    cli = [s for s in spans if s["kind"] == "CLIENT" and s["attributes"].get("url.path") == path]
    # Zero duplicate plain HTTP/1.1 spans!
    assert len(srv) == 1 and len(cli) == 1, (path, [(s["kind"], s["name"], s["attributes"]) for s in spans])
    tid = cli[0]["trace_id"]
    assert len(tid) == 32 and tid != "0" * 32, tid
    assert srv[0]["trace_id"] == tid and srv[0].get("parent_span_id") == cli[0]["span_id"], (srv[0], cli[0])
    return srv[0], cli[0]


def assert_ureq(spans):
    assert len(spans) == 4, spans
    traces = set()
    for status in (200, 503):
        server, client = assert_http(spans, f"/ureq/{status}")
        assert not client.get("parent_span_id"), client
        assert server["span_id"] != client["span_id"], spans
        for span in (server, client):
            assert span["attributes"]["http.response.status_code"] == status, span
        traces.add(client["trace_id"])
    assert len(traces) == 2, traces


def assert_messaging(spans, system, dest, trace_id=None, expected_pub_parent=None, require_pub_cons_link=False):
    prod = [s for s in spans if s["kind"] == "PRODUCER" and s["attributes"].get("messaging.system") == system]
    cons = [s for s in spans if s["kind"] == "CONSUMER" and s["attributes"].get("messaging.system") == system]
    assert len(prod) == 1 and len(cons) == 1, (system, [(s["kind"], s["name"]) for s in spans])
    assert prod[0]["attributes"].get("messaging.destination.name") == dest, prod[0]
    if trace_id is not None:
        assert prod[0]["trace_id"] == trace_id, prod[0]
    if expected_pub_parent is not None:
        assert prod[0].get("parent_span_id") == expected_pub_parent, (
            f"{system} PRODUCER not linked to SERVER span! got={prod[0].get('parent_span_id')} want={expected_pub_parent}"
        )
    if require_pub_cons_link:
        assert cons[0]["trace_id"] == prod[0]["trace_id"], (prod[0], cons[0])
        assert cons[0].get("parent_span_id") == prod[0]["span_id"], (prod[0], cons[0])


def assert_db(spans, system, op, expected_trace=None, expected_parent=None):
    db = [s for s in spans if s["kind"] == "CLIENT" and s["attributes"].get("db.system") == system]
    assert len(db) == 1, (system, [(s["kind"], s["name"], s["attributes"]) for s in spans])
    assert op in db[0]["name"].upper(), db[0]
    if expected_trace is not None:
        assert db[0]["trace_id"] == expected_trace, (
            f"{system} CLIENT wrong trace_id! got={db[0]['trace_id']} want={expected_trace}"
        )
    if expected_parent is not None:
        assert db[0].get("parent_span_id") == expected_parent, (
            f"{system} CLIENT not linked to SERVER span! got={db[0].get('parent_span_id')} want={expected_parent}"
        )


def main():
    app = sys.argv[1]
    spans, meta = load(app)
    tc = meta["sensors"].get("tokio_corr")
    if app == "ureq-app":
        assert_ureq(spans)
    elif app == "tokio-modern":
        assert tc == "enabled", meta["sensors"]
        srv, cli = assert_http(spans, "/modern/42")
        assert_db(spans, "redis", "GET", expected_trace=cli["trace_id"], expected_parent=srv["span_id"])
        assert_messaging(spans, "nats", "modern.events", cli["trace_id"], expected_pub_parent=srv["span_id"])
    elif app == "tokio-legacy":
        assert tc == "enabled", meta["sensors"]
        srv, cli = assert_http(spans, "/legacy/7")
        assert_db(spans, "postgresql", "SELECT", expected_trace=cli["trace_id"], expected_parent=srv["span_id"])
    elif app == "actix-app":
        assert_http(spans, "/actix/99")
        assert_messaging(spans, "rabbitmq", "actix.ex", require_pub_cons_link=True)
    elif app == "smol-app":
        assert tc == "skipped", meta["sensors"]
        assert_http(spans, "/smol/ping")
        assert_db(spans, "mysql", "SELECT")
    elif app == "std-blocking":
        assert tc == "skipped", meta["sensors"]
        assert_http(spans, "/std/ping")
        assert_messaging(spans, "kafka", "std.events", require_pub_cons_link=True)
    else:
        raise ValueError(app)
    summary = ", ".join(f"{s['kind']}:{s['name']}" for s in spans)
    print(f"PASS {app} (tokio_corr={tc}, {len(spans)} spans): {summary}", flush=True)


if __name__ == "__main__":
    main()
