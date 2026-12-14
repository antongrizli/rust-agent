"""Verify zero-code JSONL spans & inside-process Tokio correlation across all 5 runtime matrix apps."""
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


def assert_http(spans, path, trace_id, parent_span):
    srv = [s for s in spans if s["kind"] == "SERVER" and s["attributes"].get("url.path") == path]
    cli = [s for s in spans if s["kind"] == "CLIENT" and s["attributes"].get("url.path") == path]
    # Zero duplicate plain HTTP/1.1 spans!
    assert len(srv) == 1 and len(cli) == 1, (path, [(s["kind"], s["name"], s["attributes"]) for s in spans])
    assert srv[0]["trace_id"] == trace_id and srv[0].get("parent_span_id") == parent_span, srv[0]
    assert cli[0]["trace_id"] == trace_id and cli[0]["span_id"] == parent_span, cli[0]
    return srv[0]


def assert_messaging(spans, system, dest, trace_id, expected_pub_parent=None, expected_pub_span=None):
    prod = [s for s in spans if s["kind"] == "PRODUCER" and s["attributes"].get("messaging.system") == system]
    cons = [s for s in spans if s["kind"] == "CONSUMER" and s["attributes"].get("messaging.system") == system]
    assert len(prod) == 1 and len(cons) == 1, (system, [(s["kind"], s["name"]) for s in spans])
    assert prod[0]["attributes"].get("messaging.destination.name") == dest, prod[0]
    assert prod[0]["trace_id"] == trace_id, prod[0]
    if expected_pub_parent is not None:
        assert prod[0].get("parent_span_id") == expected_pub_parent, (
            f"{system} PRODUCER not linked to SERVER span! got={prod[0].get('parent_span_id')} want={expected_pub_parent}"
        )
    if expected_pub_span is not None:
        assert prod[0]["span_id"] == expected_pub_span, prod[0]
        assert cons[0]["trace_id"] == trace_id and cons[0].get("parent_span_id") == expected_pub_span, cons[0]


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
    if app == "tokio-modern":
        assert tc == "enabled", meta["sensors"]
        srv = assert_http(spans, "/modern/42", "1" * 32, "1" * 16)
        assert_db(spans, "redis", "GET", expected_trace="1" * 32, expected_parent=srv["span_id"])
        assert_messaging(spans, "nats", "modern.events", "1" * 32, expected_pub_parent=srv["span_id"])
    elif app == "tokio-legacy":
        assert tc == "enabled", meta["sensors"]
        srv = assert_http(spans, "/legacy/7", "2" * 32, "2" * 16)
        assert_db(spans, "postgresql", "SELECT", expected_trace="2" * 32, expected_parent=srv["span_id"])
    elif app == "actix-app":
        assert_http(spans, "/actix/99", "3" * 32, "3" * 16)
        assert_messaging(spans, "rabbitmq", "actix.ex", "3" * 32, expected_pub_span="3" * 16)
    elif app == "smol-app":
        assert tc == "skipped", meta["sensors"]
        assert_http(spans, "/smol/ping", "4" * 32, "4" * 16)
        assert_db(spans, "mysql", "SELECT")
    elif app == "std-blocking":
        assert tc == "skipped", meta["sensors"]
        assert_http(spans, "/std/ping", "5" * 32, "5" * 16)
        assert_messaging(spans, "kafka", "std.events", "5" * 32, expected_pub_span="5" * 16)
    else:
        raise ValueError(app)
    summary = ", ".join(f"{s['kind']}:{s['name']}" for s in spans)
    print(f"PASS {app} (tokio_corr={tc}, {len(spans)} spans): {summary}", flush=True)


if __name__ == "__main__":
    main()
