#!/usr/bin/env python3
"""Unit tests for scripts/e2e/verify_jaeger_v2.py hierarchy & orphan invariants."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verify_jaeger_v2 as vj


def mk_otlp_ndjson(spans: list[dict]) -> str:
    payload = {
        "result": {
            "resourceSpans": [
                {
                    "scopeSpans": [
                        {
                            "spans": spans,
                        }
                    ]
                }
            ]
        }
    }
    return json.dumps(payload) + "\n"


def mk_span(trace_id: str, span_id: str, parent_id: str | None, kind: int, name: str) -> dict:
    sp = {
        "traceId": trace_id,
        "spanId": span_id,
        "kind": kind,
        "name": name,
        "startTimeUnixNano": "1000",
        "endTimeUnixNano": "2000",
    }
    if parent_id:
        sp["parentSpanId"] = parent_id
    return sp


class TestVerifyJaegerV2(unittest.TestCase):
    def test_expected_long_poll_is_additional_and_strictly_scoped(self) -> None:
        op = "POST /auth/login"
        server = mk_span("t", "s", None, 2, op)
        query = mk_span("t", "q", "s", 3, "SELECT users")
        poll = mk_span("t", "p", "s", 1, "tokio.long_poll")
        poll["attributes"] = [{"key": "tokio.poll.reason", "value": {"stringValue": "blocking_async_executor"}}]
        trace = [server, query, poll]
        self.assertEqual(vj.verify_operation(trace, op, 2, False, True), 1)
        overrun = [server, query, dict(poll, endTimeUnixNano="2001")]
        self.assertEqual(vj.verify_operation(overrun, op, 2, False, True), 1)
        self.assertEqual(vj.verify_operation(trace[:2], op, 2, False, False), 0)
        with self.assertRaises(AssertionError):
            vj.verify_operation(trace, op, 2, False, False)
        for invalid in (
            [server, query, dict(poll, status={"code": 2})],
            [server, query, dict(poll, attributes=poll["attributes"] + [{"key": "error.type"}])],
            [server, poll], [server, query], trace + [dict(poll, spanId="extra")],
            [server, dict(query, status={"code": 2}), poll],
            [server, query, dict(poll, parentSpanId="q")],
            [server, dict(query, endTimeUnixNano="2001"), poll],
            [server, query, dict(poll, startTimeUnixNano="999")],
            [server, query, dict(poll, startTimeUnixNano="2000", endTimeUnixNano="2100")],
            [server, query, dict(poll, kind=3)],
            [server, query, dict(poll, attributes=[])],
            [server, query, dict(poll, name="lock.contention")],
        ):
            with self.subTest(trace=invalid), self.assertRaises(AssertionError):
                vj.verify_operation(invalid, op, 2, False, True)

    def test_valid_multi_span_trace_builds_expected_tree(self) -> None:
        raw = mk_otlp_ndjson([
            mk_span("t1", "s1", None, 2, "POST"),
            mk_span("t1", "s2", "s1", 3, "SELECT orders"),
            mk_span("t1", "s3", "s1", 4, "orders.events publish"),
            mk_span("t1", "s4", "s3", 5, "orders.events receive"),
        ])
        by_tid = vj.parse_jaeger_v3_ndjson(raw)
        trees, errs = vj.build_and_validate_trees(by_tid, {"SERVER", "CLIENT"}, forbid_orphans=True)
        self.assertEqual(errs, [])
        expected = [
            {
                "kind": "SERVER",
                "name": "POST",
                "children": [
                    {"kind": "CLIENT", "name": "SELECT orders", "children": []},
                    {
                        "kind": "PRODUCER",
                        "name": "orders.events publish",
                        "children": [
                            {"kind": "CONSUMER", "name": "orders.events receive", "children": []}
                        ],
                    },
                ],
            }
        ]
        self.assertEqual(vj.diff_trees(expected, trees), [])

    def test_orphan_internal_singleton_fails_when_forbid_orphans(self) -> None:
        raw = mk_otlp_ndjson([
            mk_span("t1", "s1", None, 2, "GET"),
            mk_span("t2", "s2", None, 1, "tokio.blocking_fsync"),
        ])
        by_tid = vj.parse_jaeger_v3_ndjson(raw)
        _, errs = vj.build_and_validate_trees(by_tid, {"SERVER", "CLIENT"}, forbid_orphans=True)
        self.assertTrue(any("ORPHAN_ROOT" in e and "tokio.blocking_fsync" in e for e in errs), errs)

    def test_client_entrypoints_exclude_databases_and_dns(self):
        client = mk_span("t", "s", None, 3, "GET")
        for key in ("db.system", "dns.question.name", "http.request.method"):
            client["attributes"] = [{"key": key, "value": {"stringValue": "value"}}]
            _, errors = vj.build_and_validate_trees({"t": [client]}, {"SERVER", "CLIENT"})
            self.assertEqual(bool(errors), key != "http.request.method", key)

    def test_invalid_trace_structure(self):
        root = mk_span("t", "s", None, 2, "GET")
        for extra, code in [
            ([root], "DUPLICATE_SPAN_ID"),
            ([mk_span("t", "other", None, 2, "GET")], "MULTIPLE_ROOTS"),
            ([mk_span("t", "a", "b", 3, "GET"), mk_span("t", "b", "a", 3, "GET")], "CYCLE_DETECTED"),
        ]:
            _, errors = vj.build_and_validate_trees({"t": [root, *extra]}, {"SERVER"})
            self.assertTrue(any(code in error for error in errors), code)

    def test_dangling_parent_span_id_fails(self) -> None:
        raw = mk_otlp_ndjson([
            mk_span("t1", "s1", None, 2, "GET"),
            mk_span("t1", "s2", "missing_parent", 3, "SELECT users"),
        ])
        by_tid = vj.parse_jaeger_v3_ndjson(raw)
        _, errs = vj.build_and_validate_trees(by_tid, {"SERVER", "CLIENT"}, forbid_orphans=True)
        self.assertTrue(any("DANGLING_PARENT" in e and "missing_parent" in e for e in errs), errs)

    def test_tree_mismatch_reports_expected_and_actual(self) -> None:
        expected = [{"kind": "SERVER", "name": "POST", "children": [{"kind": "CLIENT", "name": "SELECT orders", "children": []}]}]
        actual = [{"kind": "SERVER", "name": "POST", "children": [{"kind": "CLIENT", "name": "SELECT wrong", "children": []}]}]
        diffs = vj.diff_trees(expected, actual)
        self.assertTrue(len(diffs) > 0)
        joined = "\n".join(diffs)
        self.assertIn("SELECT orders", joined)
        self.assertIn("SELECT wrong", joined)

    def test_sibling_order_is_normalized(self) -> None:
        raw = mk_otlp_ndjson([
            mk_span("t1", "s1", None, 2, "GET"),
            mk_span("t1", "s3", "s1", 3, "SELECT users"),
            mk_span("t1", "s2", "s1", 3, "GET"),
        ])
        by_tid = vj.parse_jaeger_v3_ndjson(raw)
        trees, errs = vj.build_and_validate_trees(by_tid, {"SERVER"}, forbid_orphans=True)
        self.assertEqual(errs, [])
        expected = [
            {
                "kind": "SERVER",
                "name": "GET",
                "children": [
                    {"kind": "CLIENT", "name": "GET", "children": []},
                    {"kind": "CLIENT", "name": "SELECT users", "children": []},
                ],
            }
        ]
        self.assertEqual(vj.diff_trees(expected, trees), [])

    def test_span_kind_string_and_int_both_supported(self) -> None:
        # Jaeger v2 / OTLP JSON may encode kind as int (2) or string ("SPAN_KIND_SERVER")
        raw = mk_otlp_ndjson([
            mk_span("t1", "s1", None, "SPAN_KIND_SERVER", "GET"),  # type: ignore[arg-type]
            mk_span("t1", "s2", "s1", "SPAN_KIND_CLIENT", "DNS api.example.com"),  # type: ignore[arg-type]
        ])
        by_tid = vj.parse_jaeger_v3_ndjson(raw)
        trees, errs = vj.build_and_validate_trees(by_tid, {"SERVER"}, forbid_orphans=True)
        self.assertEqual(errs, [])
        expected = [
            {
                "kind": "SERVER",
                "name": "GET",
                "children": [{"kind": "CLIENT", "name": "DNS api.example.com", "children": []}],
            }
        ]
        self.assertEqual(vj.diff_trees(expected, trees), [])


if __name__ == "__main__":
    unittest.main()
