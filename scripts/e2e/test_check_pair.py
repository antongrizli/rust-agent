"""A valid-looking tree can still point at the wrong asynchronous request."""
import contextlib
from itertools import permutations
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.e2e import check_pair


def sample():
    spans = []
    for key in range(2):
        local = "AB"[key]
        remote = "BA"[key]

        def add(service, kind, path, number, parent=None, leg=None):
            span = {
                "service.name": service, "kind": kind, "name": "GET", "trace_id": f"{key + 1:032x}",
                "span_id": f"{number:016x}", "start_unix_ns": 10,
                "duration_ns": 1 if leg == 1 else 2,
                "attributes": {"url.path": path,
                               "http.response.status_code": 503 if key == 0 and leg == 1 else 200},
            }
            if parent:
                span["parent_span_id"] = f"{parent:016x}"
            spans.append(span)

        add(local, "SERVER", f"/start/{key}", 1)
        for leg in range(2):
            path = f"/hop/{key}/{leg}"
            add(local, "CLIENT", path, 2 + leg, 1, leg)
            add(remote, "SERVER", path, 4 + leg, 2 + leg, leg)
    return spans


class PairChecks(unittest.TestCase):
    def test_permutation_changes_status_but_preserves_each_request_byte(self):
        codes = [200, 404, 503, 304]
        with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
            original = check_pair.h3_requests(0)
            packets = [Path(f"request-{i}.h3").read_bytes() for i in range(4)]
            self.assertEqual(len(set(packets)), 4)
            for slots in permutations(range(4)):
                expected = check_pair.h3_requests(0, slots)
                self.assertEqual(list(expected), list(original))
                for lane, (tid, slot) in enumerate(zip(original, slots)):
                    self.assertEqual(expected[tid], (f"/lane/{lane}", codes[slot]))
                    self.assertEqual(Path(f"request-{slot}.h3").read_bytes(), packets[lane])
            with self.assertRaises(ValueError):
                check_pair.h3_requests(0, (0, 0, 2, 3))

    def test_permuted_response_delay_belongs_to_slot(self):
        options = dict(partial=False, otlp=False, slots=(3, 2, 1, 0))
        check_pair.check_h3_duration("/lane/0", 5_000_000, **options)
        with self.assertRaises(AssertionError):
            check_pair.check_h3_duration("/lane/3", 5_000_000, **options)

    def test_peer_pairs_by_context_without_rewriting_agent_span(self):
        expected = {"a": ("/lane/0", 200), "b": ("/lane/1", 404)}
        records = [
            {"trace_id": tid, "span_id": "local-" + tid, "parent_span_id": parent,
             "kind": "SERVER", "outcome": "response_unobserved", "duration_ns": 0,
             "attributes": {"url.path": expected[tid][0], "agent.response_observed": False}}
            for tid, parent in [("a", "1"), ("b", "2")]
        ]
        lines = ["b 2 404 18000000", "a 1 200 22000000"]
        matched = check_pair.match_peer(records, lines, "server", expected)
        self.assertEqual([m["peer_status"] for m in matched], [200, 404])
        self.assertEqual([m["peer_duration_ns"] for m in matched], [22000000, 18000000])
        self.assertTrue(all(m["peer_role"] == "client" for m in matched))
        for bad in [lines[:1], lines + lines[:1], [lines[0], "a 2 200 22000000"],
                    [lines[0], "a 1 404 22000000"], [lines[0], "a 1 200 0"]]:
            with self.assertRaises(AssertionError):
                check_pair.match_peer(records, bad, "server", expected)
        for span in records:
            self.assertNotIn("http.response.status_code", span["attributes"])
            self.assertEqual(span["duration_ns"], 0)

    def test_h3_duration_distinguishes_unobserved_and_final_responses(self):
        for otlp in [False, True]:
            check_pair.check_h3_duration("/lane/0", int(otlp), partial=True, otlp=otlp)
            check_pair.check_h3_duration("/lane/3", 5_000_000, partial=False, otlp=otlp)
            for duration in [0, 1, 5_000_000]:
                with self.assertRaises(AssertionError):
                    check_pair.check_h3_duration("/lane/0", duration, partial=False, otlp=otlp)
            with self.assertRaises(AssertionError):
                check_pair.check_h3_duration("/lane/0", 20_000_000, partial=True, otlp=otlp)

    @patch.multiple(check_pair, WORKERS=2, ROUNDS=1)
    def test_out_of_order_export(self):
        check_pair.verify_async(sample()[::-1])

    @patch.multiple(check_pair, WORKERS=2, ROUNDS=1)
    def test_reject_cross_task_parent(self):
        spans = sample()
        spans[2]["parent_span_id"] = spans[3]["span_id"]
        with self.assertRaises(AssertionError):
            check_pair.verify_async(spans)

    @patch.multiple(check_pair, WORKERS=2, ROUNDS=1)
    def test_reject_cross_trace_response(self):
        spans = sample()
        spans[2]["trace_id"] = spans[7]["trace_id"]
        with self.assertRaises(AssertionError):
            check_pair.verify_async(spans)

    @patch.object(check_pair, "WORKERS", 1)
    def test_retry_rejects_late_reply_attached_to_successful_attempt(self):
        spans = []
        for key in range(2):
            local, remote = ("A", "B") if key == 0 else ("B", "A")

            def add(service, kind, path, number, parent, status, duration):
                spans.append({
                    "service.name": service, "kind": kind, "name": "GET",
                    "trace_id": f"{key + 1:032x}", "span_id": f"{number:016x}",
                    "parent_span_id": f"{parent:016x}" if parent else None,
                    "start_unix_ns": 10, "duration_ns": duration,
                    "attributes": {"url.path": path, "http.response.status_code": status},
                })

            add(local, "SERVER", f"/retry/{key}", 1, None, 200, 4)
            for leg, status, duration in [(2, 504, 3), (3, 503, 1), (4, 200, 2)]:
                path = f"/hop/{key}/{leg}"
                add(local, "CLIENT", path, leg, 1, status, duration)
                add(remote, "SERVER", path, leg + 3, leg, status, duration)
        check_pair.verify_retry(spans[::-1])
        spans[2]["parent_span_id"] = spans[5]["span_id"]
        with self.assertRaises(AssertionError):
            check_pair.verify_retry(spans)
