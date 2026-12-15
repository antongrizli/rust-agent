"""A valid-looking tree can still point at the wrong asynchronous request."""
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
