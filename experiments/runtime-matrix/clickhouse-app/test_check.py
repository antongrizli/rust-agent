import unittest

from check import verify


class ClickHouseTests(unittest.TestCase):
    def setUp(self):
        def span(i, kind, parent, attrs, status="UNSET"):
            return dict(span_id=str(i) * 16, trace_id="a" * 32, kind=kind,
                        parent_span_id=str(parent) * 16 if parent else None,
                        status=status, name=kind, attributes=attrs)

        path = {"url.path": "/analytics"}
        db = {"db.system": "clickhouse", "db.operation.name": "SELECT",
              "db.namespace": "default", "db.query.text": "SELECT ?"}
        self.spans = [
            span(1, "CLIENT", None, path),
            span(2, "SERVER", 1, path),
            span(3, "CLIENT", 2, {**db, "http.response.status_code": 200}),
            span(4, "CLIENT", 2, {**db, "http.response.status_code": 400,
                                  "error.type": "400"}, "ERROR"),
        ]

    def test_conversion_error(self):
        verify(self.spans)
        self.spans[-1]["status"] = "UNSET"
        with self.assertRaises(AssertionError):
            verify(self.spans)

    def test_wrong_parent(self):
        self.spans[2]["parent_span_id"] = "1" * 16
        with self.assertRaises(AssertionError):
            verify(self.spans)
