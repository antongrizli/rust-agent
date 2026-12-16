import unittest

from check import verify_redis


class RedisHierarchy(unittest.TestCase):
    def setUp(self):
        self.spans = []
        for i, case in enumerate(("hit", "miss", "error"), 1):
            trace = f"{i:032x}"
            client, server, query = [f"{i*3+j:016x}" for j in range(3)]
            http = {"url.path": "/redis/" + case, "http.response.status_code": 200}
            attrs = {"db.system": "redis", "db.operation.name": "GET",
                     "db.query.text": "GET matrix:" + case}
            if case == "error":
                attrs["error.type"] = "WRONGTYPE"
            self.spans.extend([
                dict(kind="CLIENT", trace_id=trace, span_id=client, attributes=http),
                dict(kind="SERVER", trace_id=trace, span_id=server, attributes=http,
                     parent_span_id=client),
                dict(kind="CLIENT", trace_id=trace, span_id=query, attributes=attrs,
                     parent_span_id=server, status="ERROR" if case == "error" else "UNSET"),
            ])

    def test_valid(self):
        verify_redis(self.spans)

    def test_wrong_parent(self):
        for parent in (None, self.spans[4]["span_id"], self.spans[0]["span_id"]):
            self.spans[2]["parent_span_id"] = parent
            with self.assertRaises(AssertionError):
                verify_redis(self.spans)

    def test_missing_or_extra(self):
        for spans in (self.spans[:-1], self.spans + self.spans[:1]):
            with self.assertRaises(AssertionError):
                verify_redis(spans)

    def test_false_success(self):
        self.spans[-1]["status"] = "UNSET"
        with self.assertRaises(AssertionError):
            verify_redis(self.spans)
