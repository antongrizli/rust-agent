import unittest
from verify import assert_ureq


class HttpPairs(unittest.TestCase):
    def setUp(self):
        self.spans = []
        for i, status in enumerate((200, 503), 1):
            for kind in ("CLIENT", "SERVER"):
                self.spans.append(dict(kind=kind, name="GET", trace_id=str(i)*32,
                    span_id=("a" if kind == "CLIENT" else "b")*16,
                    parent_span_id=None if kind == "CLIENT" else "a"*16,
                    attributes={"url.path": f"/ureq/{status}", "http.response.status_code": status}))

    def test_pairs(self):
        assert_ureq(self.spans)

    def test_invalid(self):
        for index, field, value in [(0, "parent_span_id", "b"*16), (1, "parent_span_id", None), (2, "trace_id", "1"*32),
                                     (3, "attributes", self.spans[0]["attributes"])]:
            with self.subTest(field=field), self.assertRaises(AssertionError):
                bad = self.spans.copy()
                bad[index] = dict(bad[index], **{field: value})
                assert_ureq(bad)
        with self.assertRaises(AssertionError):
            assert_ureq(self.spans + self.spans[:1])
