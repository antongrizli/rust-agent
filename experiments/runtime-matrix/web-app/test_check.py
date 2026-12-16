import unittest

from check import verify


class WebTests(unittest.TestCase):
    def setUp(self):
        self.spans = []
        for i, path, status in [(1, "/ok", 200), (2, "/fail", 503)]:
            for j, kind in enumerate(("CLIENT", "SERVER")):
                self.spans.append(dict(
                    name="GET", kind=kind, trace_id=str(i) * 32,
                    span_id=str(2*i+j) * 16,
                    parent_span_id=str(2*i) * 16 if j else None,
                    status="UNSET" if status == 200 else "ERROR",
                    attributes={"url.path": path, "http.response.status_code": status}))

    def test_keep_alive(self):
        verify(self.spans)
        self.spans[-1]["parent_span_id"] = self.spans[0]["span_id"]
        with self.assertRaises(AssertionError):
            verify(self.spans)

    def test_merged_traces(self):
        for span in self.spans:
            span["trace_id"] = "1" * 32
        with self.assertRaises(AssertionError):
            verify(self.spans)

    def test_missing_error(self):
        self.spans[-1]["status"] = "UNSET"
        with self.assertRaises(AssertionError):
            verify(self.spans)
