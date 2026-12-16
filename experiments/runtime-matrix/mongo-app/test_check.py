import unittest

from check import verify


def transaction(lane, tid):
    def span(index, kind, parent, status="UNSET", **attrs):
        return dict(span_id=f"{tid}{index:015x}", trace_id=tid * 32, kind=kind,
                    parent_span_id=f"{tid}{parent:015x}" if parent else None,
                    name=kind, status=status, attributes=attrs)

    path = {"url.path": f"/mongo/{lane}"}
    result = [span(1, "CLIENT", None, **path), span(2, "SERVER", 1, **path)]
    for i, op in enumerate(("insert", "find", "find"), 3):
        result.append(span(i, "CLIENT", 2, "ERROR" if i == 5 else "UNSET", **{
            "db.system": "mongodb", "db.operation.name": op, "db.collection.name": lane,
            "db.namespace": "matrix",
        }))
    result[-1]["attributes"].update({"db.response.status_code": "2", "error.type": "BadValue"})
    return result


class MongoVerifier(unittest.TestCase):
    def test_interleaved(self):
        a, b = transaction("alpha", "a"), transaction("beta", "b")
        verify([s for pair in zip(a, b) for s in pair])

    def test_crossed_and_missing(self):
        spans = transaction("alpha", "a") + transaction("beta", "b")
        for field, value in [("trace_id", "b" * 32), ("parent_span_id", None),
                             ("parent_span_id", spans[6]["span_id"]), ("status", "UNSET")]:
            with self.subTest(field=field), self.assertRaises(AssertionError):
                bad = spans.copy()
                bad[4] = dict(bad[4], **{field: value})
                verify(bad)
        with self.assertRaises(AssertionError):
            verify(spans, single=True)
        with self.assertRaises(AssertionError):
            verify(spans[:-1])

    def test_collection_and_error(self):
        for field, value in [("db.collection.name", "beta"), ("db.response.status_code", "42")]:
            spans = transaction("alpha", "a")
            verify(spans, single=True)
            spans[-1]["attributes"][field] = value
            with self.assertRaises(AssertionError):
                verify(spans, single=True)
