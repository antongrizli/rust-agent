import os
import unittest
from unittest.mock import patch

from check import verify


def transaction(lane, tid):
    def span(index, kind, parent, status="UNSET", **attrs):
        return dict(span_id=f"{tid}{index:015x}", trace_id=tid * 32, kind=kind,
                    parent_span_id=f"{tid}{parent:015x}" if parent else None,
                    name=kind, status=status, attributes=attrs)

    path = {"url.path": f"/pg/{lane}"}
    result = [span(1, "CLIENT", None, **path), span(2, "SERVER", 1, **path)]
    for i, op in enumerate(("BEGIN", "SELECT", "SELECT", "ROLLBACK"), 3):
        result.append(span(i, "CLIENT", 2, "ERROR" if i == 5 else "UNSET", **{
            "db.system": "postgresql", "db.operation.name": op, "db.query.text": lane,
        }))
    return result


@patch.dict(os.environ, {"PG_SINGLE": "0"})
class PgVerifier(unittest.TestCase):
    def test_interleaved(self):
        a, b = transaction("alpha", "a"), transaction("beta", "b")
        verify([s for pair in zip(a, b) for s in pair], "sqlx")

    def test_crossed_and_missing(self):
        spans = transaction("alpha", "a") + transaction("beta", "b")
        for field, value in [("trace_id", "b" * 32), ("parent_span_id", None),
                             ("parent_span_id", spans[7]["span_id"]), ("status", "UNSET")]:
            with self.subTest(field=field), self.assertRaises(AssertionError):
                bad = spans.copy()
                bad[4] = dict(bad[4], **{field: value})
                verify(bad, "sea-orm")
        with self.assertRaises(AssertionError):
            verify(spans, "diesel")
        with self.assertRaises(AssertionError):
            verify(spans[:-1], "sqlx")
