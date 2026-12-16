import os
import unittest
from unittest.mock import patch

from check import SETUP, verify


def transaction(lane, tid, driver):
    def span(index, kind, parent, status="UNSET", **attrs):
        return dict(span_id=f"{tid}{index:015x}", trace_id=tid * 32, kind=kind,
                    parent_span_id=f"{tid}{parent:015x}" if parent else None,
                    name=kind, status=status, attributes=attrs)

    path = {"url.path": f"/mysql/{lane}"}
    result = [span(1, "CLIENT", None, **path), span(2, "SERVER", 1, **path)]
    for i, query in enumerate([SETUP[driver], "BEGIN", f"SELECT ? AS {lane}",
                               "SIGNAL SQLSTATE '?' SET MESSAGE_TEXT = '?'", "ROLLBACK"], 3):
        attrs = {"db.system": "mysql", "db.operation.name": query.split()[0], "db.query.text": query}
        if i == 6:
            attrs["error.type"] = attrs["db.response.status_code"] = "45000"
        result.append(span(i, "CLIENT", 2, "ERROR" if i == 6 else "UNSET", **attrs))
    return result


@patch.dict(os.environ, {"MYSQL_SINGLE": "0"})
class MysqlVerifier(unittest.TestCase):
    def test_interleaved(self):
        for driver in ("mysql", "mysql_async"):
            a, b = transaction("alpha", "a", driver), transaction("beta", "b", driver)
            verify([s for pair in zip(a, b) for s in pair], driver)

    def test_crossed_and_missing(self):
        spans = transaction("alpha", "a", "mysql") + transaction("beta", "b", "mysql")
        for field, value in [("trace_id", "b" * 32), ("parent_span_id", None),
                             ("parent_span_id", spans[8]["span_id"]), ("status", "UNSET"),
                             ("attributes", dict(spans[5]["attributes"], **{"error.type": "1644"}))]:
            with self.subTest(field=field), self.assertRaises(AssertionError):
                bad = spans.copy()
                bad[5] = dict(bad[5], **{field: value})
                verify(bad, "mysql")
        with self.assertRaises(AssertionError):
            verify(spans[:-1], "mysql")
