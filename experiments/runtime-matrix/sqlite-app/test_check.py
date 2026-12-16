import unittest

from check import verify_sqlite


def example():
    def span(index, kind, parent, **attrs):
        return dict(span_id=f"{index:016x}", trace_id="a" * 32, kind=kind,
                    parent_span_id=f"{parent:016x}" if parent else None,
                    name=kind, status="UNSET", attributes=attrs)

    def query(index, driver):
        return span(index, "CLIENT", 2, **{
            "db.system": "sqlite", "db.operation.name": "SELECT",
            "db.query.text": f"SELECT ? AS via_{driver}",
        })

    return [span(1, "CLIENT", None, **{"url.path": "/sqlite"}),
            span(2, "SERVER", 1, **{"url.path": "/sqlite"}),
            query(3, "rusqlite"), query(4, "sqlx")]


class SQLiteHierarchy(unittest.TestCase):
    def test_both_drivers(self):
        verify_sqlite(example())

    def test_missing_duplicate_or_detached(self):
        spans = example()
        for bad in ([], [dict(spans[2], span_id="f" * 16)],
                    [dict(spans[3], parent_span_id=None)],
                    [dict(spans[3], trace_id="b" * 32)]):
            with self.subTest(bad=bad), self.assertRaises(AssertionError):
                verify_sqlite(spans[:3] + bad)
