import unittest

from check import verify


def request(lane, tid):
    def span(index, kind, parent, status="UNSET", **attrs):
        return dict(span_id=f"{tid}{index:015x}", trace_id=tid * 32, kind=kind,
                    parent_span_id=f"{tid}{parent:015x}" if parent else None,
                    name=kind, status=status, attributes=attrs)

    path = {"url.path": f"/scylla/{lane}"}
    result = [span(1, "CLIENT", None, **path), span(2, "SERVER", 1, **path)]
    if lane == "warmup":
        for table in ("system.local", "system.peers"):
            for op in ("PREPARE", "SELECT"):
                result.append(span(len(result)+1, "CLIENT", 2, **{
                    "db.system": "cassandra", "db.operation.name": op,
                    "db.collection.name": table,
                }))
        return result

    for i, op in enumerate(("SELECT", "PREPARE", "SELECT", "SELECT"), 3):
        result.append(span(i, "CLIENT", 2, "ERROR" if i == 6 else "UNSET", **{
            "db.system": "cassandra", "db.operation.name": op,
            "db.collection.name": "system.local",
            "db.query.text": f"SELECT key AS {lane} FROM system.local WHERE key = ?",
            "db.response.status_code": "0x2200" if i == 6 else None,
        }))
    return result


class ScyllaVerifier(unittest.TestCase):
    def test_per_request(self):
        spans = []
        for lane, tid in (("alpha", "a"), ("beta", "b")):
            business = request(lane, tid)
            discovery = request("warmup", tid)[2:]
            for i, span in enumerate(discovery, 7):
                span["span_id"] = f"{tid}{i:015x}"
            spans.extend(business[:2] + discovery + business[2:])
        verify(spans, shared=False)
        with self.assertRaises(AssertionError):
            verify(spans[:3] + spans[4:], shared=False)

    def test_interleaved(self):
        a, b = request("alpha", "a"), request("beta", "b")
        verify(request("warmup", "c") + [s for pair in zip(a, b) for s in pair])

    def test_crossed_and_missing(self):
        spans = request("warmup", "c") + request("alpha", "a") + request("beta", "b")
        for field, value in [("trace_id", "b"*32), ("parent_span_id", None),
                             ("parent_span_id", spans[1]["span_id"]), ("status", "UNSET")]:
            with self.subTest(field=field), self.assertRaises(AssertionError):
                bad = spans.copy()
                bad[11] = dict(bad[11], **{field: value})
                verify(bad)
        for i in range(len(spans)):
            with self.assertRaises(AssertionError):
                verify(spans[:i] + spans[i+1:])
