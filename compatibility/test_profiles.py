import unittest

from profiles import classify


def span(kind, sid, parent=None, trace="t", **attrs):
    return dict(kind=kind, trace_id=trace, span_id=sid, parent_span_id=parent, attributes=attrs)


class ProfileTests(unittest.TestCase):
    def setUp(self):
        attrs = {"url.path": "/work", "http.response.status_code": 200}
        self.http = [span("CLIENT", "a", **attrs), span("SERVER", "b", "a", **attrs)]

    def test_worker_must_keep_both_ids(self):
        db = span("CLIENT", "c", "b", **{"db.system": "redis", "db.operation.name": "GET"})
        self.assertEqual(classify("rayon", self.http + [db]), "linked")
        for change in ({"trace_id": "other"}, {"parent_span_id": "a"}, {"parent_span_id": None}):
            self.assertEqual(classify("rayon", self.http + [dict(db, **change)]), "unlinked")
        self.assertEqual(classify("rayon", self.http + [db, db]), "unexpected")

    def test_http_alone_does_not_confirm_a_library(self):
        for case in ("parking_lot", "heed", "crossbeam-channel"):
            self.assertEqual(classify(case, self.http), "missing")
        self.assertEqual(classify("inline", []), "unexpected")

    def test_heed_requires_a_successful_redacted_commit_under_server(self):
        db = span("CLIENT", "d", "b", **{"db.system": "lmdb", "db.operation.name": "COMMIT"})
        db.update(name="LMDB COMMIT", status="UNSET")
        self.assertEqual(classify("heed", self.http + [db]), "linked")
        for change in ({"status": "ERROR"}, {"kind": "SERVER"}, {"name": "GET"},
                       {"parent_span_id": "a"}, {"trace_id": "another"},
                       {"attributes": dict(db["attributes"], **{"db.query.text": "secret"})}):
            self.assertNotEqual(classify("heed", self.http + [dict(db, **change)]), "linked")

    def test_kafka_needs_distinct_producer_and_linked_consumer(self):
        for item in self.http:
            item["attributes"]["url.path"] = "/std/ping"
        attrs = {"messaging.system": "kafka", "messaging.destination.name": "std.events"}
        prod = span("PRODUCER", "c", trace="k", **attrs)
        cons = span("CONSUMER", "d", "c", trace="k", **attrs)
        self.assertEqual(classify("std-blocking", self.http + [prod, cons]), "linked")
        self.assertNotEqual(classify("std-blocking", self.http + [prod, dict(cons, trace_id="t")]), "linked")

    def test_lock_wait_must_exceed_threshold_and_have_http_parent(self):
        lock = span("INTERNAL", "l", "b", **{"os.mutex.wait_ms": 100})
        lock["name"] = "lock.contention"
        self.assertEqual(classify("parking_lot-on", self.http + [lock]), "linked")
        lock["parent_span_id"] = None
        self.assertEqual(classify("parking_lot-on", self.http + [lock]), "unlinked")
        lock["attributes"]["os.mutex.wait_ms"] = 1
        self.assertEqual(classify("parking_lot-on", self.http + [lock]), "unexpected")

    def test_guest_must_use_the_same_binary_and_static_sensor(self):
        import json
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        import profiles
        from generate import load_profiles
        data = json.loads((profiles.OUTPUT / "platforms.json").read_text())
        data["rows"] = [r for r in data["rows"] if "runtime" not in r]
        direct = next(r for r in data["rows"] if r["arch"] == "amd64" and r["mode"] == "musl-static")
        guest = dict(direct, runtime="QEMU system", kernel="test x86_64", kernel_sha256="b"*64,
                     status="linked", spans=4, exit=0, strategies=["static_memfd"])
        data["rows"].append(guest)
        with tempfile.TemporaryDirectory() as tmp, patch.object(profiles, "OUTPUT", Path(tmp)):
            path = Path(tmp) / "platforms.json"
            path.write_text(json.dumps(data))
            load_profiles()
            for change in ({"binary_sha256": "0"*64}, {"strategies": []}, {"spans": 0}):
                data["rows"][-1] = dict(guest, **change)
                path.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    load_profiles()

    def test_profile_source_change_invalidates_only_matching_group(self):
        from unittest.mock import patch
        from generate import load_profiles
        from profiles import fingerprint
        previous = load_profiles()
        with patch("profiles.fingerprint", side_effect=lambda w: "changed" if w else fingerprint(w)):
            groups = load_profiles()
        self.assertTrue(all(row["status"] == "stale" for row in groups["workers-arm64"]["rows"]))
        self.assertEqual(groups["platforms"], previous["platforms"])
