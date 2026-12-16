"""A valid-looking tree can still point at the wrong asynchronous request."""
import contextlib
import io
from itertools import permutations
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.e2e import check_pair, passive_http3


def sample():
    spans = []
    for key in range(2):
        local = "AB"[key]
        remote = "BA"[key]

        def add(service, kind, path, number, parent=None, leg=None):
            span = {
                "service.name": service, "kind": kind, "name": "GET", "trace_id": f"{key + 1:032x}",
                "span_id": f"{number:016x}", "start_unix_ns": 10,
                "duration_ns": 1 if leg == 1 else 2,
                "attributes": {"url.path": path,
                               "http.response.status_code": 503 if key == 0 and leg == 1 else 200},
            }
            if parent:
                span["parent_span_id"] = f"{parent:016x}"
            spans.append(span)

        add(local, "SERVER", f"/start/{key}", 1)
        for leg in range(2):
            path = f"/hop/{key}/{leg}"
            add(local, "CLIENT", path, 2 + leg, 1, leg)
            add(remote, "SERVER", path, 4 + leg, 2 + leg, leg)
    return spans


class PairChecks(unittest.TestCase):
    def test_passive_workloads_preserve_context_and_exact_frame_length(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
            expected = check_pair.h3_requests(0)
            files = [Path(f"request-{i}.h3") for i in check_pair.H3_SLOTS]
            blocks = [p.read_bytes()[3:] for p in files]
            for size in passive_http3.SIZES[1:]:
                self.assertEqual(expected, check_pair.h3_requests(0, wire_size=size))
                for p, original in zip(files, blocks):
                    frame = p.read_bytes()
                    self.assertEqual(len(frame), size)
                    self.assertEqual(int.from_bytes(frame[1:3], "big"), 0x4000 + size - 3)
                    self.assertTrue(frame[3:].startswith(original + b"\x26x-test"))
                    literal = frame[3 + len(original) + 7:]
                    self.assertEqual(literal[0], 127)
                    length = 127 + (literal[1] & 127)
                    if literal[1] >= 128:
                        length += literal[2] << 7
                    self.assertEqual(literal[3 if literal[1] >= 128 else 2:], b"x" * length)
            for size in (1, 255, 4097):
                with self.assertRaises(ValueError):
                    check_pair.h3_requests(0, wire_size=size)

    def test_loopback_stats_exclude_merged_samples_and_missing_groups(self):
        rows = [(0, 1, 1200), (1, 1, 62)]
        for i in range(1, 5):
            rows.extend((i * 5_000_000 + j, 1, n) for j, n in enumerate((62, 69, 66)))
        self.assertEqual(passive_http3.tail_groups(rows), [[62, 69, 66]] * 4)
        self.assertIsNone(passive_http3.tail_groups(rows[:-3]))
        self.assertIsNone(passive_http3.tail_groups(rows[1:]))
        self.assertIsNone(passive_http3.tail_groups(rows[:-2] + [(20_000_003, 2, 135)]))
        self.assertIsNone(passive_http3.tail_groups(rows + [(25_000_000, 1, 62)]))

    def test_passive_side_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            expected = {
                f"{100+i:032x}": (f"/lane/{i}", code)
                for i, code in enumerate((503, 404, 200, 304))
            }
            clients, servers = [], []
            for i, (tid, (path, code)) in enumerate(expected.items()):
                attrs = {"url.path": path, "network.protocol.version": "3"}
                cid = f"{200+i:016x}"
                clients.append({"service.name": "A", "kind": "CLIENT", "trace_id": tid,
                                "span_id": cid, "attributes": {**attrs, "http.response.status_code": code}})
                servers.append({"service.name": "B", "kind": "SERVER", "trace_id": tid,
                                "span_id": f"{300+i:016x}", "parent_span_id": cid, "attributes": attrs})

            def counts():
                for side, records in [("A", clients), ("B", servers)]:
                    (out / f"case{side}.jsonl").write_text("\n".join(map(json.dumps, records)))
                return passive_http3.side_counts(out, "case", expected)

            self.assertEqual(counts(), dict(client_correct=4, server_correct=0, both_correct=0,
                                            missing=4, wrong=0, duplicates=0))
            for client, server in zip(clients, servers):
                server["attributes"] = client["attributes"].copy()
            self.assertEqual(counts()["both_correct"], 4)
            key = "http.response.status_code"
            clients[0]["attributes"][key], clients[2]["attributes"][key] = 200, 503
            self.assertEqual(counts()["wrong"], 2)
            clients[0]["attributes"][key], clients[2]["attributes"][key] = 503, 200
            clients.append(clients[0])
            self.assertEqual(counts(), dict(client_correct=3, server_correct=4, both_correct=3,
                                            missing=0, wrong=0, duplicates=1))
            clients.pop()
            for bad_id in ("0" * 16, "not-a-span-id", clients[0]["span_id"], clients[0]["span_id"].upper()):
                with self.subTest(bad_id=bad_id), patch.dict(servers[0], span_id=bad_id):
                    self.assertEqual(counts()["wrong"], 1)
                    self.assertEqual(counts()["both_correct"], 3)
            servers[0]["parent_span_id"] = clients[1]["span_id"]
            self.assertEqual(counts()["both_correct"], 3)
            self.assertEqual(counts()["wrong"], 1)
            servers.pop()
            self.assertEqual(counts()["missing"], 1)
            self.assertEqual(check_pair.expected_h3(0, (2, 1, 0, 3)), expected)

    def test_passive_report_survives_strict_failure_before_server_export(self):
        def fail(label, *args, **kwargs):
            (out / f"{label}A.jsonl").write_text("")
            raise AssertionError("server did not start")

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            with (patch.object(passive_http3, "open", return_value=io.BytesIO(b"lo: 0 0")),
                  patch.object(passive_http3, "SIZES", ()),
                  patch.object(passive_http3, "permutations", return_value=[check_pair.H3_SLOTS]),
                  patch("builtins.print"),
                  self.assertRaisesRegex(SystemExit, "failed 1/1")):
                passive_http3.measure(fail, out, check_pair.H3_SLOTS, check_pair.expected_h3)
            report, = json.loads((out / "passive.json").read_text())
            self.assertEqual(report["strict_error"], "server did not start")
            self.assertEqual(report["linked_requests"], 0)
            self.assertEqual(report["missing"], 8)

    def test_passive_link_count_does_not_guess_or_double_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            attrs = {"url.path": "/one", "network.protocol.version": "3"}
            client = dict(kind="CLIENT", trace_id="abc", span_id="a", attributes=attrs)
            server = dict(kind="SERVER", trace_id="abc", parent_span_id="a", attributes=attrs)
            (out / "caseA.jsonl").write_text(json.dumps(client))
            for records, count in [([server], 1), ([server, server], 0),
                                   ([dict(server, parent_span_id="other")], 0)]:
                (out / "caseB.jsonl").write_text("\n".join(map(json.dumps, records)))
                self.assertEqual(passive_http3.linked_requests(out, "case"), count)

    def test_permutation_changes_status_but_preserves_each_request_byte(self):
        codes = [200, 404, 503, 304]
        with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
            original = check_pair.h3_requests(0)
            packets = [Path(f"request-{i}.h3").read_bytes() for i in range(4)]
            self.assertEqual(len(set(packets)), 4)
            for slots in permutations(range(4)):
                expected = check_pair.h3_requests(0, slots)
                self.assertEqual(list(expected), list(original))
                for lane, (tid, slot) in enumerate(zip(original, slots)):
                    self.assertEqual(expected[tid], (f"/lane/{lane}", codes[slot]))
                    self.assertEqual(Path(f"request-{slot}.h3").read_bytes(), packets[lane])
            with self.assertRaises(ValueError):
                check_pair.h3_requests(0, (0, 0, 2, 3))

    def test_permuted_response_delay_belongs_to_slot(self):
        options = dict(partial=False, otlp=False, slots=(3, 2, 1, 0))
        check_pair.check_h3_duration("/lane/0", 5_000_000, **options)
        with self.assertRaises(AssertionError):
            check_pair.check_h3_duration("/lane/3", 5_000_000, **options)

    def test_peer_pairs_by_context_without_rewriting_agent_span(self):
        expected = {"a": ("/lane/0", 200), "b": ("/lane/1", 404)}
        records = [
            {"trace_id": tid, "span_id": "local-" + tid, "parent_span_id": parent,
             "kind": "SERVER", "outcome": "response_unobserved", "duration_ns": 0,
             "attributes": {"url.path": expected[tid][0], "agent.response_observed": False}}
            for tid, parent in [("a", "1"), ("b", "2")]
        ]
        lines = ["b 2 404 18000000", "a 1 200 22000000"]
        matched = check_pair.match_peer(records, lines, "server", expected)
        self.assertEqual([m["peer_status"] for m in matched], [200, 404])
        self.assertEqual([m["peer_duration_ns"] for m in matched], [22000000, 18000000])
        self.assertTrue(all(m["peer_role"] == "client" for m in matched))
        for bad in [lines[:1], lines + lines[:1], [lines[0], "a 2 200 22000000"],
                    [lines[0], "a 1 404 22000000"], [lines[0], "a 1 200 0"]]:
            with self.assertRaises(AssertionError):
                check_pair.match_peer(records, bad, "server", expected)
        for span in records:
            self.assertNotIn("http.response.status_code", span["attributes"])
            self.assertEqual(span["duration_ns"], 0)

    def test_h3_duration_distinguishes_unobserved_and_final_responses(self):
        for otlp in [False, True]:
            check_pair.check_h3_duration("/lane/0", int(otlp), partial=True, otlp=otlp)
            check_pair.check_h3_duration("/lane/3", 5_000_000, partial=False, otlp=otlp)
            for duration in [0, 1, 5_000_000]:
                with self.assertRaises(AssertionError):
                    check_pair.check_h3_duration("/lane/0", duration, partial=False, otlp=otlp)
            with self.assertRaises(AssertionError):
                check_pair.check_h3_duration("/lane/0", 20_000_000, partial=True, otlp=otlp)

    @patch.multiple(check_pair, WORKERS=2, ROUNDS=1)
    def test_out_of_order_export(self):
        check_pair.verify_async(sample()[::-1])

    @patch.multiple(check_pair, WORKERS=2, ROUNDS=1)
    def test_reject_cross_task_parent(self):
        spans = sample()
        spans[2]["parent_span_id"] = spans[3]["span_id"]
        with self.assertRaises(AssertionError):
            check_pair.verify_async(spans)

    @patch.multiple(check_pair, WORKERS=2, ROUNDS=1)
    def test_reject_cross_trace_response(self):
        spans = sample()
        spans[2]["trace_id"] = spans[7]["trace_id"]
        with self.assertRaises(AssertionError):
            check_pair.verify_async(spans)

    @patch.object(check_pair, "WORKERS", 1)
    def test_retry_rejects_late_reply_attached_to_successful_attempt(self):
        spans = []
        for key in range(2):
            local, remote = ("A", "B") if key == 0 else ("B", "A")

            def add(service, kind, path, number, parent, status, duration):
                spans.append({
                    "service.name": service, "kind": kind, "name": "GET",
                    "trace_id": f"{key + 1:032x}", "span_id": f"{number:016x}",
                    "parent_span_id": f"{parent:016x}" if parent else None,
                    "start_unix_ns": 10, "duration_ns": duration,
                    "attributes": {"url.path": path, "http.response.status_code": status},
                })

            add(local, "SERVER", f"/retry/{key}", 1, None, 200, 4)
            for leg, status, duration in [(2, 504, 3), (3, 503, 1), (4, 200, 2)]:
                path = f"/hop/{key}/{leg}"
                add(local, "CLIENT", path, leg, 1, status, duration)
                add(remote, "SERVER", path, leg + 3, leg, status, duration)
        check_pair.verify_retry(spans[::-1])
        spans[2]["parent_span_id"] = spans[5]["span_id"]
        with self.assertRaises(AssertionError):
            check_pair.verify_retry(spans)
