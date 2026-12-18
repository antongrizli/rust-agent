import json
import unittest
from unittest.mock import patch

from generate import HERE, collect, direct_version, markdown, status
from run import run


class MatrixTests(unittest.TestCase):
    def test_selects_direct_edge_and_rejects_transitive_or_ambiguous(self):
        manifest = {"package": {"name": "root"}, "dependencies": {"driver": "1"}}
        root = {"name": "root", "dependencies": ["driver 1.0.2"]}
        packages = [root, {"name": "driver", "version": "2.0.0"},
                    {"name": "driver", "version": "1.0.2"}, {"name": "other", "version": "1"}]
        self.assertEqual(direct_version(manifest, packages, "driver"), "1.0.2")
        with self.assertRaises(ValueError):
            direct_version(manifest, packages, "other")
        root["dependencies"] = ["driver"]
        with self.assertRaises(ValueError):
            direct_version(manifest, packages, "driver")

    def test_status_requires_current_evidence(self):
        self.assertEqual(status(None, "", ""), "unrun")
        r = dict(status="passed", inputs_sha256="abc", lock_sha256="lock", target="target",
                 compiler="rustc", runner_sha256="0"*64, binary_sha256="1"*64,
                 sensor_sha256={"sensor": "2"*64}, strategies=["preload"], spans=1)
        self.assertEqual(status(r, "abc", "lock"), "passed")
        self.assertEqual(status(r, "abc", "changed"), "stale")
        self.assertEqual(status(r, "changed", "lock"), "stale")
        self.assertEqual(status(dict(r, status="failed"), "abc", "lock"), "failed")
        with self.assertRaises(ValueError):
            status(dict(r, spans=0), "abc", "lock")
        with self.assertRaises(ValueError):
            status(dict(r, exit=1), "abc", "lock")

    @patch("run.subprocess.run")
    def test_incomplete_execution_cannot_pass(self, command):
        command.return_value.stdout = "SECRET_MARKER"
        command.return_value.returncode = 1
        with patch("builtins.print"):
            item = run("std-blocking", {})
        self.assertEqual(item["status"], "blocked")
        self.assertNotIn("SECRET_MARKER", json.dumps(item))
        command.return_value.returncode = 0
        with self.assertRaises(ValueError):
            run("std-blocking", {})

    def test_repeated_variant_cannot_substitute_for_missing_driver(self):
        from run import aggregate
        receipts = [dict(variant="first", spans=3), dict(variant="first", spans=5)]
        with self.assertRaises(ValueError):
            aggregate(receipts, ["first", "second"])
        receipts[1]["variant"] = "second"
        result = aggregate(receipts, ["first", "second"])
        self.assertEqual(result["spans"], 8)
        self.assertEqual(result["variants"], {"first": 3, "second": 5})

    def test_reports_are_deterministic(self):
        data = collect()
        self.assertEqual(markdown(data), (HERE / "MATRIX.md").read_text())
        self.assertEqual(data, json.loads((HERE / "compatibility.json").read_text()))
