from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import build


class LockedBuild(unittest.TestCase):
    def test_refuses_unknown_version_before_build(self):
        with patch.object(Path, "read_text", return_value='[[package]]\nname="rdkafka"\nversion="0.39"'):
            with self.assertRaisesRegex(SystemExit, "Unsupported broker"):
                build.main([])

    def test_archive_check_precedes_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "index.crates.io-fixture"
            cache.mkdir()
            root = Path(tmp) / "overrides"
            with self.assertRaisesRegex(SystemExit, "cargo fetch"):
                build.prepare(root, "async-nats", Path(tmp))
            (cache / "async-nats-0.47.0.crate").write_bytes(b"modified")
            with self.assertRaisesRegex(ValueError, "Unexpected archive"):
                build.prepare(root, "async-nats", Path(tmp))
            self.assertFalse(root.exists())
