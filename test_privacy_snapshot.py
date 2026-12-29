"""Synthetic tests only. Run with python3 -B -m unittest -v from this folder."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import privacy_watch as snap


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.file = self.root / "settings.json"
        self.env = {"CLAUDE_CONFIG_DIR": str(self.root)}
        self.secret = "not-for-output-例"

    def save(self, env):
        self.file.write_text(json.dumps({"env": env, "other": self.secret}), encoding="utf-8")

    def read(self):
        result = snap.collect(True, self.env)
        encoded = json.dumps(result, ensure_ascii=False)
        self.assertNotIn(self.secret, encoded)
        self.assertNotIn(str(self.root), encoded)
        self.assertNotIn("ANTHROPIC_API_KEY", encoded)
        self.assertEqual(result["effective_session"], "unknown")
        return result

    def test_no_file_access_by_default(self):
        with mock.patch.object(snap, "settings", side_effect=AssertionError()):
            self.assertEqual(snap.collect(False, self.env)["settings_status"], "not_requested")

    def test_no_write_or_disclosure(self):
        self.save({"ANTHROPIC_API_KEY": self.secret, "DO_NOT_TRACK": self.secret})
        self.env["ANTHROPIC_API_KEY"] = self.secret
        before = self.file.stat(), self.file.read_bytes()
        result = self.read()
        self.assertEqual(result["user_file_flags"], {"DO_NOT_TRACK": "unknown"})
        self.assertIn("unrecognized_value", result["review"])
        self.assertEqual(before[0].st_mtime_ns, self.file.stat().st_mtime_ns)
        self.assertEqual(before[1], self.file.read_bytes())
        self.assertEqual(list(self.root.iterdir()), [self.file])

    def test_absent_does_not_create(self):
        self.assertEqual(self.read()["settings_status"], "absent")
        self.assertFalse(self.file.exists())

    def test_empty_and_unset_are_different(self):
        self.save({"DISABLE_TELEMETRY": ""})
        self.assertEqual(self.read()["user_file_flags"], {"DISABLE_TELEMETRY": "empty"})

    def test_presence_flags(self):
        for name in snap.PRESENT:
            for v in ("0", "false"):
                self.save({name: v})
                self.assertEqual(self.read()["user_file_flags"][name], "on_nonempty")

    def test_bool_and_source_difference(self):
        self.save({"DO_NOT_TRACK": "0"})
        self.env["DO_NOT_TRACK"] = "1"
        r = self.read()
        self.assertEqual(r["user_file_flags"]["DO_NOT_TRACK"], "off")
        self.assertEqual(r["caller_flags"]["DO_NOT_TRACK"], "on")
        self.assertEqual(r["source_differences"], ["DO_NOT_TRACK"])

    def test_master_flags(self):
        self.save({"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"})
        self.assertEqual(self.read()["review"], ["review_updates", "review_remote_control"])

    def test_otel_is_separate(self):
        self.save({"CLAUDE_CODE_ENABLE_TELEMETRY": "true", "DISABLE_ERROR_REPORTING": "1"})
        self.assertEqual(self.read()["review"], ["review_separate_otel_policy"])

    def test_duplicate_broken_and_wrong_shape(self):
        for s in ('{"env":{},"env":{}}', '{"env":', '[1]', '{"env":5}', 'NaN', self.secret):
            self.file.write_text(s, encoding="utf-8")
            self.assertIn("user_source_unverified", self.read()["review"])

    def test_bom_and_unknown_scalar(self):
        self.file.write_bytes(b'\xef\xbb\xbf{"env":{"DISABLE_TELEMETRY":false}}')
        self.assertEqual(self.read()["user_file_flags"], {"DISABLE_TELEMETRY": "unknown"})

    def test_no_symlinks(self):
        self.file.symlink_to(self.root / "anything")
        self.assertEqual(self.read()["settings_status"], "unsafe_file")
        (self.root / "link").symlink_to(self.root)
        self.env["CLAUDE_CONFIG_DIR"] = str(self.root / "link")
        self.assertEqual(self.read()["settings_status"], "unsafe_path")

    def test_no_fifo(self):
        os.mkfifo(self.file)
        self.assertEqual(self.read()["settings_status"], "unsafe_file")

    def test_size_limit(self):
        self.file.write_bytes(b' ' * (snap.LIMIT + 1))
        self.assertEqual(self.read()["settings_status"], "too_large")

    def test_relative_root(self):
        self.env["CLAUDE_CONFIG_DIR"] = "."
        self.assertEqual(self.read()["settings_status"], "unsafe_path")

    def test_permission_error(self):
        with mock.patch.object(os, "open", side_effect=PermissionError(self.secret)):
            self.assertEqual(self.read()["settings_status"], "unavailable")


if __name__ == "__main__":
    unittest.main()
