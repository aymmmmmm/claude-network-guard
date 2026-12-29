"""Never use live client settings. Each test uses a private temporary directory."""
import json
import os
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock
import privacy_watch as watch


class WatchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.data = self.root / "state"
        self.settings = self.root / "settings.json"
        self.env = {"CLAUDE_CONFIG_DIR": str(self.root)}
        self.versions = {"npm": "2.1.307"}
        self.save({})

    def save(self, values):
        self.settings.write_text(json.dumps({"env": values}), encoding="utf-8")

    def scan(self, expected):
        with mock.patch.object(watch, "inventory", return_value=self.versions.copy()):
            s, changed = watch.scan(self.data, self.env)
        self.assertEqual(changed, expected)
        self.assertTrue(watch.valid_saved(s))
        self.assertEqual(watch.read_saved(self.data/"summary.json"), s)
        return s

    def test_initial_and_steady(self):
        self.assertEqual(self.scan(False)["events"], [])
        self.assertEqual(self.scan(False)["events"], [])
        self.assertEqual((self.data/"summary.json").stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.data.stat().st_mode & 0o777, 0o700)

    def test_each_switch_add_remove(self):
        self.scan(False)
        for key in watch.NAMES:
            self.save({key:"1"})
            e = self.scan(True)["events"][0]
            self.assertEqual(e["keys"], [key])
            self.assertEqual(e["kinds"], ["settings"])
            self.save({})
            self.scan(True)

    def test_ignore_unrelated_settings(self):
        self.scan(False)
        self.save({"ANTHROPIC_API_KEY":"synthetic-secret"})
        self.scan(False)
        self.assertNotIn("synthetic-secret", (self.data/"summary.json").read_text())

    def test_broken_recovery_and_dedupe(self):
        self.save({"DISABLE_TELEMETRY":"1"})
        self.scan(False)
        self.settings.write_text("{")
        self.assertEqual(self.scan(True)["events"][0]["kinds"], ["read_error"])
        self.scan(False)
        self.save({})
        e = self.scan(True)["events"][0]
        self.assertEqual(e["kinds"], ["recovered", "settings"])
        self.assertEqual(e["keys"], ["DISABLE_TELEMETRY"])

    def test_missing_settings_file(self):
        self.scan(False)
        self.settings.unlink()
        self.assertEqual(self.scan(True)["sample"]["settings_status"], "absent")
        self.scan(False)
        self.save({})
        self.scan(True)

    def test_version_change_captures_new_settings(self):
        self.scan(False)
        def upgrade(home, platform):
            self.save({"DISABLE_ERROR_REPORTING": "1"})
            return {"npm": "2.1.308"}
        with mock.patch.object(watch, "inventory", side_effect=upgrade):
            state, notify = watch.scan(self.data, self.env)
        self.assertTrue(notify)
        e = state["events"][0]
        self.assertEqual(e["kinds"], ["versions", "settings"])
        self.assertEqual(e["sources"], ["npm"])
        self.assertEqual(e["keys"], ["DISABLE_ERROR_REPORTING"])

    def test_version_change_only(self):
        self.scan(False)
        self.versions["ssh"] = "2.1.358"
        self.assertEqual(self.scan(True)["events"][0]["kinds"], ["versions"])
        self.scan(False)

    def test_keep_history_bounded(self):
        self.scan(False)
        for n in range(53):
            self.versions["npm"] = "1.0.%d" % n
            self.scan(True)
        self.assertEqual(len(self.scan(False)["events"]), watch.HISTORY)

    def test_numeric_version_order(self):
        folder = self.root / ".claude/remote/ccd-cli"
        folder.mkdir(parents=True)
        for name in ["2.1.9-aa","2.1.13-bb","10.0.15-zz","not-a-version"]:
            (folder / name).touch()
        self.assertEqual(watch.inventory(self.root, "linux"), {"ssh":"2.1.13"})

    def test_only_permitted_versions(self):
        p = self.root / "Info.plist"
        p.write_bytes(plistlib.dumps({"CFBundleShortVersionString":"20.31.1"}))
        self.assertEqual(watch.version_file(p, True), "20.31.1")
        p.write_text('{"version":"private-data"}')
        self.assertEqual(watch.version_file(p), "?")

    def test_bad_state_and_first_read_error(self):
        self.settings.write_text('{"invalid":')
        self.scan(True)
        (self.data/"summary.json").write_text("not-json")
        self.assertIn("state_reset", self.scan(True)["events"][0]["kinds"])
        self.scan(False)

    def test_tamper_rejected(self):
        s = self.scan(False)
        s["events"] = [{"time":1,"keys":["sensitive-text"],"kinds":["settings"],"sources":[]}]
        (self.data/"summary.json").write_text(json.dumps(s))
        self.assertEqual(self.scan(True)["events"][0]["kinds"], ["state_reset"])
        self.assertNotIn("sensitive-text", (self.data/"summary.json").read_text())

    def test_checker_env_change(self):
        self.scan(False)
        self.env["DO_NOT_TRACK"]="1"
        self.assertEqual(self.scan(True)["events"][0]["keys"], ["DO_NOT_TRACK"])
        self.scan(False)

    def test_no_network_or_subprocess(self):
        with mock.patch("socket.socket", side_effect=AssertionError()), \
             mock.patch("subprocess.Popen", side_effect=AssertionError()):
            watch.inventory(self.root, "linux")
            self.scan(False)


if __name__ == "__main__":
    unittest.main()
