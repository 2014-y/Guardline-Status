"""Run with python tests/chrome_extension_status.py. Uses temporary profiles only."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

if __name__ == "__main__" and "isolation_hub" not in sys.modules:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import isolation_hub as hub


class Probe(hub.IsolationHub):
    def __init__(self):
        self.sync_on = True

    def _detect_external_browsers(self):
        return [{"id": "chrome", "path": "Google Chrome"}]

    def _is_ip_tz_sync_enabled(self):
        return self.sync_on

    def _build_region_sync_payload(self):
        return {}


class ExtensionStatus(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.profile = self.root / "Default"
        self.profile.mkdir()
        env = patch.dict(os.environ, PANEL_TEST_CHROME_UD=str(self.root))
        env.start()
        self.addCleanup(env.stop)
        mac = patch.object(hub, "IS_MAC", True)
        mac.start()
        self.addCleanup(mac.stop)
        uid = patch.object(os, "getuid", return_value=501, create=True)
        uid.start()
        self.addCleanup(uid.stop)
        self.probe = Probe()

    def status(self):
        return self.probe.external_chrome_status(procs=[])

    def prefs(self, entry, name="Secure Preferences", directory=None):
        setting = {hub.KR_EXT_ID: entry} if entry is not None else {}
        content = {"extensions": {"settings": setting}}
        ((directory or self.profile) / name).write_text(json.dumps(content), encoding="utf8")

    def unreadable(self):
        (self.profile / "Secure Preferences").write_text("{", encoding="utf8")
        lock = self.profile / "Local Extension Settings" / hub.KR_EXT_ID / "LOCK"
        lock.parent.mkdir(parents=True)
        lock.touch()
        return lock

    def test_access_denied_with_live_chrome_lock(self):
        lock = self.unreadable()
        with patch.object(hub.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "p421\nf21\n")) as run:
            status = self.status()
        self.assertTrue(status["ext_installed"])
        self.assertEqual(status["state"], "ext_detected")
        args = run.call_args.args[0]
        self.assertEqual(args[-1], str(lock))
        self.assertIn("/^Google Chrome$/", args)

    def test_stale_storage_is_not_evidence(self):
        self.unreadable()
        with patch.object(hub.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "")):
            status = self.status()
        self.assertIsNone(status["ext_installed"])
        self.assertEqual(status["state"], "ext_unknown")

    def test_failed_probe_is_inconclusive(self):
        self.unreadable()
        for error in (FileNotFoundError(), subprocess.TimeoutExpired("lsof", 1)):
            with patch.object(hub.subprocess, "run", side_effect=error):
                self.assertEqual(self.status()["state"], "ext_unknown")

    def test_disabled_wins_over_old_data(self):
        self.unreadable()
        self.prefs({"state": 1}, "Preferences")
        for entry in ({"state": 0}, {"disable_reasons": [1]}):
            self.prefs(entry)
            with patch.object(hub.subprocess, "run", side_effect=AssertionError):
                status = self.status()
            self.assertEqual(status["state"], "ext_disabled")
            self.assertTrue(status["ext_installed"])

    def test_unpacked_requires_manifest(self):
        path = self.root / "unpacked"
        path.mkdir()
        self.prefs({"location": 4, "path": str(path)}, "Preferences")
        self.assertEqual(self.status()["state"], "need_ext")
        (path / "manifest.json").write_text("{}", encoding="utf8")
        self.assertEqual(self.status()["state"], "aligned")
        self.probe.sync_on = False
        self.assertEqual(self.status()["state"], "off")

    def test_readable_absent_and_stale_lock(self):
        self.unreadable()
        self.prefs(None)
        with patch.object(hub.subprocess, "run", side_effect=AssertionError):
            self.assertEqual(self.status()["state"], "need_ext")

    def test_active_profile_takes_priority(self):
        other = self.root / "Profile 2"
        other.mkdir()
        self.prefs({"state": 1})
        (self.root / "Local State").write_text('{"profile":{"last_used":"Profile 2"}}', encoding="utf8")
        self.prefs(None, directory=other)
        self.assertEqual(self.status()["state"], "need_ext")
        self.prefs({"state": 1}, directory=other)
        self.assertEqual(self.status()["state"], "aligned")

    def test_multi_profile_with_unreadable_local_state(self):
        (self.root / "Local State").write_text("{", encoding="utf8")
        self.prefs({"state": 1})
        other = self.root / "Profile 3"
        other.mkdir()
        (other / "Preferences").write_text("{", encoding="utf8")
        with patch.object(self.probe, "_mac_chrome_extension_in_use", return_value=False):
            self.assertEqual(self.status()["state"], "ext_unknown")
        with patch.object(self.probe, "_mac_chrome_extension_in_use", side_effect=lambda p: p == other):
            status = self.status()
        self.assertEqual((status["state"], status["active_profile"]), ("ext_detected", "Profile 3"))

    def test_directory_access_denied_does_not_claim_missing(self):
        with patch.object(Path, "is_dir", side_effect=PermissionError):
            status = self.status()
        self.assertIsNone(status["ext_installed"])
        self.assertEqual(status["state"], "ext_unknown")

    def test_profile_cannot_escape_user_data_folder(self):
        self.prefs(None)
        self.prefs({"state": 1}, directory=self.root)
        (self.root / "Local State").write_text('{"profile":{"last_used":"Default/.."}}', encoding="utf8")
        self.assertEqual(self.status()["state"], "need_ext")

    def test_tcc_denial_does_not_retry(self):
        import errno
        # 让 open 本身接收报错路径，兼容 Cython 缓存的内置 open。
        calls = []

        class Blocked(os.PathLike):
            def __fspath__(self):
                calls.append(1)
                raise PermissionError(errno.EPERM, "blocked")

        with patch.object(hub.time, "sleep", side_effect=AssertionError):
            self.assertIsNone(hub._open_shared_read(Blocked()))
        self.assertEqual(len(calls), 1)

    def test_no_probe_on_other_platforms(self):
        self.unreadable()
        with patch.object(hub, "IS_MAC", False), patch.object(hub.subprocess, "run", side_effect=AssertionError):
            self.assertEqual(self.status()["state"], "need_ext")


if __name__ == "__main__":
    unittest.main()
