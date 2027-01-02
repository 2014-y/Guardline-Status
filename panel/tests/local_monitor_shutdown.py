"""Offline regression tests for quitting during local network checks."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import patch

if __name__ == "__main__" and "local_monitor" not in sys.modules:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import local_monitor as monitor
import isolation_hub


class ShutdownTests(unittest.TestCase):
    def setUp(self):
        self.monitor = monitor.LocalNetMonitor()
        self.probe = self.monitor._sys
        self.addCleanup(self.monitor.shutdown)

    def test_waits_for_inflight_request_and_cancels_queued_work(self):
        entered, finish = threading.Event(), threading.Event()
        self.probe._pool.shutdown()
        self.probe._pool = ThreadPoolExecutor(max_workers=1)

        def request():
            entered.set()
            return finish.wait(5)

        busy = self.probe._pool.submit(request)
        self.assertTrue(entered.wait(2))
        queued = self.probe._pool.submit(lambda: None)
        cancelled = threading.Event()
        queued.add_done_callback(lambda f: cancelled.set())
        closing = threading.Thread(target=self.monitor.shutdown)
        closing.start()
        try:
            self.assertTrue(cancelled.wait(2))
            self.assertTrue(queued.cancelled())
            self.assertTrue(closing.is_alive())
        finally:
            finish.set()
            closing.join(3)
        self.assertFalse(closing.is_alive())
        self.assertTrue(busy.result())

    def test_quit_suppresses_retry(self):
        first, finish = threading.Event(), threading.Event()

        def request(*args, **kwargs):
            first.set()
            finish.wait(5)
            raise TimeoutError

        with patch.object(monitor, "SERVICE_TARGETS", [("test", "T", "https://example.invalid")]), \
                patch.object(self.probe, "_fetch", side_effect=request) as fetch:
            check = threading.Thread(target=self.probe._probe_services)
            check.start()
            self.assertTrue(first.wait(2))
            closing = threading.Thread(target=self.monitor.shutdown)
            closing.start()
            try:
                self.assertTrue(self.probe._closing.wait(2))
            finally:
                finish.set()
                closing.join(3)
                check.join(3)
            self.assertFalse(closing.is_alive() or check.is_alive())
            self.assertEqual(fetch.call_count, 1)

    def test_shutdown_is_final_but_stop_is_not(self):
        self.monitor.stop()
        self.assertTrue(self.probe._pool.submit(lambda: True).result(timeout=2))
        self.monitor.shutdown()
        self.monitor.shutdown()
        with patch.object(monitor.threading, "Thread", side_effect=AssertionError("new work on quit")):
            self.monitor.recheck()
            self.monitor.recheck_exit_now(invalidate=True)
            self.probe.tick(active=True)
            self.monitor.start()
        with self.assertRaises(RuntimeError):
            self.probe._pool.submit(lambda: None)

    def test_shutdown_wakes_background_watchers_without_new_requests(self):
        hub = isolation_hub.IsolationHub.__new__(isolation_hub.IsolationHub)
        hub._closing = threading.Event()
        hub._ip_tz_wake_evt = threading.Event()
        hub._ai_cdp_wake_evt = threading.Event()
        with patch.dict(os.environ, PANEL_PAGE="config"), patch.object(hub, "_update_region_sync_mutex"), \
                patch.object(hub, "_local_net_fingerprint") as net, \
                patch.object(hub, "_is_ip_tz_sync_enabled", return_value=False) as enabled:
            threads = [threading.Thread(target=fn, daemon=True)
                       for fn in (hub._ip_tz_watch_loop, hub._ai_apps_cdp_loop)]
            for thread in threads:
                thread.start()
            hub.shutdown_cleanup()
            for thread in threads:
                thread.join(1)
                self.assertFalse(thread.is_alive())
            net.assert_not_called()
            enabled.assert_not_called()
            self.assertEqual(hub._probe_exit_geo(), {})
            self.assertFalse(hub.network_diagnose_domains()["ok"])


if __name__ == "__main__":
    unittest.main()
