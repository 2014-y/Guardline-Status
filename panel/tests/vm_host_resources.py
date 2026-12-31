"""离线运行 python -B tests/vm_host_resources.py，不打开虚拟机或读写用户配置。"""

import json
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import guardline_vm_host as host
from guardline_vm import GuardlineVM


class HostResourceTests(unittest.TestCase):
    def setUp(self):
        vm = self.vm = host.VMHostMixin()
        self.hw = {
            "host_cpus": 32, "host_ram_gib": 32, "avail_ram_gib": 18.0,
            "auto_cpus": 16, "auto_ram_gib": 8,
            "max_manual_cpus": 16, "max_manual_ram_gib": 24,
        }
        vm._detect_host_hardware = lambda: self.hw
        vm._storage_dir = lambda: None
        vm._disk_candidates = lambda: [("D:\\", 80.0)]
        vm._host_unsupported_reason = lambda: ""
        vm._hdd_cache = {"D:\\": False}
        vm._guest_os_cache = {"hostCheckPassed": True}
        vm._cage_root = None
        vm._running = False
        vm._is_controller_alive = lambda: (False, None)
        vm.status = Mock()
        self.config = {"automatic": False, "cpus": 4, "memory_gib": 4, "disk_gib": 128}
        fake = Mock()
        fake.is_file.return_value = True
        fake.read_text.side_effect = lambda *_: json.dumps(self.config)
        vm._resource_limits_path = lambda: fake
        writes = patch.object(host, "_write_cage_private_json", side_effect=self.save_config)
        for p in (writes, patch.object(host, "_ensure_cage_private_dir"), patch.object(host.os, "cpu_count", return_value=32)):
            p.start()
            self.addCleanup(p.stop)

    def save_config(self, _path, data):
        self.config = dict(data)

    def test_disk_preserved_across_modes(self):
        auto = self.vm.resources_save(True, 1, 2, 256)
        self.assertEqual(auto["effective_disk_gib"], 128)
        self.assertEqual(auto["effective_cpus"], self.hw["auto_cpus"])
        self.assertEqual(auto["effective_memory_gib"], self.hw["auto_ram_gib"])
        manual = self.vm.resources_save(False, 32, 64, 32)
        self.assertEqual(manual["effective_disk_gib"], 128)
        self.assertEqual(manual["effective_cpus"], 16)
        self.assertEqual(manual["effective_memory_gib"], 24)
        self.assertEqual(self.vm.resources_save(False, 4, 6, 256)["effective_disk_gib"], 256)

    def test_first_launch_and_active_detection(self):
        self.vm._guest_os_cache = None
        fit = self.vm.host_fitness()
        self.assertEqual(fit["level"], "pending")
        self.assertEqual(fit["items"][0]["state"], "pending")
        self.assertEqual(self.vm._fitness_block(), "")
        self.vm._cage_root = Path("engine")
        self.assertEqual(self.vm.host_fitness()["level"], "wait")
        self.vm._guest_os_cache = {"hostCheckPassed": True}
        self.assertEqual(self.vm.host_fitness()["level"], "good")

    def test_probe_timeout_does_not_suggest_system_changes(self):
        vm = self.vm
        vm._cage_root = Path("engine")
        vm._probe_lock = threading.Lock()
        vm._guest_os_ts = 0
        vm._guest_os_cache = None
        vm._run_cage_json = Mock(side_effect=[(-2, {}, "timeout"), (0, {"hostCheckPassed": True}, "")])
        GuardlineVM._probe_host(vm, False)
        fit = vm.host_fitness()
        self.assertEqual(fit["level"], "block")
        self.assertIn("重新检测", fit["reason"])
        self.assertEqual(vm._virt_fix_kind(vm._guest_os_cache), "")
        GuardlineVM._probe_host(vm, False)
        self.assertEqual(vm._run_cage_json.call_count, 1)
        GuardlineVM._probe_host(vm, True)
        self.assertEqual(vm.host_fitness()["level"], "good")
        self.assertEqual(vm._run_cage_json.call_count, 2)

    def test_running_controller_must_confirm_changes(self):
        self.vm._is_controller_alive = lambda: (True, 123)
        self.vm._running = True
        original = self.config.copy()
        for reply in [(False, "timeout"), (True, {"ok": False})]:
            self.vm._call_live_controller_api = Mock(return_value=reply)
            result = self.vm.resources_save(True)
            self.assertFalse(result["ok"])
            self.assertEqual(original, self.config)

    def test_missing_qemu_is_not_a_bios_or_system_setting(self):
        vm = self.vm
        vm._guest_os_cache = {
            "hostCheckPassed": False,
            "detail": "Error: Lima needs 'qemu-system-x86_64' on PATH (not found).",
        }
        vm._virt_firmware_on = Mock(side_effect=AssertionError("不应提示修改系统开关"))
        self.assertEqual(vm._virt_fix_kind(vm._guest_os_cache), "none")
        self.assertIn("QEMU", vm.host_fitness()["reason"])
        self.assertEqual(vm.host_fitness()["level"], "block")

    def test_memory_warning_uses_saved_plan(self):
        self.hw["avail_ram_gib"] = 4.0
        self.assertEqual(self.vm.host_fitness()["level"], "good")
        self.config["automatic"] = True
        fit = self.vm.host_fitness()
        self.assertEqual(fit["level"], "fair")
        self.assertIn("8 GB", next(i["tip"] for i in fit["items"] if i["key"] == "free"))
        self.assertEqual(self.vm._fitness_block(), "")
        self.vm._running = True
        self.assertEqual(self.vm.host_fitness()["level"], "good")

    def test_hard_limits_keep_precedence(self):
        self.vm._guest_os_cache = None
        self.hw["avail_ram_gib"] = 2.0
        self.assertEqual(self.vm.host_fitness()["level"], "fair")
        self.hw["avail_ram_gib"] = 1.9
        self.assertEqual(self.vm.host_fitness()["level"], "block")
        self.assertTrue(self.vm._fitness_block())
        self.hw["avail_ram_gib"] = 18.0
        self.vm._disk_candidates = lambda: [("D:\\", 19.9)]
        self.assertEqual(self.vm.host_fitness()["level"], "block")


if __name__ == "__main__":
    unittest.main()
