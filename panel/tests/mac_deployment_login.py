"""Offline regression tests for upgrading without changing a saved login."""
from pathlib import Path
import sys
import unittest
from unittest.mock import MagicMock, patch

if __name__ == "__main__" and "router_panel" not in sys.modules:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import router_panel as panel
import mac_deployment


class DeploymentLoginTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(sys, "frozen", True, create=True))
        self.enterContext(patch.object(panel, "IS_MAC", True))
        self.enterContext(patch.object(panel, "_deployment", None))
        self.loader = self.enterContext(patch.object(mac_deployment, "load_deployment"))
        self.loader.return_value = None
        self.cfg = dict(auth_mode="admin", user="admin", host="example.invalid",
                        key_path="__EMBEDDED__", password="fixture")
        self.backend = panel.Backend.__new__(panel.Backend)
        self.backend._session = None
        self.backend._cfg = self.cfg

    def test_missing_deployment_stops_before_config_writes(self):
        with patch.object(panel, "load_cfg", return_value=self.cfg), patch.object(panel, "save_cfg") as save:
            with self.assertRaises(mac_deployment.DeploymentError):
                panel.Backend()
            save.assert_not_called()
        self.assertEqual(self.cfg["password"], "fixture")

    def test_legacy_and_inconsistent_embedded_records_do_not_use_password_auth(self):
        self.cfg.pop("auth_mode")
        for mode in (None, "user"):
            if mode:
                self.cfg["auth_mode"] = mode
            with self.subTest(mode=mode), patch.object(panel, "unprotect", return_value="synthetic"):
                with self.assertRaises(mac_deployment.DeploymentError):
                    panel._prepare_deployment(self.cfg)
                self.assertIsNone(self.backend._active_creds())
                self.cfg["saved_routers"] = [dict(self.cfg, pw="fixture", saved_routers=[])]
                with patch.object(self.backend, "login") as login:
                    self.backend.quick_switch_router("example.invalid", 22, "admin")
                    self.assertEqual(login.call_args.kwargs["auth_mode"], "admin")

    def test_ordinary_install_and_external_keys_need_no_deployment(self):
        panel._prepare_deployment({})
        panel._prepare_deployment(dict(self.cfg, key_path="external-key"))
        self.assertIsNone(panel._deployment)

    def test_non_mac_does_not_load_deployment(self):
        with patch.object(panel, "IS_MAC", False):
            panel._prepare_deployment(self.cfg)
        self.loader.assert_not_called()

    def test_verified_deployment_restores_saved_admin(self):
        deployment = self.loader.return_value = MagicMock()
        deployment.router_panel.unprotect.return_value = "synthetic"
        panel._prepare_deployment(self.cfg)
        creds = self.backend._active_creds()
        self.assertEqual(creds["auth_mode"], "admin")
        self.assertEqual(creds["key_path"], "__EMBEDDED__")
        self.assertEqual(creds["pw"], "synthetic")
        deployment.router_panel.unprotect.assert_called_once_with("fixture")
        self.assertIs(panel._audit_module(), deployment.audit_client)

    def test_missing_key_never_falls_back_to_password(self):
        with patch.object(panel, "unprotect", return_value="synthetic"):
            self.assertIsNone(self.backend._active_creds())
        with patch.object(panel, "Router") as router:
            result = self.backend.login("example.invalid", "admin", "synthetic",
                                        auth_mode="admin", key_path="__EMBEDDED__")
            self.assertFalse(result["ok"])
            router.assert_not_called()

    def test_unreadable_saved_login_does_not_try_another_key(self):
        self.cfg["saved_routers"] = [dict(self.cfg, pw="unreadable")]
        with patch.object(panel, "unprotect", side_effect=ValueError), patch.object(self.backend, "login") as login:
            self.assertIsNone(self.backend._active_creds())
            self.assertFalse(self.backend.quick_switch_router("example.invalid", 22, "admin")["ok"])
            login.assert_not_called()

    def test_normal_saved_password_still_works(self):
        self.cfg.update(auth_mode="user", key_path="", user="user")
        with patch.object(panel, "unprotect", return_value="synthetic"):
            self.assertEqual(self.backend._active_creds()["auth_mode"], "user")


if __name__ == "__main__":
    unittest.main()
