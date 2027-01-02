"""Offline checks of the macOS deployment loader. No native code is executed."""
from hashlib import sha256
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

if __name__ == "__main__" and "mac_deployment" not in sys.modules:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mac_deployment as deployment


@unittest.skipUnless(os.name == "posix", "Requires POSIX file permissions")
class DeploymentStorageTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve() / "deployment"
        self.files = {name: f"fixture:{name}".encode() for name in deployment.FILES}
        digest = sha256(b"".join(sha256(data).digest() for data in self.files.values()))
        self.enterContext(patch.object(deployment, "_root", return_value=self.root))
        self.enterContext(patch.object(deployment, "TRUSTED_DIGEST", digest.hexdigest()))
        self.load_native = self.enterContext(patch.object(deployment, "_load_native"))

    def install(self):
        self.root.mkdir(mode=0o700)
        for name, data in self.files.items():
            path = self.root / name
            path.write_bytes(data)
            path.chmod(0o600)

    def assert_rejected_before_import(self):
        with self.assertRaises(deployment.DeploymentError):
            deployment.load_deployment()
        self.load_native.assert_not_called()

    def test_no_deployment(self):
        self.assertIsNone(deployment.load_deployment())
        self.load_native.assert_not_called()
        self.assertFalse(self.root.exists())

    def test_migration_requires_complete_app_and_preserves_existing_files(self):
        app = self.root.parent / "Fixture.app"
        for folder in ("Frameworks", "Resources"):
            (app / "Contents" / folder).mkdir(parents=True)
        for name, data in self.files.items():
            folder = "Frameworks" if name.endswith(".so") else "Resources"
            (app / "Contents" / folder / name).write_bytes(data)
        source = app / "Contents/Resources/admin_key.dat"
        source.unlink()
        with self.assertRaises(deployment.DeploymentError):
            deployment.migrate_from_app(app)
        self.assertFalse(self.root.exists())
        source.write_bytes(self.files[source.name])
        self.assertEqual(deployment.migrate_from_app(app), self.root)
        source.unlink()
        self.assertEqual(deployment._verified_files(deployment.migrate_from_app(app)), self.files)

    def test_verified_native_modules(self):
        self.install()
        self.assertEqual(deployment._verified_files(self.root), self.files)
        modules = {name: MagicMock() for name in ("router_panel", "audit_client", "net_portal_dev")}
        router = modules["router_panel"]
        router._embedded_admin_key_file.return_value = self.root / "admin_key.dat"
        router._embedded_rpc_capsule_file.return_value = self.root / "rpc_capsule.dat"
        self.load_native.side_effect = lambda name, path: modules[name]
        result = deployment.load_deployment()
        self.assertEqual(result.root, self.root)
        self.assertEqual(router.HERE, self.root)
        for name, module in modules.items():
            self.assertIs(getattr(result, name), module)
        self.assertEqual(self.load_native.call_count, len(modules))

    def test_same_size_tampering_in_any_file(self):
        self.install()
        for name, data in self.files.items():
            with self.subTest(name=name):
                path = self.root / name
                path.write_bytes(b"!" + data[1:])
                self.assert_rejected_before_import()
                path.write_bytes(data)

    def test_missing_component(self):
        self.install()
        (self.root / deployment.FILES[-1]).unlink()
        self.assert_rejected_before_import()

    def test_file_symlink_even_with_trusted_contents(self):
        self.install()
        path = self.root / deployment.FILES[0]
        target = path.rename(self.root.parent / "outside")
        path.symlink_to(target)
        self.assert_rejected_before_import()

    def test_directory_symlink_and_broken_link(self):
        self.install()
        target = self.root.rename(self.root.parent / "outside")
        self.root.symlink_to(target, target_is_directory=True)
        self.assert_rejected_before_import()
        target.rename(self.root.parent / "moved")
        self.assert_rejected_before_import()

    def test_overly_broad_permissions(self):
        self.install()
        self.root.chmod(0o755)
        self.assert_rejected_before_import()
        self.root.chmod(0o700)
        (self.root / "admin_key.dat").chmod(0o644)
        self.assert_rejected_before_import()

    def test_native_import_error_is_reported(self):
        self.install()
        self.load_native.side_effect = ImportError("incompatible ABI")
        with self.assertRaises(deployment.DeploymentError):
            deployment.load_deployment()
        self.load_native.assert_called_once()


if __name__ == "__main__":
    unittest.main()
