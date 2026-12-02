import importlib.util
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("updater", Path(__file__).with_name("update-v2.py"))
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)


class UpdateTests(unittest.TestCase):
    def test_explicit_semver(self):
        self.assertGreater(updater.version_key("0.1.0"), updater.version_key("0.0.99"))
        for value in ("latest", "0.01.0", "../0.0.9", "0.1.0-rc.1"):
            with self.assertRaises(ValueError):
                updater.version_key(value)

    def test_atomic_pointer_update_and_rollback(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(updater, "ROOT", Path(tmp)):
            root = Path(tmp)
            previous = root / "releases/0.0.9/app"
            replacement = root / "releases/0.1.0/app"
            for app in (previous, replacement):
                app.mkdir(parents=True)
            updater.switch_active(previous)
            updater.switch_active(replacement)
            self.assertEqual((root / "current").resolve(), replacement)
            updater.switch_active(previous)
            self.assertEqual((root / "current").resolve(), previous)
            self.assertEqual(list(root.glob(".current-*")), [])

    def test_verify_uses_installed_signing_key(self):
        with tempfile.TemporaryDirectory() as temp:
            stage = Path(temp)
            with patch.object(updater, "protected", side_effect=lambda p: p):
                verifier = Mock()
                verifier.run.return_value = b"independently installed public key"
                verifier.verify.return_value = stage / "signed.tar.gz"
                with patch.object(updater, "load_local", return_value=verifier):
                    result = updater.staged_bundle(stage, "0.1.0", stage / "input.zip")
                self.assertTrue(result.is_dir())
                verifier.verify.assert_called_once_with(
                    stage, "0.1.0", updater.hashlib.sha256(verifier.run.return_value).hexdigest()
                )

    def test_rejects_non_forward_update_before_touching_services(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "VERSION"
            path.write_text("0.1.0")
            with patch.object(updater, "protected", return_value=path):
                with patch.object(updater, "run") as run:
                    with self.assertRaisesRegex(ValueError, "новее"):
                        updater.update(SimpleNamespace(version="0.0.9"))
                    run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
