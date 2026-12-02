import importlib.util
from contextlib import ExitStack
import shutil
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


    def exercise_reuse(self, changed=None):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            sandbox = Path(tmp)
            # Model the production layout: the backup destination must be
            # outside all managed application/configuration/storage roots.
            root = sandbox / "opt" / "otkrytie"
            etc = sandbox / "etc" / "otkrytie"
            data = sandbox / "var" / "lib" / "otkrytie"
            history = sandbox / "var" / "lib" / "otkrytie-updates"
            current = root / "releases/0.1.0/app"
            boot = current.parent / "bootstrap"
            bundle = sandbox / "bundle"
            candidate = root / "releases/0.1.1/app"
            backup_dir = (root if changed == "backup" else sandbox) / "backups"
            for path in (etc, data, current / "node_modules/example",
                         boot / "dependencies", bundle / "v2/dependencies", backup_dir):
                path.mkdir(parents=True)
            sentinel = current / "node_modules/example/index.js"
            sentinel.write_text("installed dependency")
            (etc / "VERSION").write_text("0.1.0\n")
            for relative in ("PLATFORM_VERSION", "plugin-profile.json", "dependencies/SHA256SUMS"):
                (boot / relative).write_text("pinned " + relative)
                (bundle / "v2" / relative).write_text(
                    "changed" if changed == relative else "pinned " + relative)
            (bundle / ".node-version").write_text("24.22.3\n")
            (root / "current").symlink_to(current)
            for name, value in (("ROOT", root), ("ETC", etc), ("DATA", data), ("HISTORY", history)):
                stack.enter_context(patch.object(updater, name, value))
            for name in ("read_login", "backup", "ready", "record"):
                stack.enter_context(patch.object(updater, name))
            stack.enter_context(patch.object(updater, "protected", side_effect=lambda p: p))
            stack.enter_context(patch.object(updater, "staged_bundle", return_value=bundle))
            original = tempfile.TemporaryDirectory
            def temporary(*args, **kwargs):
                if kwargs.get("dir") == "/root":
                    kwargs["dir"] = root
                return original(*args, **kwargs)
            stack.enter_context(patch.object(updater.tempfile, "TemporaryDirectory", side_effect=temporary))
            def execute(*args, **kwargs):
                if args[0] == "cp":
                    self.assertEqual(args[:3], ("cp", "-a", "--reflink=auto"))
                    shutil.copytree(args[3], args[4], symlinks=True)
                return SimpleNamespace(stdout="v24.22.2\n" if changed == "node" else "v24.22.3\n")
            run = stack.enter_context(patch.object(updater, "run", side_effect=execute))
            args = SimpleNamespace(version="0.1.1", backup_dir=backup_dir,
                                   initial_login=etc / "initial-login.txt", bundle=None)
            if changed:
                expected = "отдельный каталог" if changed == "backup" else "миграция"
                with self.assertRaisesRegex(ValueError, expected):
                    updater.update(args)
                self.assertFalse(candidate.parent.exists())
                self.assertEqual((root / "current").resolve(), current)
                self.assertEqual((etc / "VERSION").read_text(), "0.1.0\n")
                if changed == "node":
                    run.assert_called_once_with("/opt/otkrytie-node/bin/node", "--version",
                                                capture_output=True, text=True)
                else:
                    run.assert_not_called()
            else:
                updater.update(args)
                self.assertEqual((root / "current").resolve(), candidate)
                self.assertEqual((etc / "VERSION").read_text(), "0.1.1\n")
                copied = candidate / "node_modules/example/index.js"
                self.assertEqual(copied.read_text(), sentinel.read_text())
                copied.write_text("candidate change")
                self.assertEqual(sentinel.read_text(), "installed dependency")
                commands = [call.args[0] for call in run.call_args_list]
                self.assertEqual(commands, ["/opt/otkrytie-node/bin/node", "cp", "systemctl", "systemctl"])

    def test_same_contract_reuses_dependencies_without_package_manager(self):
        self.exercise_reuse()

    def test_backup_under_installation_root_fails_before_service_stop(self):
        self.exercise_reuse("backup")

    def test_changed_dependency_contract_fails_before_service_stop(self):
        for changed in ("PLATFORM_VERSION", "plugin-profile.json", "dependencies/SHA256SUMS", "node"):
            with self.subTest(changed=changed):
                self.exercise_reuse(changed)


if __name__ == "__main__":
    unittest.main()
