import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import start_guard
import start_guard_install as installer


class StartGuardInstallTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.destination = self.root / "guard"
        for name in installer.MODULES:
            (self.source / name).write_text("# " + name + "\n")
        owner = patch.object(start_guard, "OWNER", os.getuid())
        owner.start()
        self.addCleanup(owner.stop)
        # Test-only temporary ancestor; keep canonical/symlink validation.
        def canonical(path):
            if path.resolve(strict=True) != path or not path.is_dir():
                raise ValueError("Noncanonical directory")
        guard = patch.object(start_guard, "protected_directory", side_effect=canonical)
        guard.start()
        self.addCleanup(guard.stop)

    def test_atomic_root_only_inventory_and_idempotence(self):
        installer.stage(self.source, self.destination)
        self.assertEqual(self.destination.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.destination / "launch.py").read_bytes(), installer.LAUNCHER)
        self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in self.destination.iterdir()))
        inode = self.destination.stat().st_ino
        installer.stage(self.source, self.destination)
        self.assertEqual(inode, self.destination.stat().st_ino)
        self.assertEqual(list(self.root.glob(".start-guard-*")), [])

    def test_different_existing_guard_not_overwritten(self):
        installer.stage(self.source, self.destination)
        path = self.destination / "start_guard.py"
        path.write_text("changed")
        with self.assertRaisesRegex(ValueError, "differs"):
            installer.stage(self.source, self.destination)
        self.assertEqual(path.read_text(), "changed")

    def seed_legacy_source(self):
        parent = Path(__file__).parent
        for name in installer.MODULES:
            source = parent / name
            if name == "gateway.py":
                source = parent / "fixtures" / "guard-v1-gateway.txt"
            (self.source / name).write_bytes(source.read_bytes())

    def test_pinned_legacy_snapshot_matches_reviewed_sources(self):
        self.seed_legacy_source()
        actual = installer.expected_files(self.source)
        self.assertEqual({name: hashlib.sha256(data).hexdigest()
                          for name, data in actual.items()}, installer.LEGACY_SHA256)

    def test_compatible_gateway_change_keeps_original_guard_unchanged(self):
        self.seed_legacy_source()
        installer.stage(self.source, self.destination)
        original = {p.name: (p.stat().st_ino, p.read_bytes()) for p in self.destination.iterdir()}
        (self.source / "gateway.py").write_text("# new rendering dependency\n")
        expected = installer.expected_files(self.source)
        self.assertEqual(installer.verify_compatible(self.destination, expected), "legacy_gateway")
        installer.stage(self.source, self.destination)
        self.assertEqual(original, {p.name: (p.stat().st_ino, p.read_bytes())
                                    for p in self.destination.iterdir()})
        with self.assertRaises(ValueError):
            installer.verify(self.destination, expected)

    def test_compatibility_refuses_protocol_change_or_modified_legacy_bytes(self):
        self.seed_legacy_source()
        installer.stage(self.source, self.destination)
        (self.source / "gateway.py").write_text("# new rendering dependency\n")
        expected = installer.expected_files(self.source)
        for name in ("start_guard.py", "update_operation.py", "maintenance_gateway.py", "launch.py"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                installer.verify_compatible(self.destination, dict(expected, **{name: b"changed"}))
        (self.destination / "gateway.py").write_bytes(b"unknown")
        with self.assertRaises(ValueError):
            installer.verify_compatible(self.destination, expected)

    def test_installed_guard_refuses_future_marker_without_consuming_permit(self):
        # Execute the pinned installed modules in an isolated interpreter,
        # not the modules imported by the test runner. No system services or
        # host installation paths are touched.
        self.seed_legacy_source()
        installer.stage(self.source, self.destination)
        installed = {p.name: (p.stat().st_ino, p.read_bytes()) for p in self.destination.iterdir()}
        (self.source / "update_operation.py").write_text("# future marker protocol\n")
        with self.assertRaises(ValueError):
            installer.stage(self.source, self.destination)
        self.assertEqual(installed, {p.name: (p.stat().st_ino, p.read_bytes())
                                     for p in self.destination.iterdir()})
        code = r'''
import json, os, sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
import start_guard as guard
import update_operation as operation
base = Path(sys.argv[2])
guard.ETC, guard.ROOT, guard.RUN = (base / name for name in ("etc", "root", "run"))
guard.OWNER = operation.OWNER = os.getuid()
guard.protected_directory = lambda path: path.resolve(strict=True)
for path in (guard.ETC, guard.ROOT, guard.RUN):
    path.mkdir(mode=0o700)
old = guard.ROOT / "releases/0.1.0/app"
new = guard.ROOT / "releases/0.1.2/app"
old.mkdir(parents=True)
new.mkdir(parents=True)
(guard.ROOT / "current").symlink_to(new)
store = operation.OperationStore(guard.ETC)
op = store.begin("0.1.0", "0.1.2", b"old", b"new")
for old_phase, new_phase in (("prepared", "isolated"), ("isolated", "backed_up"), ("backed_up", "migrating")):
    store.advance(op, old_phase, new_phase)
guard.issue()
permit = (guard.RUN / guard.PERMIT).read_bytes()
original = store.path.read_bytes()
record = json.loads(original)
record.update(schema=2, admin_evidence_sha256="a" * 64)
store.path.write_text(json.dumps(record))
future = store.path.read_bytes()
with patch.object(guard.os, "geteuid", return_value=0):
    assert guard.main() == 1
assert store.path.read_bytes() == future
assert (guard.RUN / guard.PERMIT).read_bytes() == permit
store.path.write_bytes(original)
with patch.object(guard.os, "geteuid", return_value=0):
    assert guard.main() == 0
assert not (guard.RUN / guard.PERMIT).exists()
'''
        subprocess.run([sys.executable, "-I", "-B", "-c", code,
                        str(self.destination), str(self.root)], check=True, timeout=15)

    def test_symlink_and_unexpected_inventory_refused(self):
        self.destination.symlink_to(self.source, target_is_directory=True)
        with self.assertRaises(ValueError):
            installer.stage(self.source, self.destination)
        self.destination.unlink()
        installer.stage(self.source, self.destination)
        (self.destination / "unexpected.py").touch()
        with self.assertRaisesRegex(ValueError, "inventory"):
            installer.stage(self.source, self.destination)

    def test_failed_sync_does_not_publish_partial_guard(self):
        with patch.object(installer, "sync_dir", side_effect=OSError("sync failed")):
            with self.assertRaises(OSError):
                installer.stage(self.source, self.destination)
        self.assertFalse(self.destination.exists())
        self.assertEqual(list(self.root.glob(".start-guard-*")), [])

    def test_bad_source_refused_before_publish(self):
        source = self.source / installer.MODULES[0]
        source.unlink()
        source.symlink_to(self.source / installer.MODULES[1])
        with self.assertRaises(OSError):
            installer.stage(self.source, self.destination)
        self.assertFalse(self.destination.exists())


    def test_dropin_is_atomic_idempotent_and_exact(self):
        systemd = self.root / "systemd"
        systemd.mkdir()
        path = installer.install_dropin(
            "demo.service", systemd_dir=systemd, launcher="/etc/otkrytie/start-guard/fixture.py")
        expected = (b"[Service]\nExecCondition=+/usr/bin/python3 -I -B "
                    b"/etc/otkrytie/start-guard/fixture.py\n")
        self.assertEqual(path.read_bytes(), expected)
        self.assertEqual(path.stat().st_mode & 0o777, 0o644)
        inode = path.stat().st_ino
        installer.install_dropin(
            "demo.service", systemd_dir=systemd, launcher="/etc/otkrytie/start-guard/fixture.py")
        self.assertEqual(path.stat().st_ino, inode)
        self.assertTrue(installer.verify_effective_condition(
            "{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -I -B /etc/otkrytie/start-guard/fixture.py ; flags=privileged ; pid=0 }",
            "/etc/otkrytie/start-guard/fixture.py"))

    def test_dropin_refuses_foreign_content_and_symlinks(self):
        systemd = self.root / "systemd"
        systemd.mkdir()
        path = installer.install_dropin("demo.service", systemd_dir=systemd)
        path.write_text("[Service]\\nExecStart=/bin/true\\n")
        with self.assertRaisesRegex(ValueError, "differs"):
            installer.install_dropin("demo.service", systemd_dir=systemd)
        path.unlink()
        path.symlink_to(self.source / installer.MODULES[0])
        with self.assertRaises(OSError):
            installer.install_dropin("demo.service", systemd_dir=systemd)

    def test_dropin_rejects_unsafe_unit_and_launcher(self):
        systemd = self.root / "systemd"
        systemd.mkdir()
        for unit in ("../otkrytie.service", "otkrytie.service/evil", "bad"):
            with self.subTest(unit=unit), self.assertRaises(ValueError):
                installer.install_dropin(unit, systemd_dir=systemd)
        for launcher in ("relative.py", "/tmp/../evil.py", "/tmp/evil.py\\nExecStart=/bin/true"):
            with self.subTest(launcher=launcher), self.assertRaises(ValueError):
                installer.dropin_contents(launcher)

    def test_effective_condition_must_be_unique(self):
        with self.assertRaisesRegex(ValueError, "exactly one"):
            installer.verify_effective_condition("ExecCondition=/bin/true")
        with self.assertRaisesRegex(ValueError, "exactly one"):
            installer.verify_effective_condition(installer.LAUNCHER_PATH * 2)
        command = f"{{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -I -B {installer.LAUNCHER_PATH} ; flags=privileged ; pid=0 }}"
        self.assertTrue(installer.verify_effective_condition(command))
        for invalid in (command.replace("privileged", "ignore-failure"),
                        command.replace("privileged", ""), command.replace(" -I ", " "),
                        command.replace("pid=0", "pid=0") + " { path=/bin/true ; flags= }"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                installer.verify_effective_condition(invalid)


if __name__ == "__main__":
    unittest.main()
