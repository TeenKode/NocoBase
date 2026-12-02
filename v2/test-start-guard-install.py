import os
from pathlib import Path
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


if __name__ == "__main__":
    unittest.main()
