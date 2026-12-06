"""Synthetic tests; never mount, unmount or write to a backup destination."""
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

import backup_mount as mount


class BackupMountTests(unittest.TestCase):
    def test_invalid_configuration(self):
        for path, size in [("/", 1), ("relative", 1), ("/mnt/../backup", 1),
                           ("/backup", 0), ("/backup", True)]:
            with self.subTest(path=path, size=size), self.assertRaises(ValueError):
                with mount.admit_mount(path, required_bytes=size):
                    self.fail("invalid configuration accepted")

    def test_unmounted_directory_and_symlink_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "backup"
            target.mkdir(mode=0o700)
            link = Path(tmp) / "link"
            link.symlink_to(target, target_is_directory=True)
            # Relax only ancestor ownership for this fixture under /tmp.
            original = mount.checked_directory
            def check(fd, *, private=False):
                if private:
                    with patch.object(mount, "OWNER", os.getuid()):
                        return original(fd, private=True)
                return os.fstat(fd)
            with patch.object(mount, "checked_directory", side_effect=check):
                for path in (target, link):
                    with self.subTest(path=path), self.assertRaises((OSError, ValueError)):
                        with mount.admit_mount(path, required_bytes=1, local_data=Path(tmp)):
                            self.fail("unsafe target accepted")
            self.assertEqual(list(target.iterdir()), [])

    def test_private_directory_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            fd = os.open(tmp, mount.FLAGS)
            try:
                with patch.object(mount, "OWNER", os.getuid()):
                    mount.checked_directory(fd, private=True)
                    os.fchmod(fd, 0o755)
                    with self.assertRaises(ValueError):
                        mount.checked_directory(fd, private=True)
            finally:
                os.close(fd)

    def test_simulated_mount_capacity_and_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "backup"
            target.mkdir(mode=0o700)
            real_fstat = os.fstat
            def is_target(fd):
                return os.readlink(f"/proc/self/fd/{fd}") == str(target)
            def info(fd):
                actual = real_fstat(fd)
                return SimpleNamespace(st_mode=actual.st_mode, st_uid=actual.st_uid,
                                       st_ino=actual.st_ino, st_dev=999999 if is_target(fd) else actual.st_dev)
            def identity(fd):
                return 42 if is_target(fd) else 1
            # Mock device/mount identity and ancestor permissions; keep actual
            # open/no-follow and fd lifetime. No claim of a real mounted test.
            with patch.object(mount, "checked_directory", side_effect=lambda fd, **kw: info(fd)), \
                 patch.object(mount, "mount_id", side_effect=identity), \
                 patch.object(mount.os, "fstat", side_effect=info):
                for flag, free, accepted in [(0, 1024, True), (os.ST_RDONLY, 1024, False), (0, 0, False)]:
                    with self.subTest(flag=flag, free=free), patch.object(
                            mount.os, "fstatvfs", return_value=SimpleNamespace(
                                f_flag=flag, f_bavail=free, f_frsize=4096)):
                        # Reading an existing archive must remain possible
                        # when a full or read-only backup filesystem refuses writes.
                        with mount.open_backup_mount(target, local_data=Path(tmp)) as read_fd:
                            self.assertTrue(is_target(read_fd))
                        with self.assertRaises(OSError):
                            real_fstat(read_fd)
                        if accepted:
                            with mount.admit_mount(target, required_bytes=4096, local_data=Path(tmp)) as fd:
                                self.assertTrue(is_target(fd))
                            with self.assertRaises(OSError):
                                real_fstat(fd)
                        else:
                            with self.assertRaises(ValueError):
                                with mount.admit_mount(target, required_bytes=4096, local_data=Path(tmp)):
                                    self.fail("unsafe capacity accepted")
            self.assertEqual(list(target.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
