"""Read-only verification of completed archives; no real mount or restore."""
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import backup_mount
import backup_publish as publish


class VerifyTests(unittest.TestCase):
    def exercise(self, case):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = b"synthetic archive"
            digest = hashlib.sha256(data).hexdigest()
            archive = root / (digest + ".nbdata")
            archive.write_bytes(data)
            archive.chmod(0o600)
            if case == "corrupt":
                archive.write_bytes(b"x" * len(data))
            elif case == "size":
                archive.write_bytes(data + b"x")
            elif case == "public":
                archive.chmod(0o644)
            elif case == "hardlink":
                os.link(archive, root / ".incoming-interrupted")
            elif case == "symlink":
                archive.rename(root / "original")
                archive.symlink_to(root / "original")
            elif case == "fifo":
                archive.unlink()
                os.mkfifo(archive, 0o600)
            elif case == "missing":
                archive.unlink()
            elif case == "directory":
                archive.unlink()
                archive.mkdir(mode=0o700)
            fd = os.open(root, backup_mount.FLAGS)
            try:
                inventory = sorted(p.name for p in root.iterdir())
                with patch.object(publish, "OWNER", os.getuid()), \
                     patch.object(backup_mount, "OWNER", os.getuid()):
                    if case == "success":
                        self.assertTrue(publish.verify_archive(fd, size=len(data), sha256=digest))
                        self.assertEqual(archive.read_bytes(), data)
                    elif case == "changed":
                        real_digest = hashlib.file_digest
                        def replace(stream, algorithm):
                            result = real_digest(stream, algorithm)
                            archive.rename(root / "previous")
                            archive.write_bytes(data)
                            archive.chmod(0o600)
                            return result
                        with patch.object(publish.hashlib, "file_digest", side_effect=replace):
                            with self.assertRaises(ValueError):
                                publish.verify_archive(fd, size=len(data), sha256=digest)
                        inventory.append("previous")
                        inventory.sort()
                    else:
                        with self.assertRaises((ValueError, OSError)):
                            publish.verify_archive(fd, size=len(data), sha256=digest)
                    self.assertEqual(sorted(p.name for p in root.iterdir()), inventory)
            finally:
                os.close(fd)

    def test_correct_archive(self):
        self.exercise("success")

    def test_corruption(self):
        for case in ("corrupt", "size", "missing"):
            with self.subTest(case=case):
                self.exercise(case)

    def test_unsafe_file_types_and_permissions(self):
        for case in ("public", "hardlink", "symlink", "fifo", "directory"):
            with self.subTest(case=case):
                self.exercise(case)

    def test_replacement_during_read(self):
        self.exercise("changed")

    def test_invalid_arguments_before_io(self):
        for size, digest in [(0, "0" * 64), (True, "0" * 64), (1, "../x")]:
            with self.subTest(size=size, digest=digest), self.assertRaises(ValueError):
                publish.verify_archive(-1, size=size, sha256=digest)


if __name__ == "__main__":
    unittest.main()
