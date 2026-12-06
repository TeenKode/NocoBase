"""Synthetic tests using real file publication, without mounting a filesystem."""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import backup_publish as publish
import backup_mount


class PublishTests(unittest.TestCase):
    def exercise(self, case):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            dest = base / "dest"
            dest.mkdir(mode=0o700)
            source = base / "source"
            data = b"synthetic archive" * 100
            source.write_bytes(data)
            source.chmod(0o600)
            digest = hashlib.sha256(data).hexdigest()
            final = dest / (digest + ".nbdata")
            if case == "existing":
                final.write_bytes(b"keep")
            if case == "symlink":
                final.symlink_to(source)
            if case == "unsafe_source":
                source.chmod(0o644)
            @contextmanager
            def fake_mount(path, *, required_bytes):
                self.assertEqual(path, dest)
                self.assertEqual(required_bytes, len(data))
                fd = os.open(dest, backup_mount.FLAGS)
                try:
                    yield fd
                finally:
                    os.close(fd)
            fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                with patch.object(publish, "OWNER", os.getuid()), \
                     patch.object(backup_mount, "OWNER", os.getuid()), \
                     patch.object(publish, "admit_mount", side_effect=fake_mount), \
                     patch.object(publish, "check_mount", wraps=publish.check_mount) as check:
                    if case == "mount_changed":
                        check.side_effect = [None, ValueError("Backup mount changed")]
                    if case == "success":
                        self.assertEqual(publish.publish_archive(fd, dest, size=len(data), sha256=digest), final.name)
                        self.assertEqual(final.read_bytes(), data)
                        self.assertEqual(final.stat().st_mode & 0o777, 0o600)
                    else:
                        with self.assertRaises((OSError, ValueError)):
                            publish.publish_archive(fd, dest, size=len(data),
                                                    sha256="0" * 64 if case == "digest" else digest)
                        if case == "existing":
                            self.assertEqual(final.read_bytes(), b"keep")
                        elif case == "symlink":
                            self.assertTrue(final.is_symlink())
                            self.assertEqual(source.read_bytes(), data)
                        else:
                            self.assertEqual(list(dest.iterdir()), [])
                self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 0)
                self.assertFalse(any(p.name.startswith(".incoming-") for p in dest.iterdir()))
            finally:
                os.close(fd)

    def test_success(self):
        self.exercise("success")

    def test_no_overwrite(self):
        self.exercise("existing")
        self.exercise("symlink")

    def test_wrong_digest_and_unsafe_source(self):
        self.exercise("digest")
        self.exercise("unsafe_source")

    def test_changed_mount(self):
        self.exercise("mount_changed")


if __name__ == "__main__":
    unittest.main()
