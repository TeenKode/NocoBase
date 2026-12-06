import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
import backup_catalog as catalog

RECORD = {"schema": 1, "backup_id": "a"*32, "created_at": "2026-12-06T00:00:00+00:00",
          "product_version": "0.1.13", "platform_version": "2.2.53",
          "archive_bytes": 123, "archive_sha256": "b"*64}


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        owner = patch.object(catalog, "OWNER", os.getuid())
        owner.start()
        self.addCleanup(owner.stop)
        self.verify = Mock(return_value=True)
        self.record = dict(RECORD)
        self.name = catalog.filename(self.record["backup_id"])

    def publish(self):
        return catalog.publish(self.fd, self.record, verify=self.verify)

    def test_round_trip_and_verification(self):
        self.assertEqual(self.publish(), self.name)
        self.assertEqual(catalog.verify_record(self.fd, self.record["backup_id"], verify=self.verify), self.record)
        self.assertEqual(self.verify.call_count, 2)
        self.verify.assert_called_with(size=123, sha256="b"*64)
        self.assertEqual((self.root/self.name).stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(self.root.iterdir()), [self.root/self.name])

    def test_invalid_schema(self):
        for key, value in [("schema", True), ("archive_bytes", True), ("archive_bytes", 0),
                           ("archive_bytes", 2**63), ("archive_sha256", "../x"),
                           ("backup_id", "../x"), ("product_version", "latest"),
                           ("platform_version", "02.2.53"), ("created_at", "2026-02-30T00:00:00+00:00")]:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                catalog.encode(dict(self.record, **{key: value}))
        for bad in [dict(self.record, extra="x"), {k:v for k,v in self.record.items() if k != "schema"}]:
            with self.assertRaises(ValueError):
                catalog.encode(bad)

    def test_noncanonical_duplicate_oversized(self):
        raw = catalog.encode(self.record)
        for bad in [raw[:-1], b" " + raw, raw.replace(b'"schema":1', b'"schema":1,"schema":1'), b"x"*4097]:
            with self.subTest(bad=bad[:80]), self.assertRaises(ValueError):
                catalog.decode(bad)

    def test_no_record_without_confirmed_archive(self):
        for value in [False, None, 1]:
            self.verify.return_value = value
            with self.assertRaises(ValueError):
                self.publish()
        self.verify.side_effect = OSError("archive missing")
        with self.assertRaises(OSError):
            self.publish()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_never_overwrites(self):
        self.publish()
        before = (self.root/self.name).read_bytes()
        self.record["archive_bytes"] = 999
        with self.assertRaises(FileExistsError):
            self.publish()
        self.assertEqual((self.root/self.name).read_bytes(), before)
        self.assertEqual(len(list(self.root.iterdir())), 1)

    def test_no_symlink_fifo_hardlink_or_public_record(self):
        path = self.root/self.name
        for kind in ["symlink", "fifo", "hardlink", "public", "wrong_id"]:
            with self.subTest(kind=kind):
                if kind == "symlink": path.symlink_to(self.root/"absent")
                elif kind == "fifo": os.mkfifo(path, 0o600)
                else:
                    raw = catalog.encode(dict(self.record, backup_id="c"*32) if kind == "wrong_id" else self.record)
                    path.write_bytes(raw)
                    path.chmod(0o644 if kind == "public" else 0o600)
                    if kind == "hardlink": os.link(path, self.root/"other")
                with self.assertRaises((ValueError, OSError)):
                    catalog.read(self.fd, self.record["backup_id"])
                path.unlink()
                if kind == "hardlink": (self.root/"other").unlink()

    def test_unprotected_directory(self):
        self.root.chmod(0o755)
        with self.assertRaises(ValueError): self.publish()
        self.verify.assert_not_called()

    def test_corrupt_archive_after_publication(self):
        self.publish()
        self.verify.return_value = False
        with self.assertRaises(ValueError):
            catalog.verify_record(self.fd, self.record["backup_id"], verify=self.verify)
        self.assertTrue((self.root/self.name).exists())

    def test_record_changed_during_verification(self):
        self.publish()
        def changed(**kwargs):
            (self.root/self.name).write_bytes(catalog.encode(dict(self.record, archive_bytes=999)))
            return True
        with self.assertRaises(ValueError):
            catalog.verify_record(self.fd, self.record["backup_id"], verify=changed)

    def test_fsync_failure_not_success(self):
        real = os.fsync
        def fail_directory(fd):
            if fd == self.fd:
                raise OSError("simulated directory fsync failure")
            real(fd)
        with patch.object(catalog.os, "fsync", side_effect=fail_directory):
            with self.assertRaises(OSError): self.publish()
        self.assertEqual(catalog.read(self.fd, self.record["backup_id"]), self.record)


if __name__ == "__main__":
    unittest.main()
