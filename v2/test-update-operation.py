"""Synthetic durable marker tests; no real installed host mutation."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import update_operation as operation


class OperationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        owner = patch.object(operation, "OWNER", os.getuid())
        owner.start()
        self.addCleanup(owner.stop)
        self.store = operation.OperationStore(self.root)
        self.old = b"previous normal config"
        self.new = b"next normal config"

    def begin(self):
        return self.store.begin("0.1.0", "0.1.1", self.old, self.new)

    def test_persistent_admission_guard(self):
        self.store.require_idle()
        ident = self.begin()
        other = operation.OperationStore(self.root)
        self.assertEqual(other.read()["operation"], ident)
        self.assertEqual(other.read()["phase"], "prepared")
        self.assertEqual(other.path.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(ValueError):
            other.begin("0.1.0", "0.1.2", self.old, self.new)
        with self.assertRaises(ValueError):
            other.release(ident, "0.1.1", "0.1.1", self.new)

    def test_forward_transition_and_release(self):
        ident = self.begin()
        phases = ["prepared", "isolated", "backed_up", "migrating", "verified", "committed"]
        with self.assertRaises(ValueError):
            self.store.advance(ident, "prepared", "committed")
        with self.assertRaises(ValueError):
            self.store.advance("0" * 32, "prepared", "isolated")
        for before, after in zip(phases, phases[1:]):
            self.store.advance(ident, before, after)
        for installed, active, conf in (("0.1.0", "0.1.1", self.new),
                                        ("0.1.1", "0.1.0", self.new),
                                        ("0.1.1", "0.1.1", self.old)):
            with self.assertRaises(ValueError):
                self.store.release(ident, installed, active, conf)
        self.store.release(ident, "0.1.1", "0.1.1", self.new)
        self.store.require_idle()

    def test_rollback_success_requires_original_release_and_config(self):
        ident = self.begin()
        self.store.advance(ident, "prepared", "isolated")
        self.store.advance(ident, "isolated", "rolling_back")
        self.store.advance(ident, "rolling_back", "rolled_back")
        with self.assertRaises(ValueError):
            self.store.release(ident, "0.1.0", "0.1.0", self.new)
        self.store.release(ident, "0.1.0", "0.1.0", self.old)
        self.store.require_idle()

    def test_failed_rollback_never_unlocks(self):
        ident = self.begin()
        self.store.advance(ident, "prepared", "rolling_back")
        self.store.advance(ident, "rolling_back", "rollback_failed")
        with self.assertRaises(ValueError):
            self.store.release(ident, "0.1.0", "0.1.0", self.old)
        with self.assertRaises(ValueError):
            self.store.advance(ident, "rollback_failed", "rolled_back")
        with self.assertRaises(ValueError):
            self.store.require_idle()

    def test_malformed_and_unprotected_markers_fail_closed(self):
        self.begin()
        original = self.store.path.read_bytes()
        for body in (b"{", b"{}", b"x" * 4097,
                     original.replace(b'"schema":1', b'"schema":1,"schema":1'),
                     original.replace(b'"phase":"prepared"', b'"phase":[]')):
            self.store.path.write_bytes(body)
            with self.assertRaises(ValueError):
                self.store.require_idle()
        self.store.path.write_bytes(original)
        self.store.path.chmod(0o644)
        with self.assertRaises(ValueError):
            self.store.require_idle()
        self.store.path.unlink()
        self.store.path.symlink_to(self.root / "absent")
        with self.assertRaises(OSError):
            self.store.require_idle()
        self.store.path.unlink()
        os.mkfifo(self.store.path, 0o600)
        with self.assertRaises(ValueError):
            self.store.require_idle()

    def test_no_downgrade_or_secret_fields(self):
        with self.assertRaises(ValueError):
            self.store.begin("0.1.1", "0.1.0", self.old, self.new)
        self.store.require_idle()
        self.begin()
        body = self.store.path.read_text()
        self.assertNotIn("previous normal config", body)
        record = json.loads(body)
        self.assertEqual(set(record), operation.FIELDS)
        with self.assertRaises(ValueError):
            self.store.write(dict(record, password="synthetic"))


if __name__ == "__main__":
    unittest.main()
