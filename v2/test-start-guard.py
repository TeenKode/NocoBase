import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import start_guard as guard
import update_operation


class StartGuardTests(unittest.TestCase):
    def setUp(self):
        from contextlib import ExitStack
        stack = ExitStack()
        self.addCleanup(stack.close)
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.etc, self.root, self.run = (base / name for name in ("etc","root","run"))
        for path in (self.etc,self.root,self.run):
            path.mkdir(mode=0o700)
        self.old = self.root / "releases/0.1.0/app"
        self.new = self.root / "releases/0.1.2/app"
        for path in (self.old,self.new):
            path.mkdir(parents=True)
        (self.root / "current").symlink_to(self.old)
        for name,value in (("ETC",self.etc),("ROOT",self.root),("RUN",self.run),("OWNER",os.getuid())):
            stack.enter_context(patch.object(guard,name,value))
        stack.enter_context(patch.object(update_operation,"OWNER",os.getuid()))
        # Test fixture has a /tmp ancestor; only relax that ancestor check.
        stack.enter_context(patch.object(guard,"protected_directory",side_effect=lambda p:p.resolve(strict=True)))
        self.store = update_operation.OperationStore(self.etc)

    def migrating(self):
        op = self.store.begin("0.1.0","0.1.2",b"old",b"new")
        for old,new in (("prepared","isolated"),("isolated","backed_up"),("backed_up","migrating")):
            self.store.advance(op,old,new)
        (self.root / "current").unlink()
        (self.root / "current").symlink_to(self.new)
        return op

    def test_idle_start_allowed_but_damaged_marker_denied(self):
        self.assertTrue(guard.admit())
        self.store.path.write_text("broken")
        self.store.path.chmod(0o600)
        with self.assertRaises(ValueError):
            guard.admit()

    def test_no_permit_after_reboot_and_one_shot(self):
        self.migrating()
        with self.assertRaises(FileNotFoundError):
            guard.admit()
        guard.issue()
        with self.assertRaises(ValueError):
            guard.issue()
        self.assertTrue(guard.admit())
        with self.assertRaises(FileNotFoundError):
            guard.admit()

    def test_wrong_phase_operation_and_current_refused(self):
        op = self.migrating()
        guard.issue()
        self.store.advance(op,"migrating","verified")
        with self.assertRaises(ValueError):
            guard.admit()
        self.store.advance(op,"verified","rolling_back")
        with self.assertRaises(ValueError):
            guard.admit()
        (self.root / "current").unlink()
        (self.root / "current").symlink_to(self.old)
        self.assertFalse(guard.admit())
        (self.run / guard.PERMIT).unlink()
        with self.assertRaisesRegex(ValueError, "restore readiness"):
            guard.issue()
        self.assertFalse((self.run / guard.PERMIT).exists())
        def deny(marker):
            raise ValueError("Incomplete restore")
        with self.assertRaisesRegex(ValueError, "Incomplete restore"):
            guard.issue(rollback_check=deny)
        self.assertFalse((self.run / guard.PERMIT).exists())
        from unittest.mock import Mock
        verify = Mock()
        guard.issue(rollback_check=verify)
        verify.assert_called_once_with(self.store.read())
        self.assertTrue(guard.admit())

    def test_revoke_removes_only_exact_unused_permit(self):
        self.migrating()
        permit = guard.issue()
        with self.assertRaisesRegex(ValueError, "Unexpected outstanding"):
            guard.revoke(dict(permit, version="0.1.9"))
        self.assertTrue((self.run / guard.PERMIT).exists())
        self.assertTrue(guard.revoke(permit))
        self.assertFalse(guard.revoke(permit))
        second = guard.issue()
        self.assertTrue(guard.admit())
        self.assertFalse(guard.revoke(second))

    def test_expired_permit_cannot_start(self):
        self.migrating()
        with patch.object(guard.time, "monotonic_ns", return_value=100):
            guard.issue()
        with patch.object(guard.time, "monotonic_ns", return_value=31*10**9+100):
            self.assertFalse(guard.admit())

    def test_permit_symlink_and_wrong_schema_rejected(self):
        self.migrating()
        path = self.run / guard.PERMIT
        path.symlink_to(self.store.path)
        with self.assertRaises(OSError):
            guard.admit()
        path.unlink()
        guard.issue()
        data = json.loads(path.read_text())
        data["schema"] = True
        path.write_text(json.dumps(data))
        self.assertFalse(guard.admit())
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            guard.admit()


if __name__ == "__main__":
    unittest.main()
