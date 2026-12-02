"""Synthetic admission and signed preflight tests; no network or host writes."""
from contextlib import nullcontext
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import update_broker as broker


def request(**changes):
    data = {"action": "verify", "version": "0.1.2", "session": "synthetic.token"}
    data.update(changes)
    return json.dumps(data).encode() + b"\n"


class BrokerTests(unittest.TestCase):
    def test_peer_and_native_acl_before_verification(self):
        with patch.object(broker, "require_root") as auth, patch.object(broker, "verify_target") as verify:
            self.assertEqual(broker.dispatch(request(), 33)["state"], "denied")
            auth.assert_not_called()
            auth.side_effect = ValueError("revoked token")
            self.assertEqual(broker.dispatch(request(), 0)["state"], "denied")
            verify.assert_not_called()

    def test_strict_request_no_apply_or_paths(self):
        variants = [request(action="apply"), request(version="latest"), request(version="../0.1.2"),
                    request(version="0.0.9"), request(url="https://example.test"),
                    request(backup_dir="/tmp"), request(session=None), b"{}\n",
                    request() + b"{}\n", request()[:-1], b"x" * 12289,
                    b'{"action":"verify","action":"apply","version":"0.1.2","session":"x"}\n']
        with patch.object(broker, "require_root") as auth, patch.object(broker, "verify_target") as verify:
            for raw in variants:
                self.assertEqual(broker.dispatch(raw, 0)["state"], "invalid_request")
            auth.assert_not_called()
            verify.assert_not_called()

    def test_busy_and_errors_sanitized(self):
        for error, state in ((BlockingIOError("private"), "busy"), (ValueError("private"), "verification_refused")):
            with patch.object(broker, "require_root"), patch.object(broker, "verify_target", side_effect=error):
                data = broker.dispatch(request(), 0)
                self.assertEqual(data["state"], state)
                self.assertFalse(data["apply_enabled"])
                self.assertNotIn("private", json.dumps(data))

    def exercise(self, *, enough=True, published=True, compatible=True):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            updater = Mock()
            updater.DATA = root / "data"
            updater.install_lock.side_effect = lambda: nullcontext()
            updater.gateway_lock.side_effect = lambda: nullcontext()
            updater.preflight_target.return_value = ("0.1.0", None, None, root / "bootstrap", None)
            updater.staged_bundle.return_value = root / "signed"
            if not compatible:
                updater.check_compatibility.side_effect = ValueError("private")
            with patch.object(broker, "STAGING", root), \
                 patch.object(broker, "load_updater", return_value=updater), \
                 patch.object(broker, "inventory", return_value=[]), \
                 patch.object(broker, "select_preview", return_value={"version": "0.1.2"} if published else None), \
                 patch.object(broker.os, "statvfs", return_value=SimpleNamespace(f_bavail=broker.STAGING_MIN_BYTES if enough else 0, f_frsize=1)), \
                 patch.object(broker, "require_root") as auth:
                data = broker.dispatch(request(), 0)
            self.assertFalse(data["apply_enabled"])
            updater.update.assert_not_called()
            updater.restore.assert_not_called()
            if not published or not enough:
                updater.staged_bundle.assert_not_called()
            else:
                self.assertEqual(updater.staged_bundle.call_args.args[1:], ("0.1.2", None))
                updater.check_compatibility.assert_called_once_with(root / "signed", root / "bootstrap")
            self.assertEqual(list(root.iterdir()), [])
            if enough and published and compatible:
                self.assertEqual(auth.call_count, 3)
                self.assertTrue(data["signature_verified"])
                self.assertEqual(data["compatibility"], "compatible")
            else:
                self.assertFalse(data["signature_verified"])
            return data["state"]

    def test_verified_target_is_advisory(self):
        self.assertEqual(self.exercise(), "verified_compatible")

    def test_space_publication_and_compatibility_refusals(self):
        self.assertEqual(self.exercise(enough=False), "insufficient_staging_space")
        self.assertEqual(self.exercise(published=False), "verification_refused")
        self.assertEqual(self.exercise(compatible=False), "verification_refused")


if __name__ == "__main__":
    unittest.main()
