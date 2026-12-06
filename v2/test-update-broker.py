"""Synthetic admission and signed preflight tests; no network or host writes."""
from contextlib import nullcontext
import hashlib
import json
import subprocess
import os
import signal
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

    def test_worker_timeout_kills_group_and_removes_staging(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            worker = Mock()
            worker.__enter__ = Mock(return_value=worker)
            worker.__exit__ = Mock(return_value=False)
            worker.pid = 12345
            worker.communicate.side_effect = [subprocess.TimeoutExpired("worker", 1), (b"", None)]
            with patch.object(broker, "STAGING", root), patch.object(broker, "OWNER", os.getuid()), \
                 patch.object(broker, "require_root"), \
                 patch.object(broker.subprocess, "Popen", return_value=worker) as popen, \
                 patch.object(broker.os, "killpg") as kill:
                data = broker.run_bounded(request())
            self.assertEqual(data["state"], "timeout")
            self.assertFalse(data["apply_enabled"])
            kill.assert_called_once_with(12345, signal.SIGKILL)
            self.assertEqual(worker.communicate.call_args_list[0].kwargs["timeout"], broker.JOB_TIMEOUT)
            self.assertNotIn("synthetic.token", " ".join(popen.call_args.args[0]))
            self.assertEqual(popen.call_args.kwargs["env"], broker.WORKER_ENV)
            self.assertEqual([p.name for p in root.iterdir()], [broker.STATE_FILE])
            with patch.object(broker, "STAGING", root), patch.object(broker, "OWNER", os.getuid()):
                self.assertEqual(broker.read_state()["state"], "timeout")

    def test_worker_requires_exact_evidence_before_reporting_success(self):
        good = broker.result("verified_compatible", "0.1.2")
        refused = broker.result("verification_refused", "0.1.2")
        denied = broker.result("denied")
        cases = [(good, good), (denied, denied),
                 ({"state": "verified_compatible"}, refused),
                 (dict(good, schema=True), refused),
                 (dict(good, target="0.1.3"), refused),
                 (dict(good, signature_verified=False), refused),
                 (dict(good, signature_verified=1), refused),
                 (dict(good, compatibility="unknown"), refused),
                 (dict(good, apply_enabled=0), refused),
                 (dict(good, unexpected="private"), refused),
                 (dict(denied, target="0.1.2"), refused)]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with patch.object(broker, "STAGING", root), patch.object(broker, "OWNER", os.getuid()):
                for payload, expected in cases:
                    with self.subTest(payload=payload):
                        worker = Mock()
                        worker.__enter__ = Mock(return_value=worker)
                        worker.__exit__ = Mock(return_value=False)
                        worker.returncode = 0
                        worker.communicate.return_value = (json.dumps(payload).encode(), None)
                        with patch.object(broker.subprocess, "Popen", return_value=worker):
                            self.assertEqual(broker.run_worker(request()), expected)
                        self.assertEqual(list(root.iterdir()), [])

    def test_bad_protocol_does_not_start_worker(self):
        with patch.object(broker.subprocess, "Popen") as popen:
            self.assertEqual(broker.run_bounded(request(action="apply"))["state"], "invalid_request")
            popen.assert_not_called()

    def test_restart_marks_interrupted_and_cleans_only_job_dirs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with patch.object(broker, "STAGING", root), patch.object(broker, "OWNER", os.getuid()):
                state = {"schema": 1, "job": "a"*32, "target": "0.1.2", "state": "running",
                         "started_at": broker.stamp(), "finished_at": None}
                broker.write_state(state)
                job = root / ".job-abcdefgh"
                job.mkdir(mode=0o700)
                (job / "partial.zip").write_bytes(b"synthetic")
                stranger = root / "do-not-delete"
                stranger.write_text("keep")
                with self.assertRaisesRegex(ValueError, "Unexpected cache entry"):
                    broker.recover_cache()
                self.assertTrue(job.exists())
                self.assertTrue(stranger.exists())
                stranger.unlink()
                broker.recover_cache()
                self.assertFalse(job.exists())
                recovered = broker.read_state()
                self.assertEqual(recovered["state"], "interrupted")
                self.assertEqual(recovered["job"], state["job"])
                self.assertIsNotNone(recovered["finished_at"])
                broker.recover_cache()
                self.assertEqual(broker.read_state(), recovered)

    def test_unauthorized_request_cannot_replace_state(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with patch.object(broker, "STAGING", root), patch.object(broker, "OWNER", os.getuid()):
                state = {"schema": 1, "job": "a"*32, "target": "0.1.2", "state": "running",
                         "started_at": broker.stamp(), "finished_at": None}
                broker.write_state(state)
                with patch.object(broker, "require_root", side_effect=ValueError("revoked")), \
                     patch.object(broker, "run_worker") as worker:
                    self.assertEqual(broker.run_bounded(request())["state"], "denied")
                    worker.assert_not_called()
                self.assertEqual(broker.read_state(), state)
                with patch.object(broker, "require_root"), patch.object(broker, "run_worker") as worker:
                    self.assertEqual(broker.run_bounded(request())["state"], "busy")
                    worker.assert_not_called()
                self.assertEqual(broker.read_state(), state)

    def test_symlink_or_malformed_state_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with patch.object(broker, "STAGING", root), patch.object(broker, "OWNER", os.getuid()):
                path = root / broker.STATE_FILE
                path.symlink_to(root / "absent")
                with self.assertRaises(OSError):
                    broker.recover_cache()
                path.unlink()
                path.write_text("{}")
                path.chmod(0o600)
                with self.assertRaises(ValueError):
                    broker.recover_cache()

    def exercise(self, *, enough=True, published=True, compatible=True, changed=False, bad_download=False, dangling_failed=False):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            updater = Mock()
            updater.DATA = root / "data"
            updater.install_lock.side_effect = lambda: nullcontext()
            updater.gateway_lock.side_effect = lambda: nullcontext()
            updater.preflight_target.return_value = ("0.1.0", None, None, root / "bootstrap", None)
            archive = b"synthetic signed archive"
            selected = {"version": "0.1.2", "archive_bytes": len(archive),
                        "archive_sha256": hashlib.sha256(archive).hexdigest()}
            def stage(directory, target, source):
                path = directory / "download.zip"
                path.write_bytes(b"x" * len(archive) if bad_download else archive)
                path.chmod(0o600)
                return root / "signed"
            updater.staged_bundle.side_effect = stage
            if dangling_failed:
                updater.DATA.mkdir()
                (updater.DATA / "storage.failed").symlink_to(root / "missing")
            latest = dict(selected, archive_sha256="0" * 64) if changed else selected
            if not compatible:
                updater.check_compatibility.side_effect = ValueError("private")
            with patch.object(broker, "STAGING", root), \
                 patch.object(broker, "load_updater", return_value=updater), \
                 patch.object(broker, "inventory", return_value=[]), \
                 patch.object(broker, "OWNER", os.getuid()), \
                 patch.object(broker, "select_preview", side_effect=[selected, latest] if published else [None]), \
                 patch.object(broker.os, "statvfs", return_value=SimpleNamespace(f_bavail=broker.STAGING_MIN_BYTES if enough else 0, f_frsize=1)), \
                 patch.object(broker, "require_root") as auth:
                data = broker.dispatch(request(), 0)
            self.assertFalse(data["apply_enabled"])
            updater.update.assert_not_called()
            updater.restore.assert_not_called()
            if not published or not enough or dangling_failed:
                updater.staged_bundle.assert_not_called()
            else:
                self.assertEqual(updater.staged_bundle.call_args.args[1:], ("0.1.2", None))
                if bad_download:
                    updater.check_compatibility.assert_not_called()
                else:
                    updater.check_compatibility.assert_called_once_with(root / "signed", root / "bootstrap")
            self.assertEqual(list(root.iterdir()), [updater.DATA] if dangling_failed else [])
            if enough and published and compatible and not changed and not bad_download and not dangling_failed:
                self.assertEqual(auth.call_count, 3)
                self.assertTrue(data["signature_verified"])
                self.assertEqual(data["compatibility"], "compatible")
            else:
                self.assertFalse(data["signature_verified"])
            return data["state"]

    def test_refuses_changed_preview_and_download_identity(self):
        self.assertEqual(self.exercise(changed=True), "verification_refused")
        self.assertEqual(self.exercise(bad_download=True), "verification_refused")
        self.assertEqual(self.exercise(dangling_failed=True), "verification_refused")

    def test_download_identity_rejects_link_and_unsafe_permissions(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            data = b"fixture"
            selected = {"archive_bytes": len(data),
                        "archive_sha256": hashlib.sha256(data).hexdigest()}
            path = root / "download.zip"
            path.write_bytes(data)
            path.chmod(0o600)
            with patch.object(broker, "OWNER", os.getuid()):
                broker.verify_download_identity(path, selected)
                with self.assertRaises(ValueError):
                    broker.verify_download_identity(path, dict(selected, archive_bytes=1))
                path.chmod(0o644)
                with self.assertRaises(ValueError):
                    broker.verify_download_identity(path, selected)
                path.chmod(0o600)
                link = root / "link.zip"
                link.symlink_to(path)
                with self.assertRaises(OSError):
                    broker.verify_download_identity(link, selected)
                os.link(path, root / "hardlink.zip")
                with self.assertRaises(ValueError):
                    broker.verify_download_identity(path, selected)

    def test_verified_target_is_advisory(self):
        self.assertEqual(self.exercise(), "verified_compatible")

    def test_space_publication_and_compatibility_refusals(self):
        self.assertEqual(self.exercise(enough=False), "insufficient_staging_space")
        self.assertEqual(self.exercise(published=False), "verification_refused")
        self.assertEqual(self.exercise(compatible=False), "verification_refused")


if __name__ == "__main__":
    unittest.main()
