"""Read-only diagnostics: whitelist, bounded parsing and fail-closed reads."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import update_status as status


def row():
    return dict(time="2026-12-02T10:00:00.123456+00:00", event="updated",
                previous="0.0.5", target="0.1.0",
                backup="/private/backup", secret="test-secret")


def encode(rows):
    return b"".join(json.dumps(item).encode() + b"\n" for item in rows)


class StatusTests(unittest.TestCase):
    def test_staging_summary_is_bounded_and_contains_no_names(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as temp, \
             patch.object(status, "ROOT", Path(temp)), \
             patch.object(status, "OWNER", os.getuid()):
            # Hosted runners may have root-owned ancestors before their
            # workspace, unlike the per-user fixture. Model those ancestors
            # as trusted, while keeping real uid/mode on the fixture itself.
            ancestors = set(Path(temp).parents) - {Path("/")}
            actual_fstat = os.fstat
            def fixture_fstat(fd):
                info = actual_fstat(fd)
                name = Path(os.readlink(f"/proc/self/fd/{fd}"))
                if name in ancestors:
                    return SimpleNamespace(st_uid=os.getuid(), st_mode=info.st_mode)
                return info
            with patch.object(status.os, "fstat", side_effect=fixture_fstat):
                releases = Path(temp) / "releases"
                releases.mkdir(mode=0o700)
                self.assertEqual(status.staging_status(), {"state": "none"})
                sensitive = ".otkrytie-stage-private-id"
                (releases / sensitive).symlink_to("/untrusted/nonexistent")
                result = status.staging_status()
                self.assertEqual(result, {"state": "present"})
                self.assertNotIn(sensitive, json.dumps(result))
                self.assertTrue((releases / sensitive).is_symlink())
                (releases / sensitive).unlink()
                for name in ("ordinary-a", "ordinary-b"):
                    (releases / name).touch()
                with patch.object(status, "STAGING_SCAN_LIMIT", 1):
                    self.assertEqual(status.staging_status(), {"state": "unavailable"})
                releases.chmod(0o777)
                self.assertEqual(status.staging_status(), {"state": "unavailable"})
                releases.chmod(0o700)
                def wrong_owner(fd):
                    info = fixture_fstat(fd)
                    if Path(os.readlink(f"/proc/self/fd/{fd}")) == releases:
                        return SimpleNamespace(st_uid=os.getuid() + 1, st_mode=info.st_mode)
                    return info
                with patch.object(status.os, "fstat", side_effect=wrong_owner):
                    self.assertEqual(status.staging_status(), {"state": "unavailable"})
                with patch.object(status.os, "scandir", side_effect=OSError("/secret")):
                    self.assertEqual(status.staging_status(), {"state": "unavailable"})
                releases.rename(Path(temp) / "real")
                releases.symlink_to(Path(temp) / "real")
                self.assertEqual(status.staging_status(), {"state": "unavailable"})

    def test_history_whitelists_and_orders(self):
        first = row()
        second = dict(first, time="2026-12-02T11:00:00+00:00", event="started")
        data = encode([first, second])
        result = status.clean_history(data)
        self.assertEqual([x["event"] for x in result], ["started", "updated"])
        self.assertEqual(set(result[0]), {"time", "event", "previous", "target"})
        self.assertNotIn("test-secret", json.dumps(result))
        self.assertNotIn("/private", json.dumps(result))

    def test_history_bad_rows_and_cap(self):
        base = row()
        bad = [None, [], dict(base, event=[]), dict(base, event="secret"),
               dict(base, time="not a date"), dict(base, time="2026-02-30T10:00:00+00:00"),
               dict(base, target="latest"), dict(base, target="0.0.1"),
               dict(base, previous=None)]
        self.assertEqual(status.clean_history(b"not-json\n" + encode(bad)), [])
        self.assertEqual(len(status.clean_history(encode([base] * 100))), status.HISTORY_LIMIT)

    def test_read_refuses_unsafe_parent_or_file(self):
        # /tmp is world writable, so exercise the real rejection rather than
        # temporarily weakening directory ownership or the production policy.
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "VERSION"
            p.write_text("0.1.0\n")
            with self.assertRaises(ValueError):
                status.read_protected(p, 64)
            with self.assertRaises(ValueError):
                status.read_protected(Path("relative"), 64)

    def test_protected_read_size_and_links(self):
        # Use an existing nonsecret, root-owned system metadata file.
        with patch.object(status.os, "open", wraps=os.open) as opened:
            value = status.read_protected(Path("/etc/os-release").resolve(), 65536)
            self.assertIn(b"ID=", value)
            self.assertGreater(opened.call_count, 1)
        with self.assertRaises(ValueError):
            status.read_protected(Path("/etc/os-release").resolve(), 1)
        if Path("/etc/os-release").is_symlink():
            with self.assertRaises(OSError):
                status.read_protected(Path("/etc/os-release"), 65536)
        with self.assertRaises(ValueError):
            status.read_protected(Path("/dev/null"), 1)

    def test_services_fixed_and_timeout(self):
        with patch.object(status.subprocess, "run", return_value=SimpleNamespace(stdout="active\n")) as run:
            self.assertEqual(status.service_status("otkrytie.service"), "active")
            self.assertEqual(run.call_args.args[0], ["/usr/bin/systemctl", "is-active", "otkrytie.service"])
            self.assertEqual(run.call_args.kwargs["timeout"], 3)
            with self.assertRaises(ValueError):
                status.service_status("anything.service")
            run.assert_called_once()
        with patch.object(status.subprocess, "run", side_effect=subprocess.TimeoutExpired("systemctl", 3)):
            self.assertEqual(status.service_status("otkrytie.service"), "unknown")

    def test_snapshot_does_not_claim_apply_or_stable(self):
        with patch.object(status, "installed_version", side_effect=ValueError("invalid")), \
             patch.object(status, "service_status", return_value="unknown"), \
             patch.object(status, "disk_status", return_value=None), \
             patch.object(status, "history_status", return_value={"state": "absent", "entries": []}):
            result = status.snapshot()
        self.assertIsNone(result["installed_version"])
        self.assertFalse(result["runtime_consistent"])
        self.assertFalse(result["apply_enabled"])
        self.assertFalse(result["stable_enabled"])
        self.assertEqual(result["channel"], "preview")
        self.assertEqual(set(result["services"]), set(status.SERVICES))

    def test_installed_version_survives_missing_active_link(self):
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(status, "ROOT", Path(tmp)), \
             patch.object(status, "installed_version", return_value="0.1.0"), \
             patch.object(status, "service_status", return_value="unknown"), \
             patch.object(status, "disk_status", return_value=None), \
             patch.object(status, "history_status", return_value={"state": "absent", "entries": []}):
            result = status.snapshot()
            self.assertEqual(result["installed_version"], "0.1.0")
            self.assertFalse(result["runtime_consistent"])
            app = Path(tmp) / "releases/0.1.0/app"
            app.mkdir(parents=True)
            (Path(tmp) / "current").symlink_to(app)
            self.assertTrue(status.snapshot()["runtime_consistent"])

    def test_excessively_nested_history_is_ignored(self):
        malicious = b"[" * 2000 + b"]" * 2000 + b"\n"
        self.assertEqual(status.clean_history(malicious + encode([row()])),
                         status.clean_history(encode([row()])))

    def test_operation_projection_excludes_internal_fields(self):
        data = {"schema": 1, "operation": "a"*32, "previous": "0.1.0", "target": "0.1.2",
                "phase": "migrating", "old_config_sha256": "b"*64, "new_config_sha256": "c"*64}
        with patch.object(status, "read_protected", return_value=json.dumps(data).encode()) as read:
            result = status.operation_status()
        self.assertEqual(result, {"availability": "available", "record":
                                 {"previous": "0.1.0", "target": "0.1.2", "phase": "migrating"}})
        read.assert_called_once_with(status.ETC / "update-operation.json", 4096, private=True)

    def test_verification_projection_and_invalid_records(self):
        data = {"schema": 1, "job": "a"*32, "target": "0.1.2", "state": "running",
                "started_at": "2026-12-02T12:00:00+00:00", "finished_at": None}
        with patch.object(status, "read_protected", return_value=json.dumps(data).encode()):
            result = status.verification_status()
        self.assertEqual(result["availability"], "available")
        self.assertNotIn("job", result["record"])
        for invalid in (dict(data, secret="private"), dict(data, state="verified_compatible"),
                        dict(data, target="0.0.9"), dict(data, started_at="invalid")):
            with patch.object(status, "read_protected", return_value=json.dumps(invalid).encode()):
                self.assertEqual(status.verification_status(), {"availability": "unavailable", "record": None})
        for raw in (b'{"schema":1,"schema":1}', b"["*2000+b"]"*2000):
            with patch.object(status, "read_protected", return_value=raw):
                self.assertEqual(status.verification_status()["availability"], "unavailable")

    def test_missing_and_unreadable_state_distinguished(self):
        for error, expected in ((FileNotFoundError(), "absent"), (PermissionError("private"), "unavailable")):
            with patch.object(status, "read_protected", side_effect=error):
                self.assertEqual(status.operation_status()["availability"], expected)
                self.assertEqual(status.verification_status()["availability"], expected)

    def test_history_unavailable(self):
        with patch.object(status, "read_protected", side_effect=PermissionError("private path")):
            self.assertEqual(status.history_status(), {"state": "unavailable", "entries": []})
        with patch.object(status, "read_protected", side_effect=FileNotFoundError()):
            self.assertEqual(status.history_status(), {"state": "absent", "entries": []})


if __name__ == "__main__":
    unittest.main()
