import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
import plugin_activation_ci as fixture


class FixtureTests(unittest.TestCase):
    def setUp(self):
        # Unit doubles are not evidence from the native runtime.
        self.enterContext(patch("builtins.print"))

    def test_local_package_versions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for version in ("0.0.1", "0.0.2", "0.0.3"):
                archive, digest = fixture.make_archive(root, version)
                self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), digest)
                with tarfile.open(archive) as tar:
                    self.assertEqual(set(tar.getnames()), {"package/package.json", "package/dist/server/index.js"})
                    manifest = json.load(tar.extractfile("package/package.json"))
                    self.assertEqual(manifest["name"], fixture.PACKAGE)
                    self.assertEqual(manifest["version"], version)
                    self.assertEqual(manifest["nocobase"]["editionLevel"], 0)
                    code = tar.extractfile("package/dist/server/index.js").read()
                    self.assertEqual(b'name: "note"' in code, version != "0.0.1")
                    self.assertEqual(b"async upgrade()" in code, version != "0.0.1")
                    self.assertEqual(b"synthetic migration failure" in code, version == "0.0.3")
                    subprocess.run(["node", "--check"], input=code, check=True, capture_output=True)
            with self.assertRaises(ValueError): fixture.make_archive(root, "../bad")
            with self.assertRaises(FileExistsError): fixture.make_archive(root, "0.0.1")

    def test_clone_runtime_changes_only_target_and_port(self):
        values = {"DB_DATABASE": fixture.SOURCE_DB, "DB_USER": fixture.SOURCE_DB, "DB_HOST": "127.0.0.1", "DB_PORT": "5432", "APP_HOST": "127.0.0.1", "APP_PORT": "13000", "APP_KEY": "synthetic", "DB_PASSWORD": "synthetic"}
        raw = "".join(f"{k}={v}\n" for k,v in values.items())
        result = dict(line.split("=", 1) for line in fixture.clone_runtime(raw).splitlines())
        self.assertEqual(result, dict(values, DB_DATABASE=fixture.TARGET_DB, APP_PORT="13002"))
        for bad in (raw + "DB_HOST=127.0.0.1\n", raw.replace(fixture.SOURCE_DB, "production"), raw.replace("127.0.0.1", "remote.example")):
            with self.assertRaises(ValueError): fixture.clone_runtime(bad)

    def test_clone_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)/"clone"
            root.mkdir()
            (root/"file").touch()
            (root/"inside").symlink_to("file")
            fixture.assert_contained_links(root)
            (root/"outside").symlink_to(Path(tmp))
            with self.assertRaises(ValueError): fixture.assert_contained_links(root)

    def test_command_refuses_wrong_fixture_db(self):
        with patch.object(fixture, "run") as run:
            with self.assertRaises(ValueError): fixture.pg("postgres", "SELECT 1")
            run.assert_not_called()

    def test_observe_cli_failure_without_inventing_success(self):
        for code in (0, 1):
            result = SimpleNamespace(returncode=code, stdout=b"fixture")
            with patch.object(fixture.subprocess, "run", return_value=result):
                self.assertIs(fixture.run(["fake"], expected=None), result)
                if code:
                    with self.assertRaises(RuntimeError): fixture.run(["fake"])
                else:
                    self.assertEqual(fixture.run(["fake"], capture=True), b"fixture")

    def test_restore_manager_requires_exact_evidence(self):
        script = Path(__file__).resolve().parent / "fixtures/restore-password-ci.cjs"
        subprocess.run(["node", "--check", str(script)], capture_output=True, check=True)
        # Outside the isolated /opt clone, reject before loading any dependencies.
        self.assertNotEqual(subprocess.run(["node", str(script), "correct"], capture_output=True).returncode, 0)
        for wrong, marker in ((False, b"CF02_RESTORE_RETURNED"), (True, b"CF02_PASSWORD_REFUSED")):
            result = SimpleNamespace(returncode=0, stdout=marker)
            with self.subTest(wrong=wrong), patch.object(fixture, "node_on_clone", return_value=result) as node:
                fixture.restore_password(Path("/tmp/clone"), wrong=wrong)
                self.assertNotIn(fixture.backup_failures_ci.PASSWORD, str(node.call_args.args))
                self.assertEqual(node.call_args.kwargs["payload"].endswith(b"-wrong"), wrong)
                for invalid in (b"", marker + b"\n" + marker, b"unrelated"):
                    result.stdout = invalid
                    with self.assertRaises(ValueError):
                        fixture.restore_password(Path("/tmp/clone"), wrong=wrong)

    def test_restore_manager_exposes_only_allowed_failure_stages(self):
        for code, expected in ((b"modules", "modules"), (b"private-diagnostic", "runner")):
            result = SimpleNamespace(returncode=1, stdout=b"private\nCF02_FAILURE:" + code + b"\n")
            with patch.object(fixture, "node_on_clone", return_value=result), \
                    self.assertRaisesRegex(RuntimeError, "^Native password check failed at stage: " + expected + "$"):
                fixture.restore_password(Path("/tmp/clone"), wrong=False)

    def test_reject_failed_migration_with_unexpected_state(self):
        for issue in (None, "missing-marker", "row", "version", "disabled"):
            with self.subTest(issue=issue), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "storage").mkdir()
                row = b"3|synthetic|partial" if issue != "row" else b"8|synthetic|partial"
                meta = {"version": b"0.0.3|t|t", "disabled": b"0.0.2|f|t"}.get(issue, b"0.0.2|t|t")

                def cli(directory, command, *args, **kwargs):
                    if command == "upgrade" and issue != "missing-marker":
                        (directory / "storage/cf01-upgrade-ran").write_bytes(b"ran")
                    return SimpleNamespace(returncode=0)

                with patch.object(fixture, "cli", cli), patch.object(fixture, "check_plugin"), \
                        patch.object(fixture, "pg", side_effect=[row, meta]) as pg:
                    if issue:
                        with self.assertRaises(ValueError):
                            fixture.exercise_failed_migration(root, b"3|synthetic")
                    else:
                        fixture.exercise_failed_migration(root, b"3|synthetic")
                    self.assertTrue(all(call.args[1].startswith("SELECT") for call in pg.call_args_list))

    def test_real_host_refused(self):
        with patch.dict(fixture.os.environ, {"GITHUB_ACTIONS":"false"}), patch.object(fixture,"run") as run:
            with self.assertRaises(ValueError): fixture.main("/tmp/invalid")
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
