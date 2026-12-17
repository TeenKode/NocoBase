import importlib.util
import io
import tarfile
import os
import update_operation
from contextlib import ExitStack
import shutil
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("updater", Path(__file__).with_name("update-v2.py"))
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)


class UpdateTests(unittest.TestCase):
    def test_staging_inspection_is_bounded_read_only_and_does_not_follow_links(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            releases = root / "releases"
            releases.mkdir()
            name = ".otkrytie-stage-" + "a" * 32
            (releases / name).mkdir()
            (releases / name / "secret").write_text("untouched")
            (releases / ".otkrytie-stage-foreign").symlink_to(root / "missing")
            (releases / "0.1.0").mkdir()
            with patch.object(updater, "ROOT", root), patch.object(updater, "STAGING_OWNER", os.getuid()), \
                 patch.object(updater, "protected", side_effect=lambda p: p):
                before = updater.inspect_staging()
                self.assertEqual(before["ownership"], "unverified")
                self.assertEqual(before["entries"], [
                    {"name": name, "type": "directory", "name_valid": True},
                    {"name": ".otkrytie-stage-foreign", "type": "symlink", "name_valid": False}])
                self.assertFalse(before["truncated"])
                self.assertEqual((releases / name / "secret").read_text(), "untouched")
                self.assertTrue((releases / ".otkrytie-stage-foreign").is_symlink())
                releases.chmod(0o777)
                with self.assertRaises(ValueError):
                    updater.inspect_staging()
                releases.chmod(0o755)
                with patch.object(updater, "STAGING_OWNER", os.getuid() + 1):
                    with self.assertRaises(ValueError):
                        updater.inspect_staging()

    def test_staging_warning_does_not_follow_or_remove(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            name = root / ".otkrytie-stage-foreign"
            name.symlink_to(root / "missing")
            output = io.StringIO()
            with patch("sys.stderr", output):
                updater.warn_staging_remnants(root)
            self.assertIn("1 объектов", output.getvalue())
            self.assertIn("происхождение", output.getvalue())
            self.assertTrue(name.is_symlink())

    def test_staging_inspection_caps_results(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            releases = root / "releases"
            releases.mkdir()
            for index in range(1001):
                (releases / (".otkrytie-stage-" + str(index))).touch()
            with patch.object(updater, "ROOT", root), patch.object(updater, "STAGING_OWNER", os.getuid()), \
                 patch.object(updater, "protected", side_effect=lambda p: p):
                report = updater.inspect_staging()
            self.assertEqual(len(report["entries"]), 1000)
            self.assertTrue(report["truncated"])

    def test_staging_cli_is_read_only_and_requires_root(self):
        from contextlib import nullcontext
        with patch.object(updater, "install_lock", side_effect=nullcontext), \
             patch.object(updater, "gateway_lock", side_effect=nullcontext), \
             patch.object(updater, "inspect_staging", return_value={"ownership": "unverified"}) as inspect, \
             patch.object(updater, "update") as update, patch("sys.stdout", new_callable=io.StringIO) as output, \
             patch.object(updater.os, "geteuid", return_value=0), patch.object(updater.os, "umask"), \
             patch("sys.argv", ["update-v2.py", "--inspect-staging"]):
            updater.main()
            self.assertIn("unverified", output.getvalue())
            inspect.assert_called_once()
            update.assert_not_called()
        with patch.object(updater.os, "geteuid", return_value=1000), \
             patch("sys.argv", ["update-v2.py", "--inspect-staging"]), \
             patch("sys.stderr", new_callable=io.StringIO), \
             self.assertRaises(SystemExit):
            updater.main()
        with patch("sys.argv", ["update-v2.py", "--inspect-staging", "--backup-dir", "/tmp"]), \
             patch("sys.stderr", new_callable=io.StringIO), \
             self.assertRaises(SystemExit):
            updater.main()

    def test_publish_staged_release_never_replaces_existing_target(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            stage, target = root / "stage", root / "target"
            stage.mkdir()
            (stage / "payload").write_text("verified")
            target.mkdir()
            with self.assertRaises(FileExistsError):
                updater.publish_staged_release(stage, target)
            self.assertEqual(list(target.iterdir()), [])
            self.assertEqual((stage / "payload").read_text(), "verified")
            target.rmdir()
            target.symlink_to(root / "missing")
            with self.assertRaises(FileExistsError):
                updater.publish_staged_release(stage, target)
            self.assertTrue(target.is_symlink())
            target.unlink()
            updater.publish_staged_release(stage, target)
            self.assertEqual((target / "payload").read_text(), "verified")
            self.assertFalse(stage.exists())

    def test_publish_sync_failure_retains_published_target(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            stage, target = root / "stage", root / "target"
            stage.mkdir()
            (stage / "payload").write_text("verified")
            with patch.object(updater, "sync_directory", side_effect=OSError("sync failed")):
                with self.assertRaisesRegex(OSError, "sync failed"):
                    updater.publish_staged_release(stage, target)
            self.assertFalse(stage.exists())
            self.assertEqual((target / "payload").read_text(), "verified")
    def test_linked_operation_durable_order_and_ambiguous_marker_write(self):
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            root = Path(temp)
            etc = root / "etc"
            backups = root / "backups"
            backup = backups / "before"
            etc.mkdir()
            backup.mkdir(parents=True)
            stack.enter_context(patch.object(update_operation, "OWNER", os.getuid()))
            store = update_operation.OperationStore(etc)
            real_sync = updater.sync_directory
            real_write = store.write
            events = []

            def sync(path):
                self.assertEqual(path, backups)
                self.assertIsNone(store.read())
                self.assertRegex((backup / "operation-id").read_text(), r"^[a-f0-9]{32}\n$")
                events.append("backup-synced")
                real_sync(path)

            def write_then_fail(record):
                self.assertEqual(events, ["backup-synced"])
                self.assertEqual((backup / "operation-id").read_text(), record["operation"] + "\n")
                real_write(record)
                raise OSError("synthetic failure after marker publication")

            with patch.object(updater, "sync_directory", side_effect=sync), \
                 patch.object(store, "write", side_effect=write_then_fail):
                with self.assertRaisesRegex(OSError, "after marker publication"):
                    updater.begin_linked_operation(store, backup, backups, "0.1.0", "0.1.8", b"old", b"new")
            marker = store.read()
            self.assertEqual(marker["phase"], "prepared")
            self.assertEqual((backup / "operation-id").read_text(), marker["operation"] + "\n")
            self.assertEqual(marker["old_config_sha256"], updater.digest(b"old"))
            with self.assertRaises(ValueError):
                updater.begin_linked_operation(store, backup, backups, "0.1.0", "0.1.8", b"old", b"new")
            self.assertEqual(store.read(), marker)

    def test_linked_operation_sync_failure_never_publishes_marker(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(update_operation, "OWNER", os.getuid()):
            root = Path(temp)
            etc, backups = root / "etc", root / "backups"
            backup = backups / "before"
            etc.mkdir()
            backup.mkdir(parents=True)
            store = update_operation.OperationStore(etc)
            with patch.object(updater, "sync_directory", side_effect=OSError("synthetic sync failure")):
                with self.assertRaises(OSError):
                    updater.begin_linked_operation(store, backup, backups, "0.1.0", "0.1.8", b"old", b"new")
            self.assertIsNone(store.read())
            self.assertTrue((backup / "operation-id").is_file())

    def setUp(self):
        owner = patch.object(updater, "RECOVERY_OWNER", os.getuid())
        owner.start()
        self.addCleanup(owner.stop)

    def test_recovery_read_checks_open_inode_and_changes(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(updater, "protected", side_effect=lambda p: p):
            path = Path(temp) / "evidence"
            path.write_bytes(b"original")
            path.chmod(0o644)
            self.assertEqual(updater.read_recovery_file(path, 100), b"original")
            with patch.object(updater, "RECOVERY_OWNER", os.getuid() + 1):
                with self.assertRaises(ValueError):
                    updater.read_recovery_file(path, 100)
            path.chmod(0o666)
            with self.assertRaises(ValueError):
                updater.read_recovery_file(path, 100)
            path.chmod(0o644)

            real_open = updater.os.open
            def replace_then_open(name, flags, *args, **kwargs):
                replacement = path.with_name("replacement")
                replacement.write_bytes(b"replacement")
                replacement.replace(path)
                return real_open(name, flags, *args, **kwargs)
            with patch.object(updater.os, "open", side_effect=replace_then_open):
                with self.assertRaises(ValueError):
                    updater.read_recovery_file(path, 100)

            real_fstat = updater.os.fstat
            calls = 0
            def modify_then_stat(fd):
                nonlocal calls
                calls += 1
                if calls == 2:
                    path.write_bytes(b"changed while reading")
                return real_fstat(fd)
            with patch.object(updater.os, "fstat", side_effect=modify_then_stat):
                with self.assertRaisesRegex(ValueError, "changed during reading"):
                    updater.read_recovery_file(path, 100)

    def test_experimental_admin_evidence_roundtrip_and_independent_groups(self):
        from itertools import product
        operation = "a" * 32
        groups = {name: {"installed": False, "socket_enabled": False, "units": {}}
                  for name in updater.ADMIN_EVIDENCE_V2_UNITS}
        for broker_state, verify_state in product(("absent", "disabled", "enabled"), repeat=2):
            with self.subTest(broker=broker_state, verify=verify_state):
                records = {name: dict(value) for name, value in groups.items()}
                for selected, state in (("broker", broker_state), ("verify", verify_state)):
                    if state != "absent":
                        records[selected] = {"installed": True, "socket_enabled": state == "enabled",
                                             "units": {name: "b" * 64 for name in updater.ADMIN_EVIDENCE_V2_UNITS[selected]}}
                value = {"schema": 2, "operation": operation, "groups": records}
                encoded = updater.encode_admin_evidence_v2(value, operation)
                self.assertEqual(updater.decode_admin_evidence_v2(encoded, operation), value)
                self.assertEqual(updater.encode_admin_evidence_v2(value, operation), encoded)
                with self.assertRaises(ValueError):
                    updater.decode_admin_evidence_v2(encoded, "c" * 32)

    def test_experimental_admin_evidence_rejects_corruption(self):
        import copy
        operation = "a" * 32
        groups = {name: {"installed": False, "socket_enabled": False, "units": {}}
                  for name in updater.ADMIN_EVIDENCE_V2_UNITS}
        value = {"schema": 2, "operation": operation, "groups": groups}
        invalid = []
        def changed(fn):
            item = copy.deepcopy(value)
            fn(item)
            invalid.append(item)
        changed(lambda item: item.update(schema=True))
        changed(lambda item: item.update(extra=1))
        changed(lambda item: item["groups"].pop("verify"))
        changed(lambda item: item["groups"]["broker"].update(installed=1))
        changed(lambda item: item["groups"]["broker"].update(socket_enabled=True))
        changed(lambda item: item["groups"]["broker"].update(installed=True, units={}))
        changed(lambda item: item["groups"]["broker"].update(installed=True,
            units={name: "A" * 64 for name in updater.ADMIN_EVIDENCE_V2_UNITS["broker"]}))
        changed(lambda item: item["groups"]["verify"].update(installed=True,
            units={name: "b" * 64 for name in updater.ADMIN_EVIDENCE_V2_UNITS["broker"]}))
        for item in invalid:
            with self.subTest(item=item), self.assertRaises(ValueError):
                updater.encode_admin_evidence_v2(item, operation)
        valid = updater.encode_admin_evidence_v2(value, operation)
        duplicate_top = valid.replace(b'"schema":2', b'"schema":2,"schema":2', 1)
        duplicate_nested = valid.replace(b'"socket_enabled":false', b'"socket_enabled":false,"socket_enabled":false', 1)
        self.assertNotEqual(duplicate_top, valid)
        self.assertNotEqual(duplicate_nested, valid)
        for raw in (duplicate_top, duplicate_nested, b'\xff', b' ' * 8193, b'[' * 1100):
            with self.subTest(raw=raw[:30]), self.assertRaises(ValueError):
                updater.decode_admin_evidence_v2(raw, operation)

    def test_legacy_admin_flags_accept_only_known_schemas(self):
        prefix = (443, 13000, Path('/etc/otkrytie'), Path('/run/nginx'), '127.0.0.1')
        for first in (False, True):
            for second in (False, True):
                self.assertEqual(updater.legacy_admin_flags(prefix + (first, second)), (first, second, False))
                for third in (False, True):
                    self.assertEqual(updater.legacy_admin_flags(prefix + (first, second, third)), (first, second, third))
        for suffix in ((True,), (True, False, True, False), (True, 1), (True, False, None)):
            with self.subTest(suffix=suffix), self.assertRaisesRegex(ValueError, 'gateway flags'):
                updater.legacy_admin_flags(prefix + suffix)

    def test_invalid_gateway_flags_refused_before_route_or_evidence_write(self):
        settings = (443, 13000, Path('/etc/otkrytie'), Path('/run/nginx'), '127.0.0.1', True, False, False, True)
        with tempfile.TemporaryDirectory() as temp, \
             patch.object(updater, 'read_gateway', return_value=('', 'example', settings, Path('/unused'))), \
             patch.object(updater, 'durable_replace') as write, \
             patch.object(updater, 'read_recovery_file') as read, \
             patch.object(updater, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'gateway flags'):
                updater.prepare_admin_routes(Path(temp), Path(temp))
            with self.assertRaisesRegex(ValueError, 'gateway flags'):
                updater.verify_previous_admin_inventory(Path(temp), settings)
            write.assert_not_called()
            read.assert_not_called()
            run.assert_not_called()
            self.assertEqual(list(Path(temp).iterdir()), [])

    def test_expanded_admin_groups_and_invalid_probe_flags_fail_before_side_effects(self):
        settings = (443, 13000, Path('/etc/otkrytie'), Path('/run/nginx'), '127.0.0.1', True, False)
        with tempfile.TemporaryDirectory() as temp, \
             patch.object(updater, 'read_gateway', return_value=('', 'example', settings, Path('/unused'))), \
             patch.object(updater, 'durable_replace') as write, \
             patch.object(updater, 'wait_for_gateway') as probe, \
             patch.object(updater, 'ADMIN_UNITS', updater.ADMIN_UNITS + (('new.service', 'new.socket'),)):
            with self.assertRaisesRegex(ValueError, 'gateway flags'):
                updater.prepare_admin_routes(Path(temp), Path(temp))
            with self.assertRaisesRegex(ValueError, 'route flags'):
                updater.probe_admin_routes({}, (True, True, True))
            write.assert_not_called()
            probe.assert_not_called()
        with patch.object(updater, 'wait_for_gateway') as probe:
            for flags in ((True, False), (True, False, True, False), (True, False, 1)):
                with self.subTest(flags=flags), self.assertRaisesRegex(ValueError, 'route flags'):
                    updater.probe_admin_routes({}, flags)
            probe.assert_not_called()

    def test_rollback_start_readiness_requires_complete_matching_restore(self):
        marker = {"phase": "rolling_back"}
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            directory = Path(tmp)
            stack.enter_context(patch.object(updater, "backup_identity"))
            progress = stack.enter_context(patch.object(updater, "restore_state"))
            resources = stack.enter_context(patch.object(updater, "inspect_restore_resources"))
            guard = Mock()
            guard.issue.side_effect = lambda **kw: kw["rollback_check"](marker)
            issue = stack.enter_context(patch.object(updater, "load_local", return_value=guard))
            for phase in (None, *updater.RESTORE_PHASES[:-1]):
                progress.return_value = None if phase is None else {"phase": phase}
                with self.subTest(phase=phase), self.assertRaisesRegex(ValueError, "incomplete"):
                    updater.issue_rollback_start_permit(directory, migration_started=True)
            resources.assert_not_called()
            progress.return_value = {"phase": "complete"}
            for availability, database, storage in (("invalid", "unknown", "unknown"), ("available", "before_switch", "after_install"), ("available", "after_switch", "between_moves")):
                resources.return_value = dict(availability=availability, database=database, storage=storage)
                with self.subTest(database=database, storage=storage), self.assertRaisesRegex(ValueError, "do not match"):
                    updater.issue_rollback_start_permit(directory, migration_started=True)
            resources.return_value = dict(availability="available", database="after_switch", storage="after_install")
            updater.issue_rollback_start_permit(directory, migration_started=True)
            guard.issue.assert_called()

    def test_pre_migration_start_refuses_any_restore_evidence(self):
        marker = {"phase": "rolling_back"}
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            directory = Path(tmp)
            identity = stack.enter_context(patch.object(updater, "backup_identity"))
            progress = stack.enter_context(patch.object(updater, "restore_state"))
            progress.return_value = None
            updater.check_rollback_start_readiness(directory, marker, migration_started=False)
            identity.assert_called_once_with(directory, marker)
            progress.return_value = {"phase": "prepared"}
            with self.assertRaisesRegex(ValueError, "contradicts"):
                updater.check_rollback_start_readiness(directory, marker, migration_started=False)
            progress.return_value = None
            (directory / updater.RESTORE_IDENTITY).symlink_to(directory / "missing")
            with self.assertRaisesRegex(ValueError, "contradicts"):
                updater.check_rollback_start_readiness(directory, marker, migration_started=False)
            with self.assertRaisesRegex(ValueError, "context"):
                updater.check_rollback_start_readiness(directory, marker, migration_started=None)

    def test_log_grant_lifecycle_only_terminal_output(self):
        grants = Mock()
        grants.create.return_value = "x"*43
        tty = io.StringIO()
        operation = "a"*32
        with ExitStack() as cleanup, patch("builtins.print") as printed:
            updater.issue_log_access(grants, tty, cleanup, operation)
            grants.create.assert_called_once_with(operation)
            grants.revoke.assert_not_called()
            self.assertIn(operation, tty.getvalue())
            self.assertIn("x"*43, tty.getvalue())
            printed.assert_not_called()
        grants.revoke.assert_called_once_with(operation)

    def test_log_grant_write_failure_revokes_own_operation(self):
        grants, tty = Mock(), Mock()
        grants.create.return_value = "x"*43
        tty.write.side_effect = OSError("terminal disconnected")
        with ExitStack() as cleanup, patch("builtins.print") as printed:
            updater.issue_log_access(grants, tty, cleanup, "a"*32)
            grants.revoke.assert_called_once_with("a"*32)
            self.assertNotIn("x"*43, str(printed.call_args_list))
        self.assertEqual(grants.revoke.call_count, 2)

    def test_log_access_refused_without_installed_reader(self):
        with ExitStack() as cleanup, patch.object(updater.io, "FileIO") as terminal:
            with self.assertRaisesRegex(ValueError, "log socket"):
                updater.prepare_log_access({"old_flags": (True, True, False)}, cleanup)
            terminal.assert_not_called()

    def test_explicit_semver(self):
        self.assertGreater(updater.version_key("0.1.0"), updater.version_key("0.0.99"))
        for value in ("latest", "0.01.0", "../0.0.9", "0.1.0-rc.1"):
            with self.assertRaises(ValueError):
                updater.version_key(value)

    def test_atomic_pointer_update_and_rollback(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(updater, "ROOT", Path(tmp)):
            root = Path(tmp)
            previous = root / "releases/0.0.9/app"
            replacement = root / "releases/0.1.0/app"
            for app in (previous, replacement):
                app.mkdir(parents=True)
            updater.switch_active(previous)
            updater.switch_active(replacement)
            self.assertEqual((root / "current").resolve(), replacement)
            updater.switch_active(previous)
            self.assertEqual((root / "current").resolve(), previous)
            self.assertEqual(list(root.glob(".current-*")), [])

    def test_verify_uses_installed_signing_key(self):
        with tempfile.TemporaryDirectory() as temp:
            stage = Path(temp)
            with patch.object(updater, "protected", side_effect=lambda p: p):
                verifier = Mock()
                verifier.run.return_value = b"independently installed public key"
                verifier.verify.return_value = stage / "signed.tar.gz"
                with patch.object(updater, "load_local", return_value=verifier):
                    result = updater.staged_bundle(stage, "0.1.0", stage / "input.zip")
                self.assertTrue(result.is_dir())
                verifier.verify.assert_called_once_with(
                    stage, "0.1.0", updater.hashlib.sha256(verifier.run.return_value).hexdigest()
                )

    def test_rejects_non_forward_update_before_touching_services(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "VERSION"
            path.write_text("0.1.0")
            with patch.object(updater, "protected", return_value=path):
                with patch.object(updater, "run") as run:
                    with self.assertRaisesRegex(ValueError, "новее"):
                        updater.update(SimpleNamespace(version="0.0.9"))
                    run.assert_not_called()


    def exercise_reuse(self, changed=None, failure=None, legacy_target=False, period_admission=False):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            sandbox = Path(tmp)
            # Model the production layout: the backup destination must be
            # outside all managed application/configuration/storage roots.
            root = sandbox / "opt" / "otkrytie"
            etc = sandbox / "etc" / "otkrytie"
            data = sandbox / "var" / "lib" / "otkrytie"
            history = sandbox / "var" / "lib" / "otkrytie-updates"
            current = root / "releases/0.1.0/app"
            boot = current.parent / "bootstrap"
            bundle = sandbox / "bundle"
            target_version = ("0.1.28" if period_admission else
                              ("0.1.1" if legacy_target else "0.1.4"))
            candidate = root / "releases" / target_version / "app"
            backup_dir = (root if changed == "backup" else sandbox) / "backups"
            for path in (etc, data, current / "node_modules/example",
                         boot / "dependencies", bundle / "v2/dependencies", backup_dir):
                path.mkdir(parents=True)
            sentinel = current / "node_modules/example/index.js"
            sentinel.write_text("installed dependency")
            (etc / "VERSION").write_text("0.1.0\n")
            (etc / "gateway.conf").write_bytes(b"old normal")
            stack.enter_context(patch.object(update_operation, "OWNER", os.getuid()))
            for relative in ("PLATFORM_VERSION", "plugin-profile.json", "dependencies/SHA256SUMS"):
                (boot / relative).write_text("pinned " + relative)
                (bundle / "v2" / relative).write_text(
                    "changed" if changed == relative else "pinned " + relative)
            (bundle / ".node-version").write_text("24.22.3\n")
            if period_admission:
                for name in ("school-model.py", "domain_period_inventory.py",
                             "school_period_migration.py", "period_migration_admission.py"):
                    (bundle / "v2" / name).write_text("signed synthetic " + name)
            for relative in updater.INERT_COMPONENTS:
                source = bundle / relative
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_bytes(("verified-" + relative).encode())
            if legacy_target:
                for relative in updater.INERT_COMPONENTS:
                    (bundle / relative).unlink()
            (root / "current").symlink_to(current)
            stack.enter_context(patch.object(updater, "INERT_SYSTEMD_DIRS", (sandbox / "systemd",)))
            stack.enter_context(patch.object(updater, "INERT_RUN_DIRECTORY", sandbox / "run"))
            for name, value in (("ROOT", root), ("ETC", etc), ("DATA", data), ("HISTORY", history)):
                stack.enter_context(patch.object(updater, name, value))
            records = stack.enter_context(patch.object(updater, "record"))
            stack.enter_context(patch.object(updater, "quiesce_admin_routes"))
            stack.enter_context(patch.object(updater, "ensure_start_guard"))
            stack.enter_context(patch.object(updater, "issue_start_permit"))
            stack.enter_context(patch.object(updater, "issue_rollback_start_permit"))
            start_permit = stack.enter_context(patch.object(
                updater, "start_with_permit",
                side_effect=lambda issue: (issue(), updater.run("systemctl", "start", updater.SERVICE))))
            if failure == "progress_log":
                def fail_progress(event, *args):
                    if event == "migrating":
                        raise OSError("synthetic progress append failure")
                records.side_effect = fail_progress
            auth = stack.enter_context(patch.object(updater, "session_from_login", return_value="synthetic.token"))
            if failure == "auth":
                auth.side_effect = ValueError("stale login")
            plan = {"old": b"old normal", "candidate": b"new normal",
                    "blocked_old": b"old blocked", "blocked_new": b"new blocked",
                    "host": "127.0.0.1", "port": 443, "certificate": b"synthetic"}
            stack.enter_context(patch.object(updater, "prepare_admin_routes", return_value=plan))
            if failure in ("begin_ambiguous", "foreign_target", "foreign_symlink"):
                real_begin = updater.begin_linked_operation
                def publish_then_fail(*args):
                    operation = real_begin(*args)
                    self.assertFalse(candidate.parent.exists())
                    if failure == "begin_ambiguous":
                        raise OSError("synthetic marker directory sync failure")
                    if failure == "foreign_target":
                        candidate.parent.mkdir()
                        (candidate.parent / "foreign").write_text("preserve")
                    else:
                        candidate.parent.symlink_to(sandbox / "foreign-destination")
                    return operation
                stack.enter_context(patch.object(updater, "begin_linked_operation", side_effect=publish_then_fail))
            def backup_check(directory):
                self.assertEqual((etc / "gateway.conf").read_bytes(), b"old blocked")
                self.assertEqual(update_operation.OperationStore(etc).read()["phase"], "isolated")
            stack.enter_context(patch.object(updater, "backup", side_effect=backup_check))
            seal = stack.enter_context(patch.object(updater, "seal_backup"))
            if failure == "seal":
                seal.side_effect = ValueError("backup seal failed")
            def activate(plan, *, maintenance=False):
                self.assertTrue(maintenance)
                (etc / "gateway.conf").write_bytes(plan["blocked_new"])
            def restore_routes(plan, *, maintenance=False):
                self.assertTrue(maintenance)
                (etc / "gateway.conf").write_bytes(plan["blocked_old"])
            stack.enter_context(patch.object(updater, "activate_admin_routes", side_effect=activate))
            stack.enter_context(patch.object(updater, "restore_admin_routes", side_effect=restore_routes))
            def restore_data(directory):
                self.assertEqual((etc / "gateway.conf").read_bytes(), b"old blocked")
                if failure == "restore":
                    raise OSError("restore failed")
            restore = stack.enter_context(patch.object(updater, "restore", side_effect=restore_data))
            readiness_calls = 0
            def ready_check(readiness):
                nonlocal readiness_calls
                readiness_calls += 1
                self.assertIn((etc / "gateway.conf").read_bytes(), (b"old blocked", b"new blocked"))
                if (readiness_calls == 1 and failure in ("migration", "restore")
                        or readiness_calls == 2 and failure == "period_restart"):
                    raise ValueError("startup failed")
            stack.enter_context(patch.object(updater, "ready", side_effect=ready_check))
            def probe(*args, expected_status=200, **kwargs):
                marker = update_operation.OperationStore(etc).read()
                if expected_status == 200:
                    self.assertIn(marker["phase"], ("committed", "rolled_back"))
                    if failure == "open":
                        raise ValueError("gateway reopening failed")
                else:
                    self.assertIn((etc / "gateway.conf").read_bytes(), (b"old blocked", b"new blocked"))
            stack.enter_context(patch.object(updater, "wait_for_gateway", side_effect=probe))
            stack.enter_context(patch.object(updater, "protected", side_effect=lambda p: p))
            stack.enter_context(patch.object(updater, "staged_bundle", return_value=bundle))
            admission_module = None
            if period_admission:
                profile = Path(__file__).with_name("plugin-profile.json").read_bytes()
                (boot / "plugin-profile.json").write_bytes(profile)
                (bundle / "v2/plugin-profile.json").write_bytes(profile)
                stack.enter_context(patch.object(updater, "require_signed_target_updater"))
                real_load_local = updater.load_local
                admission_module = SimpleNamespace(execute=Mock(return_value=True))
                def load_local(name):
                    if name == "period_migration_admission":
                        return admission_module
                    return real_load_local(name)
                stack.enter_context(patch.object(updater, "load_local", side_effect=load_local))
                if failure == "period_admission":
                    admission_module.execute.side_effect = ValueError("synthetic period admission refusal")
                elif failure == "period_no_evidence":
                    admission_module.execute.return_value = False
            original = tempfile.TemporaryDirectory
            def temporary(*args, **kwargs):
                if kwargs.get("dir") == "/root":
                    kwargs["dir"] = root
                return original(*args, **kwargs)
            stack.enter_context(patch.object(updater.tempfile, "TemporaryDirectory", side_effect=temporary))
            show_calls = 0
            def execute(*args, **kwargs):
                nonlocal show_calls
                if args[:2] == ("systemctl", "show"):
                    show_calls += 1
                    if (failure == "inert_conflict" and show_calls == 1) or (failure == "late_inert_conflict" and show_calls == 5):
                        return SimpleNamespace(returncode=0, stdout="LoadState=loaded\nActiveState=active\n")
                    return SimpleNamespace(returncode=0, stdout="LoadState=not-found\nActiveState=inactive\n")
                if args[0] == "cp":
                    self.assertEqual(args[:3], ("cp", "-a", "--reflink=auto"))
                    marker = update_operation.OperationStore(etc).read()
                    self.assertEqual(marker["phase"], "prepared")
                    if failure == "staging_interrupted":
                        Path(args[4]).mkdir()
                        (Path(args[4]) / "partial").write_text("retain")
                        raise OSError("synthetic interrupted copy")
                    shutil.copytree(args[3], args[4], symlinks=True)
                return SimpleNamespace(stdout="v24.22.2\n" if changed == "node" else "v24.22.3\n")
            run = stack.enter_context(patch.object(updater, "run", side_effect=execute))
            if period_admission:
                original_admission = admission_module.execute.side_effect
                def check_admission_order():
                    commands = [c.args for c in run.call_args_list]
                    model_calls = [i for i, cmd in enumerate(commands)
                                   if cmd[0] == "python3" and Path(cmd[1]).name == "school-model.py"]
                    self.assertEqual(len(model_calls), 1)
                    self.assertEqual(commands[-1], ("systemctl", "stop", updater.SERVICE))
                    self.assertLess(model_calls[0], len(commands) - 1)
                    self.assertEqual(start_permit.call_count, 1)
                    self.assertEqual(readiness_calls, 1)
                    self.assertEqual((etc / "gateway.conf").read_bytes(), b"old blocked")
                    self.assertEqual(update_operation.OperationStore(etc).read()["phase"], "migrating")
                    if original_admission is not None:
                        raise original_admission
                    return admission_module.execute.return_value
                admission_module.execute.side_effect = check_admission_order
            if failure == "publish_sync_ambiguous":
                actual_sync = updater.sync_directory
                def fail_after_publish(path):
                    if path == candidate.parent.parent and candidate.parent.is_dir():
                        raise OSError("synthetic publish directory sync failure")
                    return actual_sync(path)
                stack.enter_context(patch.object(updater, "sync_directory", side_effect=fail_after_publish))
            args = SimpleNamespace(version=target_version, backup_dir=backup_dir,
                                   initial_login=etc / "initial-login.txt", bundle=None,
                                   log_access=failure in ("log_access", "log_revoked"))
            if args.log_access:
                grants, tty = Mock(), io.StringIO()
                grants.create.return_value = "x"*43
                prepare = stack.enter_context(patch.object(updater, "prepare_log_access", return_value=(grants, tty)))
                def validate(session):
                    self.assertEqual(session, "synthetic.token")
                    self.assertIsNone(update_operation.OperationStore(etc).read())
                    if failure == "log_revoked":
                        raise ValueError("revoked session")
                stack.enter_context(patch.object(updater, "require_root", side_effect=validate))
                def create(operation):
                    marker = update_operation.OperationStore(etc).read()
                    self.assertEqual(marker["operation"], operation)
                    self.assertEqual(marker["phase"], "prepared")
                    self.assertEqual((etc / "gateway.conf").read_bytes(), b"old normal")
                    return "x"*43
                grants.create.side_effect = create
            if failure in ("inert_missing", "inert_symlink"):
                component = bundle / "v2/update_broker.py"
                component.unlink()
                if failure == "inert_symlink":
                    component.symlink_to(bundle / "v2/update_verify_web.py")
                with self.assertRaises((ValueError, OSError)):
                    updater.update(args)
                self.assertFalse(candidate.parent.exists())
                self.assertEqual((root / "current").resolve(), current)
                self.assertEqual((etc / "VERSION").read_text(), "0.1.0\n")
                self.assertFalse(any(call.args[0] in ("cp", "systemctl") for call in run.call_args_list))
                self.assertIsNone(update_operation.OperationStore(etc).read())
            elif failure == "inert_conflict":
                with self.assertRaisesRegex(ValueError, "systemd"):
                    updater.update(args)
                self.assertFalse(candidate.parent.exists())
                self.assertEqual((root / "current").resolve(), current)
                self.assertEqual((etc / "gateway.conf").read_bytes(), b"old normal")
                self.assertFalse(any(call.args[0] == "cp" or call.args[:2] in (("systemctl", "start"), ("systemctl", "stop")) for call in run.call_args_list))
            elif changed:
                expected = "отдельный каталог" if changed == "backup" else "миграция"
                with self.assertRaisesRegex(ValueError, expected):
                    updater.update(args)
                self.assertFalse(candidate.parent.exists())
                self.assertEqual((root / "current").resolve(), current)
                self.assertEqual((etc / "VERSION").read_text(), "0.1.0\n")
                if changed == "node":
                    run.assert_called_once_with("/opt/otkrytie-node/bin/node", "--version",
                                                capture_output=True, text=True)
                else:
                    run.assert_not_called()
            elif failure == "auth":
                with self.assertRaisesRegex(ValueError, "stale login"):
                    updater.update(args)
                self.assertIsNone(update_operation.OperationStore(etc).read())
                self.assertEqual((etc / "gateway.conf").read_bytes(), b"old normal")
                self.assertEqual((root / "current").resolve(), current)
                self.assertFalse(candidate.parent.exists())
                self.assertFalse(any(c.args[0] == "systemctl" and c.args[1] != "show" for c in run.call_args_list))
            elif failure == "log_revoked":
                with self.assertRaisesRegex(ValueError, "revoked session"):
                    updater.update(args)
                self.assertIsNone(update_operation.OperationStore(etc).read())
                grants.create.assert_not_called()
                self.assertEqual((etc / "gateway.conf").read_bytes(), b"old normal")
                self.assertFalse(any(c.args[0] == "systemctl" and c.args[1] != "show" for c in run.call_args_list))
            elif failure and failure not in ("progress_log", "log_access"):
                with self.assertRaises((ValueError, OSError)):
                    updater.update(args)
                marker = update_operation.OperationStore(etc).read()
                if failure in ("begin_ambiguous", "staging_interrupted", "foreign_target", "foreign_symlink", "publish_sync_ambiguous"):
                    self.assertEqual(marker["phase"], "prepared")
                    self.assertEqual((root / "current").resolve(), current)
                    self.assertEqual((etc / "gateway.conf").read_bytes(), b"old normal")
                    if failure == "begin_ambiguous":
                        self.assertFalse(candidate.parent.exists())
                    elif failure == "staging_interrupted":
                        stage = root / "releases" / (".otkrytie-stage-" + marker["operation"])
                        self.assertFalse(candidate.parent.exists())
                        self.assertEqual((stage / "app/partial").read_text(), "retain")
                    elif failure == "foreign_target":
                        self.assertEqual((candidate.parent / "foreign").read_text(), "preserve")
                    elif failure == "publish_sync_ambiguous":
                        self.assertTrue(candidate.is_dir())
                        self.assertFalse((root / "releases" / (".otkrytie-stage-" + marker["operation"])).exists())
                    else:
                        self.assertTrue(candidate.parent.is_symlink())
                    saved = list(backup_dir.glob("before-*/operation-id"))
                    self.assertEqual(len(saved), 1)
                    self.assertEqual(saved[0].read_text(), marker["operation"] + "\n")
                    restore.assert_not_called()
                elif failure == "seal":
                    self.assertIsNone(marker)
                    self.assertEqual((root / "current").resolve(), current)
                    self.assertEqual((etc / "gateway.conf").read_bytes(), b"old normal")
                    restore.assert_not_called()
                elif failure == "late_inert_conflict":
                    self.assertIsNone(marker)
                    self.assertEqual((root / "current").resolve(), current)
                    self.assertEqual((etc / "gateway.conf").read_bytes(), b"old normal")
                    self.assertFalse((boot / "units").exists())
                    restore.assert_not_called()
                elif failure in ("migration", "period_admission", "period_no_evidence", "period_restart"):
                    self.assertIsNone(marker)
                    self.assertEqual((root / "current").resolve(), current)
                    self.assertEqual((etc / "gateway.conf").read_bytes(), b"old normal")
                    self.assertFalse((boot / "update_broker.py").exists())
                    self.assertFalse((boot / "units").exists())
                    restore.assert_called_once()
                    self.assertEqual([c.args[0] for c in records.call_args_list],
                                     ["started", "isolated", "backed_up", "migrating", "rolling_back", "rolled_back"])
                    self.assertEqual((etc / "VERSION").read_text(), "0.1.0\n")
                    if period_admission:
                        admission_module.execute.assert_called_once_with()
                        self.assertEqual(readiness_calls, 3 if failure == "period_restart" else 2)
                        self.assertEqual(start_permit.call_count, 3 if failure == "period_restart" else 2)
                elif failure == "restore":
                    self.assertEqual(marker["phase"], "rollback_failed")
                    self.assertEqual((etc / "gateway.conf").read_bytes(), b"old blocked")
                    self.assertTrue(candidate.parent.exists())
                else:
                    self.assertEqual(marker["phase"], "committed")
                    self.assertEqual((root / "current").resolve(), candidate)
                    self.assertEqual((etc / "VERSION").read_text(), target_version + "\n")
                    self.assertEqual((etc / "gateway.conf").read_bytes(), b"new blocked")
                    restore.assert_not_called()
            else:
                updater.update(args)
                self.assertIsNone(update_operation.OperationStore(etc).read())
                self.assertEqual((etc / "gateway.conf").read_bytes(), b"new normal")
                self.assertEqual((root / "current").resolve(), candidate)
                self.assertEqual((etc / "VERSION").read_text(), target_version + "\n")
                new_boot = candidate.parent / "bootstrap"
                if legacy_target:
                    self.assertFalse((new_boot / "units").exists())
                    self.assertFalse((new_boot / "update_broker.py").exists())
                else:
                    for source, destination in updater.INERT_COMPONENTS.items():
                        self.assertEqual((new_boot / destination).read_bytes(), (bundle / source).read_bytes())
                        self.assertEqual((new_boot / destination).stat().st_mode & 0o777, 0o644)
                    self.assertEqual((new_boot / "units").stat().st_mode & 0o777, 0o755)
                self.assertFalse((boot / "update_broker.py").exists())
                copied = candidate / "node_modules/example/index.js"
                self.assertEqual(copied.read_text(), sentinel.read_text())
                copied.write_text("candidate change")
                self.assertEqual(sentinel.read_text(), "installed dependency")
                self.assertEqual([c.args[0] for c in records.call_args_list],
                                 ["started", "isolated", "backed_up", "migrating", "verified", "committed", "updated"])
                self.assertEqual(len({c.args[4] for c in records.call_args_list}), 1)
                restore.assert_not_called()
                if period_admission:
                    admission_module.execute.assert_called_once_with()
                    self.assertEqual(readiness_calls, 3)
                    self.assertEqual(start_permit.call_count, 2)
                if args.log_access:
                    prepare.assert_called_once()
                    grants.create.assert_called_once()
                    grants.revoke.assert_called_once_with(grants.create.call_args.args[0])
                    self.assertIn("x"*43, tty.getvalue())
                commands = [call.args[0] for call in run.call_args_list]
                self.assertEqual(commands[0], "/opt/otkrytie-node/bin/node")
                self.assertEqual(commands.count("cp"), 1)
                allowed = ("systemctl", "cp", "python3") if period_admission else ("systemctl", "cp")
                self.assertTrue(all(cmd in allowed for cmd in commands[1:]))

    def test_period_admission_success_uses_second_permit_and_readiness(self):
        self.exercise_reuse(period_admission=True)

    def test_period_admission_refusal_rolls_back_database_and_routes(self):
        self.exercise_reuse(failure="period_admission", period_admission=True)

    def test_period_admission_without_completion_evidence_rolls_back(self):
        self.exercise_reuse(failure="period_no_evidence", period_admission=True)

    def test_period_admission_restart_readiness_failure_rolls_back(self):
        self.exercise_reuse(failure="period_restart", period_admission=True)

    def test_legacy_target_without_inert_inventory_still_supported(self):
        self.exercise_reuse(legacy_target=True)

    def test_ambiguous_prepared_marker_retains_candidate_and_backup(self):
        self.exercise_reuse(failure="begin_ambiguous")

    def test_prepared_marker_precedes_staging_and_preserves_foreign_target(self):
        for failure in ("staging_interrupted", "foreign_target", "foreign_symlink", "publish_sync_ambiguous"):
            with self.subTest(failure=failure):
                self.exercise_reuse(failure=failure)

    def test_inert_service_conflicts_fail_closed(self):
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            base = Path(temp)
            paths = [base / "etc", base / "run-systemd", base / "vendor"]
            for directory in paths:
                directory.mkdir()
            run_dir = base / "run"
            run_dir.mkdir()
            stack.enter_context(patch.object(updater, "INERT_SYSTEMD_DIRS", tuple(paths)))
            stack.enter_context(patch.object(updater, "INERT_RUN_DIRECTORY", run_dir))
            query = stack.enter_context(patch.object(updater, "run", return_value=SimpleNamespace(
                returncode=0, stdout="LoadState=not-found\nActiveState=inactive\n")))
            updater.refuse_inert_service_conflicts()
            for directory in paths:
                for filename in ("otkrytie-update-verify.socket", "otkrytie-update-broker.service.d"):
                    conflict = directory / filename
                    conflict.symlink_to(directory / "missing")
                    with self.subTest(conflict=str(conflict)), self.assertRaises(ValueError):
                        updater.refuse_inert_service_conflicts()
                    conflict.unlink()
            conflict = run_dir / "otkrytie-update-verify.sock"
            conflict.symlink_to(run_dir / "missing")
            with self.assertRaises(ValueError):
                updater.refuse_inert_service_conflicts()
            conflict.unlink()
            for result in (SimpleNamespace(returncode=1, stdout=""),
                           SimpleNamespace(returncode=0, stdout="LoadState=loaded\nActiveState=inactive\n"),
                           SimpleNamespace(returncode=0, stdout="LoadState=not-found\n")):
                query.return_value = result
                with self.assertRaises(ValueError):
                    updater.refuse_inert_service_conflicts()

    def test_inert_inventory_rejects_each_missing_and_symlink_file(self):
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp)
            for name in updater.INERT_COMPONENTS:
                path = bundle / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(name.encode())
            for name in updater.INERT_COMPONENTS:
                path = bundle / name
                original = path.read_bytes()
                path.unlink()
                with self.subTest(name=name, case="missing"), self.assertRaises((ValueError, OSError)):
                    updater.read_inert_components(bundle)
                path.symlink_to("not-present")
                with self.subTest(name=name, case="symlink"), self.assertRaises((ValueError, OSError)):
                    updater.read_inert_components(bundle)
                path.unlink()
                path.write_bytes(original)

    def test_inert_destination_collision_is_refused_before_writing(self):
        with tempfile.TemporaryDirectory() as temp:
            boot = Path(temp)
            existing = boot / "update_broker.py"
            existing.write_text("foreign")
            inventory = {target: b"fixture" for target in updater.INERT_COMPONENTS.values()}
            with self.assertRaisesRegex(ValueError, "already exists"):
                updater.stage_inert_components(boot, inventory)
            self.assertEqual(existing.read_text(), "foreign")
            self.assertFalse((boot / "units").exists())

    def test_conflicts_before_copy_and_before_switch(self):
        for failure in ("inert_conflict", "late_inert_conflict"):
            with self.subTest(failure=failure):
                self.exercise_reuse(failure=failure)

    def test_inert_missing_or_symlink_refused_before_target_and_service_changes(self):
        for failure in ("inert_missing", "inert_symlink"):
            with self.subTest(failure=failure):
                self.exercise_reuse(failure=failure)

    def test_backup_seal_failure_prevents_migration(self):
        self.exercise_reuse(failure="seal")

    def test_restore_reconciliation_exhaustive_reachable_states(self):
        marker = {"phase": "rolling_back", "previous": "0.1.0", "target": "0.1.2"}
        expected = {
            ("storage_staged", "before_switch", "before_move"): "record_database_switch_intent",
            ("database_switch_pending", "before_switch", "before_move"): "switch_database",
            ("database_switch_pending", "after_switch", "before_move"): "acknowledge_database_switch",
            ("database_switched", "after_switch", "before_move"): "record_storage_move_intent",
            ("storage_move_pending", "after_switch", "before_move"): "move_old_storage",
            ("storage_move_pending", "after_switch", "between_moves"): "acknowledge_storage_move",
            ("storage_moved", "after_switch", "between_moves"): "record_storage_install_intent",
            ("storage_install_pending", "after_switch", "between_moves"): "install_restored_storage",
            ("storage_install_pending", "after_switch", "after_install"): "acknowledge_storage_install",
            ("storage_installed", "after_switch", "after_install"): "finalize_staging",
            ("complete", "after_switch", "after_install"): "verify_rollback_start_readiness",
        }
        for phase in (None, *updater.RESTORE_PHASES, "unexpected"):
            for database in ("before_switch", "after_switch", "unknown"):
                for storage in ("before_move", "between_moves", "after_install", "unknown"):
                    key = (phase, database, storage)
                    with self.subTest(key=key):
                        result = updater.plan_restore_reconciliation(
                            marker, integrity="verified",
                            progress={"availability": "available", "phase": phase},
                            resources={"availability": "available", "database": database, "storage": storage},
                            installed="0.1.0", active="0.1.0", gateway_matches=["previous_blocked"])
                        self.assertEqual(result["next_step"], expected.get(key))
                        self.assertEqual(result["assessment"], "explicit_reconciliation_candidate"
                                         if key in expected else "manual_review_required")
                        self.assertFalse(result["automatic_replay_allowed"])

    def test_restore_reconciliation_requires_all_safety_evidence(self):
        marker = {"phase": "rolling_back", "previous": "0.1.0", "target": "0.1.2"}
        valid = dict(integrity="verified",
                     progress={"availability": "available", "phase": "storage_install_pending"},
                     resources={"availability": "available", "database": "after_switch", "storage": "after_install"},
                     installed="0.1.0", active="0.1.0", gateway_matches=["previous_blocked"])
        for phase in ("rolling_back", "rollback_failed"):
            with self.subTest(marker=phase):
                result = updater.plan_restore_reconciliation(dict(marker, phase=phase), **valid)
                self.assertEqual(result["next_step"], "acknowledge_storage_install")
                self.assertFalse(result["automatic_replay_allowed"])
        for phase in ("prepared", "isolated", "backed_up", "migrating", "verified", "committed", "rolled_back"):
            self.assertIsNone(updater.plan_restore_reconciliation(dict(marker, phase=phase), **valid)["next_step"])
        for invalid in (
                dict(integrity="absent"), dict(integrity="invalid"),
                dict(progress={"availability": "invalid", "phase": "storage_install_pending"}),
                dict(resources={"availability": "unavailable", "database": "after_switch", "storage": "after_install"}),
                dict(active="0.1.2"), dict(installed="0.9.9"),
                dict(gateway_matches=["previous_normal"]), dict(gateway_matches=["candidate_blocked"]),
                dict(gateway_matches=["previous_blocked", "candidate_normal"]),
                dict(gateway_matches="previous_blocked"), dict(gateway_matches=[])):
            with self.subTest(invalid=invalid):
                result = updater.plan_restore_reconciliation(marker, **dict(valid, **invalid))
                self.assertEqual(result, {"assessment": "manual_review_required", "next_step": None,
                                          "automatic_replay_allowed": False})
        result = updater.plan_restore_reconciliation(marker, **dict(valid, installed="0.1.2"))
        self.assertEqual(result["next_step"], "acknowledge_storage_install")

    def exercise_restore_reconcile_preflight(self, active_service=False, active_gateway=True, active_admin=False):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            base = Path(tmp)
            etc, root, backup = (base / name for name in ("etc", "root", "backup"))
            for directory in (etc, root, backup):
                directory.mkdir()
            previous = root / "releases/0.1.0/app"
            previous.mkdir(parents=True)
            (root / "current").symlink_to(previous)
            marker = {"schema": 1, "operation": "a"*32, "previous": "0.1.0",
                      "target": "0.1.2", "phase": "rollback_failed",
                      "old_config_sha256": "b"*64, "new_config_sha256": "c"*64}
            store = Mock()
            store.read.return_value = marker
            report = {"restore_reconciliation": {"assessment": "explicit_reconciliation_candidate",
                                                  "next_step": "record_database_switch_intent"}}
            settings = (443, 13000, etc, Path("/run/test"), "127.0.0.1", True, False)
            normal, blocked = b"previous-normal", b"previous-blocked"
            cert = etc / "tls.crt"
            for name, value in (("ETC", etc), ("ROOT", root)):
                stack.enter_context(patch.object(updater, name, value))
            stack.enter_context(patch.object(updater, "protected", side_effect=lambda p: Path(p)))
            stack.enter_context(patch.object(updater, "OperationStore", return_value=store))
            stack.enter_context(patch.object(updater, "inspect_recovery", return_value=report))
            stack.enter_context(patch.object(updater, "verify_backup"))
            def read(path, limit):
                path = Path(path)
                if path == backup / "previous-gateway.conf":
                    return normal
                if path == etc / "gateway.conf":
                    return blocked
                if path == etc / "VERSION":
                    return b"0.1.0\n"
                if path == cert:
                    return b"certificate"
                raise AssertionError(path)
            stack.enter_context(patch.object(updater, "read_recovery_file", side_effect=read))
            stack.enter_context(patch.object(updater, "read_gateway",
                return_value=(None, "127.0.0.1", settings, cert)))
            stack.enter_context(patch.object(updater, "render", return_value=blocked.decode("ascii")))
            stack.enter_context(patch.object(updater, "leaf_der", return_value=b"pinned"))
            stack.enter_context(patch.object(updater, "verify_previous_admin_inventory", return_value=(True, False, False)))
            stopped_groups = []
            stack.enter_context(patch.object(updater, "stop_admin_group",
                side_effect=lambda group: stopped_groups.append(group)))
            stack.enter_context(patch.object(updater, "verify_installed_start_guard"))
            stack.enter_context(patch.object(updater, "require_no_start_permit"))
            gateway_probe = stack.enter_context(patch.object(updater, "wait_for_gateway"))
            stack.enter_context(patch.object(updater, "restore_state",
                return_value={"phase": "storage_staged"}))
            stack.enter_context(patch.object(updater, "inspect_restore_resources",
                return_value={"availability": "available", "database": "before_switch", "storage": "before_move"}))
            def systemctl(*args, **kwargs):
                unit = args[-1]
                if unit == updater.GATEWAY:
                    return SimpleNamespace(returncode=0 if active_gateway else 3)
                group = next((item for item in updater.ADMIN_UNITS if unit in item), None)
                loaded = unit == updater.SERVICE or group == updater.ADMIN_UNITS[0]
                running = active_service if unit == updater.SERVICE else (
                    active_admin and loaded and group not in stopped_groups)
                return SimpleNamespace(returncode=0, stdout=(
                    "LoadState=" + ("loaded" if loaded else "not-found") + "\nActiveState="
                    + ("active" if running else "inactive") + "\n"))
            stack.enter_context(patch.object(updater, "run", side_effect=systemctl))
            result = updater.prepare_restore_reconciliation(marker["operation"], backup)
            gateway_probe.assert_called_once()
            self.assertEqual(result[-1], "record_database_switch_intent")
            self.assertEqual(stopped_groups, [updater.ADMIN_UNITS[0]])

    def test_restore_reconcile_preflight_requires_quiesced_services_and_blocked_gateway(self):
        self.exercise_restore_reconcile_preflight()

    def test_restore_reconcile_preflight_refuses_running_application(self):
        with self.assertRaisesRegex(ValueError, "Unit is not confirmed stopped"):
            self.exercise_restore_reconcile_preflight(active_service=True)

    def test_restore_reconcile_preflight_refuses_down_gateway(self):
        with self.assertRaisesRegex(ValueError, "Blocked gateway must be active"):
            self.exercise_restore_reconcile_preflight(active_gateway=False)

    def test_restore_reconcile_preflight_stops_verified_active_admin_units(self):
        self.exercise_restore_reconcile_preflight(active_admin=True)

    def test_restore_reconcile_journal_steps_are_sequential_and_data_free(self):
        backup = Path("/synthetic/backup")
        marker = {"phase": "rollback_failed", "operation": "a"*32}
        cases = (
            ("record_database_switch_intent", "storage_staged", "before_switch", "before_move",
             "storage_staged", "database_switch_pending", "switch_database"),
            ("acknowledge_database_switch", "database_switch_pending", "after_switch", "before_move",
             "database_switch_pending", "database_switched", "record_storage_move_intent"),
            ("record_storage_move_intent", "database_switched", "after_switch", "before_move",
             "database_switched", "storage_move_pending", "move_old_storage"),
            ("acknowledge_storage_move", "storage_move_pending", "after_switch", "between_moves",
             "storage_move_pending", "storage_moved", "record_storage_install_intent"),
            ("record_storage_install_intent", "storage_moved", "after_switch", "between_moves",
             "storage_moved", "storage_install_pending", "install_restored_storage"),
            ("acknowledge_storage_install", "storage_install_pending", "after_switch", "after_install",
             "storage_install_pending", "storage_installed", "finalize_staging"),
        )
        for action, phase, database, storage, expected, next_phase, next_step in cases:
            with self.subTest(action=action), ExitStack() as stack:
                advance = stack.enter_context(patch.object(updater, "advance_restore"))
                sync = stack.enter_context(patch.object(updater, "sync_directory"))
                stack.enter_context(patch.object(updater, "protected", side_effect=lambda path: path))
                result = updater.apply_restore_reconciliation_step(
                    backup, marker, {"phase": phase},
                    {"database": database, "storage": storage}, action)
                advance.assert_called_once_with(backup, marker, expected, next_phase)
                self.assertFalse(result["data_mutated"])
                self.assertEqual(result["next_step"], next_step)
                if action == "acknowledge_storage_move":
                    sync.assert_called_once_with(updater.DATA)
                elif action == "acknowledge_storage_install":
                    self.assertEqual(sync.call_count, 2)
                else:
                    sync.assert_not_called()

    def test_restore_ack_does_not_advance_after_directory_sync_failure(self):
        with patch.object(updater, "sync_directory", side_effect=OSError("sync failed")), \
             patch.object(updater, "advance_restore") as advance:
            with self.assertRaisesRegex(OSError, "sync failed"):
                updater.apply_restore_reconciliation_step(
                    Path("/backup"), {"operation": "a"*32}, {"phase": "storage_move_pending"},
                    {"database": "after_switch", "storage": "between_moves"}, "acknowledge_storage_move")
            advance.assert_not_called()

    def test_restore_stopped_unit_requires_exact_systemd_evidence(self):
        for code, output, allow_absent, allowed in (
            (0, "LoadState=loaded\nActiveState=inactive\n", False, True),
            (0, "LoadState=loaded\nActiveState=failed\n", False, True),
            (0, "LoadState=loaded\nActiveState=activating\n", False, False),
            (0, "LoadState=loaded\nActiveState=deactivating\n", False, False),
            (1, "", False, False),
            (1, "LoadState=loaded\nActiveState=inactive\n", False, False),
            (0, "LoadState=not-found\nActiveState=inactive\n", False, False),
            (1, "LoadState=not-found\nActiveState=inactive\n", True, True),
            (0, "LoadState=loaded\nActiveState=inactive\n", True, False),
            (0, "LoadState=loaded\nActiveState=inactive\nActiveState=active\n", False, False),
        ):
            with self.subTest(code=code, output=output, absent=allow_absent), \
                 patch.object(updater, "run", return_value=SimpleNamespace(returncode=code, stdout=output)):
                if allowed:
                    updater.require_stopped_unit("synthetic.service", allow_absent=allow_absent)
                else:
                    with self.assertRaises(ValueError):
                        updater.require_stopped_unit("synthetic.service", allow_absent=allow_absent)

    def test_restore_reconcile_database_switch_is_identity_checked_and_atomic(self):
        backup = Path("/synthetic/backup")
        marker = {"phase": "rollback_failed", "operation": "a"*32}
        resources = {"database": "before_switch", "storage": "before_move"}
        with ExitStack() as stack:
            require = stack.enter_context(patch.object(updater, "require_restore_resources"))
            observe = stack.enter_context(patch.object(updater, "inspect_restore_resources",
                return_value={"availability": "available", "database": "after_switch", "storage": "before_move"}))
            postgres = stack.enter_context(patch.object(updater, "postgres", side_effect=[
                SimpleNamespace(stdout="0"), SimpleNamespace(stdout="")]))
            result = updater.apply_restore_reconciliation_step(
                backup, marker, {"phase": "database_switch_pending"}, resources, "switch_database")
        require.assert_called_once_with(backup, marker, "before_switch", "before_move")
        self.assertIn("pg_stat_activity", postgres.call_args_list[0].args[-1])
        self.assertIn("BEGIN; ALTER DATABASE otkrytie RENAME TO otkrytie_failed", postgres.call_args_list[1].args[-1])
        self.assertEqual(result["next_step"], "acknowledge_database_switch")
        self.assertTrue(result["data_mutated"])
        observe.assert_called_once_with(backup, marker)

    def test_restore_reconcile_database_switch_refuses_live_sessions(self):
        with patch.object(updater, "require_restore_resources"), \
             patch.object(updater, "postgres", return_value=SimpleNamespace(stdout="1")) as postgres:
            with self.assertRaisesRegex(ValueError, "sessions remain"):
                updater.apply_restore_reconciliation_step(
                    Path("/backup"), {"operation": "a"*32},
                    {"phase": "database_switch_pending"},
                    {"database": "before_switch", "storage": "before_move"}, "switch_database")
            postgres.assert_called_once()

    def test_restore_reconcile_storage_moves_use_operation_paths(self):
        marker = {"phase": "rollback_failed", "operation": "a"*32}
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            base = Path(tmp)
            data = base / "data"
            data.mkdir()
            stack.enter_context(patch.object(updater, "DATA", data))
            stack.enter_context(patch.object(updater, "require_restore_resources"))
            stack.enter_context(patch.object(updater, "inspect_restore_resources",
                return_value={"availability": "available", "database": "after_switch", "storage": "between_moves"}))
            (data / "storage").mkdir()
            result = updater.apply_restore_reconciliation_step(
                base / "backup", marker, {"phase": "storage_move_pending"},
                {"database": "after_switch", "storage": "before_move"}, "move_old_storage")
            self.assertFalse((data / "storage").exists())
            self.assertTrue((data / "storage.failed").is_dir())
            self.assertEqual(result["next_step"], "acknowledge_storage_move")

    def test_restore_reconcile_installs_only_captured_staging_tree(self):
        marker = {"phase": "rollback_failed", "operation": "a"*32}
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            base = Path(tmp)
            data = base / "data"
            data.mkdir()
            stage = base / (".otkrytie-restore-" + marker["operation"])
            stage.mkdir(mode=0o700)
            (stage / "storage").mkdir()
            (data / "storage.failed").mkdir()
            stack.enter_context(patch.object(updater, "DATA", data))
            stack.enter_context(patch.object(updater, "require_restore_resources"))
            stack.enter_context(patch.object(updater, "inspect_restore_resources",
                return_value={"availability": "available", "database": "after_switch", "storage": "after_install"}))
            result = updater.apply_restore_reconciliation_step(
                base / "backup", marker, {"phase": "storage_install_pending"},
                {"database": "after_switch", "storage": "between_moves"}, "install_restored_storage")
            self.assertTrue((data / "storage").is_dir())
            self.assertFalse((stage / "storage").exists())
            self.assertTrue((data / "storage.failed").is_dir())
            self.assertEqual(result["next_step"], "acknowledge_storage_install")

    def test_restore_reconcile_finalizes_only_empty_operation_staging(self):
        marker = {"phase": "rollback_failed", "operation": "a"*32}
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            base = Path(tmp)
            data = base / "data"
            data.mkdir()
            stage = base / (".otkrytie-restore-" + marker["operation"])
            stage.mkdir(mode=0o700)
            stack.enter_context(patch.object(updater, "DATA", data))
            stack.enter_context(patch.object(updater, "BACKUP_OWNER", os.getuid()))
            stack.enter_context(patch.object(updater, "protected", side_effect=lambda p: p.resolve(strict=True)))
            advance = stack.enter_context(patch.object(updater, "advance_restore"))
            stack.enter_context(patch.object(updater, "require_restore_resources"))
            result = updater.apply_restore_reconciliation_step(
                base / "backup", marker, {"phase": "storage_installed"},
                {"database": "after_switch", "storage": "after_install"}, "finalize_staging")
            self.assertFalse(stage.exists())
            advance.assert_called_once_with(base / "backup", marker, "storage_installed", "complete")
            self.assertEqual(result["restore_phase"], "complete")

    def test_restore_reconcile_refuses_nonempty_staging(self):
        marker = {"phase": "rollback_failed", "operation": "a"*32}
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            base = Path(tmp)
            data = base / "data"
            data.mkdir()
            stage = base / (".otkrytie-restore-" + marker["operation"])
            stage.mkdir(mode=0o700)
            (stage / "unexpected").write_text("keep")
            stack.enter_context(patch.object(updater, "DATA", data))
            stack.enter_context(patch.object(updater, "BACKUP_OWNER", os.getuid()))
            stack.enter_context(patch.object(updater, "protected", side_effect=lambda p: p.resolve(strict=True)))
            advance = stack.enter_context(patch.object(updater, "advance_restore"))
            stack.enter_context(patch.object(updater, "require_restore_resources"))
            with self.assertRaisesRegex(ValueError, "empty protected directory"):
                updater.apply_restore_reconciliation_step(
                    base / "backup", marker, {"phase": "storage_installed"},
                    {"database": "after_switch", "storage": "after_install"}, "finalize_staging")
            advance.assert_not_called()

    def test_complete_reconciled_rollback_never_replays_data(self):
        for initial, failure in (
                ("rolling_back", None), ("rollback_failed", None),
                ("rollback_failed", "startup"), ("rolling_back", "reopen"),
                ("rolling_back", "incomplete")):
            with self.subTest(initial=initial, failure=failure), tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
                base = Path(tmp)
                etc, backup = base / "etc", base / "backup"
                etc.mkdir()
                backup.mkdir()
                normal, blocked = b"previous-normal", b"previous-blocked"
                cert = etc / "tls.crt"
                settings = (443, 13000, etc, Path("/run/test"), "127.0.0.1", True, False)
                stack.enter_context(patch.object(updater, "ETC", etc))
                stack.enter_context(patch.object(updater, "protected", side_effect=lambda p: p))
                stack.enter_context(patch.object(update_operation, "OWNER", os.getuid()))
                store = update_operation.OperationStore(etc)
                operation = store.begin("0.1.0", "0.1.2", normal, b"candidate")
                store.advance(operation, "prepared", "rolling_back")
                if initial == "rollback_failed":
                    store.advance(operation, "rolling_back", "rollback_failed")
                marker = store.read()
                prepare = stack.enter_context(patch.object(updater, "prepare_restore_reconciliation",
                    return_value=(marker, backup, {"phase": "complete"}, {},
                                  "verify_rollback_start_readiness")))
                if failure == "incomplete":
                    prepare.side_effect = ValueError("Restore reconciliation is not complete")
                check = stack.enter_context(patch.object(updater, "check_rollback_start_readiness"))
                def read(path, limit):
                    if path == backup / "previous-gateway.conf":
                        return normal
                    if path == etc / "gateway.conf":
                        return blocked
                    if path == cert:
                        return b"certificate"
                    raise AssertionError(path)
                stack.enter_context(patch.object(updater, "read_recovery_file", side_effect=read))
                stack.enter_context(patch.object(updater, "read_gateway",
                    return_value=(None, "127.0.0.1", settings, cert)))
                stack.enter_context(patch.object(updater, "render", return_value=blocked.decode("ascii")))
                stack.enter_context(patch.object(updater, "leaf_der", return_value=b"pinned"))
                stack.enter_context(patch.object(updater, "verify_previous_admin_inventory",
                    return_value=(True, False, False)))
                stack.enter_context(patch.object(updater, "require_no_start_permit"))
                issue = stack.enter_context(patch.object(updater, "issue_rollback_start_permit"))
                def guarded_start(callback):
                    self.assertEqual(store.read()["phase"], "rolling_back")
                    self.assertEqual((etc / "VERSION").read_text().strip(), "0.1.0")
                    callback()
                start = stack.enter_context(patch.object(updater, "start_with_permit", side_effect=guarded_start))
                ready = stack.enter_context(patch.object(updater, "ready"))
                if failure == "startup":
                    ready.side_effect = ValueError("not ready")
                stack.enter_context(patch.object(updater, "load_local"))
                run = stack.enter_context(patch.object(updater, "run"))
                stop_admin = stack.enter_context(patch.object(updater, "stop_admin_group"))
                stack.enter_context(patch.object(updater, "probe_admin_routes"))
                stack.enter_context(patch.object(updater, "wait_for_gateway"))
                stack.enter_context(patch.object(updater, "record_phase"))
                stack.enter_context(patch.object(updater, "record"))
                restore = stack.enter_context(patch.object(updater, "restore"))
                postgres = stack.enter_context(patch.object(updater, "postgres"))
                def finish(*args, **kwargs):
                    self.assertEqual(store.read()["phase"], "rolled_back")
                    self.assertFalse(kwargs["committed"])
                    if failure == "reopen":
                        raise ValueError("reopen failed")
                finish_gateway = stack.enter_context(patch.object(updater, "finish_gateway", side_effect=finish))
                if failure:
                    with self.assertRaises(ValueError):
                        updater.complete_reconciled_rollback(operation, backup)
                else:
                    updater.complete_reconciled_rollback(operation, backup)
                prepare.assert_called_once_with(operation, backup, required_action="verify_rollback_start_readiness")
                restore.assert_not_called()
                postgres.assert_not_called()
                if failure == "incomplete":
                    start.assert_not_called()
                    check.assert_not_called()
                    finish_gateway.assert_not_called()
                    self.assertEqual(store.read()["phase"], initial)
                elif failure == "startup":
                    self.assertEqual(store.read()["phase"], "rollback_failed")
                    run.assert_called_with("systemctl", "stop", updater.SERVICE)
                    stop_admin.assert_called_once_with(updater.ADMIN_UNITS[0])
                    finish_gateway.assert_not_called()
                else:
                    self.assertEqual(store.read()["phase"], "rolled_back")
                    finish_gateway.assert_called_once()
                if failure != "incomplete":
                    issue.assert_called_once_with(backup, migration_started=True)

    def test_restore_reconcile_final_readiness_does_not_start_application(self):
        marker = {"phase": "rollback_failed", "operation": "a"*32}
        with ExitStack() as stack:
            check = stack.enter_context(patch.object(updater, "check_rollback_start_readiness"))
            stack.enter_context(patch.object(updater, "prepare_restore_reconciliation",
                return_value=(marker, Path("/backup"), {"phase": "complete"},
                              {"database": "after_switch", "storage": "after_install"},
                              "verify_rollback_start_readiness")))
            run = stack.enter_context(patch.object(updater, "run"))
            result = updater.reconcile_restore(marker["operation"], Path("/backup"))
        check.assert_called_once_with(Path("/backup"), marker, migration_started=True)
        run.assert_not_called()
        self.assertTrue(result["restore_complete"])
        self.assertFalse(result["application_started"])
        self.assertEqual(result["next_step"], "complete_rollback")
        self.assertFalse(result["next_invocation_required"])

    def test_restore_resource_classification_requires_matching_identities(self):
        identity = {"old_database": 101, "restored_database": 102,
                    "old_storage": [1,10], "restored_storage": [1,11]}
        for db, storage, expected in (
            ((101,102,None), ([1,10],None,[1,11]), ("before_switch","before_move")),
            ((102,None,101), (None,[1,10],[1,11]), ("after_switch","between_moves")),
            ((102,None,101), ([1,11],[1,10],None), ("after_switch","after_install")),
            ((103,None,101), ([1,99],[1,10],None), ("unknown","unknown")),
        ):
            actual = updater.classify_restore_resources(identity, {
                "databases":dict(zip(updater.RESTORE_DATABASES,db)),
                "storage":dict(zip(("live","failed","staged"),storage))})
            self.assertEqual((actual["database"],actual["storage"]),expected)
            self.assertFalse(actual["automatic_replay_allowed"])

    def test_restore_identity_bound_to_operation_and_real_directory_renames(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            base = Path(tmp)
            data, backup = base / "data", base / "backup"
            marker = {"schema":1,"operation":"a"*32,"previous":"0.1.0","target":"0.1.2",
                      "phase":"rolling_back","old_config_sha256":"b"*64,"new_config_sha256":"c"*64}
            stage = base / (".otkrytie-restore-" + marker["operation"])
            (data / "storage").mkdir(parents=True)
            stage.mkdir(mode=0o700)
            (stage / "storage").mkdir()
            backup.mkdir()
            (backup / "operation-id").write_text(marker["operation"]+"\n")
            stack.enter_context(patch.object(updater, "DATA", data))
            stack.enter_context(patch.object(updater, "BACKUP_OWNER", os.getuid()))
            stack.enter_context(patch.object(updater, "protected", side_effect=lambda p:p.resolve(strict=True)))
            postgres = stack.enter_context(patch.object(updater, "postgres",
                return_value=SimpleNamespace(stdout="otkrytie|101\notkrytie_restore|102\n")))
            updater.capture_restore_identity(backup, marker)
            self.assertEqual((backup / updater.RESTORE_IDENTITY).stat().st_mode & 0o777,0o600)
            actual = updater.inspect_restore_resources(backup,marker)
            self.assertEqual((actual["database"],actual["storage"]),("before_switch","before_move"))
            postgres.return_value.stdout = "otkrytie|102\notkrytie_failed|101\n"
            (data / "storage").rename(data / "storage.failed")
            self.assertEqual(updater.inspect_restore_resources(backup,marker)["storage"],"between_moves")
            (stage / "storage").rename(data / "storage")
            self.assertEqual(updater.inspect_restore_resources(backup,marker)["storage"],"after_install")
            self.assertEqual(updater.inspect_restore_resources(backup,dict(marker,target="0.1.3"))["availability"],"invalid")
            with self.assertRaises(ValueError):
                updater.capture_restore_identity(backup,marker)
            self.assertTrue(all(c.args[0]=="psql" and "SELECT datname, oid" in c.args[-1]
                                for c in postgres.call_args_list))

    def test_restore_progress_is_operation_bound_and_strict(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            directory = Path(tmp)
            stack.enter_context(patch.object(updater, "protected", side_effect=lambda p:p.resolve(strict=True)))
            stack.enter_context(patch.object(updater, "BACKUP_OWNER", os.getuid()))
            marker = {"schema":1,"operation":"a"*32,"previous":"0.1.0","target":"0.1.2",
                      "phase":"rolling_back","old_config_sha256":"b"*64,"new_config_sha256":"c"*64}
            (directory / "operation-id").write_text(marker["operation"]+"\n")
            self.assertIsNone(updater.restore_state(directory, marker))
            updater.advance_restore(directory, marker, None, "prepared")
            self.assertEqual(updater.restore_state(directory, marker)["phase"], "prepared")
            with self.assertRaises(ValueError):
                updater.advance_restore(directory, marker, None, "prepared")
            with self.assertRaises(ValueError):
                updater.advance_restore(directory, marker, "prepared", "database_switched")
            with self.assertRaises(ValueError):
                updater.restore_state(directory, dict(marker, target="0.1.3"))
            for before, after in zip(updater.RESTORE_PHASES, updater.RESTORE_PHASES[1:]):
                updater.advance_restore(directory, marker, before, after)
            self.assertEqual(updater.restore_state(directory, marker)["phase"], "complete")
            state = directory / updater.RESTORE_STATE
            state.write_text('{"schema":1,"schema":1}')
            with self.assertRaises(ValueError):
                updater.restore_state(directory, marker)

    def test_restore_switch_failure_preserves_staged_storage_and_pending_state(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            base = Path(tmp)
            data, backup = base / "data", base / "backup"
            (data / "storage").mkdir(parents=True)
            backup.mkdir()
            (data / "storage/old").write_bytes(b"old")
            marker = {"schema":1,"operation":"a"*32,"previous":"0.1.0","target":"0.1.2",
                      "phase":"rolling_back","old_config_sha256":"b"*64,"new_config_sha256":"c"*64}
            (backup / "operation-id").write_text(marker["operation"]+"\n")
            (backup / "database.dump").write_bytes(b"synthetic")
            stack.enter_context(patch.object(updater, "DATA", data))
            stack.enter_context(patch.object(updater, "BACKUP_OWNER", os.getuid()))
            stack.enter_context(patch.object(updater, "protected", side_effect=lambda p:p))
            store = stack.enter_context(patch.object(updater, "OperationStore"))
            store.return_value.read.return_value = marker
            stack.enter_context(patch.object(updater, "verify_backup"))
            stack.enter_context(patch.object(updater, "validate_storage_archive"))
            def postgres(command, *args, **kwargs):
                if command == "psql":
                    raise OSError("synthetic ambiguous database commit")
            stack.enter_context(patch.object(updater, "postgres", side_effect=postgres))
            capture = stack.enter_context(patch.object(updater, "capture_restore_identity"))
            def extract(*args, **kwargs):
                path = Path(args[2]) / "storage"
                path.mkdir()
                (path / "new").write_bytes(b"new")
            stack.enter_context(patch.object(updater, "run", side_effect=extract))
            with self.assertRaisesRegex(OSError, "ambiguous"):
                updater.restore(backup)
            stage = base / (".otkrytie-restore-" + marker["operation"])
            self.assertEqual((stage / "storage/new").read_bytes(), b"new")
            self.assertEqual((data / "storage/old").read_bytes(), b"old")
            self.assertEqual(updater.restore_state(backup, marker)["phase"], "database_switch_pending")
            capture.assert_called_once_with(backup, marker)
            with self.assertRaisesRegex(ValueError, "manual review"):
                updater.restore(backup)

    def test_storage_archive_rejects_unsafe_members_before_extract(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(updater, "protected", side_effect=lambda p:p):
            archive = Path(tmp) / "storage.tar"
            def write(members):
                with tarfile.open(archive, "w") as out:
                    for name, kind, mode in members:
                        info = tarfile.TarInfo(name)
                        info.type = kind
                        info.mode = mode
                        if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                            info.linkname = "../outside"
                        out.addfile(info)
            root = ("storage", tarfile.DIRTYPE, 0o750)
            good = [root, ("storage/папка", tarfile.DIRTYPE, 0o750),
                    ("storage/папка/file", tarfile.REGTYPE, 0o640)]
            write(good)
            self.assertEqual(updater.validate_storage_archive(archive), 3)
            for bad in ([root, ("storage/../outside", tarfile.REGTYPE, 0o640)],
                        [root, ("/storage/file", tarfile.REGTYPE, 0o640)],
                        [root, ("storage/link", tarfile.SYMTYPE, 0o777)],
                        [root, ("storage/link", tarfile.LNKTYPE, 0o640)],
                        [root, ("storage/fifo", tarfile.FIFOTYPE, 0o640)],
                        [root, ("storage/suid", tarfile.REGTYPE, 0o4640)],
                        [root, ("storage/file", tarfile.REGTYPE, 0o640),
                         ("storage/file/child", tarfile.REGTYPE, 0o640)],
                        [root, ("storage/missing/child", tarfile.REGTYPE, 0o640)],
                        [root, root]):
                write(bad)
                with self.subTest(members=bad), self.assertRaises(ValueError):
                    updater.validate_storage_archive(archive)

    def test_restore_rejects_unsafe_storage_before_database_creation(self):
        marker = {"phase":"rolling_back"}
        with patch.object(updater, "protected", side_effect=lambda p:p), \
             patch.object(updater, "OperationStore") as store, \
             patch.object(updater, "verify_backup"), \
             patch.object(updater, "validate_storage_archive", side_effect=ValueError("unsafe archive")), \
             patch.object(updater, "postgres") as postgres, patch.object(updater, "run") as run:
            store.return_value.read.return_value = marker
            with self.assertRaisesRegex(ValueError, "unsafe archive"):
                updater.restore(Path("/synthetic/backup"))
            postgres.assert_not_called()
            run.assert_not_called()

    def test_backup_manifest_integrity_and_operation_binding(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            directory = Path(tmp)
            stack.enter_context(patch.object(updater, "protected", side_effect=lambda p:p.resolve(strict=True)))
            stack.enter_context(patch.object(updater, "BACKUP_OWNER", os.getuid()))
            marker = {"schema":1,"operation":"a"*32,"previous":"0.1.0","target":"0.1.2",
                      "phase":"isolated","old_config_sha256":"b"*64,"new_config_sha256":"c"*64}
            (directory / "operation-id").write_text(marker["operation"] + "\n")
            for name in updater.BACKUP_FILES:
                path = directory / name
                path.write_bytes(b"synthetic backup " + name.encode())
                path.chmod(0o600)
            updater.seal_backup(directory, marker)
            manifest = directory / updater.BACKUP_MANIFEST
            self.assertEqual(manifest.stat().st_mode & 0o777, 0o600)
            self.assertTrue(updater.verify_backup(directory, dict(marker, phase="rolling_back")))
            with self.assertRaisesRegex(ValueError, "already exists"):
                updater.seal_backup(directory, marker)
            with self.assertRaisesRegex(ValueError, "identity"):
                updater.verify_backup(directory, dict(marker, target="0.1.3"))
            path = directory / "database.dump"
            original = path.read_bytes()
            path.write_bytes(b"x"*len(original))
            with self.assertRaisesRegex(ValueError, "integrity"):
                updater.verify_backup(directory, marker)
            path.write_bytes(original)
            path.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "Unprotected"):
                updater.verify_backup(directory, marker)
            path.chmod(0o600)
            manifest.write_text('{"schema":1,"schema":1}')
            with self.assertRaisesRegex(ValueError, "manifest"):
                updater.verify_backup(directory, marker)

    def test_restore_refuses_bad_backup_before_postgres_or_storage(self):
        marker = {"phase":"rolling_back"}
        with patch.object(updater, "protected", side_effect=lambda p:p), \
             patch.object(updater, "OperationStore") as store, \
             patch.object(updater, "verify_backup", side_effect=ValueError("integrity mismatch")) as verify, \
             patch.object(updater, "postgres") as postgres, patch.object(updater, "run") as run:
            store.return_value.read.return_value = marker
            with self.assertRaisesRegex(ValueError, "integrity"):
                updater.restore(Path("/synthetic/backup"))
            verify.assert_called_once_with(Path("/synthetic/backup"), marker)
            postgres.assert_not_called()
            run.assert_not_called()

    def test_same_contract_reuses_dependencies_without_package_manager(self):
        self.exercise_reuse()

    def test_progress_append_failure_does_not_rollback(self):
        self.exercise_reuse(failure="progress_log")

    def test_log_access_issued_after_fresh_root_and_marker(self):
        self.exercise_reuse(failure="log_access")

    def test_revoked_root_cannot_issue_log_access(self):
        self.exercise_reuse(failure="log_revoked")

    def test_stale_login_refused_before_service_stop(self):
        self.exercise_reuse(failure="auth")

    def test_startup_failure_restores_data_before_reopening(self):
        self.exercise_reuse(failure="migration")

    def test_rollback_failure_keeps_closed_gateway_and_marker(self):
        self.exercise_reuse(failure="restore")

    def test_post_commit_reopening_failure_never_restores_old_data(self):
        self.exercise_reuse(failure="open")

    def test_recovery_inspection_classifies_without_service_or_data_changes(self):
        from gateway import config
        from maintenance_gateway import render
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            base = Path(tmp)
            etc, root, backup = (base / name for name in ("etc", "app", "backup"))
            for p in (etc, root, backup):
                p.mkdir()
            active = root / "releases/0.1.0/app"
            active.mkdir(parents=True)
            (root / "current").symlink_to(active)
            (etc / "VERSION").write_text("0.1.0\n")
            (etc / "tls.crt").write_bytes(b"certificate")
            settings = (443, 13000, etc, Path("/run/test"), "127.0.0.1", False, False)
            new_settings = settings[:5] + (True, True, True)
            old = config("127.0.0.1", *settings).encode("ascii")
            new = config("127.0.0.1", *new_settings).encode("ascii")
            blocked = render("127.0.0.1", settings, etc, old.decode()).encode("ascii")
            (etc / "gateway.conf").write_bytes(blocked)
            (backup / "previous-gateway.conf").write_bytes(old)
            (backup / "gateway-candidate.conf").write_bytes(new)
            (backup / "database.dump").write_bytes(b"not a validated dump")
            (backup / "database.dump").chmod(0o600)
            for name, value in (("ETC", etc), ("ROOT", root), ("DATA", base / "data"), ("HISTORY", base / "history")):
                stack.enter_context(patch.object(updater, name, value))
            stack.enter_context(patch.object(update_operation, "OWNER", os.getuid()))
            stack.enter_context(patch.object(updater, "protected", side_effect=lambda p: p.resolve(strict=True)))
            run = stack.enter_context(patch.object(updater, "run"))
            restore = stack.enter_context(patch.object(updater, "restore"))
            store = update_operation.OperationStore(etc)
            ident = store.begin("0.1.0", "0.1.1", old, new)
            (backup / "operation-id").write_text(ident + "\n")
            marker_before = store.path.read_bytes()
            result = updater.inspect_recovery(ident, backup)
            self.assertEqual(result["assessment"], "pre_migration_review_candidate")
            self.assertEqual(result["gateway_matches"], ["previous_blocked"])
            self.assertEqual(result["backup_files"], {"database.dump": "present_unverified", "storage.tar": "absent"})
            self.assertFalse(result["automatic_replay_allowed"])
            self.assertFalse(result["restore_verified"])
            self.assertEqual(result["backup_integrity"], "absent")
            self.assertEqual(result["restore_progress"], {"availability": "absent", "phase": None})
            self.assertEqual(store.path.read_bytes(), marker_before)
            self.assertEqual((etc / "gateway.conf").read_bytes(), blocked)
            (etc / "gateway.conf").write_bytes(b"unknown")
            self.assertEqual(updater.inspect_recovery(ident, backup)["assessment"], "manual_review_required")
            (etc / "gateway.conf").write_bytes(blocked)
            for before, after in (("prepared", "isolated"), ("isolated", "backed_up"), ("backed_up", "migrating")):
                store.advance(ident, before, after)
            self.assertEqual(updater.inspect_recovery(ident, backup)["assessment"], "manual_review_required")
            (backup / "gateway-candidate.conf").write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "digest"):
                updater.inspect_recovery(ident, backup)
            (backup / "gateway-candidate.conf").write_bytes(new)
            (backup / "operation-id").write_text("b"*32 + "\n")
            with self.assertRaisesRegex(ValueError, "different operation"):
                updater.inspect_recovery(ident, backup)
            run.assert_not_called()
            restore.assert_not_called()

    def test_pre_migration_recovery_never_restores_or_switches_data(self):
        from gateway import config
        from maintenance_gateway import render
        import json
        for scenario in ("success", "prepared_after_write", "prepared_partial_target", "prepared_partial_stage", "foreign_unit", "failed_start", "migration"):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
                base = Path(tmp)
                etc, root, backup, units = (base / name for name in ("etc", "app", "backup", "units"))
                for p in (etc, root, backup, units):
                    p.mkdir()
                active = root / "releases/0.1.0/app"
                active.mkdir(parents=True)
                (root / "current").symlink_to(active)
                (etc / "VERSION").write_text("0.1.0\n")
                (etc / "tls.crt").write_bytes(b"certificate")
                settings = (443, 13000, etc, Path("/run/test"), "127.0.0.1", True, False)
                old = config("127.0.0.1", *settings).encode("ascii")
                new = config("127.0.0.1", *(settings[:5] + (True, True, True))).encode("ascii")
                blocked = render("127.0.0.1", settings, etc, old.decode()).encode("ascii")
                (etc / "gateway.conf").write_bytes(old if scenario in ("prepared_after_write", "prepared_partial_target", "prepared_partial_stage") else blocked)
                (backup / "previous-gateway.conf").write_bytes(old)
                (backup / "gateway-candidate.conf").write_bytes(new)
                evidence = {}
                for name in updater.TLS_UNITS:
                    (units / name).write_bytes(name.encode())
                    evidence[name] = updater.digest(name.encode())
                (backup / "previous-admin-units.json").write_text(json.dumps(evidence))
                for name, value in (("ETC", etc), ("ROOT", root), ("UNITS", units),
                                    ("DATA", base / "data"), ("HISTORY", base / "history")):
                    stack.enter_context(patch.object(updater, name, value))
                stack.enter_context(patch.object(updater, "protected", side_effect=lambda p:p.resolve(strict=True)))
                stack.enter_context(patch.object(update_operation, "OWNER", os.getuid()))
                stack.enter_context(patch.object(updater, "leaf_der", return_value=b"pinned"))
                run = stack.enter_context(patch.object(updater, "run"))
                ready = stack.enter_context(patch.object(updater, "ready"))
                stack.enter_context(patch.object(updater, "wait_for_gateway"))
                stack.enter_context(patch.object(updater, "record"))
                restore = stack.enter_context(patch.object(updater, "restore"))
                switch = stack.enter_context(patch.object(updater, "switch_active"))
                stack.enter_context(patch.object(updater, "verify_installed_start_guard"))
                stack.enter_context(patch.object(updater, "issue_rollback_start_permit"))
                stack.enter_context(patch.object(updater, "start_with_permit", side_effect=lambda issue: (issue(), updater.run("systemctl", "start", updater.SERVICE))))
                store = update_operation.OperationStore(etc)
                if scenario in ("prepared_after_write", "prepared_partial_target", "prepared_partial_stage"):
                    real_write = store.write
                    def write_then_fail(record):
                        real_write(record)
                        raise OSError("synthetic failure after marker publication")
                    with patch.object(store, "write", side_effect=write_then_fail):
                        with self.assertRaises(OSError):
                            updater.begin_linked_operation(store, backup, base, "0.1.0", "0.1.1", old, new)
                    ident = store.read()["operation"]
                    if scenario == "prepared_partial_target":
                        partial = root / "releases/0.1.1/app/partial"
                        partial.parent.mkdir(parents=True)
                        partial.write_text("retain")
                    if scenario == "prepared_partial_stage":
                        partial = root / "releases" / (".otkrytie-stage-" + ident) / "app/partial"
                        partial.parent.mkdir(parents=True)
                        partial.write_text("retain")
                    self.assertEqual(updater.inspect_recovery(ident, backup)["assessment"],
                                     "pre_migration_review_candidate")
                else:
                    ident = store.begin("0.1.0", "0.1.1", old, new)
                    (backup / "operation-id").write_text(ident + "\n")
                    store.advance(ident, "prepared", "isolated")
                    store.advance(ident, "isolated", "backed_up")
                if scenario == "migration":
                    store.advance(ident, "backed_up", "migrating")
                if scenario == "foreign_unit":
                    (units / updater.LOG_UNITS[0]).write_text("foreign")
                if scenario == "failed_start":
                    ready.side_effect = ValueError("startup failed")
                if scenario in ("success", "prepared_after_write", "prepared_partial_target", "prepared_partial_stage"):
                    updater.recover_before_migration(ident, backup)
                    self.assertIsNone(store.read())
                    self.assertEqual((etc / "gateway.conf").read_bytes(), old)
                    if scenario == "prepared_partial_target":
                        self.assertEqual(partial.read_text(), "retain")
                        with self.assertRaisesRegex(ValueError, "целевого выпуска уже существует"):
                            updater.preflight_target("0.1.1")
                        self.assertEqual(partial.read_text(), "retain")
                    if scenario == "prepared_partial_stage":
                        self.assertEqual(partial.read_text(), "retain")
                        self.assertEqual(updater.preflight_target("0.1.1")[-1], root / "releases/0.1.1")
                else:
                    with self.assertRaises(ValueError):
                        updater.recover_before_migration(ident, backup)
                    self.assertEqual((etc / "gateway.conf").read_bytes(), blocked)
                    if scenario == "failed_start":
                        self.assertEqual(store.read()["phase"], "rollback_failed")
                    else:
                        self.assertFalse(any(c.args[:2] in (("systemctl", "start"), ("systemctl", "stop"))
                                             for c in run.call_args_list))
                self.assertEqual((root / "current").resolve(), active)
                self.assertEqual((etc / "VERSION").read_text(), "0.1.0\n")
                restore.assert_not_called()
                switch.assert_not_called()

                if scenario == "prepared_partial_stage":
                    # Exercise an actual second updater run after recovery.
                    # Services and authentication remain fixture boundaries.
                    bundle = base / "bundle"
                    boot = active.parent / "bootstrap"
                    for directory in (boot / "dependencies", bundle / "v2/dependencies"):
                        directory.mkdir(parents=True)
                    for relative in ("PLATFORM_VERSION", "plugin-profile.json", "dependencies/SHA256SUMS"):
                        (boot / relative).write_text("pinned " + relative)
                        (bundle / "v2" / relative).write_text("pinned " + relative)
                    (bundle / ".node-version").write_text("24.22.3\n")
                    target = root / "releases/0.1.1/app"
                    plan = {"old": old, "candidate": new, "blocked_old": blocked,
                            "blocked_new": b"new blocked", "host": "127.0.0.1",
                            "port": 443, "certificate": b"pinned"}
                    copied_ops = []
                    def execute(*args, **kwargs):
                        if args[0] == "cp":
                            current_marker = store.read()
                            copied_ops.append(current_marker["operation"])
                            self.assertNotEqual(current_marker["operation"], ident)
                            shutil.copytree(args[3], args[4], symlinks=True)
                        return SimpleNamespace(stdout="v24.22.3\n", returncode=0)
                    def gateway(plan, contents, status):
                        (etc / "gateway.conf").write_bytes(contents)
                    def activate(plan, *, maintenance=False):
                        self.assertTrue(maintenance)
                        (etc / "gateway.conf").write_bytes(plan["blocked_new"])
                    def switch_current(app):
                        (root / "current").unlink()
                        (root / "current").symlink_to(app)
                    original_temp = tempfile.TemporaryDirectory
                    def temporary(*args, **kwargs):
                        if kwargs.get("dir") == "/root":
                            kwargs["dir"] = root
                        return original_temp(*args, **kwargs)
                    with ExitStack() as retry:
                        for name, value in (("staged_bundle", Mock(return_value=bundle)),
                                            ("load_local", Mock()),
                                            ("session_from_login", Mock(return_value="synthetic.token")),
                                            ("prepare_admin_routes", Mock(return_value=plan)),
                                            ("ensure_start_guard", Mock()),
                                            ("issue_start_permit", Mock()),
                                            ("quiesce_admin_routes", Mock()),
                                            ("backup", Mock()), ("seal_backup", Mock()),
                                            ("run", Mock(side_effect=execute)),
                                            ("set_gateway", Mock(side_effect=gateway)),
                                            ("activate_admin_routes", Mock(side_effect=activate)),
                                            ("switch_active", Mock(side_effect=switch_current))):
                            retry.enter_context(patch.object(updater, name, value))
                        retry.enter_context(patch.object(updater.tempfile, "TemporaryDirectory", side_effect=temporary))
                        updater.update(SimpleNamespace(version="0.1.1", backup_dir=backup,
                                                       initial_login=etc / "initial-login.txt", bundle=None,
                                                       log_access=False))
                    self.assertEqual(len(copied_ops), 1)
                    self.assertEqual(partial.read_text(), "retain")
                    self.assertTrue(target.is_dir())
                    self.assertEqual((root / "current").resolve(), target)
                    self.assertIsNone(store.read())

    def test_terminal_recovery_never_restores_data(self):
        for app_active in (True, False):
            with self.subTest(app_active=app_active):
                self.exercise_terminal_recovery(app_active)

    def exercise_terminal_recovery(self, app_active):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            from gateway import config
            from maintenance_gateway import render
            base = Path(tmp)
            etc, root, backup = (base / name for name in ("etc", "app", "backup"))
            for p in (etc, root, backup):
                p.mkdir()
            active = root / "releases/0.1.1/app"
            active.mkdir(parents=True)
            (root / "current").symlink_to(active)
            (etc / "VERSION").write_text("0.1.1\n")
            (etc / "tls.crt").write_bytes(b"certificate")
            settings = (443, 13000, etc, Path("/run/test"), "127.0.0.1", True, True)
            normal = config("127.0.0.1", *settings).encode("ascii")
            blocked = render("127.0.0.1", settings, etc, normal.decode()).encode("ascii")
            (etc / "gateway.conf").write_bytes(blocked)
            (backup / "gateway-candidate.conf").write_bytes(normal)
            for name, value in (("ETC", etc), ("ROOT", root), ("DATA", base / "data"), ("HISTORY", base / "history")):
                stack.enter_context(patch.object(updater, name, value))
            stack.enter_context(patch.object(update_operation, "OWNER", os.getuid()))
            stack.enter_context(patch.object(updater, "protected", side_effect=lambda p: p))
            stack.enter_context(patch.object(updater, "leaf_der", return_value=b"pinned"))
            run = stack.enter_context(patch.object(updater, "run", side_effect=lambda *args, **kw: SimpleNamespace(returncode=0 if app_active and args[-1] == updater.SERVICE else 1)))
            verify = stack.enter_context(patch.object(updater, "verify_installed_start_guard"))
            start = stack.enter_context(patch.object(updater, "start_with_permit"))
            stack.enter_context(patch.object(updater, "ready"))
            stack.enter_context(patch.object(updater, "wait_for_gateway"))
            restore = stack.enter_context(patch.object(updater, "restore"))
            store = update_operation.OperationStore(etc)
            ident = store.begin("0.1.0", "0.1.1", b"old", normal)
            (backup / "operation-id").write_text(ident + "\n")
            with self.assertRaisesRegex(ValueError, "Nonterminal"):
                updater.recover_terminal(ident, backup)
            run.assert_not_called()
            phases = ["prepared", "isolated", "backed_up", "migrating", "verified", "committed"]
            for before, after in zip(phases, phases[1:]):
                store.advance(ident, before, after)
            (backup / "gateway-candidate.conf").write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "digest"):
                updater.recover_terminal(ident, backup)
            (backup / "gateway-candidate.conf").write_bytes(normal)
            (etc / "VERSION").write_text("0.1.0\n")
            with self.assertRaisesRegex(ValueError, "Installed"):
                updater.recover_terminal(ident, backup)
            run.assert_not_called()
            (etc / "VERSION").write_text("0.1.1\n")
            updater.recover_terminal(ident, backup)
            self.assertIsNone(store.read())
            self.assertEqual((etc / "gateway.conf").read_bytes(), normal)
            self.assertEqual((root / "current").resolve(), active)
            restore.assert_not_called()
            self.assertTrue(all(c.args[-1] in (updater.GATEWAY, updater.SERVICE) for c in run.call_args_list))
            if app_active:
                verify.assert_not_called()
                start.assert_not_called()
                self.assertEqual(sum(c.args[:2] == ("systemctl", "start") for c in run.call_args_list), 2)
            else:
                verify.assert_called_once_with()
                start.assert_called_once_with(updater.issue_start_permit)
                self.assertEqual(sum(c.args[:2] == ("systemctl", "start") for c in run.call_args_list), 3)

    def test_marker_unlink_followed_by_fsync_error_keeps_verified_gateway_open(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            etc = root / "etc"
            etc.mkdir()
            active = root / "releases/0.1.1/app"
            active.mkdir(parents=True)
            (root / "current").symlink_to(active)
            (etc / "VERSION").write_text("0.1.1\n")
            (etc / "gateway.conf").write_bytes(b"blocked")
            stack.enter_context(patch.object(updater, "ROOT", root))
            stack.enter_context(patch.object(updater, "ETC", etc))
            stack.enter_context(patch.object(updater, "protected", side_effect=lambda p:p))
            stack.enter_context(patch.object(update_operation, "OWNER", os.getuid()))
            store = update_operation.OperationStore(etc)
            op = store.begin("0.1.0", "0.1.1", b"old", b"normal")
            phases = ["prepared", "isolated", "backed_up", "migrating", "verified", "committed"]
            for before, after in zip(phases, phases[1:]):
                store.advance(op, before, after)
            plan = {"candidate": b"normal", "blocked_new": b"blocked"}
            def set_gateway(plan, contents, status):
                (etc / "gateway.conf").write_bytes(contents)
            gateway = stack.enter_context(patch.object(updater, "set_gateway", side_effect=set_gateway))
            def failed_release(*args):
                store.path.unlink()
                raise OSError("directory fsync failed")
            stack.enter_context(patch.object(store, "release", side_effect=failed_release))
            with self.assertRaisesRegex(OSError, "fsync"):
                updater.finish_gateway(plan, store, op, "0.1.1", committed=True)
            self.assertIsNone(store.read())
            self.assertEqual((etc / "gateway.conf").read_bytes(), b"normal")
            gateway.assert_called_once_with(plan, b"normal", 200)

    def test_backup_under_installation_root_fails_before_service_stop(self):
        self.exercise_reuse("backup")

    def test_exact_profile_bridge_and_legacy_byte_barrier(self):
        target = Path(__file__).with_name("plugin-profile.json").read_bytes()
        marker = b'  "otkrytieUpdateContract": "signed-target-v1",\n'
        self.assertEqual(target.count(marker), 1)
        old = target.replace(marker, b"")
        self.assertEqual(updater.hashlib.sha256(old).hexdigest(), updater.LEGACY_PROFILE_SHA256)
        self.assertEqual(updater.hashlib.sha256(target).hexdigest(), updater.BRIDGE_PROFILE_SHA256)
        self.assertNotEqual(old, target)  # exact old updater comparison rejects
        self.assertTrue(updater.profile_transition(old, target))
        self.assertTrue(updater.profile_transition(target, target))
        self.assertFalse(updater.profile_transition(old, old))
        for before, after in ((target, old), (old + b" ", target),
                              (old, target + b" "), (target, target + b" "),
                              (old, target.replace(b'"departments"', b'"other"'))):
            with self.subTest(before=before[-10:], after=after[-10:]), self.assertRaises(ValueError):
                updater.profile_transition(before, after)

    def test_signed_target_updater_files_must_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            target = root / "bundle/v2"
            source.mkdir()
            target.mkdir(parents=True)
            for name in updater.SIGNED_TARGET_UPDATER_FILES:
                (source / name).write_bytes(name.encode())
                (target / name).write_bytes(name.encode())
            with patch.object(updater, "protected", side_effect=lambda p: p):
                updater.require_signed_target_updater(root / "bundle", source=source)
                for name in updater.SIGNED_TARGET_UPDATER_FILES:
                    with self.subTest(name=name):
                        p = source / name
                        p.write_bytes(b"stale")
                        with self.assertRaises(ValueError):
                            updater.require_signed_target_updater(root / "bundle", source=source)
                        p.unlink()
                        with self.assertRaises((ValueError, OSError)):
                            updater.require_signed_target_updater(root / "bundle", source=source)
                        p.symlink_to(target / name)
                        with self.assertRaises(ValueError):
                            updater.require_signed_target_updater(root / "bundle", source=source)
                        p.unlink()
                        p.write_bytes(name.encode())

    def test_bridge_gate_precedes_operation_creation(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            backup = root / "backup"
            backup.mkdir()
            stack.enter_context(patch.object(updater, "preflight_target", return_value=(
                "0.1.0", Mock(), root / "app", root / "old", root / "target")))
            stack.enter_context(patch.object(updater, "DATA", root / "data"))
            stack.enter_context(patch.object(updater, "protected", side_effect=lambda p: p))
            stack.enter_context(patch.object(updater, "load_local", return_value=Mock()))
            stack.enter_context(patch.object(updater, "staged_bundle", return_value=root / "bundle"))
            stack.enter_context(patch.object(updater, "check_compatibility", return_value=True))
            original = tempfile.TemporaryDirectory
            stack.enter_context(patch.object(updater.tempfile, "TemporaryDirectory",
                              side_effect=lambda *a, **kw: original(dir=root)))
            gate = stack.enter_context(patch.object(updater, "require_signed_target_updater",
                                       side_effect=ValueError("stale updater")))
            for name in ("prepare_admin_routes", "begin_linked_operation", "backup", "run"):
                stack.enter_context(patch.object(updater, name))
            args = SimpleNamespace(version="0.1.27", backup_dir=backup, bundle=None)
            with self.assertRaisesRegex(ValueError, "stale updater"):
                updater.update(args)
            gate.assert_called_once_with(root / "bundle")
            for name in ("prepare_admin_routes", "begin_linked_operation", "backup", "run"):
                getattr(updater, name).assert_not_called()
            self.assertEqual(list(backup.iterdir()), [])

    def test_changed_dependency_contract_fails_before_service_stop(self):
        for changed in ("PLATFORM_VERSION", "plugin-profile.json", "dependencies/SHA256SUMS", "node"):
            with self.subTest(changed=changed):
                self.exercise_reuse(changed)


    def test_ensure_start_guard_installs_and_verifies_before_marker(self):
        installer = Mock()
        installer.LAUNCHER_PATH = "/etc/otkrytie/start-guard/launch.py"
        installer.verify_effective_condition.return_value = True
        run = Mock(side_effect=[
            SimpleNamespace(stdout=""),
            SimpleNamespace(returncode=0),  # daemon-reload
            SimpleNamespace(stdout="{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -I -B /etc/otkrytie/start-guard/launch.py ; flags=privileged ; pid=0 }"),
        ])
        with ExitStack() as stack:
            stack.enter_context(patch.object(updater, "load_local", return_value=installer))
            stack.enter_context(patch.object(updater, "run", run))
            updater.ensure_start_guard(Path("/verified/bundle"))
        installer.stage.assert_called_once_with(Path("/verified/bundle") / "v2")
        installer.install_dropin.assert_called_once_with()
        installer.verify_effective_condition.assert_called_once()
        self.assertEqual(run.call_args_list[0].args,
                         ("systemctl", "show", "--property=ExecConditionEx", "--value", updater.SERVICE))
        self.assertEqual(run.call_args_list[1].args, ("systemctl", "daemon-reload"))
        self.assertEqual(run.call_args_list[2].args,
                         ("systemctl", "show", "--property=ExecConditionEx", "--value", updater.SERVICE))

    def test_ensure_start_guard_refuses_unmanaged_condition_before_marker(self):
        installer = Mock()
        installer.LAUNCHER_PATH = "/etc/otkrytie/start-guard/launch.py"
        installer.verify_effective_condition.side_effect = ValueError("manual review")
        run = Mock(return_value=SimpleNamespace(stdout="ExecCondition=/usr/bin/true"))
        with ExitStack() as stack:
            stack.enter_context(patch.object(updater, "load_local", return_value=installer))
            stack.enter_context(patch.object(updater, "run", run))
            with self.assertRaisesRegex(ValueError, "manual review"):
                updater.ensure_start_guard(Path("/verified/bundle"))
        installer.stage.assert_called_once()
        installer.install_dropin.assert_not_called()
        self.assertEqual(run.call_count, 1)

    def test_start_with_permit_requires_consumption_and_active_service(self):
        for unused in (True, False):
            with self.subTest(unused=unused), ExitStack() as stack:
                permit = {"operation": "synthetic"}
                issue = Mock(return_value=permit)
                guard = Mock()
                guard.revoke.return_value = unused
                stack.enter_context(patch.object(updater, "load_local", return_value=guard))
                run = stack.enter_context(patch.object(updater, "run"))
                if unused:
                    with self.assertRaisesRegex(ValueError, "not consumed"):
                        updater.start_with_permit(issue)
                    run.assert_called_once_with("systemctl", "start", updater.SERVICE)
                else:
                    updater.start_with_permit(issue)
                    self.assertEqual(run.call_args_list[-1].args, ("systemctl", "is-active", "--quiet", updater.SERVICE))
                guard.revoke.assert_called_once_with(permit)

    def test_failed_start_revokes_permit(self):
        guard = Mock()
        permit = {"operation": "synthetic"}
        with ExitStack() as stack:
            stack.enter_context(patch.object(updater, "load_local", return_value=guard))
            stack.enter_context(patch.object(updater, "run", side_effect=OSError("start failed")))
            with self.assertRaisesRegex(OSError, "start failed"):
                updater.start_with_permit(lambda: permit)
        guard.revoke.assert_called_once_with(permit)


    def test_period_admission_stops_applies_and_uses_second_start_permit(self):
        events = []
        admission = SimpleNamespace(execute=lambda: events.append("apply") or True)

        def start(issue):
            events.append("start-permit")
            issue()
            events.append("start-service")

        with (
            patch.object(updater, "run", side_effect=lambda *a, **k: events.append(("run", a))),
            patch.object(updater, "load_local", return_value=admission),
            patch.object(updater, "start_with_permit", side_effect=start),
            patch.object(updater, "ready", side_effect=lambda value: events.append("ready")),
        ):
            updater.apply_period_admission("readiness", lambda: events.append("issue-permit"))

        self.assertEqual(events, [
            ("run", ("systemctl", "stop", updater.SERVICE)),
            "apply", "start-permit", "issue-permit", "start-service", "ready",
        ])

    def test_period_admission_failure_never_restarts_candidate(self):
        admission = SimpleNamespace(execute=Mock(side_effect=ValueError("synthetic admission refusal")))
        with (
            patch.object(updater, "run") as run,
            patch.object(updater, "load_local", return_value=admission),
            patch.object(updater, "start_with_permit") as start,
            patch.object(updater, "ready") as ready,
        ):
            with self.assertRaisesRegex(ValueError, "synthetic admission refusal"):
                updater.apply_period_admission("readiness", Mock())
        run.assert_called_once_with("systemctl", "stop", updater.SERVICE)
        admission.execute.assert_called_once_with()
        start.assert_not_called()
        ready.assert_not_called()

    def test_period_admission_stop_failure_never_loads_helper_or_restarts(self):
        with (
            patch.object(updater, "run", side_effect=OSError("synthetic stop failure")) as run,
            patch.object(updater, "load_local") as load,
            patch.object(updater, "start_with_permit") as start,
            patch.object(updater, "ready") as ready,
        ):
            with self.assertRaisesRegex(OSError, "synthetic stop failure"):
                updater.apply_period_admission("readiness", Mock())
        run.assert_called_once_with("systemctl", "stop", updater.SERVICE)
        load.assert_not_called()
        start.assert_not_called()
        ready.assert_not_called()

    def test_period_admission_start_failure_skips_readiness(self):
        admission = SimpleNamespace(execute=Mock(return_value=True))
        issue = Mock()
        with (
            patch.object(updater, "run") as run,
            patch.object(updater, "load_local", return_value=admission),
            patch.object(updater, "start_with_permit",
                         side_effect=OSError("synthetic restart failure")) as start,
            patch.object(updater, "ready") as ready,
        ):
            with self.assertRaisesRegex(OSError, "synthetic restart failure"):
                updater.apply_period_admission("readiness", issue)
        run.assert_called_once_with("systemctl", "stop", updater.SERVICE)
        admission.execute.assert_called_once_with()
        start.assert_called_once_with(issue)
        ready.assert_not_called()

    def test_period_admission_helper_load_failure_never_restarts(self):
        issue = Mock()
        with (
            patch.object(updater, "run") as run,
            patch.object(updater, "load_local",
                         side_effect=ImportError("synthetic helper load failure")) as load,
            patch.object(updater, "start_with_permit") as start,
            patch.object(updater, "ready") as ready,
        ):
            with self.assertRaisesRegex(ImportError, "synthetic helper load failure"):
                updater.apply_period_admission("readiness", issue)
        run.assert_called_once_with("systemctl", "stop", updater.SERVICE)
        load.assert_called_once_with("period_migration_admission")
        start.assert_not_called()
        issue.assert_not_called()
        ready.assert_not_called()

    def test_period_admission_requires_literal_true_completion(self):
        for evidence in (None, False, 1, "true"):
            with self.subTest(evidence=evidence):
                admission = SimpleNamespace(execute=Mock(return_value=evidence))
                with (
                    patch.object(updater, "run") as run,
                    patch.object(updater, "load_local", return_value=admission),
                    patch.object(updater, "start_with_permit") as start,
                    patch.object(updater, "ready") as ready,
                ):
                    with self.assertRaisesRegex(ValueError, "no completion evidence"):
                        updater.apply_period_admission("readiness", Mock())
                run.assert_called_once_with("systemctl", "stop", updater.SERVICE)
                admission.execute.assert_called_once_with()
                start.assert_not_called()
                ready.assert_not_called()

    def test_update_runs_period_admission_after_model_and_before_gateway_verification(self):
        source = Path(__file__).with_name("update-v2.py").read_text()
        model = source.index('run("python3", str(model)')
        gate = source.index("if version_key(args.version) >= PERIOD_ADMISSION_VERSION:", model)
        admission = source.index("apply_period_admission(readiness, issue_start_permit)", gate)
        gateway = source.index("activate_admin_routes(admin, maintenance=True)", admission)
        self.assertLess(model, gate)
        self.assertLess(gate, admission)
        self.assertLess(admission, gateway)
        self.assertEqual(updater.PERIOD_ADMISSION_VERSION, (0, 1, 28))
        for name in ("domain_period_inventory.py", "school_period_migration.py",
                     "period_migration_admission.py"):
            self.assertIn(name, updater.BOOTSTRAP_FILES)
            self.assertIn(name, updater.SIGNED_TARGET_UPDATER_FILES)

if __name__ == "__main__":
    unittest.main()
