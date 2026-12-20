"""Directed tests for the hosted witness's closed, redacted diagnostics."""
from collections import Counter
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import installed_npm_inventory_ci as witness
import installed_npm_custody_survey_ci as survey

CANARY = 'NEVER_ECHO_PRIVATE_WITNESS_CANARY_9142'
PREFIX = 'Installed npm witness: scoped native pre-listener proof refused '


def result(code=0, stdout=b'', stderr=b''):
    return subprocess.CompletedProcess([], code, stdout, stderr)


class Diagnostics(unittest.TestCase):
    def expect(self, action, fault, detail=None):
        stdout, stderr = StringIO(), StringIO()
        with patch.object(witness, 'main', action), redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(witness.exit_code(), 1)
        self.assertEqual(stdout.getvalue(), '')
        label = fault.value if detail is None else fault.value + ':' + detail
        self.assertEqual(stderr.getvalue(), f'{PREFIX}[{label}]\n')
        self.assertNotIn(CANARY, stderr.getvalue())

    def test_exact_child_refusal_does_not_become_success(self):
        for payload, code in witness.CHILD_FAULTS.items():
            with self.subTest(code=code):
                self.expect(lambda: witness.child_response(result(1, b'', payload)), code)

    def test_layout_role_and_problem_require_exact_closed_response(self):
        for payload, detail in witness.LAYOUT_RESPONSES.items():
            with self.subTest(detail=detail):
                self.expect(lambda: witness.child_response(result(1, b'', payload)),
                            witness.Fault.CLI_LAYOUT_REFUSAL, detail)
        pin = b'Installed npm inventory: layout:reviewed-pin:writable\n'
        directory = b'Installed npm inventory: layout:dist-dir:seen-regular\n'
        for r in (
            result(1, b'', pin + CANARY.encode()),
            result(1, b'', directory + pin),
            result(1, b'{}', directory),
            result(2, b'', pin),
            result(1, b'', b'Installed npm inventory: layout:reviewed-pin:seen-regular\n'),
            result(1, b'', b'Installed npm inventory: untrusted_installed_layout\n'),
            result(1, b'', b'Installed npm inventory: layout:' + CANARY.encode() + b':writable\n'),
        ):
            self.expect(lambda: witness.child_response(r), witness.Fault.INVENTORY_RESPONSE)

    def test_malformed_or_unrecognized_child_diagnostics_are_not_exposed(self):
        selected = next(iter(witness.CHILD_FAULTS))
        for x in (
            result(1, b'', CANARY.encode()),
            result(1, b'', selected + CANARY.encode()),
            result(1, CANARY.encode(), selected),
            result(0, CANARY.encode(), selected),
            result(2, b'', selected),
            result(1, b'', selected.rstrip(b'\n')),
            result(0, b'', b''),
            result(0, b'a' * 513, b''),
        ):
            self.expect(lambda: witness.child_response(x), witness.Fault.INVENTORY_RESPONSE)
        self.assertIsNone(witness.child_response(result(0, b'{}\n', b'')))

    def test_socket_empty_output_is_not_success_when_netlink_reports_an_error(self):
        for r in (result(0, b'', CANARY.encode()), result(1), result(1, CANARY.encode(), CANARY.encode())):
            with patch.object(witness.subprocess, 'run', return_value=r) as run:
                self.expect(witness.pre_listener, witness.Fault.LISTENER_QUERY)
                run.assert_called_once_with(['/usr/bin/ss', '-H', '-ltn', 'sport = :13000'],
                                            env=witness.FIXED_ENV, capture_output=True, timeout=5, check=False)

    def test_active_listener_refuses_with_no_listener_details(self):
        with patch.object(witness.subprocess, 'run', return_value=result(0, CANARY.encode())):
            self.expect(witness.pre_listener, witness.Fault.LISTENER_PRESENT)
        with patch.object(witness.subprocess, 'run', return_value=result()):
            self.assertIsNone(witness.pre_listener())

    def test_hosted_and_workdir_gate_are_distinct_from_socket_gate(self):
        main = witness.main
        with patch.object(witness.sys, 'argv', ['witness', '/opt/' + CANARY]), \
                patch.dict(witness.os.environ, {}, clear=True), \
                patch.object(witness, 'pre_listener') as listener, patch.object(witness, 'verify') as verify:
            self.expect(main, witness.Fault.HOSTED_CONTEXT)
            with patch.dict(witness.os.environ, {'GITHUB_ACTIONS': 'true', 'RUNNER_ENVIRONMENT': 'github-hosted'}), \
                    patch.object(witness.os, 'geteuid', return_value=1234), \
                    patch.object(witness.Path, 'resolve', side_effect=FileNotFoundError(CANARY)):
                self.expect(main, witness.Fault.PRIVATE_WORKDIR)
            listener.assert_not_called()
            verify.assert_not_called()

    def test_setup_occurs_only_after_idle_listener_and_before_existing_verify(self):
        main = witness.main
        work = Path('/opt/otkrytie-v2-ci.Ab123Z')
        calls = []
        binding = object()
        output = work / 'private-witness-output'

        def prepared(path):
            calls.append(('setup', path))
            return binding

        with patch.object(witness.sys, 'argv', ['witness', str(work)]), \
                patch.dict(witness.os.environ, {'GITHUB_ACTIONS': 'true', 'RUNNER_ENVIRONMENT': 'github-hosted'}, clear=True), \
                patch.object(witness.os, 'geteuid', return_value=1234), \
                patch.object(witness.Path, 'resolve', return_value=work), \
                patch.object(witness.Path, 'stat', return_value=SimpleNamespace(st_mode=0o700, st_uid=1234)), \
                patch.object(witness.Path, 'cwd', return_value=work / 'app'), \
                patch.object(witness.tempfile, 'TemporaryDirectory', return_value=nullcontext(str(output))), \
                patch.object(witness, 'prepare_generated_root_inputs', side_effect=prepared), \
                patch.object(witness, 'prepare_generated_yarn_marker', side_effect=lambda x, y: calls.append(('marker', x, y))), \
                patch.object(witness, 'report_refused_layout') as report, \
                patch.object(witness, 'verify', side_effect=lambda x, y: calls.append(('verify', x, y))):
            with patch.object(witness, 'pre_listener', side_effect=witness.StageRefused(witness.Fault.LISTENER_PRESENT)):
                self.expect(main, witness.Fault.LISTENER_PRESENT)
            self.assertEqual(calls, [])
            with patch.object(witness, 'pre_listener', side_effect=lambda: calls.append(('idle',))), \
                    redirect_stdout(StringIO()):
                main()
            self.assertEqual(calls, [('idle',), ('setup', work), ('marker', work, binding), ('verify', work / 'app', output)])
            report.assert_not_called()
            for code in (witness.Fault.CLI_LAYOUT_REFUSAL, witness.Fault.OUTPUT_PROJECTION):
                refusal = witness.StageRefused(code)
                with patch.object(witness, 'pre_listener'), patch.object(witness, 'verify', side_effect=refusal), \
                        redirect_stdout(StringIO()), self.assertRaises(witness.StageRefused) as seen:
                    main()
                self.assertIs(seen.exception, refusal)
                if code is witness.Fault.CLI_LAYOUT_REFUSAL:
                    report.assert_called_once_with(work, binding)
                else:
                    report.assert_not_called()
                report.reset_mock()

    def test_setup_diagnostics_allow_only_typed_phases_and_reasons(self):
        for phase in (None,*witness.SetupPhase):
            for reason in witness.SetupReason:
                detail = reason.value if phase is None else phase.value + ':' + reason.value
                def refuse():
                    raise witness.SetupRefused(reason, phase) from OSError(CANARY)
                with self.subTest(detail=detail):
                    self.expect(refuse, witness.Fault.ROOT_INPUT_SETUP, detail)
        for reason, phase in ((CANARY, None), (witness.SetupReason.INPUT_DIGEST, CANARY)):
            def refuse_untyped():
                raise witness.SetupRefused(reason, phase)
            self.expect(refuse_untyped, witness.Fault.ROOT_INPUT_SETUP)

    def test_raw_os_error_and_nested_stage_never_appear(self):
        def nested():
            with witness.stage(witness.Fault.PRIVATE_OUTPUT_LIFECYCLE):
                with witness.stage(witness.Fault.OUTPUT_FILE):
                    raise OSError(CANARY)
        self.expect(nested, witness.Fault.OUTPUT_FILE)
        self.expect(lambda: (_ for _ in ()).throw(FileNotFoundError(CANARY)), witness.Fault.INTERNAL)

    def test_census_parts_refuse_without_reporting_observed_counts(self):
        ordinary = (('abc', '1.0.0'), False)
        bundled = (('abc', '1.0.0'), True)
        for slots, direct, dist, identities, code in (
            (1085, 896, 190, 967, witness.Fault.CENSUS_SLOT_COUNT),
            (1086, 895, 191, 967, witness.Fault.CENSUS_ORDINARY_COUNT),
            (1086, 896, 189, 967, witness.Fault.CENSUS_BUNDLED_COUNT),
            (1086, 896, 190, 968, witness.Fault.CENSUS_COMPONENT_COUNT),
            (1086, 896, 190, 967, witness.Fault.CENSUS_FIXED_CONTROLS),
        ):
            with self.subTest(code=code):
                declarations = {(f'fixture-{i}', '1.0.0'): set() for i in range(identities)}
                self.expect(lambda: witness.exact_census(range(slots), Counter({ordinary: direct, bundled: dist}),
                                                         declarations), code)

    def test_find_layout_and_manifest_failures_are_independently_categorized(self):
        verify_projection = lambda: witness.independent(Path('/unused/' + CANARY))
        with patch.object(witness, 'bounded_find', side_effect=subprocess.TimeoutExpired(CANARY, 1)):
            self.expect(verify_projection, witness.Fault.PHYSICAL_FIND)
        with tempfile.TemporaryDirectory() as temporary:
            app = Path(temporary)
            leaf = app / 'node_modules' / CANARY / 'test' / 'node_modules' / 'sentinel' / 'package.json'
            leaf.parent.mkdir(parents=True)
            leaf.write_bytes(b'{"name":"sentinel","version":"1.0.0"}')
            with patch.object(witness, 'bounded_find', return_value=[leaf]):
                self.expect(lambda: witness.independent(app), witness.Fault.PHYSICAL_LAYOUT)
                leaf.write_text(CANARY)
                self.expect(lambda: witness.independent(app), witness.Fault.PHYSICAL_MANIFEST)

    def test_child_refusal_cleans_private_output_directory_and_prints_no_success(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            source, destination = root / 'app', root / 'outputs'
            source.mkdir()
            destination.mkdir()
            reviewed_lock = b'fsevents@'
            with patch.object(witness, 'independent', return_value=({}, {}, {})), \
                    patch.object(witness, 'exact_census'), \
                    patch.object(witness, 'read', return_value=reviewed_lock), \
                    patch.object(witness, 'PINS', {'yarn.lock': witness.sha(reviewed_lock)}), \
                    patch.object(witness.subprocess, 'run', return_value=result(1, b'', CANARY.encode())):
                self.expect(lambda: witness.verify(source, destination), witness.Fault.INVENTORY_RESPONSE)
            self.assertEqual(list(destination.iterdir()), [])


class GeneratedRootInputCustody(unittest.TestCase):
    expect = Diagnostics.expect
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.workspace = Path(temp.name).resolve()
        self.app = self.workspace / 'app'
        self.app.mkdir(mode=0o700)
        self.pins = {}
        for name in ('package.json', 'yarn.lock'):
            observed = witness.ROOT / 'v2' / 'dependencies' / name
            target = self.app / name
            target.write_bytes(observed.read_bytes())
            target.chmod(0o600)
            self.pins[name] = target
        self.other = self.app / 'unrelated'
        self.other.write_bytes(CANARY.encode())
        self.other.chmod(0o666)

    def stamp(self, path):
        return witness.entry_stamp(path.lstat())

    def modes(self):
        return {name: stat.S_IMODE(file.stat().st_mode) for name, file in self.pins.items()}

    def digest(self):
        return {name: witness.sha(file.read_bytes()) for name, file in self.pins.items()}

    def prepare(self):
        witness.prepare_generated_root_inputs(self.workspace)

    def refuse_without_chmod(self, detail):
        with patch.object(witness.os, 'fchmod', wraps=os.fchmod) as chmod:
            self.expect(self.prepare, witness.Fault.ROOT_INPUT_SETUP, detail)
            chmod.assert_not_called()

    def test_each_root_input_tightens_only_unsafe_write_bits(self):
        baseline = self.digest()
        other = self.stamp(self.other)
        for name in self.pins:
            with self.subTest(name=name):
                for pin in self.pins.values():
                    pin.chmod(0o640)
                self.pins[name].chmod(0o666)
                initial = {p: witness.entry_identity(x.stat()) for p, x in self.pins.items()}
                safe_other = {p: self.stamp(x) for p, x in self.pins.items() if p != name}
                with patch.object(witness.os, 'fchmod', wraps=os.fchmod) as chmod:
                    self.prepare()
                    self.assertEqual(chmod.call_count, 1)
                    self.assertEqual(chmod.call_args.args[1], 0o644)
                self.assertEqual(self.digest(), witness.PINS)
                self.assertEqual(self.digest(), baseline)
                self.assertEqual(self.modes()[name], 0o644)
                self.assertEqual({p: self.stamp(x) for p, x in self.pins.items() if p != name}, safe_other)
                self.assertEqual({p: witness.entry_identity(x.stat()) for p, x in self.pins.items()}, initial)
                self.assertEqual(self.stamp(self.other), other)

    def test_already_safe_is_no_fchmod_and_keeps_full_stamps(self):
        self.pins['package.json'].chmod(0o444)
        self.pins['yarn.lock'].chmod(0o640)
        self.app.chmod(0o1750)
        before = {p: self.stamp(x) for p, x in self.pins.items()}
        app_before = self.stamp(self.app)
        with patch.object(witness.os, 'fchmod', wraps=os.fchmod) as chmod:
            self.prepare()
            chmod.assert_not_called()
        self.assertEqual({p: self.stamp(x) for p, x in self.pins.items()}, before)
        self.assertEqual(self.stamp(self.app), app_before)
        self.assertEqual(self.digest(), witness.PINS)

    def test_invalid_second_pin_leaves_first_mode_bytes_and_inode_unchanged(self):
        first, second = self.pins.values()
        first.chmod(0o664)
        self.app.chmod(0o775)
        before = self.stamp(first), self.stamp(self.app)
        second.write_bytes(second.read_bytes() + bytes([10]))
        self.refuse_without_chmod('initial:input-digest')
        self.assertEqual((self.stamp(first), self.stamp(self.app)), before)
        self.assertEqual(witness.sha(first.read_bytes()), witness.PINS['package.json'])

    def test_hardlink_symlink_fifo_and_directory_refuse_before_either_fchmod(self):
        first, second = self.pins.values()
        first.chmod(0o664)
        data = second.read_bytes()
        initial = self.stamp(first)
        external = self.workspace / CANARY
        external.write_bytes(data)
        outside = self.stamp(external)
        for shape, diagnostic in (('symlink', 'initial:input-open'), ('hardlink', 'initial:input-links'),
                                  ('fifo', 'initial:input-type'), ('directory', 'initial:input-type')):
            with self.subTest(shape=shape):
                second.unlink()
                if shape == 'symlink':
                    second.symlink_to(external)
                elif shape == 'hardlink':
                    os.link(external, second)
                elif shape == 'fifo':
                    os.mkfifo(second)
                else:
                    second.mkdir()
                self.refuse_without_chmod(diagnostic)
                self.assertEqual(self.stamp(first), initial)
                if shape == 'directory':
                    second.rmdir()
                else:
                    second.unlink()
                second.write_bytes(data)
        self.assertEqual(self.stamp(external)[1], outside[1])
        self.assertEqual(external.read_bytes(), data)

    def test_foreign_owner_device_or_executable_flag_refuses_before_writes(self):
        first, second = self.pins.values()
        first.chmod(0o664)
        initial = self.stamp(first)
        expected = second.stat()
        inspect = os.fstat

        def fstat(fd, field, val):
            actual = inspect(fd)
            if actual.st_ino != expected.st_ino or not stat.S_ISREG(actual.st_mode):
                return actual
            fields = ('st_dev', 'st_ino', 'st_uid', 'st_gid', 'st_nlink', 'st_size', 'st_mode', 'st_mtime_ns', 'st_ctime_ns')
            sample = {entry: getattr(actual, entry) for entry in fields}
            sample[field] = val
            return SimpleNamespace(**sample)

        for field, changed, detail in (('st_dev', expected.st_dev + 1, 'initial:input-device'),
                                       ('st_uid', expected.st_uid + 1, 'initial:input-owner')):
            with self.subTest(field=field), patch.object(witness.os, 'fstat', side_effect=lambda fd: fstat(fd, field, changed)):
                self.refuse_without_chmod(detail)
        second.chmod(0o744)
        self.refuse_without_chmod('initial:input-execute')
        second.chmod(0o2644)
        self.refuse_without_chmod('initial:input-special-bits')
        self.assertEqual(self.stamp(first), initial)

    def test_descriptor_chmod_cannot_modify_a_replacement_path(self):
        first, second = self.pins.values()
        first.chmod(0o664)
        second_before = self.stamp(second)
        saved = self.app / 'original-reviewed'
        real_chmod = os.fchmod

        def replace_at_first_chmod(descriptor, mode):
            first.rename(saved)
            first.write_bytes(saved.read_bytes())
            first.chmod(0o666)
            real_chmod(descriptor, mode)

        with patch.object(witness.os, 'fchmod', side_effect=replace_at_first_chmod) as chmod:
            self.expect(self.prepare, witness.Fault.ROOT_INPUT_SETUP, 'after-mode:input-binding')
            self.assertEqual(chmod.call_count, 1)
        self.assertEqual(stat.S_IMODE(first.stat().st_mode), 0o666)
        self.assertNotEqual(first.stat().st_ino, saved.stat().st_ino)
        self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o644)
        self.assertEqual(self.stamp(second), second_before)

    def test_second_pin_fchmod_failure_stops_without_restoring_unsafe_bits(self):
        self.app.chmod(0o770)
        for file in self.pins.values():
            file.chmod(0o664)
        last = self.pins['yarn.lock'].stat().st_ino
        real_chmod = os.fchmod

        def fail_second(descriptor, mode):
            if os.fstat(descriptor).st_ino == last:
                raise PermissionError(CANARY)
            real_chmod(descriptor, mode)

        with patch.object(witness.os, 'fchmod', side_effect=fail_second) as chmod:
            self.expect(self.prepare, witness.Fault.ROOT_INPUT_SETUP, 'chmod-denied')
            self.assertEqual(chmod.call_count, 3)
        self.assertEqual(stat.S_IMODE(self.app.stat().st_mode), 0o750)
        self.assertEqual(self.modes(), {'package.json': 0o644, 'yarn.lock': 0o664})
        self.assertEqual(self.digest(), witness.PINS)

    def test_chmod_is_reported_as_not_applied_before_any_success(self):
        first = self.pins['package.json']
        first.chmod(0o664)
        before = self.stamp(first)
        with patch.object(witness.os, 'fchmod', return_value=None) as chmod:
            self.expect(self.prepare, witness.Fault.ROOT_INPUT_SETUP, 'after-mode')
            self.assertEqual(chmod.call_count, 1)
        self.assertEqual(self.stamp(first), before)

    def test_post_mode_and_final_pin_drift_are_distinct(self):
        first, second = self.pins.values()
        saved = first.read_bytes()
        real_chmod = os.fchmod
        for trigger, detail in (('first', 'after-mode:input-digest'), ('second', 'final:input-digest')):
            with self.subTest(trigger=trigger):
                for pin in self.pins.values():
                    pin.chmod(0o664)
                watched = (first if trigger == 'first' else second).stat().st_ino

                def inject(real_fd, mode):
                    real_chmod(real_fd, mode)
                    if os.fstat(real_fd).st_ino == watched:
                        first.write_bytes(saved[:-1] + bytes([saved[-1] ^ 1]))

                with patch.object(witness.os, 'fchmod', side_effect=inject):
                    self.expect(self.prepare, witness.Fault.ROOT_INPUT_SETUP, detail)
                self.assertNotEqual(first.read_bytes(), saved)
                first.write_bytes(saved)

    def test_app_and_either_pin_tighten_only_their_observed_write_bits(self):
        nested = self.app / 'node_modules'
        nested.mkdir()
        nested.chmod(0o775)
        unaffected = {p: self.stamp(p) for p in (self.workspace, self.other, nested)}
        chmod_real = os.fchmod
        for name, app_mode, pin_mode in (('package.json', 0o775, 0o664), ('yarn.lock', 0o757, 0o646)):
            with self.subTest(leaf=name):
                for p in self.pins.values():
                    p.chmod(0o640)
                self.app.chmod(app_mode)
                pin = self.pins[name]
                pin.chmod(pin_mode)
                identities = {p: witness.entry_identity(p.stat()) for p in (self.app, *self.pins.values())}
                peer = next(x for x in self.pins.values() if x != pin)
                peer_stamp = self.stamp(peer)
                calls = []

                def capture(fd, mode):
                    calls.append((witness.entry_identity(os.fstat(fd)), mode))
                    chmod_real(fd, mode)

                with patch.object(os, 'fchmod', side_effect=capture):
                    self.prepare()
                self.assertEqual(calls, [(identities[self.app], app_mode & ~0o022),
                                         (identities[pin], pin_mode & ~0o022)])
                self.assertEqual(stat.S_IMODE(self.app.stat().st_mode), app_mode & ~0o022)
                self.assertEqual(stat.S_IMODE(pin.stat().st_mode), pin_mode & ~0o022)
                self.assertEqual(self.digest(), witness.PINS)
                self.assertEqual(self.stamp(peer), peer_stamp)
                self.assertEqual({p: witness.entry_identity(p.stat()) for p in identities}, identities)
                self.assertEqual({p: self.stamp(p) for p in unaffected}, unaffected)

    def test_app_symlink_wrong_parent_or_writable_special_bits_refuse_untouched(self):
        location = self.workspace / 'other-app'
        self.app.rename(location)
        self.app.symlink_to(location, target_is_directory=True)
        self.refuse_without_chmod('app-open')
        self.app.unlink()
        location.rename(self.app)
        self.app.chmod(0o770)
        self.workspace.chmod(0o770)
        self.refuse_without_chmod('staging-mode')
        self.workspace.chmod(0o700)
        self.app.chmod(0o1770)
        self.refuse_without_chmod('app-special-bits')
        self.assertEqual(stat.S_IMODE(self.app.stat().st_mode), 0o1770)

    def test_app_foreign_owner_device_or_aliased_inode_refuses(self):
        self.app.chmod(0o770)
        expected = self.app.stat()
        outer = self.workspace.stat()
        saved = self.stamp(self.app)
        inspect = os.fstat

        def fstat(fd, field, val):
            observed = inspect(fd)
            if observed.st_ino != expected.st_ino or observed.st_dev != expected.st_dev:
                return observed
            return SimpleNamespace(**{key: val if key == field else getattr(observed, key)
                                      for key in ('st_mode', 'st_uid', 'st_dev', 'st_ino')})

        for field, val, reason in (('st_uid', expected.st_uid + 1, 'app-owner'),
                                   ('st_dev', expected.st_dev + 1, 'app-device'),
                                   ('st_ino', outer.st_ino, 'app-alias')):
            with self.subTest(field=field), patch.object(os, 'fstat', side_effect=lambda fd: fstat(fd, field, val)):
                self.refuse_without_chmod(reason)
            self.assertEqual(self.stamp(self.app), saved)

    def test_staging_name_must_remain_bound_to_the_original_directory(self):
        self.app.chmod(0o775)
        self.pins['package.json'].chmod(0o664)
        before = {p: self.stamp(p) for p in (self.workspace, self.app, *self.pins.values())}
        real_stat = os.stat

        def replaced_staging(name, *args, **kwargs):
            observed = real_stat(name, *args, **kwargs)
            if name != self.workspace or kwargs.get('follow_symlinks') is not False:
                return observed
            fields = ('st_dev', 'st_ino', 'st_uid', 'st_gid', 'st_nlink', 'st_size', 'st_mode', 'st_mtime_ns', 'st_ctime_ns')
            return SimpleNamespace(**{f: getattr(observed, f) + (f == 'st_ino') for f in fields})

        with patch.object(os, 'stat', side_effect=replaced_staging):
            self.refuse_without_chmod('staging-binding')
        self.assertEqual({p: self.stamp(p) for p in before}, before)

    def test_app_mode_error_or_unapplied_chmod_stops_before_leaf_modes(self):
        self.app.chmod(0o770)
        self.pins['package.json'].chmod(0o664)
        before = {p: self.stamp(p) for p in (self.app, *self.pins.values())}
        for effect, detail in ((PermissionError(CANARY), 'app-chmod-denied'), (None, 'app-after-mode')):
            with self.subTest(detail=detail), patch.object(os, 'fchmod', side_effect=effect) as chmod:
                self.expect(self.prepare, witness.Fault.ROOT_INPUT_SETUP, detail)
                self.assertEqual(chmod.call_count, 1)
                self.assertEqual({p: self.stamp(p) for p in before}, before)

    def test_app_fd_change_cannot_rewrite_a_replacement_directory(self):
        self.app.chmod(0o770)
        first = self.pins['package.json']
        first.chmod(0o664)
        approved = self.app.stat().st_ino
        saved = self.workspace / 'original-app'
        baseline = {x.name: self.stamp(x) for x in self.pins.values()}
        chmod_real = os.fchmod

        def replace_name(fd, mode):
            self.assertEqual(os.fstat(fd).st_ino, approved)
            self.app.rename(saved)
            self.app.mkdir()
            self.app.chmod(0o777)
            chmod_real(fd, mode)

        with patch.object(os, 'fchmod', side_effect=replace_name) as chmod:
            self.expect(self.prepare, witness.Fault.ROOT_INPUT_SETUP, 'staging-binding')
            self.assertEqual(chmod.call_count, 1)
        self.assertNotEqual(self.app.stat().st_ino, approved)
        self.assertEqual(stat.S_IMODE(self.app.stat().st_mode), 0o777)
        self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o750)
        self.assertEqual({n: self.stamp(saved / n) for n in baseline}, baseline)

    def test_both_pins_are_reverified_after_app_mode_before_leaf_chmod(self):
        self.app.chmod(0o770)
        first, second = self.pins.values()
        first.chmod(0o664)
        first_before = self.stamp(first)
        chmod_real = os.fchmod
        raw = second.read_bytes()

        def drift_after_app(fd, mode):
            chmod_real(fd, mode)
            self.assertTrue(stat.S_ISDIR(os.fstat(fd).st_mode))
            second.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))

        with patch.object(os, 'fchmod', side_effect=drift_after_app) as chmod:
            self.expect(self.prepare, witness.Fault.ROOT_INPUT_SETUP, 'after-app-mode:input-digest')
            self.assertEqual(chmod.call_count, 1)
        self.assertEqual(stat.S_IMODE(self.app.stat().st_mode), 0o750)
        self.assertEqual(self.stamp(first), first_before)
        self.assertNotEqual(second.read_bytes(), raw)


class YarnMarkerCustody(unittest.TestCase):
    expect = Diagnostics.expect

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name).resolve()
        self.app = self.work / 'app'
        self.app.mkdir(mode=0o700)
        self.plane = self.app / 'node_modules'
        self.plane.mkdir(mode=0o700)
        for name in witness.PINS:
            path = self.app / name
            path.write_bytes((witness.ROOT / 'v2' / 'dependencies' / name).read_bytes())
            path.chmod(0o600)
        self.marker = self.plane / witness.YARN_MARKER
        self.raw = ('bounded opaque cache ' + CANARY).encode('ascii')
        self.marker.write_bytes(self.raw)
        self.marker.chmod(0o664)
        child = self.plane / 'separate'
        child.mkdir(mode=0o700)
        peer_manifest = child / 'package.json'
        peer_manifest.write_bytes(b'{"name":"separate","version":"1.0.0"}')
        peer_manifest.chmod(0o600)
        self.peer = child / witness.YARN_MARKER
        self.peer.write_bytes(self.raw)
        self.peer.chmod(0o666)
        self.binding = witness.prepare_generated_root_inputs(self.work)

    def prepare(self):
        witness.prepare_generated_yarn_marker(self.work, self.binding)

    def refuse(self, detail):
        with patch.object(os, 'fchmod', wraps=os.fchmod) as mode:
            self.expect(self.prepare, witness.Fault.ROOT_INPUT_SETUP, detail)
            mode.assert_not_called()

    def test_only_fixed_marker_mode_changes_bytes_inode_and_all_peers_remain(self):
        identity = witness.entry_identity(self.marker.lstat())
        others = (self.work, self.app, self.plane, self.peer, *(self.app / k for k in witness.PINS))
        before = {p: witness.entry_stamp(p.lstat()) for p in others}
        real_mode = os.fchmod
        calls = []

        def observed(fd, mode):
            calls.append((witness.entry_identity(os.fstat(fd)), mode))
            real_mode(fd, mode)

        with patch.object(os, 'fchmod', side_effect=observed):
            self.prepare()
            safe_stamp = witness.entry_stamp(self.marker.lstat())
            self.prepare()
        self.assertEqual(calls, [(identity, 0o644)])
        self.assertEqual(witness.entry_stamp(self.marker.lstat()), safe_stamp)
        self.assertEqual(witness.entry_identity(self.marker.lstat()), identity)
        self.assertEqual(stat.S_IMODE(self.marker.stat().st_mode), 0o644)
        self.assertEqual(self.marker.read_bytes(), self.raw)
        self.assertEqual({p: witness.entry_stamp(p.lstat()) for p in others}, before)

    def test_marker_absent_or_untrusted_type_link_or_extent_never_chmods(self):
        for shape, detail in (('absent', 'input-open'), ('symlink', 'input-open'), ('hardlink', 'input-links'),
                              ('fifo', 'input-type'), ('directory', 'input-type'), ('empty', 'input-size')):
            with self.subTest(shape=shape):
                self.marker.unlink()
                if shape == 'symlink':
                    self.marker.symlink_to(self.peer)
                elif shape == 'hardlink':
                    os.link(self.peer, self.marker)
                elif shape == 'fifo':
                    os.mkfifo(self.marker)
                elif shape == 'directory':
                    self.marker.mkdir()
                elif shape == 'empty':
                    self.marker.touch()
                self.refuse('marker-initial:' + detail)
                if shape == 'directory':
                    self.marker.rmdir()
                elif shape != 'absent':
                    self.marker.unlink()
                self.marker.write_bytes(self.raw)
                self.marker.chmod(0o664)
        with patch.object(witness, 'ROOT_SOURCE_LIMIT', len(self.raw) - 1):
            self.refuse('marker-initial:input-size')
        self.assertEqual(self.peer.read_bytes(), self.raw)
        self.assertEqual(stat.S_IMODE(self.peer.stat().st_mode), 0o666)

    def test_foreign_marker_identity_and_unrelated_mode_bits_refuse(self):
        expected = self.marker.stat()
        real_stat = os.fstat

        def sample(fd, field, value):
            st = real_stat(fd)
            if st.st_ino != expected.st_ino or st.st_dev != expected.st_dev:
                return st
            fields = ('st_dev', 'st_ino', 'st_uid', 'st_gid', 'st_nlink', 'st_size', 'st_mode', 'st_mtime_ns', 'st_ctime_ns')
            return SimpleNamespace(**{f: value if f == field else getattr(st, f) for f in fields})

        for field, value, tag in (('st_uid', expected.st_uid + 1, 'input-owner'),
                                  ('st_dev', expected.st_dev + 1, 'input-device')):
            with self.subTest(field=field), patch.object(os, 'fstat', side_effect=lambda fd: sample(fd, field, value)):
                self.refuse('marker-initial:' + tag)
        self.marker.chmod(0o1664)
        self.refuse('marker-initial:input-special-bits')
        self.assertEqual(stat.S_IMODE(self.marker.stat().st_mode), 0o1664)

    def test_module_plane_or_prior_root_binding_drift_refuses_before_any_change(self):
        self.plane.chmod(0o775)
        self.refuse('marker-initial:marker-plane-custody')
        self.assertEqual(stat.S_IMODE(self.plane.stat().st_mode), 0o775)
        self.plane.chmod(0o700)
        (self.app / 'package.json').chmod(0o640)
        self.refuse('marker-initial:before-pair-binding')
        self.assertEqual(stat.S_IMODE(self.marker.stat().st_mode), 0o664)

    def test_marker_fd_does_not_chmod_a_late_replacement(self):
        before = self.marker.lstat().st_ino
        saved = self.plane / 'original-cache'
        real_mode = os.fchmod

        def replace_name(fd, mode):
            self.assertEqual(os.fstat(fd).st_ino, before)
            self.marker.rename(saved)
            self.marker.write_bytes(self.raw)
            self.marker.chmod(0o666)
            real_mode(fd, mode)

        with patch.object(os, 'fchmod', side_effect=replace_name) as mode:
            self.expect(self.prepare, witness.Fault.ROOT_INPUT_SETUP, 'marker-after:input-binding')
            self.assertEqual(mode.call_count, 1)
        self.assertNotEqual(self.marker.lstat().st_ino, before)
        self.assertEqual(stat.S_IMODE(self.marker.stat().st_mode), 0o666)
        self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o644)

    def test_refusal_reports_real_aggregate_after_temporary_output_activity(self):
        writable = self.plane / 'writable-slot'
        writable.mkdir()
        writable.chmod(0o775)
        (writable / 'package.json').write_bytes(b'diagnostic must not open this branch')
        refusal = witness.StageRefused(witness.Fault.CLI_LAYOUT_REFUSAL, 'package-dir:writable')
        before = set(self.work.iterdir())

        def simulate_readback(app, output):
            self.assertEqual(app, self.app)
            self.assertEqual(output.parent, self.work)
            self.assertNotEqual(output, app)
            with tempfile.TemporaryDirectory(dir=output) as result:
                (Path(result) / CANARY).write_bytes(b'ephemeral output')
            raise refusal

        stderr = StringIO()
        with patch.object(witness, 'verify', side_effect=simulate_readback), redirect_stdout(StringIO()), \
                redirect_stderr(stderr), self.assertRaises(witness.StageRefused) as observed:
            witness.verify_generated_fixture(self.work)
        self.assertIs(observed.exception, refusal)
        self.assertEqual(stderr.getvalue().strip(),
                         'Installed npm witness: read-only custody observation [partial] package-dir:writable')
        self.assertEqual(set(self.work.iterdir()), before)

    def test_marker_bytes_are_rechecked_after_mode_only_operation(self):
        real_mode = os.fchmod

        def change_bytes(fd, mode):
            real_mode(fd, mode)
            self.marker.write_bytes(self.raw[:-1] + bytes([self.raw[-1] ^ 1]))

        with patch.object(os, 'fchmod', side_effect=change_bytes) as mode:
            self.expect(self.prepare, witness.Fault.ROOT_INPUT_SETUP, 'marker-after:input-digest')
            self.assertEqual(mode.call_count, 1)
        self.assertNotEqual(self.marker.read_bytes(), self.raw)


class CustodyObservation(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name).resolve()
        self.app = self.work / 'app'
        self.plane = self.app / 'node_modules'
        self.app.mkdir(mode=0o700)
        self.plane.mkdir(mode=0o700)
        (self.plane / '.yarn-integrity').write_bytes(b'unrelated opaque metadata diagnostic never reads')
        (self.plane / '.yarn-integrity').chmod(0o600)
        fd = os.open(self.app, survey.DIR_FLAGS)
        self.addCleanup(os.close, fd)
        self.fd = fd

    def test_simultaneous_roles_bounded_partial_without_descending_or_printing_names(self):
        blocked = self.plane / ('private-' + CANARY.lower())
        blocked.mkdir(mode=0o700)
        blocked.chmod(0o775)
        unsafe = blocked / 'package.json'
        unsafe.write_bytes(b'diagnostic must not visit this subtree')
        unsafe.chmod(0o666)
        scoped = self.plane / '@safe-scope' / 'separate'
        scoped.mkdir(parents=True)
        manifest = scoped / 'package.json'
        manifest.write_bytes(b'metadata-only file, parser must not be invoked')
        manifest.chmod(0o664)
        target = self.work / CANARY
        target.mkdir()
        (scoped / 'dist').symlink_to(target, target_is_directory=True)
        wrapper = self.plane / 'vendor'
        pnpm = wrapper / 'dist' / 'node_modules' / '.pnpm'
        pnpm.mkdir(parents=True)
        (wrapper / 'package.json').write_bytes(b'declared ordinary slot fixture')
        binary = self.plane / '.bin'
        binary.mkdir(mode=0o700)
        (binary / CANARY).symlink_to(target)
        (pnpm / CANARY).symlink_to(target)
        for directory in (scoped, scoped.parent, wrapper, wrapper / 'dist', pnpm.parent, pnpm):
            directory.chmod(0o700)
        (wrapper / 'package.json').chmod(0o600)
        original = {p: witness.entry_stamp(p.lstat())
                    for p in (blocked, unsafe, manifest, target, binary, pnpm)}
        visited = set()
        scan = os.scandir

        def observe(fd):
            visited.add(os.fstat(fd).st_ino)
            return scan(fd)

        with patch.object(os, 'scandir', side_effect=observe), patch.object(os, 'fchmod') as chmod:
            text = survey.describe(self.fd)
            chmod.assert_not_called()
        self.assertEqual(text, 'Installed npm witness: read-only custody observation [partial] '
                               'dist-dir:link, package-dir:writable, package-manifest:writable')
        self.assertNotIn(CANARY, text)
        self.assertFalse(visited & {d.stat().st_ino for d in (blocked, target, binary, pnpm)})
        self.assertEqual({p: witness.entry_stamp(p.lstat()) for p in original}, original)

    def test_count_and_time_limits_and_generic_fallback_are_sanitized(self):
        with patch.object(survey, 'MAX_VISITS', 1):
            self.assertEqual(survey.describe(self.fd),
                             'Installed npm witness: read-only custody observation [partial] survey:limit')
        with patch.object(survey, 'SECONDS', 0):
            self.assertIn('[partial] survey:limit', survey.describe(self.fd))
        stderr = StringIO()
        with patch.object(witness, 'reopen_generated_stage', side_effect=PermissionError(CANARY)), redirect_stderr(stderr):
            witness.report_refused_layout(self.work, None)
        self.assertEqual(stderr.getvalue().strip(),
                         'Installed npm witness: read-only custody observation [partial] fixture observation refused')


if __name__ == '__main__':
    unittest.main()
