"""Directed tests for the hosted witness's closed, redacted diagnostics."""
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import installed_npm_inventory_ci as witness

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


if __name__ == '__main__':
    unittest.main()
