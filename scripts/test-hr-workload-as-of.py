"""Fail-closed guards and exact decimal output for recorded workload evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import hr_workload_as_of as workload


ARGS = argparse.Namespace(snapshot_db='otkrytie_rehearsal_0123456789abcdef', local_endpoint='127.0.0.1',
                          port='5432', department_id='9007199254741804', observed_on='2027-12-31')
CLI = ['--verified-synthetic-restore', '--snapshot-db', ARGS.snapshot_db, '--local-endpoint', ARGS.local_endpoint,
       '--department-id', ARGS.department_id, '--observed-on', ARGS.observed_on]
METRICS = {'activeAssignmentRecords': 3, 'distinctAssignedPeople': 2, 'recordedRateSum': '0.3003'}


def packed(metrics):
    return json.dumps({'metrics': metrics}).encode('ascii') + b'\n'


class WorkloadTest(unittest.TestCase):
    def test_same_transaction_has_the_original_hr_qualification_and_exact_id_projection(self):
        old = workload.hr.SQL.read_bytes()
        new = workload.pinned_statement()
        self.assertEqual(hashlib.sha256(old).hexdigest(), workload.HR_SHA)
        original = old.split(workload.FRAME)[1].split(workload.OUTPUT)[0]
        amended = original.replace(b'SELECT d.id AS department_id', b'SELECT a.id AS assignment_id, d.id AS department_id')
        self.assertEqual(new.count(amended), 1)
        self.assertEqual(new.count(b'BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;'), 1)
        self.assertTrue(new.endswith(workload.FALLBACK + b'\\endif\n\nCOMMIT;\n'))
        self.assertLess(new.index(b'AS workload_shape'), new.index(amended))
        self.assertNotIn(b'minutesPerWeek', new)
        self.assertNotIn(b'::float', new)

    def test_hash_and_exact_assembly_anchors_fail_before_process(self):
        with tempfile.TemporaryDirectory() as directory:
            altered = Path(directory) / 'candidate.sql'
            data = workload.hr.SQL.read_bytes() + workload.FRAME
            altered.write_bytes(data)
            for mode in ('original', 'extension', 'duplicate_frame'):
                with self.subTest(mode=mode), patch.object(workload.subprocess, 'run') as process:
                    guard = (patch.object(workload, 'SQL', altered) if mode == 'extension'
                             else patch.object(workload.hr, 'SQL', altered))
                    pin = hashlib.sha256(data).hexdigest() if mode == 'duplicate_frame' else workload.HR_SHA
                    with guard, patch.object(workload, 'HR_SHA', pin):
                        with self.assertRaisesRegex(workload.snapshot.Refused, '^query_version_mismatch$'):
                            workload.count(ARGS)
                    process.assert_not_called()

    def test_exact_nonnegative_numeric_string_never_converts_to_float(self):
        for rate in ('0.3003', '0.0000', '999999.9999', '1200000.0000'):
            with self.subTest(rate=rate):
                metrics = dict(METRICS, recordedRateSum=rate)
                self.assertEqual(workload.result_of(packed(metrics)), metrics)
        maximum = {'activeAssignmentRecords': workload.MAX_ASSIGNMENTS, 'distinctAssignedPeople': 1,
                   'recordedRateSum': '9999999999.0000'}
        self.assertEqual(workload.result_of(packed(maximum)), maximum)

    def test_reject_special_floats_overprecision_wrong_width_and_out_of_range_by_count(self):
        for rate in ('0.0', '0.30030', '-0.0000', '-1.0000', '+0.0000', '00.3003', '1e-4',
                     'NaN', 'Infinity', '-Infinity', '0,3003', '0.3003\n', '0.3003 ',
                     '3000000.0000', '12345678901.0000', 0.3003, 0, False, None):
            with self.subTest(rate=rate), self.assertRaisesRegex(workload.snapshot.Refused, '^unexpected_snapshot_response$'):
                workload.result_of(packed(dict(METRICS, recordedRateSum=rate)))

    def test_zero_missing_eligible_or_partial_metrics_cannot_look_successful(self):
        for change in ({'activeAssignmentRecords': 0, 'distinctAssignedPeople': 0, 'recordedRateSum': '0.0000'},
                       {'activeAssignmentRecords': 1, 'distinctAssignedPeople': 2},
                       {'activeAssignmentRecords': workload.MAX_ASSIGNMENTS + 1},
                       {'distinctAssignedPeople': 0}, {'distinctAssignedPeople': True},
                       {'activeAssignmentRecords': 3.0}, {'selectedDepartment': 'hidden'}):
            with self.subTest(change=change), self.assertRaisesRegex(workload.snapshot.Refused, '^unexpected_snapshot_response$'):
                workload.result_of(packed(dict(METRICS, **change)))
        with self.assertRaisesRegex(workload.snapshot.Refused, '^unexpected_snapshot_response$'):
            workload.result_of(packed({'recordedRateSum': '0.0000'}))

    def test_blockers_are_closed_and_never_return_partial_totals(self):
        for known in ('no_active_assignments', 'missing_workload_rate', 'workload_fact_limit',
                      'workload_assignment_limit', 'unresolved_workload_assignment', 'inactive_linked_employment'):
            with self.subTest(known=known), self.assertRaisesRegex(workload.snapshot.Refused, '^' + known + '$'):
                workload.result_of(json.dumps({'blockers': [known]}).encode())
        for bad in (b'{"blockers":["untrusted raw detail"]}',
                    b'{"blockers":["missing_workload_rate","missing_workload_rate"]}',
                    b'{"blockers":["overlapping_active_workloads","missing_workload_rate"]}',
                    packed(METRICS) * 2, b' ' * 2049,
                    json.dumps({'metrics': METRICS, 'blockers': ['invalid_workload_rate']}).encode()):
            with self.subTest(bad=bad), self.assertRaisesRegex(workload.snapshot.Refused, '^unexpected_snapshot_response$'):
                workload.result_of(bad)

    def test_one_private_psql_invocation_with_only_fixed_caps_and_selectors(self):
        p = subprocess.CompletedProcess([], 0, packed(METRICS), b'')
        with patch.object(workload.shutil, 'which', return_value='/usr/bin/psql') as available, \
                patch.object(workload.subprocess, 'run', return_value=p) as invoke:
            self.assertEqual(workload.count(ARGS), METRICS)
        available.assert_called_once_with('psql', path=workload.snapshot.ENV['PATH'])
        invoke.assert_called_once_with(
            ['/usr/bin/psql', '-XqAtw', '--host', ARGS.local_endpoint, '--port', ARGS.port,
             '--dbname', ARGS.snapshot_db, '-v', 'ON_ERROR_STOP=1', '-v', 'snapshot=' + ARGS.snapshot_db,
             '-v', 'department_id=' + ARGS.department_id, '-v', 'observed_on=' + ARGS.observed_on,
             '-v', 'assignment_cap=10000', '-v', 'fact_cap=50000'],
            input=workload.pinned_statement(), env=dict(workload.snapshot.ENV, PGPASSFILE='/dev/null/no-passfile'),
            capture_output=True, timeout=35)

    def test_connection_or_warning_is_redacted_even_if_stdout_looks_valid(self):
        for status, stderr in ((1, b''), (0, b'protected error argument')):
            p = subprocess.CompletedProcess([], status, packed(METRICS), stderr)
            with patch.object(workload.shutil, 'which', return_value='/usr/bin/psql'), \
                    patch.object(workload.subprocess, 'run', return_value=p):
                with self.assertRaisesRegex(workload.snapshot.Refused, '^snapshot_query_failed$'):
                    workload.count(ARGS)

    def test_invalid_inputs_never_echo_a_selector_or_connect(self):
        for args in (CLI[1:], CLI + ['--rate', 'not-for-output'], CLI + ['--department-id', '092'],
                     CLI + ['--department-id', '9223372036854775808'], CLI + ['--observed-on', '2027-02-29'],
                     CLI + ['--port', '0'], CLI + ['--local-endpoint', 'not-for-output'],
                     CLI + ['--snapshot-db', 'not-for-output']):
            with self.subTest(args=args):
                p = subprocess.run([sys.executable, '-B', workload.__file__, *args],
                                   capture_output=True, timeout=5, text=True, check=False)
                self.assertEqual((p.returncode, p.stdout), (2, ''))
                self.assertTrue(p.stderr.endswith('HR workload unavailable: invalid_arguments\n'))
                self.assertNotIn(ARGS.department_id, p.stderr)
                self.assertNotIn('not-for-output', p.stderr)


if __name__ == '__main__':
    unittest.main()
