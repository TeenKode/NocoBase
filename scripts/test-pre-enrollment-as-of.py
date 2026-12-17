"""Operator CLI failures, safe results and PostgreSQL command boundary."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
import pre_enrollment_as_of as pre


ARGS = ['--snapshot-db', 'otkrytie_rehearsal_89abcdef01234567',
        '--scope-id', '9007199254740993', '--year-id', '9223372036854775807',
        '--observed-on', '2028-02-29', '--local-endpoint', '127.0.0.1']
METRICS = {'activeDepartments': 1, 'scopedGroups': 2, 'scopedGroupsWithDatedHistory': 2,
           'activeEnrollmentPeriods': 0, 'distinctEnrolledPeople': 0, 'groupsWithActiveEnrollments': 0}


class AsOfTests(unittest.TestCase):
    def test_input_types_are_strict(self):
        cases = [
            ('--scope-id', ('0', '01', '1e3', '9223372036854775808', '1\n', '1:scope')),
            ('--year-id', ('-1', '9123 ', 'null')),
            ('--observed-on', ('20280229', '2028-W09-2', '2028-2-29', '2027-02-29', '2028-02-29T00:00:00Z')),
            ('--snapshot-db', ('postgres', 'otkrytie_v2_ci', 'otkrytie_rehearsal_89ABCDEF01234567',
                               'dbname=otkrytie_rehearsal_89abcdef01234567')),
            ('--local-endpoint', ('localhost', '192.0.2.1', 'example.test', '127.0.0.1,example.test')),
            ('--port', ('0', '65536', '123,345')),
        ]
        for flag, values in cases:
            for value in values:
                with self.subTest(flag=flag, value=value), patch.object(pre, 'count') as count:
                    args = ARGS.copy()
                    if flag in args:
                        args[args.index(flag) + 1] = value
                    else:
                        args.extend([flag, value])
                    with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()), self.assertRaises(SystemExit) as exc:
                        pre.main(args)
                    count.assert_not_called()
                    self.assertEqual(exc.exception.code, 2)
                    self.assertEqual(out.getvalue(), '')

    def test_known_zero_uses_bound_arguments_and_only_fixed_projection(self):
        with patch.object(pre.shutil, 'which', return_value='/usr/bin/psql'), patch.object(
                pre.subprocess, 'run', return_value=subprocess.CompletedProcess(
                    [], 0, json.dumps({'metrics': METRICS}).encode(), b'')) as pg:
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                self.assertEqual(pre.main(ARGS), 0)
        self.assertEqual(err.getvalue(), '')
        self.assertEqual(json.loads(out.getvalue()), {'basis': pre.BASIS, 'scopeId': '9007199254740993',
                         'academicYearId': '9223372036854775807', 'observedOn': '2028-02-29', **METRICS})
        invocation = pg.call_args
        command = invocation.args[0]
        self.assertIn('-XqAtw', command)
        self.assertIn('scope_id=9007199254740993', command)
        self.assertIn('year_id=9223372036854775807', command)
        self.assertNotIn('PGPASSWORD', invocation.kwargs['env'])
        self.assertNotIn('PGHOSTADDR', invocation.kwargs['env'])
        self.assertEqual(invocation.kwargs['env']['PGPASSFILE'], '/dev/null')
        self.assertIn(b'ISOLATION LEVEL REPEATABLE READ READ ONLY', invocation.kwargs['input'])
        self.assertIn(b'SET LOCAL row_security = off', invocation.kwargs['input'])
        self.assertIn(b"backend_type IS DISTINCT FROM 'autovacuum worker'", invocation.kwargs['input'])

    def test_rejected_or_malformed_pg_output_never_exposes_data(self):
        for raw, safe_code in [
            (b'{"blockers":["unresolved_enrollment_person"]}', 'unresolved_enrollment_person'),
            (b'{"blockers":["private row"]}', 'unexpected_snapshot_response'),
            (b'{"blockers":["unknown_scope","unknown_scope"]}', 'unexpected_snapshot_response'),
            (b'{"blockers":["unknown_scope"],"blockers":["ambiguous_enrollment"]}', 'unexpected_snapshot_response'),
            (b'{"private row":"private row"}', 'unexpected_snapshot_response'),
            (json.dumps({'metrics': METRICS | {'scopedGroupsWithDatedHistory': 0}}).encode(), 'unexpected_snapshot_response'),
            (json.dumps({'metrics': METRICS | {'groupsWithActiveEnrollments': 3}}).encode(), 'unexpected_snapshot_response'),
            (json.dumps({'metrics': METRICS | {'distinctEnrolledPeople': True}}).encode(), 'unexpected_snapshot_response'),
        ]:
            with self.subTest(code=safe_code), patch.object(pre.shutil, 'which', return_value='/usr/bin/psql'), patch.object(
                    pre.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, raw, b'private row')):
                with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                    self.assertEqual(pre.main(ARGS), 1)
                self.assertEqual(out.getvalue(), '')
                self.assertIn(safe_code, err.getvalue())
                self.assertNotIn('private row', err.getvalue())

    def test_unavailable_pg_does_not_leak_driver_error_or_stdout(self):
        for answer in (subprocess.CompletedProcess([], 1, b'private row', b'private row'),
                       subprocess.TimeoutExpired('private row', 35), FileNotFoundError('private row')):
            kwargs = {'side_effect' if isinstance(answer, Exception) else 'return_value': answer}
            with self.subTest(answer=type(answer).__name__), patch.object(pre.shutil, 'which', return_value='/usr/bin/psql'), patch.object(
                    pre.subprocess, 'run', **kwargs):
                with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                    self.assertEqual(pre.main(ARGS), 1)
                self.assertEqual(out.getvalue(), '')
                self.assertEqual(err.getvalue(), 'PRE snapshot unavailable: snapshot_query_failed\n')


if __name__ == '__main__':
    unittest.main()
