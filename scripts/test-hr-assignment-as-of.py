"""CLI boundaries and private result validation for the internal HR count."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
import hr_assignment_as_of as hr


ARGS = ['--snapshot-db', 'otkrytie_rehearsal_abcd1234abcd1234', '--local-endpoint', '127.0.0.1',
        '--department-id', '9223372036854775807', '--observed-on', '2027-12-31']
COUNTS = {'activeAssignmentRecords': 3, 'distinctAssignedPeople': 2}


class HrTests(unittest.TestCase):
    def call(self, args=ARGS):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            rc = hr.main(args)
        return rc, out.getvalue(), err.getvalue()

    def test_exact_int8_department_and_date_bound_to_read_only_sql(self):
        with patch.object(hr.snapshot.shutil, 'which', return_value='/usr/bin/psql'), patch.object(
                hr.snapshot.subprocess, 'run', return_value=subprocess.CompletedProcess(
                    [], 0, json.dumps({'metrics': COUNTS}).encode(), b'')) as pg:
            rc, out, err = self.call()
        self.assertEqual((rc, err), (0, ''))
        self.assertEqual(json.loads(out), {'basis': 'internal-hr-department-assignments-as-of-v1',
                         'departmentId': '9223372036854775807', 'observedOn': '2027-12-31', **COUNTS})
        command = pg.call_args.args[0]
        source = pg.call_args.kwargs['input']
        self.assertIn('-XqAtw', command)
        self.assertIn('department_id=9223372036854775807', command)
        self.assertIn('observed_on=2027-12-31', command)
        self.assertEqual(command[command.index('--host') + 1], '127.0.0.1')
        self.assertIn(b'ISOLATION LEVEL REPEATABLE READ READ ONLY', source)
        # PostgreSQL conceals other-role backend types as NULL for ordinary readers.
        self.assertIn(b"backend_type IS DISTINCT FROM 'autovacuum worker'", source)
        self.assertIn(b'ONLY public."schoolEmploymentPeriods"', source)
        self.assertNotIn(b'"schoolWorkloadFacts"', source)
        self.assertNotIn(b'"schoolEmploymentKinds"', source)
        self.assertNotIn('PGPASSWORD', pg.call_args.kwargs['env'])

    def test_input_grammar_refuses_before_opening_db(self):
        for flag, invalid in [('--department-id', '0001'), ('--department-id', '9223372036854775808'),
                              ('--observed-on', '20271231'), ('--observed-on', '2027-1-3'),
                              ('--observed-on', '2027-02-29'),
                              ('--snapshot-db', 'otkrytie_v2_ci'),
                              ('--local-endpoint', 'localhost,sensitive-endpoint.test')]:
            with self.subTest(flag=flag, invalid=invalid), patch.object(hr.snapshot, 'run_fixed_query') as pg:
                args = ARGS.copy()
                args[args.index(flag) + 1] = invalid
                with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err, self.assertRaises(SystemExit) as exc:
                    hr.main(args)
                self.assertEqual(exc.exception.code, 2)
                self.assertEqual(out.getvalue(), '')
                self.assertNotIn(invalid, err.getvalue())
                pg.assert_not_called()

    def test_unknown_argv_is_redacted(self):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err, self.assertRaises(SystemExit) as exc:
            hr.main([*ARGS, '--unknown', 'SENSITIVE-IMPORTED-TEXT'])
        self.assertEqual(exc.exception.code, 2)
        self.assertEqual(out.getvalue(), '')
        self.assertIn('invalid_arguments', err.getvalue())
        self.assertNotIn('SENSITIVE-IMPORTED-TEXT', err.getvalue())

    def test_known_zero_is_distinct_from_missing_history_or_inactive_link(self):
        zero = {'activeAssignmentRecords': 0, 'distinctAssignedPeople': 0}
        with patch.object(hr.snapshot, 'run_fixed_query', return_value=(json.dumps({'metrics': zero}).encode(), 'query')):
            rc, out, err = self.call()
        self.assertEqual((rc, err), (0, ''))
        self.assertEqual({name: json.loads(out)[name] for name in zero}, zero)
        for blocker in ('missing_joined_assignment_history', 'inactive_linked_employment', 'employment_person_mismatch'):
            payload = json.dumps({'blockers': [blocker]}).encode()
            with self.subTest(blocker=blocker), patch.object(hr.snapshot, 'run_fixed_query', return_value=(payload, 'query')):
                self.assertEqual(self.call(), (1, '', f'HR snapshot unavailable: {blocker}\n'))

    def test_unexpected_pg_payload_never_exposes_or_fabricates_rows(self):
        for bad in [
            b'{"metrics":{"private":"not for stdout"}}',
            b'{"blockers":["unknown_department","private source text"]}',
            b'{"blockers":["unknown_department","unknown_department"]}',
            b'{"blockers":["unknown_department","incomplete_assignment_period"]}',
            b'{"blockers":["unresolved_assignment_person"],"blockers":["unresolved_assignment_position"]}',
            b'{"metrics":null}', b'[]', b'{"metrics":{}} trailing',
            json.dumps({'metrics': COUNTS}).encode('utf-16'),
            b'\xef\xbb\xbf' + json.dumps({'metrics': COUNTS}).encode(),
            *[json.dumps({'metrics': COUNTS | invalid}).encode() for invalid in (
                {'distinctAssignedPeople': True}, {'activeAssignmentRecords': 3.0},
                {'activeAssignmentRecords': 0}, {'activeAssignmentRecords': -1},
                {'distinctAssignedPeople': 0}, {'distinctAssignedPeople': 4},
                {'activeAssignmentRecords': 9223372036854775808}, {'personId': 42},
            )],
        ]:
            with self.subTest(bad=bad[:30]), patch.object(hr.snapshot, 'run_fixed_query', return_value=(bad, 'query')):
                self.assertEqual(self.call(), (1, '', 'HR snapshot unavailable: unexpected_snapshot_response\n'))

    def test_pg_failure_does_not_echo_rows_or_driver_diagnostics(self):
        with patch.object(hr.snapshot.shutil, 'which', return_value='/usr/bin/psql'), patch.object(
                hr.snapshot.subprocess, 'run', return_value=subprocess.CompletedProcess(
                    [], 1, b'secret-row', b'private PG diagnostics')):
            self.assertEqual(self.call(), (1, '', 'HR snapshot unavailable: snapshot_query_failed\n'))


if __name__ == '__main__':
    unittest.main()
