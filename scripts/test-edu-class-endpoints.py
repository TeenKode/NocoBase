"""Operator EDU CLI parsing, private result shape and read-only command boundary."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
import edu_class_endpoints as edu


ARGS = ['--snapshot-db', 'otkrytie_rehearsal_abcd1234abcd1234', '--local-endpoint', '127.0.0.1',
        '--class-id', '9007199254740993', '--year-id', '9223372036854775807',
        '--first-date', '2027-01-10', '--second-date', '2027-01-11']
COUNTS = {'first': 2, 'second': 2, 'both': 1, 'onlyFirst': 1, 'onlySecond': 1}


class EndpointsTests(unittest.TestCase):
    def call(self, args=ARGS):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            rc = edu.main(args)
        return rc, out.getvalue(), err.getvalue()

    def test_selected_class_and_dates_are_bound_without_exposed_source_rows(self):
        with patch.object(edu.snapshot.shutil, 'which', return_value='/usr/bin/psql'), patch.object(
                edu.snapshot.subprocess, 'run', return_value=subprocess.CompletedProcess(
                    [], 0, json.dumps({'metrics': COUNTS}).encode(), b'')) as pg:
            rc, out, err = self.call()
        self.assertEqual((rc, err), (0, ''))
        self.assertEqual(json.loads(out), {'basis': 'internal-edu-class-endpoints-v1',
                         'classId': '9007199254740993', 'academicYearId': '9223372036854775807',
                         'firstDate': '2027-01-10', 'secondDate': '2027-01-11', **COUNTS})
        command = pg.call_args.args[0]
        source = pg.call_args.kwargs['input']
        self.assertIn('-XqAtw', command)
        for argument in ('class_id=9007199254740993', 'year_id=9223372036854775807',
                         'first_date=2027-01-10', 'second_date=2027-01-11'):
            self.assertIn(argument, command)
        self.assertIn(b'ISOLATION LEVEL REPEATABLE READ READ ONLY', source)
        self.assertIn(b'SET LOCAL row_security = off', source)
        self.assertIn(b"backend_type IS DISTINCT FROM 'autovacuum worker'", source)
        self.assertNotIn(b'schoolPreschoolEnrollments', source)
        self.assertNotIn(b'schoolScopeDepartments', source)
        self.assertNotIn('PGPASSWORD', pg.call_args.kwargs['env'])

    def test_canonical_strings_and_strictly_ordered_dates_precede_database(self):
        for flag, invalid in [('--class-id', '0001'), ('--year-id', '9223372036854775808'),
                              ('--first-date', '20270110'), ('--first-date', '2027-01-1'),
                              ('--second-date', '2027-02-29'), ('--snapshot-db', 'otkrytie_v2_ci'),
                              ('--local-endpoint', 'localhost,sensitive-endpoint.test')]:
            with self.subTest(flag=flag, invalid=invalid), patch.object(edu.snapshot, 'run_fixed_query') as pg:
                args = ARGS.copy()
                args[args.index(flag) + 1] = invalid
                with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err, self.assertRaises(SystemExit) as exc:
                    edu.main(args)
                self.assertEqual(exc.exception.code, 2)
                self.assertEqual(out.getvalue(), '')
                self.assertNotIn(invalid, err.getvalue())
                pg.assert_not_called()
        for first in ('2027-01-11', '2027-01-12'):
            args = ARGS.copy()
            args[args.index('--first-date') + 1] = first
            with patch.object(edu.snapshot, 'run_fixed_query') as pg:
                self.assertEqual(self.call(args), (1, '', 'EDU snapshot unavailable: dates_not_strictly_ordered\n'))
            pg.assert_not_called()

    def test_unknown_argv_is_redacted(self):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err, self.assertRaises(SystemExit) as exc:
            edu.main([*ARGS, '--unknown', 'SENSITIVE-IMPORTED-TEXT'])
        self.assertEqual(exc.exception.code, 2)
        self.assertEqual(out.getvalue(), '')
        self.assertIn('invalid_arguments', err.getvalue())
        self.assertNotIn('SENSITIVE-IMPORTED-TEXT', err.getvalue())

    def test_qualified_zero_is_distinct_from_no_class_history(self):
        counts = {key: 0 for key in COUNTS}
        with patch.object(edu.snapshot, 'run_fixed_query', return_value=(json.dumps({'metrics': counts}).encode(), 'query')):
            rc, out, err = self.call()
        self.assertEqual((rc, err), (0, ''))
        self.assertEqual({key: json.loads(out)[key] for key in counts}, counts)
        with patch.object(edu.snapshot, 'run_fixed_query', return_value=(b'{"blockers":["missing_selected_class_history"]}', 'query')):
            self.assertEqual(self.call(), (1, '', 'EDU snapshot unavailable: missing_selected_class_history\n'))

    def test_bad_snapshot_payload_never_echoes_or_acts_as_a_total(self):
        for bad in [
            b'{"metrics":{"private":"not for stdout"}}',
            b'{"blockers":["known part","private source text"]}',
            b'{"blockers":["unresolved_enrollment_class","unresolved_enrollment_class"]}',
            b'{"blockers":["unresolved_enrollment_class","class_not_in_academic_year"]}',
            b'{"blockers":["unresolved_enrollment_person"],"blockers":["unresolved_enrollment_class"]}',
            b'{"metrics":null}', b'[]', b'{"metrics":{}} trailing',
            json.dumps({'metrics': COUNTS}).encode('utf-16'),
            b'\xef\xbb\xbf' + json.dumps({'metrics': COUNTS}).encode(),
            *[json.dumps({'metrics': COUNTS | bad_counts}).encode() for bad_counts in (
                {'both': True}, {'second': 2.0}, {'first': -1}, {'onlySecond': 2},
                {'onlyFirst': 9223372036854775808}, {'personId': 42},
            )],
        ]:
            with self.subTest(bad=bad[:30]), patch.object(edu.snapshot, 'run_fixed_query', return_value=(bad, 'query')):
                self.assertEqual(self.call(), (1, '', 'EDU snapshot unavailable: unexpected_snapshot_response\n'))

    def test_pg_failure_has_no_rows_or_diagnostics(self):
        with patch.object(edu.snapshot.shutil, 'which', return_value='/usr/bin/psql'), patch.object(
                edu.snapshot.subprocess, 'run', return_value=subprocess.CompletedProcess(
                    [], 1, b'secret-row', b'private PG diagnostics')):
            self.assertEqual(self.call(), (1, '', 'EDU snapshot unavailable: snapshot_query_failed\n'))


if __name__ == '__main__':
    unittest.main()
