"""CLI privacy, scope, PostgreSQL admission, and result contracts for SOC."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import re
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
import soc_meal_coverage_as_of as soc


ARGS = ['--snapshot-db', 'otkrytie_rehearsal_9876abcd9876abcd', '--local-endpoint', '127.0.0.1',
        '--department-id', '9007199254740993', '--observed-on', '2028-01-02']
COUNTS = {'activeMealCoverageRecords': 3, 'distinctPeopleWithRecordedCoverage': 2}


class MealCoverageTests(unittest.TestCase):
    def call(self, args=ARGS):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            result = soc.main(args)
        return result, out.getvalue(), err.getvalue()

    def test_bound_department_and_day_use_only_the_fixed_meal_projection(self):
        with patch.object(soc.snapshot.shutil, 'which', return_value='/usr/bin/psql'), patch.object(
                soc.snapshot.subprocess, 'run', return_value=subprocess.CompletedProcess(
                    [], 0, json.dumps({'metrics': COUNTS}).encode(), b'')) as pg:
            rc, out, err = self.call()
        self.assertEqual((rc, err), (0, ''))
        self.assertEqual(json.loads(out), {'basis': 'internal-soc-department-meal-coverage-as-of-v1',
                         'departmentId': '9007199254740993', 'observedOn': '2028-01-02', **COUNTS})
        pg.assert_called_once()
        command, kw = pg.call_args.args[0], pg.call_args.kwargs
        self.assertIn('-XqAtw', command)
        for value in ('department_id=9007199254740993', 'observed_on=2028-01-02',
                      'snapshot=otkrytie_rehearsal_9876abcd9876abcd'):
            self.assertIn(value, command)
        source = kw['input']
        self.assertEqual(source, soc.SQL.read_bytes())
        self.assertIn(b'ISOLATION LEVEL REPEATABLE READ READ ONLY', source)
        self.assertIn(b'SET LOCAL row_security = off', source)
        self.assertIn(b"backend_type IS DISTINCT FROM 'autovacuum worker'", source)
        self.assertEqual({name or plain for name, plain in re.findall(rb'public\.(?:"(\w+)"|(\w+))', source)},
                         {b'schoolMealCoveragePeriods', b'schoolMealKinds', b'schoolPeople', b'departments'})
        self.assertIn(b'count(DISTINCT person_id)', source)
        self.assertNotIn(b'kind.title', source)
        self.assertNotIn(b'kind.code', source)
        self.assertNotIn('PGPASSWORD', kw['env'])
        self.assertNotIn('PGSERVICE', kw['env'])

    def test_bad_arguments_and_unsupported_filters_are_not_echoed(self):
        invalid = []
        for flag, value in [('--department-id', '0001000'), ('--department-id', '9223372036854775808'),
                            ('--observed-on', '20280102'), ('--observed-on', '2027-02-29'),
                            ('--observed-on', '2028-01-02T00:00:00Z'), ('--local-endpoint', 'private-db.example'),
                            ('--snapshot-db', 'private-source-db')]:
            args = ARGS.copy()
            args[args.index(flag) + 1] = value
            invalid.append((args, value))
        invalid.extend(([*ARGS, flag, 'PRIVATE-FILTER-VALUE'], 'PRIVATE-FILTER-VALUE')
                       for flag in ('--meal-kind-id', '--include-descendants', '--port'))
        with patch.object(soc.snapshot, 'run_fixed_query') as pg:
            for argv, value in invalid:
                with self.subTest(value=value), redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                    with self.assertRaises(SystemExit) as exc:
                        soc.main(argv)
                    self.assertEqual(exc.exception.code, 2)
                    self.assertEqual(out.getvalue(), '')
                    self.assertTrue(err.getvalue().endswith('SOC snapshot unavailable: invalid_arguments\n'))
                    self.assertNotIn(value, err.getvalue())
        pg.assert_not_called()

    def test_zero_is_not_no_history_or_a_busy_snapshot(self):
        zero = {field: 0 for field in COUNTS}
        cases = [
            ({'metrics': zero}, 0, None),
            ({'blockers': ['missing_recorded_coverage_history']}, 1, 'missing_recorded_coverage_history'),
            ({'blockers': ['snapshot_not_admitted']}, 1, 'snapshot_not_admitted'),
            ({'blockers': ['missing_recorded_coverage_history', 'unresolved_coverage_kind']},
             1, 'missing_recorded_coverage_history, unresolved_coverage_kind'),
        ]
        for payload, status, reason in cases:
            with self.subTest(payload=payload), patch.object(soc.snapshot, 'run_fixed_query',
                    return_value=(json.dumps(payload).encode(), 'unused')):
                rc, out, err = self.call()
            if status:
                self.assertEqual((rc, out, err), (1, '', f'SOC snapshot unavailable: {reason}\n'))
            else:
                self.assertEqual((rc, err), (0, ''))
                self.assertEqual({key: json.loads(out)[key] for key in COUNTS}, zero)

    def test_bad_results_do_not_become_totals_or_expose_row_details(self):
        malformed = [
            b'[]', b'{"metrics": null}', b'{"metrics": {}} trailing',
            b'{"blockers": ["unresolved_coverage_kind","unresolved_coverage_kind"]}',
            b'{"blockers": ["unresolved_coverage_kind","unknown_department"]}',
            b'{"blockers": ["unknown_department"],"blockers": ["snapshot_not_admitted"]}',
            b'{"blockers": ["private record details"]}',
            json.dumps({'metrics': COUNTS}).encode('utf-16'),
            b'\xef\xbb\xbf' + json.dumps({'metrics': COUNTS}).encode(),
            *[json.dumps({'metrics': COUNTS | change}).encode() for change in (
                {'distinctPeopleWithRecordedCoverage': True},
                {'distinctPeopleWithRecordedCoverage': 4},
                {'activeMealCoverageRecords': -1},
                {'activeMealCoverageRecords': 3.0},
                {'activeMealCoverageRecords': 9223372036854775808},
                {'distinctPeopleWithRecordedCoverage': 0},
                {'activeMealCoverageRecords': 0},
                {'mealKinds': {'private category': 2}},
                {'personId': 'private person'},
            )],
        ]
        for raw in malformed:
            with self.subTest(raw=raw[:40]), patch.object(soc.snapshot, 'run_fixed_query', return_value=(raw, 'unused')):
                self.assertEqual(self.call(), (1, '', 'SOC snapshot unavailable: unexpected_snapshot_response\n'))

    def test_connection_errors_do_not_echo_client_stdout_or_stderr(self):
        for failure in (
            subprocess.CompletedProcess([], 1, b'private row', b'private diagnostics'),
            FileNotFoundError('private path'), subprocess.TimeoutExpired('private path', 35),
        ):
            argument = {'side_effect' if isinstance(failure, Exception) else 'return_value': failure}
            with self.subTest(kind=type(failure).__name__), patch.object(
                    soc.snapshot.shutil, 'which', return_value='/usr/bin/psql'), patch.object(
                    soc.snapshot.subprocess, 'run', **argument):
                self.assertEqual(self.call(), (1, '', 'SOC snapshot unavailable: snapshot_query_failed\n'))


if __name__ == '__main__':
    unittest.main()
