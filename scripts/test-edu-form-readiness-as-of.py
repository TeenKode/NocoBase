"""EDU form-readiness CLI admission, privacy, and partition invariants."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import re
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
import edu_form_readiness_as_of as edu


ARGS = ['--snapshot-db', 'otkrytie_rehearsal_9876abcd9876abcd', '--local-endpoint', '127.0.0.1',
        '--class-id', '9007199254740993', '--year-id', '9223372036854775807', '--observed-on', '2027-02-15']
COUNTS = {'activeEnrolledPeople': 4, 'withOneConfirmedFormKind': 1, 'withNoCurrentRecordedForm': 1,
          'withMultipleConfirmedFormKinds': 1, 'withUnresolvedFormFacts': 1}


class FormReadinessTests(unittest.TestCase):
    def call(self, args=ARGS):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            rc = edu.main(args)
        return rc, out.getvalue(), err.getvalue()

    def test_bound_scope_and_exact_fixed_projection(self):
        with patch.object(edu.snapshot.shutil, 'which', return_value='/usr/bin/psql'), patch.object(
                edu.snapshot.subprocess, 'run', return_value=subprocess.CompletedProcess(
                    [], 0, json.dumps({'metrics': COUNTS}).encode(), b'')) as pg:
            rc, out, err = self.call()
        self.assertEqual((rc, err), (0, ''))
        self.assertEqual(json.loads(out), {'basis': 'internal-edu-class-form-readiness-as-of-v1',
                         'classId': '9007199254740993', 'academicYearId': '9223372036854775807',
                         'observedOn': '2027-02-15', **COUNTS})
        pg.assert_called_once()
        command, args = pg.call_args.args[0], pg.call_args.kwargs
        for token in ('-XqAtw', 'class_id=9007199254740993', 'year_id=9223372036854775807',
                      'observed_on=2027-02-15', 'snapshot=otkrytie_rehearsal_9876abcd9876abcd'):
            self.assertIn(token, command)
        source = args['input']
        self.assertEqual(source, edu.SQL.read_bytes())
        self.assertIn(b'ISOLATION LEVEL REPEATABLE READ READ ONLY', source)
        self.assertIn(b'SET LOCAL row_security = off', source)
        self.assertIn(b"backend_type IS DISTINCT FROM 'autovacuum worker'", source)
        self.assertEqual(set(re.findall(rb'ONLY public\."(\w+)"', source)),
                         {b'schoolAcademicYears', b'schoolClasses', b'schoolEnrollments', b'schoolPeople',
                          b'schoolEducationArrangements', b'schoolEducationFormKinds'})
        self.assertIn(b'f.enrollment_id = e.enrollment_id', source)
        self.assertIn(b'e.starts_on <= f.starts_on AND f.ends_before <= e.ends_before', source)
        self.assertIn(b'count(DISTINCT confirmed_kind_id)', source)
        self.assertNotIn(b'kind.title', source)
        self.assertNotIn(b'kind.code', source)
        self.assertNotIn('PGPASSWORD', args['env'])
        self.assertNotIn('PGSERVICE', args['env'])

    def test_invalid_or_unsupported_arguments_do_not_reach_database_or_echo_values(self):
        tests = []
        for flag, value in [('--class-id', '0001'), ('--year-id', '9223372036854775808'),
                            ('--observed-on', '20270215'), ('--observed-on', '2027-02-29'),
                            ('--observed-on', '2027-02-15T00:00:00Z'), ('--local-endpoint', 'private-host.test'),
                            ('--snapshot-db', 'private-db-name')]:
            args = ARGS.copy()
            args[args.index(flag) + 1] = value
            tests.append((args, value))
        for flag in ('--form-kind-id', '--include-other-classes', '--port'):
            tests.append(([*ARGS, flag, 'PRIVATE-HINT'], 'PRIVATE-HINT'))
        with patch.object(edu.snapshot, 'run_fixed_query') as pg:
            for argv, value in tests:
                with self.subTest(value=value), redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                    with self.assertRaises(SystemExit) as exc:
                        edu.main(argv)
                    self.assertEqual(exc.exception.code, 2)
                    self.assertEqual(out.getvalue(), '')
                    self.assertTrue(err.getvalue().endswith('EDU form readiness unavailable: invalid_arguments\n'))
                    self.assertNotIn(value, err.getvalue())
        pg.assert_not_called()

    def test_qualified_zero_and_unresolved_members_do_not_hide_history_refusal(self):
        zero = dict.fromkeys(COUNTS, 0)
        unverified = zero | {'activeEnrolledPeople': 1, 'withUnresolvedFormFacts': 1}
        for good in (zero, unverified):
            with self.subTest(good=good), patch.object(edu.snapshot, 'run_fixed_query',
                    return_value=(json.dumps({'metrics': good}).encode(), 'unused')):
                rc, out, err = self.call()
                self.assertEqual((rc, err), (0, ''))
                self.assertEqual({key: json.loads(out)[key] for key in COUNTS}, good)
        for reasons in (['missing_selected_class_history'], ['snapshot_not_admitted'],
                        ['unresolved_arrangement_enrollment', 'unresolved_enrollment_class']):
            with self.subTest(reasons=reasons), patch.object(edu.snapshot, 'run_fixed_query',
                    return_value=(json.dumps({'blockers': reasons}).encode(), 'unused')):
                self.assertEqual(self.call(), (1, '', f'EDU form readiness unavailable: {", ".join(reasons)}\n'))

    def test_bad_partition_or_reply_does_not_become_a_total(self):
        malformed = [
            b'[]', b'{"metrics":null}', b'{"metrics":{}} trailing',
            b'{"blockers":["private context"]}',
            b'{"blockers":["unresolved_enrollment_class","unresolved_enrollment_class"]}',
            b'{"blockers":["unresolved_enrollment_class","unresolved_arrangement_enrollment"]}',
            b'{"blockers":["unresolved_arrangement_enrollment"],"blockers":["snapshot_not_admitted"]}',
            json.dumps({'metrics': COUNTS}).encode('utf-16'),
            b'\xef\xbb\xbf' + json.dumps({'metrics': COUNTS}).encode(),
            *[json.dumps({'metrics': COUNTS | change}).encode() for change in (
                {'activeEnrolledPeople': 3}, {'activeEnrolledPeople': 5},
                {'withOneConfirmedFormKind': True}, {'withOneConfirmedFormKind': 1.0},
                {'withNoCurrentRecordedForm': -1}, {'withUnresolvedFormFacts': 9223372036854775808},
                {'formKindId': 'private kind'}, {'personId': 'private person'},
            )],
        ]
        for raw in malformed:
            with self.subTest(raw=raw[:50]), patch.object(edu.snapshot, 'run_fixed_query', return_value=(raw, 'unused')):
                self.assertEqual(self.call(), (1, '', 'EDU form readiness unavailable: unexpected_snapshot_response\n'))

    def test_pg_failures_do_not_echo_client_output(self):
        for failure in (subprocess.CompletedProcess([], 1, b'private source row', b'private query error'),
                        FileNotFoundError('private path'), subprocess.TimeoutExpired('private path', 35)):
            stub = {'side_effect' if isinstance(failure, Exception) else 'return_value': failure}
            with self.subTest(kind=type(failure).__name__), patch.object(
                    edu.snapshot.shutil, 'which', return_value='/usr/bin/psql'), patch.object(
                    edu.snapshot.subprocess, 'run', **stub):
                self.assertEqual(self.call(), (1, '', 'EDU form readiness unavailable: snapshot_query_failed\n'))


if __name__ == '__main__':
    unittest.main()
