"""Guard the representation diagnosis wire, counts, and privacy boundaries."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import re
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
import representation_evidence_as_of as diagnostic


PERSON = '9007199254772001'
DAY = '2028-02-29'
DB = 'otkrytie_rehearsal_9876abcd9876abcd'
ARGS = ['--snapshot-db', DB, '--local-endpoint', '127.0.0.1', '--person-id', PERSON, '--observed-on', DAY]
COUNTS = {'qualifiedPeriods': 3, 'distinctRepresentatives': 2}


class RepresentationEvidenceTests(unittest.TestCase):
    def run_cli(self, args=ARGS):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            rc = diagnostic.main(args)
        return rc, out.getvalue(), err.getvalue()

    def run_response(self, response):
        with patch.object(diagnostic.snapshot, 'run_fixed_query', return_value=(response, 'unused')):
            return self.run_cli()

    def test_fixed_pg_snapshot_reads_only_two_known_native_tables(self):
        with patch.object(diagnostic.snapshot.shutil, 'which', return_value='/usr/bin/psql'), patch.object(
                diagnostic.snapshot.subprocess, 'run', return_value=subprocess.CompletedProcess(
                    [], 0, json.dumps({'metrics': COUNTS}).encode(), b'')) as pg:
            rc, out, err = self.run_cli()
        self.assertEqual((rc, err), (0, ''))
        self.assertEqual(json.loads(out), COUNTS | {'status': 'recorded_active'})
        self.assertTrue(all(private not in out for private in (PERSON, DB, DAY)))
        pg.assert_called_once()
        args, kwargs = pg.call_args.args[0], pg.call_args.kwargs
        self.assertEqual(args, ['/usr/bin/psql', '-XqAtw', '--host', '127.0.0.1', '--port', '5432',
                                '--dbname', DB, '-v', 'ON_ERROR_STOP=1', '-v', 'snapshot=' + DB,
                                '-v', 'person_id=' + PERSON, '-v', 'observed_on=' + DAY,
                                '-v', 'max_periods=10000'])
        self.assertEqual(kwargs['timeout'], 35)
        self.assertNotIn('PGPASSWORD', kwargs['env'])
        self.assertNotIn('PGSERVICE', kwargs['env'])
        sql = kwargs['input']
        self.assertEqual(sql, diagnostic.SQL.read_bytes())
        self.assertEqual(set(re.findall(rb'ONLY public\."(\w+)"', sql)),
                         {b'schoolPeople', b'schoolRepresentationPeriods'})
        self.assertNotIn(b'schoolPersonRelations', sql)
        self.assertNotIn(b'legalRepresentation', sql)
        for guard in (b'REPEATABLE READ READ ONLY', b'SET LOCAL search_path = pg_catalog',
                      b'SET LOCAL row_security = off', b"statement_timeout = '20s'",
                      b"backend_type IS DISTINCT FROM 'autovacuum worker'", b'd.datdba = c.relowner',
                      b"c.relkind = 'r' AND c.relpersistence = 'p'", b'NOT c.relrowsecurity', b'pg_inherits',
                      b'p.conkey = ARRAY[a.attnum]', b'candidates AS MATERIALIZED',
                      b'LIMIT (:\'max_periods\'::integer + 1)', b'r."personId" = p.person_id',
                      b'count(DISTINCT representative_id)', b'translate(r."basisReference"'):
            self.assertIn(guard, sql)

    def test_inactive_is_a_deliberate_zero_but_unknown_never_emits_counts(self):
        zero = dict.fromkeys(COUNTS, 0)
        rc, out, err = self.run_response(json.dumps({'metrics': zero}).encode())
        self.assertEqual((rc, err, json.loads(out)), (0, '', zero | {'status': 'recorded_inactive'}))
        for reasons in ([name] for name in sorted(diagnostic.BLOCKERS)):
            with self.subTest(reasons=reasons):
                response = json.dumps({'blockers': reasons}).encode()
                self.assertEqual(self.run_response(response),
                                 (1, '', diagnostic.REFUSAL + reasons[0] + '\n'))
        both = b'{"blockers":["missing_basis_reference","unresolved_representative"]}'
        self.assertEqual(self.run_response(both),
                         (1, '', diagnostic.REFUSAL + 'missing_basis_reference, unresolved_representative\n'))

    def test_noncanonical_inputs_never_reach_psql_or_echo_arguments(self):
        invalid = []
        for flag, value in (
            ('--person-id', '9223372036854775808'), ('--person-id', '0'), ('--person-id', '0009'),
            ('--person-id', '9007199254772001.0'), ('--person-id', '１２３４'),
            ('--observed-on', '2028-02-30'), ('--observed-on', '20280229'),
            ('--local-endpoint', 'private.example.test'), ('--snapshot-db', 'postgresql://private'),
        ):
            args = ARGS.copy()
            args[args.index(flag) + 1] = value
            invalid.append((args, value))
        invalid += [([*ARGS, '--query', 'private-statement-test'], 'private-statement-test'),
                    ([*ARGS, '--observe', 'private-shortened-test'], 'private-shortened-test')]
        with patch.object(diagnostic.snapshot, 'run_fixed_query') as runner:
            for args, private in invalid:
                with self.subTest(flag=args), redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                    with self.assertRaises(SystemExit) as exit_code:
                        diagnostic.main(args)
                    self.assertEqual(exit_code.exception.code, 2)
                    self.assertEqual(out.getvalue(), '')
                    self.assertTrue(err.getvalue().endswith(diagnostic.REFUSAL + 'invalid_arguments\n'))
                    self.assertNotIn(private, err.getvalue())
        runner.assert_not_called()

    def test_malformed_unbounded_or_identifying_results_fail_closed(self):
        raw = [
            None, b'', b'[]', b'{}', b'{"metrics":null}', b'{"metrics":{} } trailing',
            b'{"metrics":{},"metrics":{"qualifiedPeriods":0,"distinctRepresentatives":0}}',
            b'{"blockers":["secret reference sentinel"]}',
            b'{"blockers":["unknown_person","unknown_person"]}',
            b'{"blockers":["unresolved_representative","missing_basis_reference"]}',
            b'{"blockers":["unknown_person"],"metrics":{"qualifiedPeriods":0,"distinctRepresentatives":0}}',
            b'{"metrics":{"qualifiedPeriods":NaN,"distinctRepresentatives":1}}',
            b' ' * (diagnostic.MAX_REPLY + 1), json.dumps({'metrics': COUNTS}).encode('utf-16'),
        ]
        raw.extend(json.dumps({'metrics': COUNTS | bad}).encode() for bad in (
            {'qualifiedPeriods': 2, 'distinctRepresentatives': 3}, {'qualifiedPeriods': -3},
            {'qualifiedPeriods': True}, {'qualifiedPeriods': 3.0}, {'distinctRepresentatives': 0},
            {'qualifiedPeriods': 0, 'distinctRepresentatives': 1}, {'qualifiedPeriods': 10_001},
            {'personId': PERSON}, {'observedOn': DAY}, {'basisReference': 'private-basis-text'},
        ))
        for response in raw:
            with self.subTest(length=len(response) if response is not None else 0):
                self.assertEqual(self.run_response(response),
                                 (1, '', diagnostic.REFUSAL + 'unexpected_snapshot_response\n'))

    def test_postgres_errors_never_echo_sql_or_credentials(self):
        failures = (subprocess.CompletedProcess([], 1, b'private result', b'private host or password'),
                    FileNotFoundError('private path'), subprocess.TimeoutExpired('private pg argv', 35))
        for failure in failures:
            kwargs = {'side_effect' if isinstance(failure, Exception) else 'return_value': failure}
            with self.subTest(kind=type(failure).__name__), patch.object(diagnostic.snapshot.shutil, 'which',
                    return_value='/usr/bin/psql'), patch.object(diagnostic.snapshot.subprocess, 'run', **kwargs):
                self.assertEqual(self.run_cli(), (1, '', diagnostic.REFUSAL + 'snapshot_query_failed\n'))


if __name__ == '__main__':
    unittest.main()
