"""CLI privacy, snapshot bounds, and totals for the CORE ID diagnostic."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import re
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
import person_external_id_overlap as diagnostic


ARGS = ['--snapshot-db', 'otkrytie_rehearsal_9876abcd9876abcd', '--local-endpoint', '127.0.0.1',
        '--source-id', '9007199254740993', '--window-start', '2028-02-01', '--window-end', '2028-02-11']
COUNTS = {'qualifiedMappings': 25, 'observedKeys': 19, 'ambiguousKeys': 2}


class ExternalIdDiagnosticTests(unittest.TestCase):
    def call(self, args=ARGS):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            rc = diagnostic.main(args)
        return rc, out.getvalue(), err.getvalue()

    def test_fixed_read_only_person_projection_binds_exact_source_and_window(self):
        with patch.object(diagnostic.snapshot.shutil, 'which', return_value='/usr/bin/psql'), patch.object(
                diagnostic.snapshot.subprocess, 'run', return_value=subprocess.CompletedProcess(
                    [], 0, json.dumps({'metrics': COUNTS}).encode(), b'')) as pg:
            rc, out, err = self.call()
        self.assertEqual((rc, err), (0, ''))
        self.assertEqual(json.loads(out), {'basis': 'internal-core-person-external-id-overlap-v1',
                         'status': 'overlap_observed', **COUNTS})
        pg.assert_called_once()
        command, args = pg.call_args.args[0], pg.call_args.kwargs
        for token in ('-XqAtw', 'source_id=9007199254740993', 'window_start=2028-02-01',
                      'window_end=2028-02-11', 'snapshot=otkrytie_rehearsal_9876abcd9876abcd'):
            self.assertIn(token, command)
        source = args['input']
        self.assertEqual(source, diagnostic.SQL.read_bytes())
        for guard in (b'ISOLATION LEVEL REPEATABLE READ READ ONLY', b'SET LOCAL row_security = off',
                      b"backend_type IS DISTINCT FROM 'autovacuum worker'",
                      b"convert_to(r.\"externalId\"::text, 'UTF8')", b'range_agg(clipped)',
                      b'GROUP BY k.opaque_key, e.boundary', b'\\if :source_known'):
            self.assertIn(guard, source)
        self.assertEqual(set(re.findall(rb'ONLY public\."(\w+)"', source)),
                         {b'schoolIdentifierSources', b'schoolPeople', b'schoolPersonExternalIds'})
        self.assertNotIn('PGPASSWORD', args['env'])
        self.assertNotIn('PGSERVICE', args['env'])
        self.assertNotIn('9007199254740993', out)

    def test_strict_redacted_arguments_and_empty_or_reversed_window(self):
        invalid = []
        for flag, value in [('--source-id', '9223372036854775808'), ('--source-id', '0007123'),
                            ('--window-start', '20280201'), ('--window-end', '2026-02-29'),
                            ('--local-endpoint', 'private.example'), ('--snapshot-db', 'private-db')]:
            args = ARGS.copy()
            args[args.index(flag) + 1] = value
            invalid.append((args, value))
        invalid.append(([*ARGS, '--external-key', 'PRIVATE-SOURCE-KEY'], 'PRIVATE-SOURCE-KEY'))
        invalid.append(([*ARGS, '--source', 'PRIVATE-HINT'], 'PRIVATE-HINT'))
        with patch.object(diagnostic.snapshot, 'run_fixed_query') as pg:
            for args, value in invalid:
                with self.subTest(value=value), redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                    with self.assertRaises(SystemExit) as exc:
                        diagnostic.main(args)
                    self.assertEqual(exc.exception.code, 2)
                    self.assertEqual(out.getvalue(), '')
                    self.assertTrue(err.getvalue().endswith('CORE ID overlap unavailable: invalid_arguments\n'))
                    self.assertNotIn(value, err.getvalue())
            for end in ('2028-02-01', '2028-01-31'):
                args = ARGS.copy()
                args[args.index('--window-end') + 1] = end
                self.assertEqual(self.call(args), (1, '', 'CORE ID overlap unavailable: invalid_observation_window\n'))
        pg.assert_not_called()

    def test_observed_zero_is_not_mistaken_for_missing_or_incomplete_evidence(self):
        evidence = COUNTS | {'ambiguousKeys': 0}
        with patch.object(diagnostic.snapshot, 'run_fixed_query',
                          return_value=(json.dumps({'metrics': evidence}).encode(), 'unused')):
            rc, out, err = self.call()
            self.assertEqual((rc, err), (0, ''))
            self.assertEqual(json.loads(out), {'basis': diagnostic.BASIS, 'status': 'no_overlap_observed', **evidence})
        for reasons in (['no_qualified_identifier_observations'], ['unknown_identifier_source'],
                        ['incomplete_mapping_period', 'unresolved_mapping_person'], ['snapshot_not_admitted']):
            with self.subTest(reasons=reasons), patch.object(diagnostic.snapshot, 'run_fixed_query',
                    return_value=(json.dumps({'blockers': reasons}).encode(), 'unused')):
                self.assertEqual(self.call(), (1, '', f'CORE ID overlap unavailable: {", ".join(reasons)}\n'))

    def test_bad_result_does_not_turn_into_a_reassuring_or_leaky_total(self):
        malformed = [
            b'[]', b'{"metrics":null}', b'{"metrics":{}} trailing',
            b'{"blockers":["PRIVATE EXTERNAL ID"]}',
            b'{"blockers":["unresolved_mapping_source"],"blockers":["snapshot_not_admitted"]}',
            b'{"blockers":["missing_mapping_key","missing_mapping_key"]}',
            b'{"blockers":["unresolved_mapping_source","missing_mapping_key"]}',
            json.dumps({'metrics': COUNTS}).encode('utf-16'),
            b'\xef\xbb\xbf' + json.dumps({'metrics': COUNTS}).encode(),
            *[json.dumps({'metrics': COUNTS | change}).encode() for change in (
                dict.fromkeys(COUNTS, 0), {'qualifiedMappings': 20}, {'ambiguousKeys': 20},
                {'observedKeys': True}, {'observedKeys': 1.0}, {'ambiguousKeys': -1},
                {'qualifiedMappings': 9223372036854775808}, {'sourceId': 'private source'},
                {'personId': 'private person'}, {'externalKeys': ['private key']}, {'keyHash': 'private fingerprint'},
            )],
        ]
        for raw in malformed:
            with self.subTest(raw=raw[:50]), patch.object(diagnostic.snapshot, 'run_fixed_query',
                    return_value=(raw, 'unused')):
                self.assertEqual(self.call(), (1, '', 'CORE ID overlap unavailable: unexpected_snapshot_response\n'))

    def test_client_errors_do_not_echo_output(self):
        for failure in (subprocess.CompletedProcess([], 1, b'private key row', b'private database diagnostics'),
                        FileNotFoundError('private path'), subprocess.TimeoutExpired('private path', 35)):
            stub = {'side_effect' if isinstance(failure, Exception) else 'return_value': failure}
            with self.subTest(kind=type(failure).__name__), patch.object(diagnostic.snapshot.shutil, 'which',
                    return_value='/usr/bin/psql'), patch.object(diagnostic.snapshot.subprocess, 'run', **stub):
                self.assertEqual(self.call(), (1, '', 'CORE ID overlap unavailable: snapshot_query_failed\n'))


if __name__ == '__main__':
    unittest.main()
