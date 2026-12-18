"""Private manifest, fixed query and complete aggregate guard tests."""
import argparse
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import edu_graduation_roster as grad


PROGRAM, DAY = '9007199254742004', '2027-06-20'
IDS = ('9007199254742020', '9007199254742023', '9007199254742024')
DB = 'otkrytie_rehearsal_0123456789abcdef'


def manifest(**extra):
    return json.dumps(dict(format=grad.FORMAT, complete=True, programId=PROGRAM, graduatedOn=DAY,
                           personIds=list(IDS[:2]), personCount=2) | extra).encode()


def raw(matched=2, missing=0, unexpected=0, observed=2):
    return json.dumps({'metrics': {'matched': matched, 'missing': missing, 'unexpected': unexpected,
                                  'observedCount': observed}}).encode()


class GraduationRosterTest(unittest.TestCase):
    def test_exact_manifest_order_and_distinct_unsafe_as_js_number_ids(self):
        self.assertEqual(float(IDS[1]), float(IDS[2]))
        self.assertEqual(grad.roster_ids(manifest(personIds=[IDS[2], IDS[1]]), PROGRAM, DAY), (IDS[2], IDS[1]))

    def test_manifest_rejects_unreviewed_unbounded_rounded_or_extra_fields(self):
        candidates = [
            manifest(complete=1), manifest(complete=False), manifest(personCount=True), manifest(personCount=3),
            manifest(personIds=[], personCount=0), manifest(personIds=['1'] * (grad.MAX_ROSTER + 1),
                                                           personCount=grad.MAX_ROSTER + 1),
            manifest(personIds=[IDS[0], IDS[0]]), manifest(personIds=[IDS[0], int(IDS[1])]),
            manifest(personIds=[IDS[0], '9223372036854775808']), manifest(personIds=[IDS[0], '01']),
            manifest(personIds=[IDS[0], '1\n']), manifest(personIds=[IDS[0], '1e1']),
            manifest(orderReference='unneeded'), manifest().replace(b'"complete": true', b'"complete":true,"complete":true'),
            b'{"missingFields": NaN}', b'\xff', b'[]',
        ]
        for content in candidates:
            with self.subTest(length=len(content)), self.assertRaisesRegex(grad.snapshot.Refused, '^invalid_roster$'):
                grad.roster_ids(content, PROGRAM, DAY)

    def test_mismatched_program_or_day_stops_before_database(self):
        for drift in (manifest(programId='9007199254742005'), manifest(graduatedOn='2027-06-21')):
            args = argparse.Namespace(roster=Path('unused'), program_id=PROGRAM, graduated_on=DAY)
            with patch.object(grad, 'read_private_file', return_value=drift), patch.object(grad.subprocess,'run') as db:
                with self.assertRaisesRegex(grad.snapshot.Refused, '^roster_scope_mismatch$'):
                    grad.compare(args)
                db.assert_not_called()

    def test_file_bounds_no_symlink_hardlink_world_readable_or_fifo(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            file = d / 'roster.json'
            file.write_bytes(manifest())
            file.chmod(0o600)
            self.assertEqual(grad.read_private_file(file), manifest())
            file.chmod(0o644)
            with self.assertRaisesRegex(grad.snapshot.Refused, '^roster_not_private_regular_file$'):
                grad.read_private_file(file)
            file.chmod(0o600)
            link = d / 'alias'
            link.symlink_to(file)
            with self.assertRaisesRegex(grad.snapshot.Refused, '^roster_read_failed$'):
                grad.read_private_file(link)
            link.unlink()
            link.hardlink_to(file)
            with self.assertRaisesRegex(grad.snapshot.Refused, '^roster_not_private_regular_file$'):
                grad.read_private_file(file)
            link.unlink()
            os.mkfifo(link, mode=0o600)
            with self.assertRaisesRegex(grad.snapshot.Refused, '^roster_not_private_regular_file$'):
                grad.read_private_file(link)
            file.write_bytes(b'x' * (grad.MAX_BYTES + 1))
            with self.assertRaisesRegex(grad.snapshot.Refused, '^roster_size_limit$'):
                grad.read_private_file(file)

    def test_query_uses_only_fixed_stdin_roster_and_one_read_only_transaction(self):
        args = argparse.Namespace(roster=Path('unused'), program_id=PROGRAM, graduated_on=DAY,
                                  snapshot_db=DB, local_endpoint='127.0.0.1', port='5432')
        done = subprocess.CompletedProcess([], 0, raw(), b'')
        with patch.object(grad,'read_private_file',return_value=manifest()), \
                patch.object(grad.shutil,'which',return_value='/usr/bin/psql'), \
                patch.object(grad.subprocess,'run',return_value=done) as db:
            self.assertEqual(grad.compare(args), {'matched': 2, 'missing': 0, 'unexpected': 0})
        argv, = db.call_args.args
        sent = db.call_args.kwargs
        db.assert_called_once()
        self.assertTrue(all(key not in str(argv) and key not in str(sent['env']) for key in IDS))
        self.assertTrue(sent['input'].startswith(b"\\set roster_ids '{" + ','.join(IDS[:2]).encode() + b"}'\n"))
        self.assertEqual(sent['input'].count(b'BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;'), 1)
        self.assertTrue(sent['input'].endswith(b'COMMIT;\n'))
        self.assertEqual(sent['timeout'], 35)

    def test_pin_drift_and_psql_errors_refuse_with_fixed_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp)/'bad.sql'
            file.write_bytes(grad.QUERY.read_bytes() + b'\n')
            with patch.object(grad,'QUERY',file), self.assertRaisesRegex(grad.snapshot.Refused,'^query_version_mismatch$'):
                grad.statement(IDS[:2])
        args = argparse.Namespace(roster=Path('unused'), program_id=PROGRAM, graduated_on=DAY,
                                  snapshot_db=DB, local_endpoint='127.0.0.1', port='5432')
        done = subprocess.CompletedProcess([], 0, raw(), b'private details')
        with patch.object(grad,'read_private_file',return_value=manifest()), \
                patch.object(grad.shutil,'which',return_value='/usr/bin/psql'), \
                patch.object(grad.subprocess,'run',return_value=done):
            with self.assertRaisesRegex(grad.snapshot.Refused, '^snapshot_query_failed$'):
                grad.compare(args)

    def test_bucket_conservation_and_untrusted_raw_results(self):
        self.assertEqual(grad.result_of(raw(1,1,1,2), 2), {'matched':1, 'missing':1, 'unexpected':1})
        self.assertEqual(grad.result_of(raw(0,2,0,0), 2), {'matched':0, 'missing':2, 'unexpected':0})
        for candidate in (raw(1,0,1,2), raw(1,1,1,3), raw(2,0,-1,1), raw(True,1,1,2), raw() * 2,
                          raw(2,0,grad.MAX_CANDIDATES,grad.MAX_CANDIDATES+2),
                          b'{"blockers":["private raw data"]}', b' ' * (grad.MAX_RESULT + 1),
                          b'{"blockers":["unknown_program","unknown_program"]}'):
            with self.assertRaisesRegex(grad.snapshot.Refused, '^unexpected_snapshot_response$'):
                grad.result_of(candidate, 2)
        for issue in grad.BLOCKERS:
            with self.assertRaisesRegex(grad.snapshot.Refused, '^' + issue + '$'):
                grad.result_of(json.dumps({'blockers': [issue]}).encode(), 2)

    def test_exact_cli_exit_distinguishes_match_mismatch_and_refusal_without_selectors(self):
        argv = ['--verified-synthetic-restore','--reviewed-complete-roster','--snapshot-db',DB,'--program-id',PROGRAM,
                '--graduated-on',DAY,'--roster','private-roster.json','--local-endpoint','127.0.0.1']
        for buckets, expected in (({'matched':2,'missing':0,'unexpected':0}, 0),
                                  ({'matched':1,'missing':1,'unexpected':1}, 3), (None,1)):
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err), patch.object(
                    grad, 'compare', return_value=buckets,
                    side_effect=None if buckets else grad.snapshot.Refused('duplicate_graduation_person')):
                self.assertEqual(grad.main(argv), expected)
            if expected == 1:
                self.assertEqual(out.getvalue(), '')
                self.assertTrue(err.getvalue().endswith('duplicate_graduation_person\n'))
            else:
                observed = json.loads(out.getvalue())
                self.assertEqual(observed, buckets | {'basis':grad.BASIS, 'status':'match' if expected == 0 else 'mismatch'})
                self.assertEqual(err.getvalue(), '')
            for private in (*IDS, PROGRAM, DAY, 'private-roster.json'):
                self.assertNotIn(private, out.getvalue() + err.getvalue())
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), patch.object(grad,'compare') as compare:
            with self.assertRaises(SystemExit) as status:
                grad.main([*argv[1:], '--untrusted-argument', 'private-roster.json'])
        self.assertEqual(status.exception.code, 2)
        compare.assert_not_called()
        self.assertNotIn('private-roster.json', err.getvalue())


if __name__ == '__main__':
    unittest.main()
