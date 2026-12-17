"""Private receipt boundary and aggregate-only PRE replay checks."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
import pre_observation as obs


QUERY = '5' * 64
PREVIOUS_PRE_SHA256 = 'ba886009403f4b14b5c999b57baafd1eec0792f3b6b57753dd32b2584c80a30f'
METRICS = {'activeEnrollmentPeriods': 2, 'distinctEnrolledPeople': 2, 'groupsWithActiveEnrollments': 2,
           'activeDepartments': 1, 'scopedGroups': 2, 'scopedGroupsWithDatedHistory': 2}
COORDINATES = {'scopeId': '9007199254740993', 'academicYearId': '9007199254740997', 'observedOn': '2026-12-31'}
OPTIONS = ['--snapshot-db', 'otkrytie_rehearsal_89abcdef01234567',
           '--scope-id', COORDINATES['scopeId'], '--year-id', COORDINATES['academicYearId'],
           '--observed-on', COORDINATES['observedOn'], '--local-endpoint', '127.0.0.1']


class ObservationTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.private = Path(scratch.name)
        self.receipt = self.private / 'receipt.json'

    def call(self, command, path=None, args=OPTIONS):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            rc = obs.main([command, '--receipt', str(path or self.receipt), *args])
        return rc, out.getvalue(), err.getvalue()

    def capture(self):
        with patch.object(obs.pre, 'evaluate', return_value=(METRICS, QUERY)) as evaluate:
            rc, out, err = self.call('capture')
            evaluate.assert_called_once()
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out), {'status': 'receipt_created', 'sourceIdentityVerified': False})
        self.assertEqual(err, '')
        return self.receipt.read_bytes()

    def refused(self, action, code, **kwargs):
        self.assertEqual(self.call(action, **kwargs),
                         (1, '', f'PRE observation unavailable: {code}\n'))

    def replace(self, raw):
        self.receipt.write_bytes(raw)
        self.receipt.chmod(0o600)

    def test_private_receipt_replays_all_context_without_source_identity(self):
        original = self.capture()
        self.assertEqual(self.receipt.stat().st_mode & 0o7777, 0o600)
        self.assertEqual(self.receipt.stat().st_nlink, 1)
        parsed = json.loads(original)
        self.assertEqual(parsed.keys(), {'format', 'basis', 'capturedAtUtc', 'publicQuerySha256', 'observation'})
        self.assertEqual(parsed['publicQuerySha256'], QUERY)
        self.assertEqual(parsed['observation'], {**COORDINATES, **METRICS})
        for omitted in ('127.0.0.1', 'otkrytie_rehearsal_', str(self.private)):
            self.assertNotIn(omitted, original.decode())
        with patch.object(obs.pre, 'evaluate', return_value=(METRICS, QUERY)) as evaluate:
            rc, out, err = self.call('verify')
        self.assertEqual((rc, err), (0, ''))
        self.assertEqual(json.loads(out), {'status': 'aggregate_match', 'sourceIdentityVerified': False})
        self.assertEqual(evaluate.call_args.kwargs, {'expected_query_sha256': QUERY})
        self.assertEqual(self.receipt.read_bytes(), original)
        self.assertEqual(list(self.private.iterdir()), [self.receipt])

    def test_wrong_context_stops_before_the_database(self):
        self.capture()
        other_day = OPTIONS.copy()
        other_day[other_day.index('--observed-on') + 1] = '2026-12-30'
        with patch.object(obs.pre, 'evaluate') as evaluate:
            self.refused('verify', 'observation_context_mismatch', args=other_day)
        evaluate.assert_not_called()

    def test_compares_coverage_and_counts_not_just_people(self):
        original = self.capture()
        for change in ({'groupsWithActiveEnrollments': 1},
                       {'scopedGroupsWithDatedHistory': 3, 'scopedGroups': 3}):
            with self.subTest(change=change), patch.object(obs.pre, 'evaluate', return_value=(METRICS | change, QUERY)):
                self.refused('verify', 'aggregate_mismatch')
        self.assertEqual(self.receipt.read_bytes(), original)

    def test_strict_json_and_shape(self):
        original = self.capture()
        known = json.loads(original)
        for raw in (b'{"basis": "duplicate", ' + original[1:],
                    original.decode().encode('utf-16'),
                    b'\xef\xbb\xbf' + original, original + b'{}', b'not-json', b'x' * 8193,
                    json.dumps(known | {'sourceLabel': 'DO-NOT-COPY'}).encode(),
                    json.dumps(known | {'format': 'internal-pre-aggregate-receipt-v0'}).encode(),
                    json.dumps(known | {'capturedAtUtc': '2026-02-30T00:00:00Z'}).encode(),
                    json.dumps(known | {'publicQuerySha256': 'F' * 64}).encode(),
                    json.dumps(known | {'observation': known['observation'] | {'distinctEnrolledPeople': True}}).encode(),
                    json.dumps(known | {'observation': known['observation'] | {'scopedGroups': float('nan')}}).encode(),
                    json.dumps(known | {'observation': known['observation'] | {'personId': 'DO-NOT-COPY'}}).encode()):
            with self.subTest(failure=raw[:24]), patch.object(obs.pre, 'evaluate') as evaluate:
                self.replace(raw)
                self.refused('verify', 'invalid_receipt')
                evaluate.assert_not_called()

    def test_existing_and_symlink_destinations_do_not_trigger_a_calculation(self):
        original = self.capture()
        linked = self.private / 'alias.json'
        linked.symlink_to(self.receipt)
        missing = self.private / 'dangling.json'
        missing.symlink_to(self.private / 'absent.json')
        with patch.object(obs.pre, 'evaluate') as evaluate:
            for path in (self.receipt, linked, missing):
                self.refused('capture', 'receipt_exists', path=path)
        evaluate.assert_not_called()
        self.assertEqual(self.receipt.read_bytes(), original)
        self.assertFalse(missing.exists())

    def test_rejects_insecure_file_types_permissions_and_directory(self):
        self.capture()
        alias = self.private / 'alias.json'
        alias.symlink_to(self.receipt)
        hard = self.private / 'hard.json'
        os.link(self.receipt, hard)
        fifo = self.private / 'fifo'
        os.mkfifo(fifo, 0o600)
        shared = self.private / 'shared'
        shared.mkdir()
        shared.chmod(0o755)
        dir_alias = self.private / 'aliased-directory'
        dir_alias.symlink_to(self.private, target_is_directory=True)
        with patch.object(obs.pre, 'evaluate') as evaluate:
            self.refused('verify', 'receipt_read_failed', path=alias)
            self.refused('verify', 'private_regular_receipt_required', path=hard)
            self.refused('verify', 'private_regular_receipt_required', path=fifo)
            self.refused('capture', 'private_receipt_directory_required', path=shared / 'receipt.json')
            self.refused('capture', 'private_receipt_directory_required', path=dir_alias / 'second.json')
            hard.unlink()
            self.receipt.chmod(0o640)
            self.refused('verify', 'private_regular_receipt_required')
        evaluate.assert_not_called()

    def test_refused_calculation_has_no_file_at_all(self):
        with patch.object(obs.pre, 'evaluate', side_effect=obs.pre.Refused('unverified_academic_year')):
            self.refused('capture', 'unverified_academic_year')
        self.assertEqual(list(self.private.iterdir()), [])

    def test_no_clobber_when_another_writer_publishes_during_capture(self):
        def publish_first(*args, **kwargs):
            self.receipt.write_bytes(b'first-writer')
            raise FileExistsError('private path')
        with patch.object(obs.pre, 'evaluate', return_value=(METRICS, QUERY)), patch.object(obs.os, 'link', side_effect=publish_first):
            self.refused('capture', 'receipt_exists')
        self.assertEqual(self.receipt.read_bytes(), b'first-writer')
        self.assertEqual(list(self.private.iterdir()), [self.receipt])

    def test_post_publish_fsync_error_reports_possible_complete_receipt(self):
        with patch.object(obs.pre, 'evaluate', return_value=(METRICS, QUERY)), patch.object(
                obs.os, 'fsync', side_effect=[None, OSError('private path')]):
            self.refused('capture', 'receipt_published_durability_uncertain')
        self.assertEqual(json.loads(self.receipt.read_bytes())['observation'], {**COORDINATES, **METRICS})
        self.assertEqual(list(self.private.iterdir()), [self.receipt])

    def test_previous_statement_receipt_is_preserved_and_refuses_before_database(self):
        # Represent a receipt from the actual pre-fix public statement.
        original = json.loads(self.capture())
        original['publicQuerySha256'] = PREVIOUS_PRE_SHA256
        old_bytes = (json.dumps(original, sort_keys=True) + '\n').encode('ascii')
        self.replace(old_bytes)
        info = self.receipt.stat()
        with patch.object(obs.pre.shutil, 'which', return_value='/usr/bin/psql'), patch.object(
                obs.pre.subprocess, 'run') as run:
            self.refused('verify', 'query_version_mismatch')
            self.refused('capture', 'receipt_exists')
        run.assert_not_called()
        self.assertEqual(self.receipt.read_bytes(), old_bytes)
        self.assertEqual(obs.metadata(info), obs.metadata(self.receipt.stat()))
        self.assertEqual(list(self.private.iterdir()), [self.receipt])

    def test_rule_hash_and_execution_use_once_read_public_sql(self):
        statement = b'SELECT public_statement;'
        expected = hashlib.sha256(statement).hexdigest()
        self.capture()
        with patch.object(obs.pre.shutil, 'which', return_value='/usr/bin/psql'), patch.object(
                obs.pre.Path, 'read_bytes', return_value=statement) as read, patch.object(
                obs.pre.subprocess, 'run') as run:
            self.refused('verify', 'query_version_mismatch')
            read.assert_called_once()
            run.assert_not_called()
        self.receipt.unlink()
        with patch.object(obs.pre.shutil, 'which', return_value='/usr/bin/psql'), patch.object(
                obs.pre.Path, 'read_bytes', return_value=statement) as read, patch.object(
                obs.pre.subprocess, 'run', return_value=subprocess.CompletedProcess(
                    [], 0, json.dumps({'metrics': METRICS}).encode(), b'')) as run:
            self.assertEqual(self.call('capture')[0], 0)
            read.assert_called_once()
            self.assertEqual(run.call_args.kwargs['input'], statement)
        self.assertEqual(json.loads(self.receipt.read_bytes())['publicQuerySha256'], expected)


if __name__ == '__main__':
    unittest.main()
