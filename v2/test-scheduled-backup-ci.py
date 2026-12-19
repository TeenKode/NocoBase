#!/usr/bin/env python3
"""Negative guards for the separate real native UTC schedule integration."""
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import Mock, patch
import warnings
import zipfile

import backup_attachment_ci as retained
import scheduled_backup_ci as ci
import scheduled_backup_runtime_ci as runtime


OLD, NEW = 'retained_control.txt', 'timer_control.txt'
LOGO, LOGO_BYTES = 'logo-stock.png', b'synthetic logo bytes'
POLICY = {'scheduled': False, 'cron': '0 0 * * *', 'keep': 100, 'enableFilesBackup': True,
          'storageId': None, 'encryptionPassword': ''}
META = json.dumps({'version': '2.2.53', 'metadataVersion': 2, 'enableFilesBackup': True,
                   'database': {'dialect': 'postgres', 'toolchain': 'postgres'}}).encode()
DUMP = b'PGDMP fixture header only (real restore is mandatory in native integration)'
TIME = int(datetime(2028, 1, 1, 0, 1, 10, tzinfo=timezone.utc).timestamp())
NAME = 'backup_20280101_000110_1234.nbdata'


def zip_bytes(selected=ci.PAYLOAD, *, metadata=META, dump=DUMP, other=()):
    target = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', UserWarning)
        with zipfile.ZipFile(target, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(ci.MANIFEST, metadata)
            archive.writestr('data', dump)
            archive.writestr('uploads/' + OLD, retained.PAYLOAD)
            archive.writestr('uploads/' + LOGO, LOGO_BYTES)
            if selected is not None:
                archive.writestr('uploads/' + NEW, selected)
            for name, data in other:
                archive.writestr(name, data)
    return target.getvalue()


class PolicyCases(unittest.TestCase):
    def test_exact_utc_and_calendar_boundary(self):
        self.assertEqual(ci.cron_at(TIME), '10 1 0 1 1 *')
        self.assertEqual(ci.expected_log(TIME),
                         'Next backup scheduled at Sat Jan 01 2028 00:01:10 GMT+0000 (Coordinated Universal Time)')
        self.assertEqual(ci.cron_at(TIME - 71), '59 59 23 31 12 *')

    def test_reject_policy_downgrade_remote_or_ambiguous(self):
        self.assertEqual(ci.read_policy(dict(POLICY, id=1), disabled=True), POLICY)
        for change in ({'id': True}, {'id': 2}, {'scheduled': True}, {'keep': 1}, {'keep': True},
                       {'enableFilesBackup': False}, {'storageId': 1}, {'encryptionPassword': 'synthetic'},
                       {'cron': None}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                ci.read_policy(dict({'id': 1} | POLICY, **change), disabled=True)

    def test_tls_and_local_client_omit_mint_restore_and_cli_actions(self):
        config = runtime.gateway_config(Path('/tmp/owned'))
        for entry in (*ci.POSTS, *ci.GETS):
            self.assertEqual(config.count('location = /api/' + entry + ' '), 1)
        client = ci.Wire(Mock())
        for forbidden in ('backup:create', 'backups:create', 'backup:status', 'backups:restore', 'backupSettings:create'):
            self.assertNotIn('/api/' + forbidden, config)
            with self.assertRaisesRegex(ValueError, 'closed stock route'):
                client.read(forbidden, payload=b'{}')
        client.opener.open.assert_not_called()

    def test_inherited_stale_lock_refuses_before_native_list(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive, stage = root / 'archive', root / 'stage'
            archive.mkdir()
            stage.mkdir()
            (stage / (NAME + '.lock')).touch()
            wire = Mock()
            with self.assertRaisesRegex(ValueError, 'before the scheduled window'):
                ci.stable_tick(wire, 'fixture-only', archive, stage, root/'no-log', POLICY, Mock())
            wire.json.assert_not_called()

    def test_partial_setting_failure_disarms_once(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / 'archives'
            stage = root / 'work'
            archive.mkdir()
            stage.mkdir()
            log = root / 'system.log'
            runtime.write_new(log, b'')
            wire = Mock()
            wire.json.side_effect = [[], OSError('indeterminate initial response'), None]
            settings = Mock(return_value=POLICY)
            with self.assertRaises(OSError):
                ci.stable_tick(wire, 'fixture-only', archive, stage, log, POLICY, settings)
            self.assertEqual(wire.json.call_count, 3)
            write1, reset = wire.json.call_args_list[1:]
            self.assertIs(write1.kwargs['values']['scheduled'], True)
            self.assertEqual(reset.kwargs['values'], {'scheduled': False, 'cron': POLICY['cron']})


class SnapshotCases(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)

    def test_exact_stock_log_not_idle_or_similar_timestamp(self):
        log = self.root / 'system.log'
        marker = {'app': 'main', 'module': 'backups', 'level': 'info', 'message': ci.expected_log(TIME)}
        runtime.write_new(log, json.dumps(marker).encode() + b'\n')
        self.assertEqual(ci.timer_markers(log), [ci.expected_log(TIME)])
        log.write_text(json.dumps(dict(marker, module='other')) + '\n')
        with self.assertRaisesRegex(ValueError, 'native timer witness'):
            ci.timer_markers(log)

    def test_stage_and_sidecar_must_be_done_before_archive_claim(self):
        archive, staging = self.root/'output', self.root/'stage'
        archive.mkdir()
        staging.mkdir()
        self.assertIsNone(ci.output_state(archive, staging, TIME, early=True))
        lock = staging / (NAME + '.lock')
        lock.touch()
        with self.assertRaisesRegex(ValueError, 'before the scheduled window'):
            ci.output_state(archive, staging, TIME, early=True)
        blob = archive / NAME
        blob.touch()
        self.assertIsNone(ci.output_state(archive, staging, TIME))
        sidecar = archive / (NAME.removesuffix('.nbdata') + ci.MANIFEST)
        sidecar.touch()
        self.assertIsNone(ci.output_state(archive, staging, TIME))
        lock.unlink()
        os.utime(blob, (TIME + 1, TIME + 1))
        os.utime(sidecar, (TIME + 1, TIME + 1))
        self.assertEqual(ci.output_state(archive, staging, TIME), NAME)
        (archive / NAME.replace('1234', '1235')).touch()
        with self.assertRaisesRegex(ValueError, 'more than one'):
            ci.output_state(archive, staging, TIME)

    def test_private_data_rejects_link_directory_or_public_permissions(self):
        src = self.root/'private'
        runtime.write_new(src, b'test')
        self.assertEqual(ci.private_bytes(src, 4), b'test')
        (self.root/'linked').symlink_to(src)
        os.link(src, self.root/'hard')
        for path in (self.root/'linked', self.root, src):
            with self.assertRaises((OSError, ValueError)):
                ci.private_bytes(path, 4)
        (self.root/'hard').unlink()
        src.chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'private fixture'):
            ci.private_bytes(src, 4)


class PriorNativeSeedCases(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.earlier = runtime.prior_backup
        self.uploads = self.work / 'storage/uploads'
        self.uploads.mkdir(parents=True, mode=0o770)
        self.uploads.chmod(0o770)
        self.table_query = lambda sql: (sql + '\n').encode()
        self.tables = self.earlier.snapshot(self.table_query)
        for item in (patch.object(ci, 'LOGO_SIZE', len(LOGO_BYTES)),
                     patch.object(ci, 'LOGO_SHA', hashlib.sha256(LOGO_BYTES).hexdigest())):
            item.start()
            self.addCleanup(item.stop)

    def generate(self, *, logo=LOGO_BYTES, member=None, extra=()):
        archive = self.work / self.earlier.ARCHIVE
        receipt = self.work / self.earlier.EVIDENCE
        archive.unlink(missing_ok=True)
        receipt.unlink(missing_ok=True)
        with self.earlier.private_output(archive) as out, zipfile.ZipFile(out, 'w') as stock:
            for name, data in (('_metadata.json', META), ('data', DUMP), ('aes_key.dat', b'x' * 32),
                               ('uploads/' + OLD, retained.PAYLOAD), ('uploads/' + LOGO, logo), *extra):
                stock.writestr(name, data)
        self.earlier.save_evidence(self.work, member or 'uploads/' + OLD, self.table_query)
        return archive, receipt

    def test_binds_archive_and_rows_without_touching_unsafe_upload_dir_or_opaque_members(self):
        self.generate()
        original_open = zipfile.ZipFile.open
        opened = []

        def member_open(archive, name, *args, **kwargs):
            opened.append(name)
            return original_open(archive, name, *args, **kwargs)

        with patch.object(zipfile.ZipFile, 'open', member_open):
            seed, evidence = runtime.read_primary_seed(self.work, OLD, LOGO, self.tables)
        self.assertEqual(opened, ['uploads/' + OLD, 'uploads/' + LOGO])
        self.assertEqual(seed, {OLD: retained.PAYLOAD, LOGO: LOGO_BYTES})
        self.assertEqual(stat.S_IMODE(self.uploads.stat().st_mode), 0o770)
        self.uploads.rename(self.work / 'other')
        self.uploads.symlink_to(self.work / 'other')
        self.assertEqual(runtime.read_primary_seed(self.work, OLD, LOGO, self.tables), (seed, evidence))

    def test_prior_archive_and_receipt_must_be_private_and_not_linked(self):
        archive, receipt = self.generate()
        archive.chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'not an exact private regular file'):
            runtime.read_primary_seed(self.work, OLD, LOGO, self.tables)
        archive.chmod(0o600)
        linked = self.work / 'linked'
        receipt.rename(linked)
        receipt.symlink_to(linked)
        with self.assertRaisesRegex(ValueError, 'unavailable safely'):
            runtime.read_primary_seed(self.work, OLD, LOGO, self.tables)
        receipt.unlink()
        os.link(linked, receipt)
        with self.assertRaisesRegex(ValueError, 'not an exact private regular file'):
            runtime.read_primary_seed(self.work, OLD, LOGO, self.tables)

    def test_tampered_archive_digest_and_stale_database_evidence_refuse(self):
        archive, _ = self.generate()
        with self.assertRaisesRegex(ValueError, 'differs from the restored/stopped database'):
            runtime.read_primary_seed(self.work, OLD, LOGO, self.tables | {'departments': '0' * 64})
        with archive.open('ab') as stream:
            stream.write(b'revision')
        with self.assertRaisesRegex(ValueError, 'digest differs'):
            runtime.read_primary_seed(self.work, OLD, LOGO, self.tables)

    def test_fresh_receipt_cannot_authorize_wrong_member_or_unrecognized_shape(self):
        self.generate(logo=b'x'*len(LOGO_BYTES))
        with self.assertRaisesRegex(ValueError, 'seed bytes differ'):
            runtime.read_primary_seed(self.work, OLD, LOGO, self.tables)
        self.generate(member='uploads/wrong.txt')
        with self.assertRaisesRegex(ValueError, 'differs from the restored/stopped database'):
            runtime.read_primary_seed(self.work, OLD, LOGO, self.tables)
        self.generate(extra=(('uploads/surplus.txt', b'not a seed'),))
        with self.assertRaisesRegex(ValueError, 'member inventory'):
            runtime.read_primary_seed(self.work, OLD, LOGO, self.tables)

    def test_prior_files_written_private_with_ordinary_umask(self):
        previous = os.umask(0o022)
        try:
            archive, receipt = self.generate()
        finally:
            os.umask(previous)
        for path in (archive, receipt):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            with self.assertRaises(FileExistsError):
                self.earlier.private_output(path)


class ArchiveCases(unittest.TestCase):
    def setUp(self):
        # Pure ZIP structure cases only. Native integration checks the actual
        # immutable packaged logo and anchored bootstrap path, without a mock.
        bytesize = patch.object(ci, 'LOGO_SIZE', len(LOGO_BYTES))
        digest = patch.object(ci, 'LOGO_SHA', hashlib.sha256(LOGO_BYTES).hexdigest())
        for item in (bytesize, digest):
            item.start()
            self.addCleanup(item.stop)

    def test_positive_exact_both_blobs_and_data(self):
        self.assertEqual(ci.archive_data(zip_bytes(), META, OLD, LOGO, NEW), DUMP)
        with self.assertRaisesRegex(ValueError, 'unexpectedly includes'):
            ci.archive_data(zip_bytes(), META, OLD, LOGO, NEW, prove_missing=True)

    def test_valid_partial_is_not_a_verified_backup(self):
        raw = zip_bytes(None)
        self.assertEqual(ci.archive_data(raw, META, OLD, LOGO, NEW, prove_missing=True), DUMP)
        with self.assertRaises(ci.MissingFixtureAttachment):
            ci.archive_data(raw, META, OLD, LOGO, NEW)

    def test_other_damage_is_not_the_specific_missing_file_control(self):
        for values in ({'dump': b'not-pg-data'}, {'selected': b'0'*len(ci.PAYLOAD)},
                       {'other': (('aes_key.dat', b'must-never-be-read'),)},
                       {'other': (('uploads/'+OLD, b'duplicate'),)},
                       {'other': (('../unowned', b'path'),)}):
            with self.subTest(values=values), self.assertRaises(ValueError) as caught:
                ci.archive_data(zip_bytes(**values), META, OLD, LOGO, NEW)
            self.assertIsNot(type(caught.exception), ci.MissingFixtureAttachment)
        with self.assertRaisesRegex(ValueError, 'metadata'):
            ci.archive_data(zip_bytes(), META + b' ', OLD, LOGO, NEW)

    def test_symlink_archive_entry_is_not_a_file(self):
        link = zipfile.ZipInfo('uploads/'+NEW)
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        with self.assertRaisesRegex(ValueError, 'archive inventory'):
            ci.archive_data(zip_bytes(None, other=((link, ci.PAYLOAD),)), META, OLD, LOGO, NEW)


class KeyFreeAdmissionCases(unittest.TestCase):
    def test_explicit_two_integer_zero_counts_only(self):
        for counts in ([0, 1], [1, 0], [False, 0], [0], [0, 0, 0]):
            with self.subTest(counts=counts), self.assertRaisesRegex(ValueError, 'not proven key-free'):
                runtime.require_key_free(lambda _: json.dumps(counts).encode())
        pg = Mock(return_value=b'[0,0]')
        runtime.require_key_free(pg)
        self.assertEqual(pg.call_count, 1)
        query = pg.call_args.args[0]
        self.assertIn('count(*) FROM ONLY public."apiKeys"', query)
        self.assertIn('count(*) FROM ONLY public."tokenBlacklist"', query)
        self.assertNotIn('"token"', query)

    def test_nonzero_live_guard_prevents_arming_or_download(self):
        lane = runtime.Lane(Path('/unused/present'), 'fixture', 'restore', 'service')
        host, wire = Mock(), Mock()
        host.query.return_value = b'[0,1]'
        wire.json.side_effect = [{'token': 'fixture'}, {'role': 'root', 'allowAll': True}, dict(POLICY, id=1)]
        old = {OLD: {'id': '11'}, LOGO: {'id': '12'}}
        rows = old | {NEW: {'id': '13', 'size': len(ci.PAYLOAD)}}
        with patch.multiple(runtime, attachments=Mock(side_effect=[old, rows]), snapshots=Mock(return_value='snap'),
                            upload_state=Mock(), directory=Mock(), sql_settings=Mock(return_value=POLICY)):
            with patch.object(ci, 'upload', return_value={'filename': NEW, 'id': '13'}), patch.object(ci, 'stable_tick') as arm:
                with self.assertRaisesRegex(ValueError, 'not proven key-free'):
                    runtime.exercise_lane(lane, host, wire, ('synthetic', 'only'), 'snap', old, OLD, LOGO, LOGO_BYTES,
                                          negative=False)
                arm.assert_not_called()
        wire.download.assert_not_called()
        self.assertFalse(any(call.args and call.args[0] == 'backupSettings:update/1' for call in wire.json.call_args_list))


class OwnedCleanupCases(unittest.TestCase):
    def setUp(self):
        self.lane = runtime.Lane(Path('/fixture/present'), 'otkrytie_ci_sched_'+'a'*16+'_p',
                                 'otkrytie_ci_sched_'+'a'*16+'_pr', 'otkrytie-sched-ci-'+'a'*16+'-p.service',
                                 created=True, target_created=True, attempted=True, acknowledged=True,
                                 source_oid='111', restore_oid='222')
        self.host = Mock()
        self.host.listener.return_value = []
        self.host.stop.return_value = True

    def test_uncertain_shutdown_never_drops_or_removes(self):
        self.host.stop.return_value = False
        with self.assertRaisesRegex(ValueError, 'shutdown uncertain'):
            runtime.retire(self.lane, self.host)
        self.host.pg.assert_not_called()
        self.host.query.assert_not_called()

    def test_independent_backend_identity_before_drop(self):
        self.host.query.return_value = json.dumps(['333', runtime.ROLE, 'UTF8', False, True, 0]).encode()
        with self.assertRaisesRegex(ValueError, 'identity changed'):
            runtime.retire(self.lane, self.host)
        self.host.pg.assert_not_called()


if __name__ == '__main__':
    unittest.main()
