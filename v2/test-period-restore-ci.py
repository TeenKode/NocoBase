from contextlib import redirect_stdout
from io import StringIO
import json
import subprocess
import unittest
from unittest.mock import Mock, patch
import period_restore_ci as restore
import report_snapshot_ci as reports

TARGET = 'otkrytie_rehearsal_' + 'a'*16
NAMES = ('schoolEnrollments',)


def check(raw, names):
    if len(raw.splitlines()) != len(names):
        raise ValueError('Incomplete test catalog')
    if any(line.split(b'|', 3)[1] != b'schoolEnrollments' or line.split(b'|', 3)[2] != b't' for line in raw.splitlines()):
        raise ValueError('Invalid test catalog')


class RestoreTests(unittest.TestCase):
    def fake(self, mode='correct'):
        state = {'source': b'1|schoolEnrollments|t|CHECK (period)',
                 'target': b'99|schoolEnrollments|t|CHECK (period)', 'rows': b'unchanged'}
        if mode == 'changed_definition': state['target'] = b'99|schoolEnrollments|t|CHECK (true)'
        if mode == 'missing': state['target'] = b''
        def pg(*args):
            db, sql = args[args.index('-d')+1], args[args.index('-c')+1]
            self.assertIn(db, (restore.SOURCE, TARGET))
            if sql == 'catalog': return state['source' if db == restore.SOURCE else 'target']
            if sql == 'rows': return state['rows']
            self.assertEqual(db, TARGET)
            self.assertIn(sql, (restore.BAD_UPDATE, *restore.BAD_LINKS))
            if mode == 'accepted_link' and sql == restore.BAD_LINKS[-1]: return b''
            if mode == 'accepted': return b''
            if mode == 'changed_rows': state['rows'] = b'mutated'
            if mode == 'changed_source': state['source'] = b'2|schoolEnrollments|t|CHECK (period)'
            err = b'ERROR:  23514: violates check constraint "ck_school_period"'
            if sql in restore.BAD_LINKS and mode != 'wrong_link':
                err = b'ERROR:  23514: violates check constraint "ck_school_distinct_people"'
            if mode == 'wrong_state': err = b'ERROR:  42P01: "ck_school_period"'
            if mode == 'wrong_constraint': err = b'ERROR:  23514: "other"'
            raise subprocess.CalledProcessError(1, args, stderr=err)
        return pg

    def exercise(self, pg, source=restore.SOURCE, target=TARGET):
        return restore.verify_restored(pg, source, target, names=NAMES,
                                       catalog_query='catalog', check_catalog=check,
                                       snapshot=lambda query: query('rows'))

    def test_different_oids_allowed_with_same_definition(self):
        self.exercise(self.fake())

    def test_missing_or_changed_definition(self):
        for mode in ('missing', 'changed_definition'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.exercise(self.fake(mode))

    def test_requires_precise_rejection(self):
        for mode in ('accepted', 'wrong_state', 'wrong_constraint', 'wrong_link', 'accepted_link'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.exercise(self.fake(mode))

    def test_detect_post_rejection_change(self):
        for mode in ('changed_rows', 'changed_source'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.exercise(self.fake(mode))

    def test_only_fixed_sources_with_matching_verifier(self):
        callback = Mock()
        self.assertEqual(restore.validate_rehearsal_source(restore.BASE_SOURCE, None), restore.BASE_SOURCE)
        self.assertEqual(restore.validate_rehearsal_source(restore.SOURCE, callback), restore.SOURCE)
        for source, verifier in (('otkrytie', None), (restore.SOURCE, None),
                                 (restore.BASE_SOURCE, callback), (restore.SOURCE, True)):
            with self.subTest(source=source, verifier=verifier), self.assertRaises(ValueError):
                restore.validate_rehearsal_source(source, verifier)
        callback.assert_not_called()

    def test_wrong_database_refused_before_io(self):
        pg = Mock()
        for source, target in (('otkrytie', TARGET), (restore.SOURCE, restore.SOURCE), (restore.SOURCE, 'postgres')):
            with self.subTest(source=source, target=target), self.assertRaises(ValueError):
                self.exercise(pg, source, target)
        pg.assert_not_called()


class ReportRestoreIdleTests(unittest.TestCase):
    PEERS = [{'pid': 739, 'type': 'autovacuum worker', 'state': None}]

    def test_wait_depends_on_actual_observed_backend(self):
        pg = Mock(side_effect=[json.dumps(self.PEERS).encode(), b'[]'])
        with patch.object(reports.time, 'monotonic', side_effect=[0, 1]), patch.object(
                reports.time, 'sleep') as sleep, redirect_stdout(StringIO()) as out:
            reports.await_restore_idle(pg, TARGET)
        sleep.assert_called_once_with(0.1)
        self.assertEqual(pg.call_count, 2)
        for call in pg.call_args_list:
            self.assertEqual(call.args[call.args.index('-d') + 1], 'postgres')
            self.assertIn(f"WHERE datname = '{TARGET}'", call.args[-1])
        for witness in ('739', 'autovacuum worker', '"state": null'):
            self.assertIn(witness, out.getvalue())

    def test_no_unbounded_wait_or_false_idle_when_backend_persists(self):
        pg = Mock(return_value=json.dumps(self.PEERS).encode())
        with patch.object(reports.time, 'monotonic', side_effect=[0, 8]), patch.object(
                reports.time, 'sleep') as sleep, redirect_stdout(StringIO()):
            with self.assertRaisesRegex(ValueError, 'did not become idle'):
                reports.await_restore_idle(pg, TARGET)
        pg.assert_called_once()
        sleep.assert_not_called()

    def test_malformed_observation_and_nonfixture_targets_fail_closed(self):
        for raw in (b'null', b'{}', b'[{"pid":0,"type":"client backend","state":"idle"}]'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                reports.observed_restore_sessions(Mock(return_value=raw), TARGET)
        pg = Mock()
        with self.assertRaises(ValueError):
            reports.observed_restore_sessions(pg, restore.SOURCE)
        pg.assert_not_called()


if __name__ == '__main__':
    unittest.main()
