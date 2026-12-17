from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch
import period_restore_ci as restore
import person_external_id_overlap_ci as person_ids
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


class PersonIdFixtureIsolationTests(unittest.TestCase):
    def rehearsal(self, failure=None):
        states = {TARGET: b'healthy'}
        created = []
        dropped = []

        def pg(tool, *args, stdin=None, stdout=None):
            if tool == 'createdb':
                db = args[-1]
                self.assertNotEqual(db, TARGET)
                if not created:
                    self.assertRegex(db, r'^otkrytie_ci_person_id_source_[0-9a-f]{16}$')
                else:
                    self.assertRegex(db, r'^otkrytie_rehearsal_[0-9a-f]{16}$')
                    if failure == 'target_collision':
                        raise RuntimeError('synthetic database collision')
                created.append(db)
                states[db] = b'empty'
            elif tool == 'pg_restore':
                db = next(arg.split('=', 1)[1] for arg in args if arg.startswith('--dbname='))
                self.assertIn(db, created)
                states[db] = stdin.read()
            elif tool == 'psql':
                self.assertEqual(args[args.index('-d') + 1], created[0])
                self.assertEqual(states[created[0]], b'healthy')
                self.assertIn(b'INSERT INTO public."schoolPersonExternalIds"', stdin.read())
                states[created[0]] = b'conflicts'
            elif tool == 'pg_dump':
                self.assertIn('--dbname=' + created[0], args)
                stdout.write(states[created[0]])
            elif tool == 'dropdb':
                db = args[0]
                self.assertIn(db, created)
                dropped.append(db)
                del states[db]
            else:
                self.fail('unexpected fixture operation')

        def verify(_pg, db, *, runner):
            self.assertEqual(db, created[-1])
            self.assertEqual(states[db], b'conflicts')
            if failure == 'probe':
                raise RuntimeError('synthetic query failure')

        with tempfile.TemporaryDirectory() as directory, patch.object(person_ids, 'verify_fixture_restore',
                                                                       side_effect=verify) as probe:
            work = Path(directory)
            backup = work / 'backup'
            backup.mkdir()
            archive = backup / 'database.dump'
            archive.write_bytes(b'healthy')
            def run():
                person_ids.verify_independent_fixture(
                    pg, TARGET, work, schema=lambda _: b'native_schema', inventory=lambda db, _: states[db])
            if failure:
                with self.assertRaises(RuntimeError):
                    run()
            else:
                run()
            self.assertEqual(archive.read_bytes(), b'healthy')
            self.assertEqual((work / 'person-id-overlap' / 'database.dump').read_bytes(), b'conflicts')
            self.assertEqual(states, {TARGET: b'healthy'})
            self.assertEqual(dropped, list(reversed(created)))
            if failure == 'target_collision':
                self.assertEqual(len(created), 1)
                probe.assert_not_called()
            else:
                self.assertEqual(len(created), 2)
                probe.assert_called_once()

    def test_separate_fixture_has_own_archive_and_no_writes_to_healthy(self):
        self.rehearsal()

    def test_only_successfully_created_databases_dropped_on_failure(self):
        for failure in ('probe', 'target_collision'):
            with self.subTest(failure=failure):
                self.rehearsal(failure)

    def test_refuses_non_rehearsal_before_archive_or_database_access(self):
        pg = Mock()
        for operation in (lambda: person_ids.verify_fixture_restore(pg, restore.SOURCE),
                          lambda: person_ids.verify_independent_fixture(pg, restore.SOURCE, None,
                                                                         schema=Mock(), inventory=Mock())):
            with self.assertRaises(ValueError):
                operation()
        pg.assert_not_called()


if __name__ == '__main__':
    unittest.main()
