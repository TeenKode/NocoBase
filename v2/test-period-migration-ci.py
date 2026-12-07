import unittest
import period_migration_ci as scenario


class MigrationFixtureTests(unittest.TestCase):
    def fake(self, mode='correct'):
        state = {'catalog': b'', 'record': b'2026-09-01|2027-01-11', 'runs': 0, 'verifies': 0}
        complete = '\n'.join(f'{i+1}|{n}|t|CHECK (test)' for i, n in enumerate(sorted(scenario.PERIOD_TABLES))).encode()
        def run(sql, *, expected=None):
            if sql == scenario.CATALOG: return state['catalog']
            if sql == scenario.RECORD: return state['record']
            if sql.startswith('SELECT count(*)'):
                return state['record'] if '"schoolEnrollments"' in sql else b'unchanged'
            if 'ADD CONSTRAINT ck_school_period CHECK (true)' in sql:
                state['catalog'] = f'99|{scenario.CONFLICT_TABLE}|t|CHECK (true)'.encode()
            elif 'DROP CONSTRAINT ck_school_period' in sql:
                state['catalog'] = b''
            elif 'UPDATE public.' in sql:
                state['record'] = b'2026-09-01|2026-09-01' if '"endsBefore"="startsOn"' in sql else b'2026-09-01|2027-01-11'
            elif sql.startswith('BEGIN;') and 'ACCESS SHARE MODE' in sql:
                state['verifies'] += 1
                if expected == ('P0001', 'ck_school_period') and mode == 'verify_writes':
                    state['catalog'] = complete
                if expected is None and mode == 'verify_recreated':
                    state['catalog'] = complete.replace(b'1|', b'999|', 1)
            elif sql.startswith('BEGIN;'):
                state['runs'] += 1
                if expected == ('P0001', 'ck_school_period'):
                    if mode == 'conflict_partial': state['catalog'] = complete
                elif expected == ('23514', 'ck_school_period'):
                    if mode == 'silent_repair': state['record'] = b'2026-09-01|2027-01-11'
                else:
                    state['catalog'] = complete
                    if state['runs'] == 4 and mode == 'recreated': state['catalog'] = complete.replace(b'1|', b'999|', 1)
            else: self.fail('unexpected fixture SQL')
            return b''
        return run, state

    def test_full_sequence(self):
        run, state = self.fake()
        scenario.exercise(run)
        self.assertEqual(state['runs'], 4)
        self.assertEqual(state['verifies'], 2)
        scenario.check_catalog(state['catalog'], scenario.PERIOD_TABLES)

    def test_conflict_and_invalid_record_rollback(self):
        for mode in ('conflict_partial', 'silent_repair'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                scenario.exercise(self.fake(mode)[0])

    def test_recreated_constraint_refused(self):
        with self.assertRaisesRegex(ValueError, 'identity'):
            scenario.exercise(self.fake('recreated')[0])

    def test_verify_only_never_changes_catalog(self):
        for mode in ('verify_writes', 'verify_recreated'):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, 'Verify-only'):
                scenario.exercise(self.fake(mode)[0])

    def test_catalog_validation(self):
        for bad in (None, b'1|x|f|CHECK (true)', b'0|x|t|CHECK (true)',
                    b'1|x|t|FOREIGN KEY (x)', b'1|x|t|CHECK (true)\n2|x|t|CHECK (true)'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                scenario.check_catalog(bad, ('x',))


if __name__ == '__main__':
    unittest.main()
