import unittest
from types import SimpleNamespace
from unittest.mock import patch
import domain_constraints_ci as c


class ConstraintFixtureTests(unittest.TestCase):
    def test_target_refuses_source_and_untrusted_names(self):
        for name in (c.SOURCE, 'postgres', 'otkrytie', 'otkrytie_constraints_bad', None):
            with self.assertRaises(ValueError): c.target_name(name)
        self.assertEqual(c.target_name('otkrytie_constraints_' + 'a'*16), 'otkrytie_constraints_' + 'a'*16)

    def test_migration_uses_fixed_tables_and_transaction(self):
        self.assertTrue(c.MIGRATION.startswith('BEGIN;'))
        self.assertTrue(c.MIGRATION.endswith('COMMIT;'))
        self.assertEqual(c.MIGRATION.count('ADD CONSTRAINT ck_school_period'), 19)
        self.assertIn('EXCLUDE USING gist', c.MIGRATION)
        self.assertIn('SET LOCAL ROLE otkrytie_v2_ci', c.MIGRATION)
        self.assertNotIn('DROP', c.MIGRATION)

    def test_only_exact_constraint_error_accepted(self):
        db = 'otkrytie_constraints_' + 'a'*16
        cases = [(0, b'', False), (1, b'ERROR:  23514: "ck_school_period"', True), (1, b'ERROR:  23514: "other"', False), (1, b'ERROR:  23505: "ck_school_period"', False)]
        for code, err, valid in cases:
            with patch.object(c.subprocess, 'run', return_value=SimpleNamespace(returncode=code, stderr=err, stdout=b'')):
                if valid: c.run_pg(db, 'fixture', expected=('23514', 'ck_school_period'))
                else:
                    with self.assertRaises(ValueError): c.run_pg(db, 'fixture', expected=('23514', 'ck_school_period'))

    def test_external_insert_accepts_only_fixture_intervals(self):
        self.assertIn("'2027-09-01'", c.external_insert('2027-09-01', '2027-10-01', 1))
        with self.assertRaises(ValueError): c.external_insert('2027-09-01', '2027-10-01', 'malformed')

    def test_nonfixture_host_refused(self):
        with patch.dict(c.os.environ, {'GITHUB_ACTIONS': 'false'}), patch.object(c, 'admin') as admin:
            with self.assertRaises(ValueError): c.exercise()
            admin.assert_not_called()

if __name__ == '__main__': unittest.main()
