import unittest
import school_period_migration as migration
from domain_period_inventory import PERIOD, PERIOD_TABLES


class MigrationSQLTests(unittest.TestCase):
    def test_fixed_inventory_and_transaction(self):
        sql = migration.migration_sql()
        self.assertTrue(sql.startswith('BEGIN;\n'))
        self.assertTrue(sql.endswith('COMMIT;\n'))
        self.assertIn('SET LOCAL lock_timeout', sql)
        self.assertIn('SET LOCAL statement_timeout', sql)
        self.assertIn('SET LOCAL search_path = pg_catalog, pg_temp', sql)
        self.assertIn('ARRAY[' + ', '.join(repr(n) for n in sorted(PERIOD_TABLES)) + ']::text[]', sql)
        self.assertIn(PERIOD, sql)
        self.assertIn('ON COMMIT DROP', sql)
        self.assertNotIn('DROP CONSTRAINT', sql)
        self.assertNotIn('DROP TABLE', sql)

    def test_existing_constraint_must_match_validated_reference(self):
        sql = migration.migration_sql()
        self.assertIn('IF NOT FOUND THEN', sql)
        self.assertIn('pg_get_constraintdef(oid, false)', sql)
        self.assertIn("actual_type IS DISTINCT FROM 'c'", sql)
        self.assertIn('actual_validated IS DISTINCT FROM true', sql)
        self.assertIn('actual_definition IS DISTINCT FROM reference_definition', sql)
        self.assertIn('INTO STRICT actual_type', sql)

    def test_schema_and_lock_guards(self):
        sql = migration.migration_sql()
        self.assertLess(sql.index('ACCESS EXCLUSIVE MODE'), sql.index('SELECT c.oid INTO STRICT table_oid'))
        self.assertIn("n.nspname='public'", sql)
        self.assertIn("c.relkind='r'", sql)
        self.assertIn("atttypid='pg_catalog.date'::regtype", sql)
        self.assertIn("attname IN ('startsOn','endsBefore')", sql)
        self.assertNotIn('SET LOCAL ROLE', sql)

    def test_verify_only_does_not_create_or_replace_constraints(self):
        sql = migration.migration_sql(verify_only=True)
        self.assertIn('ACCESS SHARE MODE', sql)
        self.assertIn('Missing required constraint "ck_school_period"', sql)
        self.assertIn('actual_definition IS DISTINCT FROM reference_definition', sql)
        self.assertNotIn('ALTER TABLE', sql)
        self.assertNotIn('ACCESS EXCLUSIVE MODE', sql)
        for invalid in (None, 1, 'true'):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                migration.migration_sql(verify_only=invalid)

    def test_only_explicit_fixed_ci_role(self):
        self.assertIn('SET LOCAL ROLE otkrytie_v2_ci;\n', migration.migration_sql(ci_role=True))
        for invalid in (None, 1, 'postgres', []):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                migration.migration_sql(ci_role=invalid)


if __name__ == '__main__':
    unittest.main()
