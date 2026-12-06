from pathlib import Path
import tempfile
import unittest
import domain_period_inventory as inventory


class PeriodInventoryTests(unittest.TestCase):
    def fixture(self):
        return [(name, name, [('startsOn', 'С', 'dateOnly'),
                              ('endsBefore', 'По', 'dateOnly')], [])
                for name in inventory.PERIOD_TABLES] + [('schoolPeople', 'Люди', [], [])]

    def validate(self, records):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'school-model.py'
            path.write_text('REGISTRIES = ' + repr(records), encoding='utf-8')
            return inventory.validate_inventory(path)

    def test_all_periods_covered(self):
        self.assertEqual(self.validate(self.fixture()), 21)
        sql = inventory.migration_statements()
        self.assertEqual(len(sql), 21)
        self.assertEqual(len(set(sql)), 21)
        self.assertTrue(all(inventory.PERIOD in row for row in sql))

    def test_missing_and_new_period_refused(self):
        for records in (self.fixture()[1:], self.fixture() + [
                ('schoolNew', 'Новый', [('startsOn', 'С', 'dateOnly'),
                                       ('endsBefore', 'По', 'dateOnly')], [])]):
            with self.subTest(records=len(records)), self.assertRaises(ValueError):
                self.validate(records)

    def test_incomplete_or_wrong_field_type_refused(self):
        for fields in ([('startsOn', 'С', 'dateOnly')],
                       [('startsOn', 'С', 'date'), ('endsBefore', 'По', 'dateOnly')]):
            records = self.fixture()
            name, title, _, links = records[0]
            records[0] = (name, title, fields, links)
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.validate(records)

    def test_duplicate_registry_or_field_refused(self):
        records = self.fixture()
        with self.assertRaises(ValueError):
            self.validate(records + [records[0]])
        records[0][2].append(records[0][2][0])
        with self.assertRaises(ValueError):
            self.validate(records)

    def test_sql_preserves_unknown_dates(self):
        self.assertIn('"startsOn" IS NULL OR "endsBefore" IS NULL', inventory.PERIOD)
        self.assertIn('"startsOn" < "endsBefore"', inventory.PERIOD)
        self.assertNotIn('NOT NULL', inventory.PERIOD)


if __name__ == '__main__':
    unittest.main()
