from pathlib import Path
import tempfile
import unittest
import domain_period_inventory as inventory


class PeriodInventoryTests(unittest.TestCase):
    def fixture(self):
        records = [('schoolPeople', 'Люди', [], [])]
        for name in inventory.PERIOD_TABLES:
            other = dict(inventory.PEOPLE_LINKS).get(name)
            links = [('person', 'Человек', 'schoolPeople'),
                     (other.removesuffix('Id'), 'Другое лицо', 'schoolPeople')] if other else []
            records.insert(0, (name, name, [('startsOn', 'С', 'dateOnly'),
                                          ('endsBefore', 'По', 'dateOnly')], links))
        return records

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

    def test_person_links_must_target_distinct_native_fields_of_people(self):
        self.assertEqual(self.validate_model(), 21)
        for table, other in inventory.PEOPLE_LINKS:
            for mode in ('missing', 'duplicate', 'wrong_target', 'shadow_field'):
                records = self.fixture()
                _, _, fields, links = next(r for r in records if r[0] == table)
                if mode == 'missing': links.pop(0)
                if mode == 'duplicate': links.append(links[1])
                if mode == 'wrong_target': links[1] = (links[1][0], '', 'schoolSites')
                if mode == 'shadow_field': fields.append((other, '', 'input'))
                with self.subTest(table=table, mode=mode), self.assertRaisesRegex(ValueError, 'person link'):
                    self.validate(records)

    def validate_model(self):
        return inventory.validate_inventory(Path(__file__).with_name('school-model.py'))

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
