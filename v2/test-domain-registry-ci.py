import unittest
from unittest.mock import Mock
import domain_registry_ci as domain


class DomainTests(unittest.TestCase):
    def fixture(self, corrupt=False):
        rows = {}
        def call(action, **kwargs):
            self.assertEqual(kwargs['token'], 'root')
            name, verb = action.split(':')
            if verb == 'create':
                record = dict(kwargs['values'], id=str(len(rows) + 1))
                rows[name, record['id']] = record
                return record
            if verb == 'get':
                record = dict(rows[name, kwargs['query']['filterByTk']])
                if corrupt and name == 'schoolRepresentationPeriods':
                    record['representativeId'] = 'wrong'
                return record
            self.fail(action)
        return rows, call

    def test_native_round_trip_scenario(self):
        rows, call = self.fixture()
        domain.exercise(call, 'root')
        self.assertEqual(len(rows), 29)
        self.assertEqual(len([r for (c, _), r in rows.items() if c == 'schoolEnrollments']), 2)
        family = next(r for (c, _), r in rows.items() if c == 'schoolPersonRelations')
        self.assertIs(family['legalRepresentation'], False)
        support = next(r for (c, _), r in rows.items() if c == 'schoolEligibilityPeriods')
        meal = next(r for (c, _), r in rows.items() if c == 'schoolMealCoveragePeriods')
        self.assertEqual(support['personId'], meal['personId'])
        self.assertEqual(support['departmentId'], meal['departmentId'])
        self.assertNotEqual(support['supportKindId'], meal['mealKindId'])
        self.assertEqual(support['startsOn'], meal['startsOn'])

    def test_invalid_relation_detected(self):
        _, call = self.fixture(corrupt=True)
        with self.assertRaisesRegex(AssertionError, 'representativeId round-trip differs'):
            domain.exercise(call, 'root')

    def test_missing_record_blocks_progress(self):
        call = Mock(return_value=None)
        with self.assertRaises(TypeError):
            domain.exercise(call, 'root')
        call.assert_called_once()


if __name__ == '__main__': unittest.main()
