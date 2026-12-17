import ast
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

import core_registry_ci as core
import domain_registry_ci as domain
from domain_period_inventory import PERIOD_TABLES


class DomainTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("builtins.print"))

    def fixture(self, corrupt=None):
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
                if corrupt == 'relation' and name == 'schoolRepresentationPeriods':
                    record['representativeId'] = 'wrong'
                return record
            if verb == 'list':
                filters = json.loads(kwargs['query']['filter'])
                if name == 'departments':
                    self.assertEqual(filters, {'title': 'Переименованный корпус'})
                    return [{'id': '999'}]
                selected = [row for (collection, _), row in rows.items() if collection == name]
                self.assertEqual(kwargs['query']['pageSize'], 200)
                if name == 'schoolPreschoolGroups':
                    self.assertEqual(set(filters), {'departmentId', 'yearId'})
                    if corrupt == 'scope':
                        return selected
                    return [r for r in selected if all(r[k] == v for k, v in filters.items())]
                self.assertEqual(name, 'schoolPreschoolEnrollments')
                self.assertEqual(set(filters), {'groupId', 'startsOn', 'endsBefore'})
                day = filters['startsOn']['$dateNotAfter']
                self.assertEqual(filters['endsBefore'], {'$dateAfter': day})
                current = [r for r in selected if r['groupId'] == filters['groupId']
                           and r['startsOn'] <= day < r['endsBefore']]
                if day == '2026-12-31' and current:
                    if corrupt == 'duplicate':
                        return current + current
                    if corrupt == 'omission':
                        return []
                    if corrupt == 'old':
                        return [selected[0]]
                    if corrupt == 'full-page':
                        return current * 200
                return current
            self.fail(action)

        return rows, call

    def test_native_round_trip_scenario(self):
        rows, call = self.fixture()
        scope_link = core.exercise(call, 'root')
        domain.exercise(call, 'root', scope_link=scope_link)
        self.assertEqual(len([r for (c, _), r in rows.items() if c == 'schoolEnrollments']), 2)
        family = next(r for (c, _), r in rows.items() if c == 'schoolPersonRelations')
        self.assertIs(family['legalRepresentation'], False)
        support = next(r for (c, _), r in rows.items() if c == 'schoolEligibilityPeriods')
        meal = next(r for (c, _), r in rows.items() if c == 'schoolMealCoveragePeriods')
        self.assertEqual(support['personId'], meal['personId'])
        self.assertEqual(support['departmentId'], meal['departmentId'])
        self.assertNotEqual(support['supportKindId'], meal['mealKindId'])
        self.assertEqual(support['startsOn'], meal['startsOn'])
        draft = next(r for (c, _), r in rows.items() if c == 'schoolReportDrafts')
        self.assertEqual(draft['scopeId'], scope_link['scopeId'])
        self.assertEqual(draft['definitionVersion'], 'synthetic-preschool-v1')
        self.assertEqual(rows['schoolReportPeriods', draft['periodId']]['endsBefore'], '2027-01-01')
        enrollments = [r for (c, _), r in rows.items() if c == 'schoolPreschoolEnrollments']
        self.assertEqual(len(enrollments), 4)
        self.assertEqual(enrollments[0]['personId'], enrollments[1]['personId'])
        self.assertNotEqual(enrollments[0]['groupId'], enrollments[1]['groupId'])
        self.assertEqual(enrollments[0]['endsBefore'], enrollments[1]['startsOn'])

    def test_every_modeled_registry_has_a_synthetic_record(self):
        rows, call = self.fixture()
        domain.exercise(call, 'root', scope_link=core.exercise(call, 'root'))
        model = ast.parse(Path(__file__).with_name('school-model.py').read_text(encoding='utf-8'))
        registries, = [ast.literal_eval(node.value) for node in model.body if isinstance(node, ast.Assign)
                       and any(isinstance(t, ast.Name) and t.id == 'REGISTRIES' for t in node.targets)]
        self.assertEqual({collection for collection, _ in rows if collection != 'departments'},
                         {entry[0] for entry in registries})
        self.assertEqual({collection for (collection, _), row in rows.items()
                          if 'startsOn' in row and 'endsBefore' in row}, set(PERIOD_TABLES))

    def test_pre_scope_and_boundary_errors_detected(self):
        for problem in ('scope', 'duplicate', 'old', 'omission', 'full-page'):
            _, call = self.fixture(corrupt=problem)
            scope_link = core.exercise(call, 'root')
            with self.subTest(problem=problem), self.assertRaisesRegex(ValueError, 'scope|membership|Incomplete'):
                domain.exercise(call, 'root', scope_link=scope_link)
        _, call = self.fixture()
        expired = dict(core.exercise(call, 'root'), endsBefore='2026-12-31')
        with self.assertRaisesRegex(ValueError, 'outside'):
            domain.exercise(call, 'root', scope_link=expired)

    def test_invalid_relation_detected(self):
        _, call = self.fixture(corrupt='relation')
        with self.assertRaisesRegex(AssertionError, 'representativeId round-trip differs'):
            domain.exercise(call, 'root', scope_link=core.exercise(call, 'root'))

    def test_missing_record_blocks_progress(self):
        call = Mock(return_value=None)
        with self.assertRaises(TypeError):
            domain.exercise(call, 'root', scope_link={})
        call.assert_called_once()


if __name__ == '__main__': unittest.main()
