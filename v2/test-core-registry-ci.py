import unittest
from unittest.mock import Mock
import core_registry_ci as core


class CoreScenarioTests(unittest.TestCase):
    def test_key_rejects_invalid(self):
        for value in (True, False, None, '', [], {}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                core.key({'id': value})

    def test_roundtrip_and_bound_root(self):
        rows = {}
        calls = []
        def call(action, **kwargs):
            calls.append((action, kwargs))
            self.assertEqual(kwargs['token'], 'fixture-root')
            name, verb = action.split(':')
            if verb == 'list':
                return [{'id': '1'}]
            if verb == 'create':
                record = dict(kwargs['values'], id=str(len(rows) + 2))
                rows[name, record['id']] = record
                return record
            return rows[name, kwargs['query']['filterByTk']]
        core.exercise(call, 'fixture-root')
        self.assertEqual(len(rows), 12)
        self.assertEqual(len({k[0] for k in rows}), 12)
        self.assertTrue(all(action.split(':')[1] in ('list', 'create', 'get') for action, _ in calls))

    def test_missing_department_blocks_creation(self):
        call = Mock(return_value=[])
        with self.assertRaises(AssertionError):
            core.exercise(call, 'fixture-root')
        self.assertEqual(call.call_count, 1)

    def test_link_mismatch_is_rejected(self):
        rows = {}
        def call(action, **kwargs):
            name, verb = action.split(':')
            if verb == 'list': return [{'id': '1'}]
            if verb == 'create':
                row = dict(kwargs['values'], id=str(len(rows) + 2))
                rows[name, row['id']] = row
                return row
            return dict(rows[name, kwargs['query']['filterByTk']], departmentId='999')
        with self.assertRaisesRegex(AssertionError, 'native relation differs'):
            core.exercise(call, 'fixture-root')


if __name__ == '__main__': unittest.main()
