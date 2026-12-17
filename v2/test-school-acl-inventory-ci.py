import unittest
from unittest.mock import Mock, patch
import school_acl_inventory_ci as inventory


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("builtins.print"))

    def test_full_inventory_with_real_ids_and_scoped_exception(self):
        calls = []
        def call(action, **kwargs):
            calls.append((action, kwargs))
            if kwargs['token'] == 'root':
                if action.endswith(':list'):
                    return [{'id': '42'}]
                return {'id': '42', 'title': 'Synthetic'}
            self.assertEqual(kwargs['expected'], (401, 403))
        inventory.exercise(call, 'root', 'reader', [('schoolSites',), ('schoolPeople',), ('schoolReportDrafts',)])
        denied = [(a, k) for a, k in calls if k['token'] != 'root']
        self.assertFalse(any(a in ('schoolSites:list', 'schoolSites:get') and k['token'] == 'reader' for a, k in denied))
        for action in ('create', 'update', 'destroy', 'export'):
            self.assertTrue(any(a == 'schoolSites:' + action and k['token'] == 'reader' for a, k in denied))
        self.assertEqual(sum(a == 'schoolPeople:get' and k['token'] != 'root' for a, k in calls), 2)
        self.assertTrue(all(k['query']['filterByTk'] == '42' for a, k in denied if a.endswith((':get', ':update', ':destroy'))))
        for verb in ('get', 'update', 'destroy'):
            self.assertEqual(sum(a == 'schoolReportDrafts:' + verb for a, _ in denied), 2)

    def test_unpopulated_collection_cannot_pass_direct_id_gate(self):
        def call(action, **kwargs):
            if kwargs['token'] == 'root':
                if action == 'schoolSites:list':
                    return [{'id': '42'}]
                if action == 'schoolSites:get':
                    return {'id': '42'}
                return []
        with self.assertRaisesRegex(ValueError, 'Missing direct ID fixture for schoolReportDrafts'):
            inventory.exercise(call, 'root', 'reader', [('schoolSites',), ('schoolReportDrafts',)])

    def test_invalid_inventory(self):
        for rows in ([], [('schoolPeople',)], [('schoolSites',), ('schoolSites',)], [('schoolSites',), ('../../x',)]):
            call = Mock()
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                inventory.exercise(call, 'root', 'reader', rows)
            call.assert_not_called()

    def test_missing_resource_fails_before_denial(self):
        call = Mock(return_value=None)
        with self.assertRaises(ValueError):
            inventory.exercise(call, 'root', 'reader', [('schoolSites',)])
        call.assert_called_once_with('schoolSites:list', token='root', query={'pageSize': 200})

    def test_unexpected_permission_propagates(self):
        def call(action, **kwargs):
            if kwargs['token'] == 'root': return []
            if kwargs['token'] == 'reader': raise AssertionError('unexpected permission')
        with self.assertRaisesRegex(AssertionError, 'unexpected permission'):
            inventory.exercise(call, 'root', 'reader', [('schoolSites',), ('schoolPeople',)])

    def test_changed_record_fails_even_when_denials_reported(self):
        root_reads = []
        def call(action, **kwargs):
            if kwargs['token'] != 'root': return None
            if action.endswith(':list'): return [{'id': '42'}]
            root_reads.append(action)
            return {'id': '42', 'title': str(len(root_reads))}
        with self.assertRaisesRegex(ValueError, 'changed native record'):
            inventory.exercise(call, 'root', 'reader', [('schoolSites',)])

    def test_invalid_sample_identity(self):
        call = Mock(return_value=[{'id': True}])
        with self.assertRaisesRegex(ValueError, 'identity'):
            inventory.exercise(call, 'root', 'reader', [('schoolSites',)])
        call.assert_called_once()

    def test_denied_create_in_empty_collection_detected(self):
        for bad_token in (None, 'reader'):
            rows = []
            def call(action, **kwargs):
                if kwargs['token'] == 'root':
                    return [dict(row) for row in rows]
                if action == 'schoolSites:create' and kwargs['token'] == bad_token:
                    rows.append({'id': 'unexpected'})
            with self.subTest(token=bad_token), self.assertRaisesRegex(ValueError, 'Denied create changed'):
                inventory.exercise(call, 'root', 'reader', [('schoolSites',)])

    def test_denied_mutation_of_other_record_detected(self):
        rows = [{'id': '42'}, {'id': '43', 'title': 'Before'}]
        def call(action, **kwargs):
            if kwargs['token'] == 'root':
                if action.endswith(':list'):
                    return [dict(row) for row in rows]
                return dict(rows[0])
            if action.endswith(':update'):
                rows[1]['title'] = 'After'
        with self.assertRaisesRegex(ValueError, 'changed native collection'):
            inventory.exercise(call, 'root', 'reader', [('schoolSites',)])

    def test_duplicate_and_full_page_refused(self):
        for rows in ([{'id': '42'}, {'id': '42'}], [{'id': str(i)} for i in range(200)]):
            call = Mock(return_value=rows)
            with self.assertRaises(ValueError):
                inventory.exercise(call, 'root', 'reader', [('schoolSites',)])
            call.assert_called_once()


if __name__ == '__main__': unittest.main()
