import json
import unittest
from unittest.mock import Mock, patch
import department_acl_ci as scope


class ScopeTests(unittest.TestCase):
    own = {'id': '10', 'title': 'Own', 'personId': '100'}
    outside = {'id': '20', 'title': 'Outside', 'personId': '200'}

    def fake(self, mode='correct'):
        def call(action, **kw):
            token = kw['token']
            query = kw.get('query', {})
            if action.endswith(':get'):
                ident = query['filterByTk']
                if token == 'root':
                    return dict(self.own if ident == '10' else self.outside)
                if ident == '20':
                    return {'id': '20', 'title': 'Outside'} if mode == 'direct_leak' else None
                return {'id': '10', 'title': 'Own'}
            if action == scope.RESOURCE + ':list':
                filters = json.loads(query.get('filter', '{}'))
                if token == 'root':
                    if mode == 'invalid_control': return []
                    return [dict(self.own)] if filters.get('personId') == '100' else []
                if 'personId' in filters:
                    if mode == 'inference':
                        return 200, [{'id': '10', 'title': 'Own'}] if filters['personId'] == '100' else []
                    if mode == 'ignored_filter':
                        return 200, [{'id': '10', 'title': 'Own'}]
                    return 403, None
                if filters.get('id') == '20':
                    return [{'id': '20', 'title': 'Outside'}] if mode == 'filter_escape' else []
                if mode == 'field_leak': return [dict(self.own)]
                if mode == 'scope_escape': return [{'id': '20', 'title': 'Outside'}]
                return [{'id': '10', 'title': 'Own'}]
            self.assertEqual(kw['expected'], scope.DENIED)
            if mode == 'write_allowed' and action.endswith(':update'):
                raise AssertionError('unexpected permission')
            return None
        return call

    def run_case(self, mode):
        scope.exercise_scope(self.fake(mode), 'root', 'reader', self.own, self.outside, '100', '200')

    def test_strict_denial_or_indistinguishable_results(self):
        for mode in ('correct', 'ignored_filter'):
            self.run_case(mode)

    def test_detect_filter_inference(self):
        with self.assertRaisesRegex(AssertionError, 'distinguished'):
            self.run_case('inference')

    def test_detect_scope_and_field_leaks(self):
        for mode in ('direct_leak', 'field_leak', 'scope_escape', 'filter_escape', 'write_allowed'):
            with self.subTest(mode=mode), self.assertRaises(AssertionError):
                self.run_case(mode)

    def test_invalid_root_control(self):
        with self.assertRaisesRegex(ValueError, 'root control'):
            self.run_case('invalid_control')

    def test_only_disposable_host(self):
        call = Mock()
        with patch.dict(scope.os.environ, {'GITHUB_ACTIONS': 'false'}), self.assertRaises(ValueError):
            scope.exercise(call, 'root')
        call.assert_not_called()


if __name__ == '__main__':
    unittest.main()
