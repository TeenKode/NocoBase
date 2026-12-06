import json
import unittest
import domain_validation_ci as scenario


class NativeValidationTests(unittest.TestCase):
    def fake(self, bypass=False, leak_create=False, duplicate_list=False, full_page=False):
        rows = {name: [] for name in scenario.DICTIONARIES}
        rows['schoolWorkloadFacts'] = [{'id': '99', 'title': 'Нагрузка 0,5 ставки', 'rate': '0.5000', 'minutesPerWeek': '1080'}]
        rejected = []
        def call(action, **kw):
            name, verb = action.split(':')
            self.assertEqual(kw['token'], 'root')
            query = kw.get('query') or {}
            values = kw.get('values', {})
            if verb == 'list':
                filters = json.loads(query.get('filter', '{}'))
                result = [dict(row) for row in rows[name] if all(row.get(k) == v for k, v in filters.items())]
                if query.get('pageSize') == 200:
                    if duplicate_list and result:
                        return result + [dict(result[0])]
                    if full_page:
                        return [{'id': str(i)} for i in range(200)]
                return result
            if verb == 'get':
                return dict(next(row for row in rows[name] if row['id'] == query['filterByTk']))
            if kw['expected'] == scenario.REJECTED:
                rejected.append(action)
                if bypass and verb == 'update' and name == 'schoolRoleKinds':
                    next(row for row in rows[name] if row['id'] == query['filterByTk']).update(values)
                if leak_create and verb == 'create' and values.get('code') is None:
                    rows[name].append(dict(values, id='unexpected'))
                return None
            self.assertEqual(verb, 'create')
            row = dict(values, id=str(len(rows[name]) + 1))
            rows[name].append(row)
            return dict(row)
        return call, rejected

    def test_all_negative_cases(self):
        call, denied = self.fake()
        scenario.exercise(call, 'root')
        self.assertEqual(len(denied), 19)

    def test_detect_duplicate_despite_reported_denial(self):
        call, _ = self.fake(bypass=True)
        with self.assertRaises(AssertionError):
            scenario.exercise(call, 'root')

    def test_detect_invalid_create_despite_reported_denial(self):
        call, _ = self.fake(leak_create=True)
        with self.assertRaisesRegex(AssertionError, 'changed registry'):
            scenario.exercise(call, 'root')

    def test_refuse_duplicate_or_incomplete_snapshot(self):
        for options in ({'duplicate_list': True}, {'full_page': True}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                call, _ = self.fake(**options)
                scenario.exercise(call, 'root')

if __name__ == '__main__': unittest.main()
