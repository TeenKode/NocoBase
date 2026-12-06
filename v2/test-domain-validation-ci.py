import json
import unittest
import domain_validation_ci as scenario


class NativeValidationTests(unittest.TestCase):
    def fake(self, bypass=False):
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
                return [dict(row) for row in rows[name] if all(row.get(k) == v for k, v in filters.items())]
            if verb == 'get':
                return dict(next(row for row in rows[name] if row['id'] == query['filterByTk']))
            if kw['expected'] == scenario.REJECTED:
                rejected.append(action)
                if bypass and verb == 'update' and name == 'schoolRoleKinds':
                    next(row for row in rows[name] if row['id'] == query['filterByTk']).update(values)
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

if __name__ == '__main__': unittest.main()
