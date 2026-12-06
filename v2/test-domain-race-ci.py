import json
from threading import Lock
import unittest
import domain_race_ci as race


class RaceTests(unittest.TestCase):
    def fake(self, mode='correct'):
        lock = Lock()
        rows = {name: [] for name in race.DICTIONARIES}
        if mode == 'existing':
            rows[race.DICTIONARIES[0]].append({'id': 'existing'})
        def call(action, **kw):
            name, verb = action.split(':')
            self.assertEqual(kw['token'], 'root')
            with lock:
                if verb == 'list':
                    self.assertEqual(json.loads(kw['query']['filter']), {'code': 'ci-concurrent-unique'})
                    return [dict(row) for row in rows[name]]
                self.assertEqual(kw['expected'], race.ACCEPTED_OR_REJECTED)
                self.assertIs(kw['with_status'], True)
                values = kw['values']
                row = dict(values, id=str(len(rows[name])+1))
                if mode == 'all_denied':
                    return (409, None)
                if not rows[name]:
                    rows[name].append(row)
                    return (201, dict(row, id=True) if mode == 'bad_id' else dict(row))
                if mode in ('duplicate', 'hidden_duplicate'):
                    rows[name].append(row)
                    return (201, dict(row)) if mode == 'duplicate' else (409, None)
                if mode == 'changed_winner':
                    rows[name][0]['title'] = 'Changed after success'
                if mode == 'empty_success':
                    return (200, None)
                if mode == 'missing_status':
                    return None
                return (409, None)
        return call, rows

    def test_one_winner_each(self):
        call, rows = self.fake()
        race.exercise(call, 'root')
        self.assertTrue(all(len(v) == 1 for v in rows.values()))

    def test_refuse_both_success_or_both_denied(self):
        for mode in ('duplicate', 'all_denied'):
            with self.subTest(mode=mode), self.assertRaises(AssertionError):
                race.exercise(self.fake(mode)[0], 'root')

    def test_detect_hidden_duplicate_or_mutation(self):
        for mode in ('hidden_duplicate', 'changed_winner'):
            with self.subTest(mode=mode), self.assertRaises(AssertionError):
                race.exercise(self.fake(mode)[0], 'root')

    def test_require_actual_rejection_status(self):
        for mode in ('empty_success', 'missing_status'):
            with self.subTest(mode=mode), self.assertRaises(AssertionError):
                race.exercise(self.fake(mode)[0], 'root')

    def test_reject_invalid_winner(self):
        with self.assertRaises(AssertionError):
            race.exercise(self.fake('bad_id')[0], 'root')

    def test_existing_fixture_refused(self):
        with self.assertRaises(ValueError):
            race.exercise(self.fake('existing')[0], 'root')


if __name__ == '__main__':
    unittest.main()
