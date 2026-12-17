"""CI-only transfer rehearsal: no replay, narrow writes, and bounded evidence."""
from copy import deepcopy
import json
import unittest
from unittest.mock import Mock

import edu_transfer_rehearsal_ci as transfer


class SyntheticAPI:
    """A flow double; actual collections and restoration are tested natively."""
    def __init__(self, wrong_new_end=False):
        self.count = 9007199254740999
        self.rows = {transfer.YEARS: {
            str(self.count): {'id': str(self.count), 'title': transfer.YEAR,
                              'startsOn': transfer.START, 'endsBefore': transfer.END}}}
        self.writes = []
        self.wrong_new_end = wrong_new_end

    def call(self, action, *, token, query=None, values=None, expected=(200,), with_payload=False):
        if token != 'synthetic-operator':
            raise ValueError('Unexpected fixture actor')
        collection, action = action.split(':')
        rows = self.rows.setdefault(collection, {})
        query = query or {}
        if action == 'create':
            self.count += 1
            key = str(self.count)
            item = {'id': key, **values, 'createdAt': 'synthetic-clock', 'updatedAt': 'before'}
            if values['title'] == transfer.PREFIX + 'new enrollment' and self.wrong_new_end:
                item['endsBefore'] = '2027-06-01'
            rows[key] = item
            self.writes.append((collection, action, values['title'], deepcopy(values)))
            return None if values['title'] == transfer.PREFIX + 'new enrollment' else deepcopy(item)
        if action == 'list':
            criteria = json.loads(query.get('filter', '{}'))
            selected = [row for row in rows.values() if all(row.get(k) == v for k, v in criteria.items())]
            if not with_payload:
                return deepcopy(selected)
            size = query['pageSize']
            n = len(selected)
            return {'data': deepcopy(selected[:size]), 'meta': {'page': query['page'], 'pageSize': size,
                    'count': n, 'totalPage': (n + size - 1) // size}}
        key = query['filterByTk']
        item = rows[key]
        if action == 'update':
            item.update(values, updatedAt='after')
            self.writes.append((collection, action, item['title'], deepcopy(values)))
            return None
        if action == 'get':
            return deepcopy(item)
        raise ValueError('Unexpected synthetic operation')

    def by_title(self, collection, label):
        return next(row for row in self.rows[collection].values() if row['title'] == transfer.PREFIX + label)


class TransferRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.person, self.destination, self.enrollment = '9007199254740993', '9007199254740995', '9007199254740997'
        self.fields = {'personId': self.person, 'classGroupId': self.destination,
                       'startsOn': transfer.TRANSFER, 'endsBefore': transfer.END}
        self.row = {'id': self.enrollment, **self.fields}

    @staticmethod
    def page(rows, *, count=None):
        n = len(rows) if count is None else count
        return {'data': rows, 'meta': {'page': 1, 'pageSize': 2, 'count': n, 'totalPage': (n + 1) // 2}}

    def recover(self, call):
        return transfer.recover_created_enrollment(call, 'synthetic', self.person, self.destination, self.fields)

    def test_compatible_saved_enrollment_is_read_back_without_post(self):
        call = Mock(side_effect=[self.page([self.row]), self.row])
        self.assertEqual(self.recover(call), self.enrollment)
        actions = [item.args[0] for item in call.call_args_list]
        self.assertEqual(actions, ['schoolEnrollments:list', 'schoolEnrollments:get'])
        query = call.call_args_list[0].kwargs['query']
        self.assertEqual(json.loads(query['filter']), {'personId': self.person, 'classGroupId': self.destination})
        self.assertEqual(call.call_args_list[1].kwargs['query'], {'filterByTk': self.enrollment})

    def test_missing_ambiguous_truncated_or_incompatible_selection_stops_without_write(self):
        for payload in (
            None, {'data': [self.row]}, self.page([]), self.page([self.row], count=3),
            self.page([self.row, {**self.row, 'id': '9007199254740999', 'endsBefore': '2027-08-01'}]),
            self.page([{**self.row, 'endsBefore': '2027-08-01'}]),
            self.page([{**self.row, 'personId': '2'}]),
        ):
            with self.subTest(payload=payload):
                call = Mock(return_value=payload)
                with self.assertRaises(ValueError):
                    self.recover(call)
                self.assertEqual([item.args[0] for item in call.call_args_list], ['schoolEnrollments:list'])

    def test_later_get_disagreement_stops_even_after_compatible_list(self):
        for later in (None, {**self.row, 'id': '1'}, {**self.row, 'startsOn': transfer.AFTER}):
            with self.subTest(later=later):
                call = Mock(side_effect=[self.page([self.row]), later])
                with self.assertRaises(ValueError):
                    self.recover(call)
                self.assertEqual([item.args[0] for item in call.call_args_list],
                                 ['schoolEnrollments:list', 'schoolEnrollments:get'])

    def test_fixture_orders_writes_and_keeps_real_partial_state(self):
        api = SyntheticAPI()
        transfer.exercise(api.call, 'synthetic-operator')
        route = [(collection, verb, label.removeprefix(transfer.PREFIX))
                 for collection, verb, label, _ in api.writes]
        significant = [entry for entry in route if entry[1] == 'update' or entry[2] in ('new enrollment', 'new form')]
        self.assertEqual(significant, [
            (transfer.FORMS, 'update', 'old form'), (transfer.ENROLLMENTS, 'update', 'old enrollment'),
            (transfer.ENROLLMENTS, 'create', 'new enrollment'), (transfer.FORMS, 'create', 'new form'),
            (transfer.FORMS, 'update', 'interrupted form'),
        ])
        for _, verb, _, values in api.writes:
            if verb == 'update':
                self.assertEqual(values, {'endsBefore': transfer.TRANSFER})
        old = api.by_title(transfer.ENROLLMENTS, 'old enrollment')
        new = api.by_title(transfer.ENROLLMENTS, 'new enrollment')
        new_form = api.by_title(transfer.FORMS, 'new form')
        self.assertNotEqual(old['id'], new['id'])
        self.assertEqual(old['personId'], new['personId'])
        self.assertEqual(new['startsOn'], transfer.TRANSFER)
        self.assertEqual(new_form['enrollmentId'], new['id'])
        self.assertEqual(new_form['startsOn'], transfer.AFTER)
        self.assertEqual(api.by_title(transfer.ENROLLMENTS, 'interrupted enrollment')['endsBefore'], transfer.END)
        self.assertEqual(api.by_title(transfer.FORMS, 'interrupted form')['endsBefore'], transfer.TRANSFER)

    def test_incompatible_saved_result_stops_before_new_form_or_compensation(self):
        api = SyntheticAPI(wrong_new_end=True)
        with self.assertRaises(ValueError):
            transfer.exercise(api.call, 'synthetic-operator')
        self.assertEqual(api.by_title(transfer.ENROLLMENTS, 'old enrollment')['endsBefore'], transfer.TRANSFER)
        self.assertEqual(api.by_title(transfer.FORMS, 'old form')['endsBefore'], transfer.TRANSFER)
        titles = [op[2] for op in api.writes if op[1] == 'create']
        self.assertEqual(titles.count(transfer.PREFIX + 'new enrollment'), 1)
        self.assertNotIn(transfer.PREFIX + 'new form', titles)

    def test_refuses_non_rehearsal_before_restored_readers(self):
        pg, runner = Mock(), Mock()
        with self.assertRaises(ValueError):
            transfer.verify_restored(pg, 'otkrytie_v2_ci', runner=runner)
        pg.assert_not_called()
        runner.assert_not_called()


if __name__ == '__main__':
    unittest.main()
