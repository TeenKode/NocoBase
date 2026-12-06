"""Synthetic native API race; not proof of a PostgreSQL lock wait."""
from concurrent.futures import ThreadPoolExecutor
import json
from threading import Barrier

DICTIONARIES = ('schoolRoleKinds', 'schoolRelationKinds',
                'schoolEducationFormKinds', 'schoolEmploymentKinds',
                'schoolSupportKinds', 'schoolMealKinds')
SUCCESS = (200, 201)
REJECTED = (400, 409, 422)
ACCEPTED_OR_REJECTED = SUCCESS + REJECTED


def exercise(call, root):
    for name in DICTIONARIES:
        code = 'ci-concurrent-unique'
        query = {'filter': json.dumps({'code': code}), 'pageSize': 200}
        def rows():
            return call(name + ':list', token=root, query=query)
        if rows() != []:
            raise ValueError('Race fixture already exists')
        start = Barrier(2, timeout=10)
        def attempt(title):
            start.wait()
            return call(name + ':create', token=root,
                        values={'title': title, 'code': code},
                        expected=ACCEPTED_OR_REJECTED, with_status=True)
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(attempt, 'Synthetic race A')
            second = pool.submit(attempt, 'Synthetic race B')
            results = [first.result(timeout=35), second.result(timeout=35)]
        if any(not isinstance(result, tuple) or len(result) != 2
               or type(result[0]) is not int or result[0] not in ACCEPTED_OR_REJECTED
               for result in results):
            raise AssertionError('Missing exact native response status')
        winners = [row for status, row in results if status in SUCCESS]
        losers = [row for status, row in results if status in REJECTED]
        if (len(winners) != 1 or not isinstance(winners[0], dict)
                or len(losers) != 1 or losers[0] is not None):
            raise AssertionError('Expected one successful native creation and one HTTP rejection')
        winner = winners[0]
        record_id = winner.get('id')
        if (isinstance(record_id, bool) or not isinstance(record_id, (str, int))
                or not str(record_id) or winner.get('code') != code
                or winner.get('title') not in ('Synthetic race A', 'Synthetic race B')):
            raise AssertionError('Unexpected successful native creation')
        actual = rows()
        if (not isinstance(actual, list) or len(actual) != 1
                or not isinstance(actual[0], dict)
                or str(actual[0].get('id')) != str(record_id)
                or actual[0].get('code') != code or actual[0].get('title') != winner['title']):
            raise AssertionError('Unique-code race changed unexpected records')
    print('CORE/EDU/HR: two concurrent API submissions, one persisted code per dictionary')
