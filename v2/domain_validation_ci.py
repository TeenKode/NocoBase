"""Negative native field-validation scenarios for synthetic school registries."""
import json
from decimal import Decimal

DICTIONARIES = ('schoolRoleKinds', 'schoolRelationKinds', 'schoolEducationFormKinds', 'schoolEmploymentKinds')
REJECTED = (400, 409, 422)


def exercise(call, root):
    def records(name, **filters):
        query = {'filter': json.dumps(filters)} if filters else None
        return call(name + ':list', token=root, query=query)

    def reject(name, values, record=None):
        action = ':update' if record is not None else ':create'
        query = {'filterByTk': str(record['id'])} if record is not None else None
        call(name + action, token=root, query=query, values=values, expected=REJECTED)

    for name in DICTIONARIES:
        code = 'ci-native-unique'
        before = records(name, code=code)
        assert before == []
        created = call(name + ':create', token=root, values={'title': 'Синтетический справочник', 'code': code}, expected=(200, 201))
        second = call(name + ':create', token=root, values={'title': 'Второй код', 'code': code + '-2'}, expected=(200, 201))
        reject(name, {'title': 'Повтор кода', 'code': code})
        reject(name, {'title': 'Без кода', 'code': None})
        reject(name, {'title': 'Пустой код', 'code': ''})
        reject(name, {'code': code}, second)
        assert [str(row['id']) for row in records(name, code=code)] == [str(created['id'])]
        current = call(name + ':get', token=root, query={'filterByTk': str(second['id'])})
        assert current['code'] == code + '-2'

    facts = records('schoolWorkloadFacts', title='Нагрузка 0,5 ставки')
    assert len(facts) == 1
    fact = facts[0]
    snapshot = call('schoolWorkloadFacts:get', token=root, query={'filterByTk': str(fact['id'])})
    for values in ({'rate': -1}, {'rate': '0.12345'}, {'minutesPerWeek': -1}):
        reject('schoolWorkloadFacts', values, fact)
    current = call('schoolWorkloadFacts:get', token=root, query={'filterByTk': str(fact['id'])})
    assert current == snapshot
    assert Decimal(str(current['rate'])) == Decimal('0.5') and int(current['minutesPerWeek']) == 1080
    print('CORE/HR: native required/unique codes, nonnegative workload and decimal precision verified')
