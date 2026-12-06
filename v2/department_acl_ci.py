"""Disposable native department-scoped ACL experiment, not a production role."""
import json
import os
import secrets

RESOURCE = 'schoolAssignments'
ROLE = 'schoolDepartmentScopeCI'
DENIED = (401, 403)
ALLOWED_FIELDS = {'id', 'title'}


def key(row):
    value = row.get('id') if isinstance(row, dict) else None
    if isinstance(value, bool) or not isinstance(value, (int, str)) or not str(value):
        raise ValueError('Invalid synthetic record identity')
    return str(value)


def projection(rows):
    if not isinstance(rows, list):
        raise ValueError('Expected native record list')
    result = {}
    for row in rows:
        ident = key(row)
        if ident in result or set(row) - ALLOWED_FIELDS or not isinstance(row.get('title'), str):
            raise AssertionError('Scoped reader received unexpected fields or identity')
        result[ident] = row['title']
    return result


def exercise_scope(call, root, reader, own, outside, hidden_person, other_person):
    own_id, outside_id = key(own), key(outside)
    if own_id == outside_id or hidden_person == other_person:
        raise ValueError('Distinct synthetic records required')
    expected = {own_id: own['title']}
    for record, person in ((own, hidden_person), (outside, other_person)):
        data = call(RESOURCE + ':get', token=root, query={'filterByTk': key(record)})
        if key(data) != key(record) or str(data['personId']) != person:
            raise ValueError('Root fixture is missing or malformed')
    if projection(call(RESOURCE + ':list', token=reader)) != expected:
        raise AssertionError('Department scope did not isolate rows')
    visible = call(RESOURCE + ':get', token=reader, query={'filterByTk': own_id})
    if projection([visible]) != expected:
        raise AssertionError('Direct allowed record differs from list')
    absent = call(RESOURCE + ':get', token=reader, query={'filterByTk': outside_id}, expected=(200, 401, 403, 404))
    if absent is not None:
        raise AssertionError('Direct ID escaped department scope')
    filtered = call(RESOURCE + ':list', token=reader, query={'filter': json.dumps({'id': outside_id})})
    if projection(filtered):
        raise AssertionError('Client filter escaped department scope')
    for action, kwargs in (
        (RESOURCE + ':export', {'post': True}),
        (RESOURCE + ':create', {'values': {'title': 'Denied synthetic creation'}}),
        (RESOURCE + ':update', {'query': {'filterByTk': own_id}, 'values': {'title': 'Denied mutation'}}),
        (RESOURCE + ':destroy', {'query': {'filterByTk': own_id}, 'post': True}),
        ('schoolPeople:list', {}),
    ):
        call(action, token=reader, expected=DENIED, **kwargs)
    # First prove the filters are valid and distinguish the hidden value as root.
    probes = []
    for person in (hidden_person, other_person):
        query = {'filter': json.dumps({'id': own_id, 'personId': person})}
        root_rows = call(RESOURCE + ':list', token=root, query=query)
        if not isinstance(root_rows, list) or [key(r) for r in root_rows] != ([own_id] if person == hidden_person else []):
            raise ValueError('Hidden field probe lacks positive root control')
        status, data = call(RESOURCE + ':list', token=reader, query=query,
                            expected=(200, *DENIED), with_status=True)
        if status == 200:
            result = projection(data)
            if result not in ({}, expected):
                raise AssertionError('Hidden field probe returned an unexpected row')
            probes.append((status, result))
        elif status in DENIED and data is None:
            probes.append((status, None))
        else:
            raise AssertionError('Unconfirmed hidden field probe result')
    if probes[0] != probes[1]:
        raise AssertionError('Hidden field can be distinguished via filtering')
    if projection(call(RESOURCE + ':list', token=reader)) != expected:
        raise AssertionError('Denied requests changed scoped records')


def exercise(call, root):
    if (os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT')) != ('true', 'github-hosted'):
        raise ValueError('Disposable hosted runner only')
    def create(resource, **values):
        return call(resource + ':create', token=root, values=values, expected=(200, 201))
    department = key(create('departments', title='Synthetic scope department A'))
    other_department = key(create('departments', title='Synthetic scope department B'))
    person = key(create('schoolPeople', title='Synthetic scope person A'))
    other_person = key(create('schoolPeople', title='Synthetic scope person B'))
    own = create(RESOURCE, title='Synthetic scope assignment A', departmentId=department, personId=person,
                 startsOn='2026-09-01', endsBefore='2027-09-01')
    outside = create(RESOURCE, title='Synthetic scope assignment B', departmentId=other_department,
                     personId=other_person, startsOn='2026-09-01', endsBefore='2027-09-01')
    create('roles', name=ROLE, title='Synthetic department reader', allowConfigure=False,
           allowNewMenu=False, default=False, strategy={'actions': []}, snippets=['!ui.*', '!pm', '!pm.*', '!app'])
    scope = create('dataSources/main/rolesResourcesScopes', name='Synthetic department only',
                   resourceName=RESOURCE, scope={'departmentId': {'$eq': department}})
    call('roles:applyDataPermissions', token=root, query={'filterByTk': ROLE}, values={
        'dataSourceKey': 'main', 'resources': [{'name': RESOURCE, 'usingActionsConfig': True,
            'actions': [{'name': 'view', 'fields': sorted(ALLOWED_FIELDS), 'scopeId': scope['id']}]}]})
    password = secrets.token_hex(24)
    user = create('users', username='school_department_scope_ci', nickname='Synthetic scope reader',
                  email='scope@example.test', password=password, roles=[ROLE])
    reader = call('auth:signIn', values={'account': 'school_department_scope_ci', 'password': password})['token']
    try:
        exercise_scope(call, root, reader, own, outside, person, other_person)
    finally:
        call(f'roles/{ROLE}/users:remove', token=root, values=[user['id']], expected=(200, 204))
    call(RESOURCE + ':list', token=reader, expected=DENIED)
    print('SEC-01: synthetic department scope, field filter inference, direct ID and revocation verified')
