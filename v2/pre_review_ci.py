"""Exercise the pinned native manual workflow on aggregate-only synthetic PRE data."""
import json
import re
import secrets
import time

import pre_workbook_ci as workbook


COLLECTION = 'ciPreReviewRequests'
ROLE = 'ciPreReviewPeer'
TASKS = 'workflowManualTasks'
WORKFLOW = 'Сверка агрегата PRE (синтетика CI)'
NODE = 'Ручная сверка, не утверждение отчёта'
BASIS = 'Синтетика. Внутренняя сверка, не 85-К. Источник не удостоверен.'
UPDATED_BASIS = BASIS + ' Изменён только комментарий учебного примера.'
CASES = (('ci-dated-observation', 'checked', 1), ('ci-qualified-zero', 'return', -5))
GRAPH = (TASKS, 'jobs', 'executions')
TABLES = (*GRAPH, 'workflowStats', 'workflowVersionStats', 'userWorkflowTaskStats', 'asyncTasks', COLLECTION)
DISARM_ACL = ('roles', 'rolesUsers', 'departmentsUsers', 'rolesResources', 'rolesResourcesActions',
              'dataSourcesRoles', 'dataSourcesRolesResources', 'dataSourcesRolesResourcesActions',
              'dataSourcesRolesResourcesScopes', 'systemSettings')
AUDIT = {'createdAt', 'updatedAt', 'createdById', 'updatedById'}
KEYS = {*workbook.PROJECTION, 'reviewCode', 'basis'}
CREATED = (200, 201)
PENDING = 0
NO_ACCESS = (401, 403)


def require(condition, message):
    if not condition:
        raise ValueError('PRE review: ' + message)


def native_id(value):
    require(type(value) in (int, str), 'invalid native identity')
    key = str(value)
    require(re.fullmatch(r'[1-9][0-9]{0,18}', key) and int(key) <= 2**63 - 1, 'invalid native identity')
    return key


def identity(row, key='id'):
    require(isinstance(row, dict), 'missing native record')
    return native_id(row.get(key))


def exact(actual, expected):
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(exact(actual[key], value) for key, value in expected.items())
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(exact(a, b) for a, b in zip(actual, expected, strict=True))
    return actual == expected


def same_values(actual, expected):
    return isinstance(actual, dict) and all(key in actual and exact(actual[key], value) for key, value in expected.items())


def source_record(record, target, values):
    require(identity(record) == target and set(record) - KEYS - AUDIT == {'id'}
            and same_values(record, values), 'unexpected data in the synthetic review projection')
    return record


def state_sql(*, disarm=False):
    # Only the new ephemeral database, only short lists of real persisted rows.
    # A fifth row makes even an unexpectedly large inventory fail closed.
    arguments = []
    for table in TABLES:
        key = 'key' if table == 'workflowStats' else 'id'
        arguments.append(
            f"""'{table}', (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY s."{key}"), '[]'::jsonb)
                 FROM (SELECT * FROM ONLY public."{table}" ORDER BY "{key}" LIMIT 5) AS s)"""
        )
    start = 'BEGIN READ ONLY; '
    if disarm:
        # Both native ACL catalogs and memberships in the same read-only
        # snapshot; no passwords/tokens or table contents leave PostgreSQL.
        fingerprints = ','.join(
            f"'{table}',(SELECT jsonb_build_array(count(*),encode(sha256(convert_to("
            "coalesce(jsonb_agg(j ORDER BY j)::text,'[]'),'UTF8')),'hex')) "
            f'FROM (SELECT to_jsonb(r) j FROM ONLY public."{table}" r LIMIT 129) t)'
            for table in DISARM_ACL)
        arguments.append("'acl',jsonb_build_object(" + fingerprints + ")")
        start = ("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY; "
                 "SET LOCAL search_path=pg_catalog; SET LOCAL row_security=off; "
                 "SET LOCAL statement_timeout='4s'; SET LOCAL lock_timeout='2s'; ")
    return start + 'SELECT jsonb_build_object(' + ', '.join(arguments) + '); COMMIT;'


def snapshot(query, *, disarm=False):
    raw = query(state_sql(disarm=disarm))
    require(isinstance(raw, bytes) and 0 < len(raw) < 48 * 1024, 'unexpected native state size')
    try:
        saved = json.loads(raw.decode('utf-8'))
    except (ValueError, UnicodeError):
        raise ValueError('PRE review: invalid native state shape') from None
    require(isinstance(saved, dict) and set(saved) == set(TABLES) | ({'acl'} if disarm else set())
            and all(isinstance(saved[name], list) and len(saved[name]) < 5
                    and all(isinstance(row, dict) for row in saved[name]) for name in TABLES)
            and not saved['asyncTasks'], 'unexpected native state inventory')
    if disarm:
        acl = saved['acl']
        require(type(acl) is dict and set(acl) == set(DISARM_ACL)
                and all(type(row) is list and len(row) == 2 and type(row[0]) is int and 0 <= row[0] <= 128
                        and type(row[1]) is str and re.fullmatch('[a-f0-9]{64}', row[1]) for row in acl.values()),
                'unobserved exact bounded ACL before or after graph disarm')
    return saved


def exactly_one(rows, message):
    require(isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict), message)
    return rows[0]


def role_fixture(client, root):
    api = client.api
    api('roles:create', **root, status=CREATED, values={
        'name': ROLE, 'title': ROLE, 'allowConfigure': False, 'allowNewMenu': False,
        'default': False, 'strategy': {'actions': []}, 'snippets': ['!ui.*', '!pm', '!pm.*', '!app'],
    })
    require(api(f'roles/{ROLE}/resources:list', **root, query={'pageSize': 5}) == [],
            'synthetic peer role has explicit resource grants')
    principals = []
    for account in ('ciPreReviewAssignee', 'ciPreReviewOther'):
        password = secrets.token_hex(32)
        user = api('users:create', **root, status=CREATED, values={
            'username': account, 'nickname': account, 'email': account + '@example.test',
            'password': password, 'roles': [ROLE],
        })
        user_id = identity(user)
        # Preserve the API's primitive type in node.config.assignees: pinned
        # workflow-manual compares it to currentUser.id with strict equality.
        membership = exactly_one(api(f'users/{user_id}/roles:list', **root, query={'pageSize': 5}),
                                 'unexpected synthetic peer membership')
        require(membership.get('name') == ROLE, 'unexpected synthetic peer role')
        principals.append((user['id'], client.login(account, password, ROLE)))
    require(native_id(principals[0][0]) != native_id(principals[1][0]), 'synthetic peer identities coincide')
    return principals


def manual_config(assignee):
    return {'assignees': [assignee], 'mode': 0, 'forms': {'review': {
        'type': 'custom', 'actions': [{'key': action, 'status': status} for _, action, status in CASES],
    }}}


def provision(client, root, assignee):
    api = client.api
    trigger = {'collection': 'main:' + COLLECTION, 'mode': 1}
    config = manual_config(assignee)
    values = {'title': WORKFLOW, 'type': 'collection', 'enabled': False, 'sync': False, 'config': trigger}
    workflow = identity(api('workflows:create', **root, values=values, status=CREATED))
    node_values = {'title': NODE, 'type': 'manual', 'config': config}
    node = identity(api(f'workflows/{workflow}/nodes:create', **root, values=node_values, status=CREATED))

    def check(enabled):
        saved = api('workflows:get', **root, query={'filterByTk': workflow})
        require(identity(saved) == workflow and same_values(saved, {**values, 'enabled': enabled}),
                'native collection trigger differs')
        saved_node = exactly_one(api(f'workflows/{workflow}/nodes:list', **root, query={'pageSize': 5}),
                                 'expected exactly one native review node')
        require(identity(saved_node) == node and identity(saved_node, 'workflowId') == workflow
                and same_values(saved_node, node_values)
                and saved_node.get('upstreamId') is None and saved_node.get('downstreamId') is None,
                'native manual node or literal assignee differs')

    check(False)
    api('workflows:update', **root, query={'filterByTk': workflow}, values={'enabled': True})
    check(True)
    return workflow, node


def disarm_owned(client, query, root, workflow, node, assignee):
    """Turn off only the already proven revision; retain its full prior evidence."""
    api = client.api
    selector = {'filterByTk': native_id(workflow)}
    trigger = {'type': 'collection', 'title': WORKFLOW, 'sync': False, 'current': True,
               'config': {'collection': 'main:' + COLLECTION, 'mode': 1}}
    wanted = {'title': NODE, 'type': 'manual', 'config': manual_config(assignee)}

    def read(enabled):
        flow = api('workflows:get', **root, query=selector)
        saved = exactly_one(api(f'workflows/{workflow}/nodes:list', **root, query={'page': 1, 'pageSize': 5}),
                            'expected exactly one prior owned review node')
        require(identity(flow) == workflow and same_values(flow, trigger | {'enabled': enabled})
                and identity(saved) == node and identity(saved, 'workflowId') == workflow and same_values(saved, wanted)
                and 'upstreamId' in saved and saved['upstreamId'] is None
                and 'downstreamId' in saved and saved['downstreamId'] is None,
                'owned native manual graph identity, scope or mode not observed')
        return flow, saved

    before, before_node = read(True)
    history = snapshot(query, disarm=True)
    api('workflows:update', **root, query=selector, values={'enabled': False})
    require(exact(snapshot(query, disarm=True), history), 'owned disarm changed prior review history or ACL')
    after, after_node = read(False)
    require(exact(after_node, before_node)
            and exact({k: v for k, v in after.items() if k != 'updatedAt'},
                      {k: v for k, v in (before | {'enabled': False}).items() if k != 'updatedAt'}),
            'owned manual disarm changed more than enabled and its update timestamp')


def task_read_query(*params, filters=None):
    # Pinned eager loader adds PKs for its own join, then removes keys that
    # weren't selected before serialization. Ask explicitly for both fields.
    result = [*params, ('appends[]', 'execution.id'), ('appends[]', 'execution.context')]
    if filters is not None:
        result.append(('filter', json.dumps(filters)))
    return result


def empty_reply(headers, body, shape, markers):
    # Native.api() only exposes the 'data' property. Negative checks must read
    # the entire bounded response, including metadata and error envelopes.
    require(len(headers.get_all('Content-Type', [])) == 1 and headers.get_content_type() == 'application/json'
            and not any(key in headers for key in ('Content-Disposition', 'Location', 'Content-Location'))
            and 0 < len(body) < 4096,
            'unexpected media or size on a protected workflow request')

    def unique(pairs):
        parsed = dict(pairs)
        require(len(parsed) == len(pairs), 'duplicate JSON key in a protected workflow reply')
        return parsed

    try:
        wire = body.decode('utf-8')
        result = json.loads(wire, object_pairs_hook=unique)
    except (ValueError, UnicodeError):
        raise ValueError('PRE review: invalid JSON from a protected workflow request') from None
    evidence = wire + json.dumps(result, ensure_ascii=False) + str(headers)
    require(not any(marker in evidence for marker in markers),
            'a protected workflow reply included synthetic task content')
    if shape == 'list':
        permitted = {'data': [], 'meta': {'hasNext': False, 'page': 1, 'pageSize': 8}}
        require(exact(result, permitted), 'another member of the same role received inbox data or metadata')
    elif shape == 'get':
        require(exact(result, {'data': None}), 'another member of the same role received task data')
    else:
        errors = result.get('errors') if isinstance(result, dict) else None
        require(shape == 'error' and isinstance(errors, list) and set(result) == {'errors'} and 0 < len(errors) <= 3
                and all(isinstance(item, dict) and {'message'} <= item.keys() <= {'message', 'code', 'title'}
                        and all(isinstance(msg, str) and 0 < len(msg) <= 240 for msg in item.values())
                        for item in errors), 'denied workflow request returned data outside the stock error envelope')


def no_payload(client, name, principal, *, markers=(), shape='error', status=NO_ACCESS, **request):
    _, headers, body = client.request('/api/' + name, **principal, status=status, **request)
    empty_reply(headers, body, shape, markers)


def wait_for(query, prior, workflow, node, user, stage, values, status, action=None):
    deadline = time.monotonic() + 20
    while True:
        state = snapshot(query)
        # Existing completed executions may neither be revised nor reused.
        current = {}
        for key in GRAPH:
            old = {identity(row): row for row in prior[key]}
            new = {identity(row): row for row in state[key]}
            require(len(new) == len(state[key]) and all(exact(new.get(i), row) for i, row in old.items())
                    and len(new) <= len(old) + 1, 'workflow changed or duplicated an earlier task, job or execution')
            current[key] = next(iter(new.keys() - old.keys()), None)
        task_id, job_id, execution_id = (current[key] for key in GRAPH)
        if task_id and job_id and execution_id:
            active_task, active_job, active_execution = (
                next(row for row in state[key] if identity(row) == value)
                for key, value in zip(GRAPH, (task_id, job_id, execution_id), strict=True)
            )
            require(identity(active_task, 'userId') == user
                    and identity(active_task, 'workflowId') == identity(active_execution, 'workflowId') == workflow
                    and identity(active_task, 'nodeId') == identity(active_job, 'nodeId') == node
                    and identity(active_task, 'jobId') == job_id
                    and identity(active_task, 'executionId') == identity(active_job, 'executionId') == execution_id,
                    'unexpected native review graph or assignee')
            context = active_execution.get('context')
            require(isinstance(context, dict) and set(context) == {'data'}, 'unexpected native execution context')
            source_record(context['data'], stage, values)
            statuses = [row.get('status') for row in (active_task, active_job, active_execution)]
            require(all(type(value) is int and value in (PENDING, status) for value in statuses),
                    'native task, job or execution took an unexpected state')
            if statuses == [status] * 3:
                result = {'review': {}, '_': action} if action is not None else None
                require('result' in active_task and 'result' in active_job
                        and exact(active_task['result'], result) and exact(active_job['result'], result),
                        'native task/job result differs from the empty synthetic decision')
                return state, (task_id, job_id, execution_id)
        if time.monotonic() >= deadline:
            raise ValueError('PRE review: native task, job and execution did not reach the expected state')
        time.sleep(0.15)


def decision(action):
    return {'result': {'review': {}, '_': action}}


def exercise(client, login, rows, query):
    """Only called after the existing fresh hosted CI runtime/aggregate gates."""
    rows = workbook.checked_rows(rows)
    root = client.login(*login, 'root')
    api = client.api
    fields = [
        {'name': 'reviewCode', 'interface': 'input', 'unique': True, 'allowNull': False},
        {'name': 'observedOn', 'interface': 'input'}, {'name': 'basis', 'interface': 'input'},
        *({'name': key, 'interface': 'integer'} for key, _ in workbook.METRICS),
    ]
    api('collections:apply', **root, values={'name': COLLECTION, 'title': WORKFLOW, 'logging': False, 'fields': fields})
    unique = query(f"""SELECT EXISTS (
      SELECT 1 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_attribute a
        ON a.attrelid = i.indrelid AND a.attname = 'reviewCode'
      WHERE i.indrelid = 'public."{COLLECTION}"'::regclass AND i.indisunique
        AND i.indisvalid AND i.indisready AND i.indimmediate AND i.indpred IS NULL AND i.indexprs IS NULL
        AND i.indnatts = 1 AND i.indkey[0] = a.attnum AND a.attnotnull
    );""")
    require(unique == b't' and not any(snapshot(query).values()), 'fixture must be empty with a unique review code')
    (assignee, reviewer), (peer_id, other) = role_fixture(client, root)
    workflow, node = provision(client, root, assignee)
    assignee_key = native_id(assignee)

    def listed(principal, *, filters=None):
        return api(TASKS + ':listMine', **principal, values={}, query=task_read_query(('pageSize', 8), filters=filters))

    def task_get(principal, key, *, filters=None):
        return api(TASKS + ':get', **principal, query=task_read_query(('filterByTk', key), filters=filters))

    def unchanged(state):
        require(exact(snapshot(query), state), 'an unexpected request altered native review data')

    def mine(record, key, execution, stage, values, status):
        require(identity(record) == key and identity(record, 'userId') == assignee_key
                and type(record.get('status')) is int and record['status'] == status
                and identity(record.get('execution')) == execution,
                'assignee did not receive exactly the expected native task')
        context = record['execution'].get('context')
        require(isinstance(context, dict) and set(context) == {'data'}, 'missing owned execution projection')
        source_record(context['data'], stage, values)

    require(listed(reviewer) == [], 'native personal task inbox was not initially empty')
    no_payload(client, TASKS + ':listMine', other, shape='list', status=(200,),
               values={}, query=task_read_query(('pageSize', 8)))
    own = set()
    all_markers = {workbook.DAY, BASIS, UPDATED_BASIS, *(code for code, _, _ in CASES)}
    for row, (code, action, finish) in zip(rows, CASES, strict=True):
        values = {**row, 'reviewCode': code, 'basis': BASIS}
        before = snapshot(query)
        stage = identity(api(COLLECTION + ':create', **root, values=values, status=CREATED))
        source_record(api(COLLECTION + ':get', **root, query={'filterByTk': stage}), stage, values)
        pending, ids = wait_for(query, before, workflow, node, assignee_key, stage, values, PENDING)
        require(len(pending[COLLECTION]) == len(before[COLLECTION]) + 1
                and exact([item for item in pending[COLLECTION] if identity(item) != stage], before[COLLECTION]),
                'review intake changed unrelated data')
        task, job, execution = ids
        own.add(task)
        all_markers.update((stage, task, job, execution))
        filters = {'id': {'$eq': task}, 'userId': {'$eq': assignee_key}}
        raw_filter = ('filter', json.dumps(filters))
        task_key = ('filterByTk', task)
        native_request = decision(action)
        found = listed(reviewer)
        require(isinstance(found, list) and len(found) == len(own) and {identity(t) for t in found} == own,
                'assignee inbox lost a task or received an extra record')
        mine(exactly_one(listed(reviewer, filters=filters), 'positive filtered inbox control failed'),
             task, execution, stage, values, PENDING)
        mine(task_get(reviewer, task, filters=filters), task, execution, stage, values, PENDING)

        def protected(name, principal, *, shape='error', status=NO_ACCESS, **request):
            no_payload(client, name, principal, markers=all_markers, shape=shape, status=status, **request)

        for selector in (None, filters):
            protected(TASKS + ':listMine', other, shape='list', status=(200,),
                      values={}, query=task_read_query(('pageSize', 8), filters=selector))
            protected(TASKS + ':get', other, shape='get', status=(200,),
                      query=task_read_query(task_key, filters=selector))
        require(identity(api('executions:get', **root, query={'filterByTk': execution})) == execution
                and identity(api('jobs:get', **root, query={'filterByTk': job})) == job,
                'missing administrator read control for native execution and job')
        for principal in (reviewer, other):
            protected(COLLECTION + ':list', principal)
            protected(COLLECTION + ':get', principal, query={'filterByTk': stage})
            protected(COLLECTION + ':create', principal, values=values)
            protected(COLLECTION + ':update', principal, query={'filterByTk': stage}, values={'basis': UPDATED_BASIS})
            protected(COLLECTION + ':export', principal, query={'title': 'ci-pre-review-no-export'},
                      values={'columns': [{'dataIndex': ['basis'], 'title': 'Basis'}]})
            protected('workflows:get', principal, query={'filterByTk': workflow})
            protected('executions:get', principal, query={'filterByTk': execution})
            protected('jobs:get', principal, query={'filterByTk': job})
        # The same well-formed request reaches the actual registered endpoints.
        protected(TASKS + ':listMine', {}, values={}, query=task_read_query(('pageSize', 8), filters=filters))
        protected(TASKS + ':get', {}, query=task_read_query(task_key, filters=filters))
        protected(TASKS + ':submit', {}, values=native_request, query=[task_key, raw_filter])
        protected(TASKS + ':submit', other, status=(403,), values=native_request, query=[task_key])
        protected(TASKS + ':submit', other, status=(403,), values=native_request, query=[task_key, raw_filter])
        protected(TASKS + ':submit', reviewer, status=(400,), values=decision('not-configured'), query=[task_key])
        unchanged(pending)

        reply = api(TASKS + ':submit', **reviewer, values=native_request, query=[task_key], status=(202,))
        require(identity(reply) == task and same_values(reply, {'status': finish, **native_request}),
                'native submission acknowledgement does not match the assigned task')
        terminal, actual = wait_for(query, before, workflow, node, assignee_key, stage, values, finish, action)
        require(actual == ids and exact(terminal[COLLECTION], pending[COLLECTION]),
                'review changed the staged source or replaced the task')
        mine(task_get(reviewer, task), task, execution, stage, values, finish)

        for repeated in (action, 'return' if action == 'checked' else 'checked'):
            protected(TASKS + ':submit', reviewer, status=(400,), values=decision(repeated), query=[task_key])
        # Native uniqueness is also tested on an actual replay of the intake.
        protected(COLLECTION + ':create', root, values=values, status=(400,))
        unchanged(terminal)

        api(COLLECTION + ':update', **root, query={'filterByTk': stage}, values={'basis': UPDATED_BASIS})
        saved = source_record(api(COLLECTION + ':get', **root, query={'filterByTk': stage}),
                              stage, {**values, 'basis': UPDATED_BASIS})
        # Confirm an actual update, with no additional workflow event or revision.
        # Read repeatedly for a bounded settle period, never resubmit a write.
        for attempt in range(5):
            if attempt:
                time.sleep(0.2)
            after = snapshot(query)
            require(all(exact(after[name], terminal[name]) for name in TABLES if name != COLLECTION),
                    'update or duplicate created a native review side effect')
            require(len(after[COLLECTION]) == len(terminal[COLLECTION])
                    and exact([item for item in after[COLLECTION] if identity(item) != stage],
                              [item for item in terminal[COLLECTION] if identity(item) != stage]),
                    'intake update affected unrelated records')
            current = exactly_one([item for item in after[COLLECTION] if identity(item) == stage],
                                  'updated synthetic intake record disappeared')
            require(same_values(current, {key: saved[key] for key in KEYS}), 'intake update not persisted')
        mine(task_get(reviewer, task), task, execution, stage, values, finish)

    require(isinstance(found := listed(reviewer), list) and len(found) == 2
            and {identity(item) for item in found} == own, 'final native assignee inbox differs')
    no_payload(client, TASKS + ':listMine', other, markers=all_markers, shape='list', status=(200,),
               values={}, query=task_read_query(('pageSize', 8)))
    for task in sorted(own):
        no_payload(client, TASKS + ':get', other, markers=all_markers, shape='get', status=(200,),
                   query=task_read_query(('filterByTk', task)))
    print('PRE review: native assigned task checked and returned; exact task/job/execution states, private aggregate context and no duplicate or update trigger', flush=True)
    disarm_owned(client, query, root, workflow, node, assignee)
    print('PRE review: exact owned manual graph disarmed with tasks, jobs, executions, stats, source and ACL unchanged',
          flush=True)
    return (assignee, reviewer), (peer_id, other)
