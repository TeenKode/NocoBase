"""Native HTTPS/PG proof for an exact fixed synchronous workload replacement."""
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request

import catalog_role_retirement_ci as owned
from edu_graduation_batch_ci import decoded
from edu_transfer_workflow_ci import db_document, error, id_of, index, page, response_data, same_prior, tx
import hr_workload_ci as previous
import hr_workload_change_recipe as recipe
from period_restore_ci import RESTORED, SOURCE
from pre_review_ci import exact, same_values
from site_selection_ci import identity


BASE, DB, ROLE = owned.BASE, owned.DATABASE, owned.ROLE
LIMIT, PAGE, ROWS, GRAPH_LIMIT, RUN_LIMIT, JOB_LIMIT = 768 * 1024, 64, 128, 16, 48, 384
ACTIONS = {f'{table}:{action}' for table in (*recipe.RESOURCES, recipe.REQUESTS)
           for action in ('create', 'get', 'list')}
ACTIONS.update(('roles:check', 'schoolSites:list', 'collections:apply', 'collections:get',
                'workflows:create', 'workflows:get', 'workflows:update'))
TERMINAL = {'commit': 1, 'late': -2}
AUDIT = {'updatedAt', 'updatedById'}
REFUSALS = ('stale-date', 'stale-rate', 'stale-minutes', 'wrong-person', 'short-employment', 'overlap', 'unknown-fact')
ARCHIVE_CHECKS = (
    (recipe.DEPARTMENT, recipe.BEFORE, (2, 2, '0.7501')),
    (recipe.DEPARTMENT, recipe.T, (2, 2, '0.5834')),
    (recipe.DEPARTMENT, recipe.AFTER, (2, 2, '0.5834')),
    (recipe.DEPARTMENT, recipe.E, 'no_active_assignments'),
    (recipe.LOOKALIKE, recipe.T, (1, 1, recipe.LOOKALIKE_RATE)),
)


def require(ok, reason):
    if not ok:
        raise ValueError('HR stock workload: ' + reason)


def json_text(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(',', ':'))


class Native:
    """Only the separately TLS-verified, owned disposable route, with no replays."""
    def __init__(self, opener):
        self.opener = opener

    def request(self, action, *, token=None, role=None, query=(), values=None, expect=(200,)):
        require(action in ACTIONS or re.fullmatch(r'workflows/[1-9][0-9]{0,18}/nodes:(?:create|list)', action),
                'unexpected fixture route')
        require(role in (None, 'root', ROLE) and (role is None) == (token is None),
                'unexpected fixture principal')
        post = action.rsplit(':', 1)[1] in ('create', 'apply', 'update')
        require(post == (values is not None) and (not post or type(values) is dict), 'unexpected fixture method')
        headers = {'Accept': 'text/event-stream', 'X-Locale': 'en-US', 'X-Authenticator': 'basic',
                   'X-Data-Source': 'main'}
        data = None
        if token is not None:
            headers.update({'Authorization': 'Bearer ' + token, 'X-Role': role})
        if post:
            headers['Content-Type'] = 'application/json'
            data = json_text(values).encode('ascii')
        url = BASE + action + ('?' + urllib.parse.urlencode(query) if query else '')
        request = urllib.request.Request(url, headers=headers, data=data, method='POST' if post else 'GET')
        try:
            try:
                response = self.opener.open(request, timeout=28)
            except urllib.error.HTTPError as exc:
                response = exc
            with response:
                require(response.geturl() == url and response.status in expect
                        and response.headers.get_content_type() == 'application/json'
                        and not any(h in response.headers for h in ('X-New-Token', 'Set-Cookie', 'Location')),
                        'unexpected native status, path, media or replacement session; no replay')
                raw = response.read(LIMIT + 1)
                require(0 < len(raw) <= LIMIT, 'native response unavailable or excessive; no replay')
                return decoded(raw)
        except (OSError, http.client.HTTPException):
            raise ValueError('HR stock workload: native outcome unavailable; no replay') from None


def target_trigger(table):
    require(table in (recipe.REQUESTS, recipe.FACTS), 'unexpected workflow target')
    return f"type='collection' AND config->>'collection' IN ('main:{table}','{table}')"


def admitted_statement():
    return tx(f"""SELECT jsonb_build_object(
      'db',current_database(), 'pg17',current_setting('server_version_num')::int / 10000 = 17,
      'utf8',current_setting('server_encoding')='UTF8',
      'effectiveClear',NOT EXISTS(SELECT FROM ONLY public."dataSourcesRolesResources"
        WHERE name='{recipe.REQUESTS}' AND "dataSourceKey"='main'),
      'legacyClear',NOT EXISTS(SELECT FROM ONLY public."rolesResources" WHERE name='{recipe.REQUESTS}'),
      'noSideWorkflow',NOT EXISTS(SELECT FROM ONLY public.workflows WHERE enabled AND {target_trigger(recipe.FACTS)})
    );""")


def require_boundary(read, database=DB):
    result = db_document(read, admitted_statement())
    require(exact(result, {'db': database, 'pg17': True, 'utf8': True, 'effectiveClear': True,
                           'legacyClear': True, 'noSideWorkflow': True}),
            'scratch ACL or an enabled workload workflow is outside the owned boundary')


def physical_statement():
    date_specs = ', '.join(f"('{name}', '{field}', 'date'::regtype, -1, false)"
                           for name in (recipe.FACTS, recipe.ASSIGNMENTS, recipe.EMPLOYMENTS)
                           for field in ('startsOn', 'endsBefore'))
    fk_specs = ', '.join(f"('{name}', '{field}', 'int8'::regtype, -1, false)"
                         for name, fields in ((recipe.FACTS, ('assignmentId', 'minutesPerWeek')),
                                              (recipe.ASSIGNMENTS, ('personId', 'positionId', 'departmentId',
                                                                    'employmentPeriodId')),
                                              (recipe.EMPLOYMENTS, ('personId', 'organizationId',
                                                                    'employmentKindId'))) for field in fields)
    primary = ', '.join(f"('{name}', 'id', 'int8'::regtype, -1, true)" for name in recipe.RESOURCES)
    rate = f"('{recipe.FACTS}', 'rate', 'numeric'::regtype, ((10 << 16) | 4) + 4, false)"
    relations = ', '.join("'" + name + "'" for name in recipe.RESOURCES)
    return tx(f"""WITH expected AS (
      SELECT * FROM (VALUES {date_specs}, {fk_specs}, {primary}, {rate})
          AS v(relation_name,field,type_oid,typmod,required)
    ), ok AS (
      SELECT count(*) n FROM expected v JOIN pg_class c ON c.relname=v.relation_name
       JOIN pg_namespace s ON s.oid=c.relnamespace AND s.nspname='public'
       JOIN pg_attribute a ON a.attrelid=c.oid AND a.attname=v.field AND a.attnum>0 AND NOT a.attisdropped
       WHERE c.relkind='r' AND NOT c.relrowsecurity AND NOT c.relispartition
        AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN (i.inhparent,i.inhrelid))
        AND a.atttypid=v.type_oid AND a.atttypmod=v.typmod AND (NOT v.required OR a.attnotnull)
    )
    SELECT jsonb_build_object(
      'fields', (SELECT n FROM ok)=(SELECT count(*) FROM expected),
      'primaryCount', (SELECT count(*) FROM pg_constraint p JOIN pg_class c ON c.oid=p.conrelid
                     JOIN pg_namespace s ON s.oid=c.relnamespace AND s.nspname='public'
                     JOIN pg_attribute a ON a.attrelid=c.oid AND a.attname='id'
                       WHERE c.relname IN ({relations}) AND p.contype='p' AND p.convalidated
                         AND p.conkey=ARRAY[a.attnum]),
      'factPrimary', (SELECT p.conname FROM pg_constraint p JOIN pg_attribute a ON a.attrelid=p.conrelid AND a.attname='id'
                     WHERE p.conrelid='public."{recipe.FACTS}"'::regclass AND p.contype='p' AND p.convalidated
                       AND p.conkey=ARRAY[a.attnum])
    );""")


def primary_name(read):
    physical = db_document(read, physical_statement())
    require(type(physical) is dict and physical.keys() == {'fields', 'primaryCount', 'factPrimary'}
            and physical['fields'] is True and exact(physical['primaryCount'], len(recipe.RESOURCES))
            and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,62}', physical.get('factPrimary') or ''),
            'physical native PostgreSQL IDs, workload amounts or primary key differ')
    return physical['factPrimary']


def table_projection(table, predicate):
    links = {recipe.DEPARTMENTS: ('parentId',), recipe.EMPLOYMENTS: ('personId', 'organizationId', 'employmentKindId'),
             recipe.ASSIGNMENTS: ('departmentId', 'personId', 'positionId', 'employmentPeriodId'),
             recipe.FACTS: ('assignmentId', 'rate', 'minutesPerWeek')}
    aliases = ', '.join(f"'{field}',t.\"{field}\"::text" for field in ('id', *links.get(table, ())))
    return f"""coalesce((SELECT jsonb_agg(to_jsonb(t) || jsonb_build_object({aliases}) ORDER BY t.id)
       FROM (SELECT * FROM ONLY public."{table}" WHERE {predicate} ORDER BY id LIMIT {ROWS}) t),'[]'::jsonb)"""


def business_statement():
    keys = {table: [values['id'] for source, values in recipe.seed_records() if source == table]
            for table in recipe.RESOURCES}
    whole = (recipe.FACTS, recipe.REQUESTS)
    projections = {table: table_projection(table, 'true' if table in whole else 'id IN (' + ','.join(keys[table]) + ')')
                   for table in (*recipe.RESOURCES, recipe.REQUESTS)}
    return tx("SELECT jsonb_build_object('db',current_database(),"
              + ','.join(f"'{key}', {value}" for key, value in projections.items()) + ');')


def database_state(read, database=DB):
    result = db_document(read, business_statement())
    expected = {*recipe.RESOURCES, recipe.REQUESTS}
    require(type(result) is dict and result.keys() == expected | {'db'} and result['db'] == database
            and all(type(result[key]) is list and len(result[key]) < ROWS for key in expected),
            'wrong snapshot or incomplete physical workload inventory')
    return {key: index(result[key]) for key in expected}


def stored(values):
    # Numeric text/scale and minutes must be witnessed separately in PostgreSQL.
    if 'minutesPerWeek' in values:
        return values | {'minutesPerWeek': str(values['minutesPerWeek'])}
    return values


def native_graphs(read, database=DB):
    seen = db_document(read, tx(f"""SELECT jsonb_build_object('db',current_database(),'workflows',
      coalesce((SELECT jsonb_agg(jsonb_build_object('id',id::text,'key',key,'enabled',enabled,'current',current)
         ORDER BY id) FROM (SELECT id,key,enabled,current FROM ONLY public.workflows
                      WHERE {target_trigger(recipe.REQUESTS)} ORDER BY id LIMIT {GRAPH_LIMIT}) w), '[]'::jsonb));"""))
    require(type(seen) is dict and seen.keys() == {'db', 'workflows'} and seen['db'] == database
            and type(seen['workflows']) is list and len(seen['workflows']) < GRAPH_LIMIT,
            'wrong or incomplete scratch workflow inventory')
    return index(seen['workflows'])


def trace_statement(primary):
    require(type(primary) is str and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,62}', primary),
            'unexpected primary key name for diagnostic classification')
    # Project only fixed facts about a native ERROR. Original error data may
    # contain SQL, values and private traces; it is never a receipt or printed.
    return tx(f"""
     WITH flows AS MATERIALIZED (SELECT id FROM ONLY public.workflows WHERE {target_trigger(recipe.REQUESTS)}
       ORDER BY id LIMIT {GRAPH_LIMIT}),
     runs AS MATERIALIZED (
       SELECT e.id,e."workflowId",e.status,e.key,e.context FROM ONLY public.executions e
       JOIN flows w ON w.id=e."workflowId" ORDER BY e.id LIMIT {RUN_LIMIT}
     ), jobs AS MATERIALIZED (
       SELECT j.id,j."executionId",j."nodeId",j."nodeKey",j."upstreamId",j.status,
       CASE WHEN j.status=-2 THEN jsonb_build_object(
          'unique', coalesce(j.result::jsonb->>'name'='SequelizeUniqueConstraintError',false),
          'parent23505', coalesce(j.result::jsonb#>>'{{parent,code}}'='23505',false),
          'exactParentPK', coalesce(j.result::jsonb#>>'{{parent,table}}'='{recipe.FACTS}'
                              AND j.result::jsonb#>>'{{parent,constraint}}'='{primary}',false),
          'exactField', coalesce(j.result::jsonb#>>'{{fields,id}}'='{recipe.COLLISION}',false)
       ) ELSE j.result::jsonb END AS result
       FROM ONLY public.jobs j JOIN runs e ON e.id=j."executionId" ORDER BY j.id LIMIT {JOB_LIMIT}
     )
     SELECT jsonb_build_object('db',current_database(),
       'runs',coalesce((SELECT jsonb_agg(jsonb_build_object('id',id::text,'workflow',"workflowId"::text,
           'status',status,'key',key,'context',context) ORDER BY id) FROM runs),'[]'::jsonb),
       'jobs',coalesce((SELECT jsonb_agg(jsonb_build_object('id',id::text,'run',"executionId"::text,
           'node',"nodeId"::text,'nodeKey',"nodeKey",'upstream',"upstreamId"::text,
           'status',status,'result',result) ORDER BY id) FROM jobs),'[]'::jsonb));""")


def traces(read, primary):
    seen = db_document(read, trace_statement(primary))
    require(type(seen) is dict and seen.keys() == {'db', 'runs', 'jobs'} and seen['db'] == DB
            and type(seen['runs']) is list and len(seen['runs']) < RUN_LIMIT
            and type(seen['jobs']) is list and len(seen['jobs']) < JOB_LIMIT,
            'wrong or incomplete native workflow evidence')
    return index(seen['runs']), index(seen['jobs'])


def check_execution(before, now, case, workflow, nodes):
    previous_runs, previous_jobs = before
    runs, jobs = now
    require(same_prior(previous_runs, runs) and same_prior(previous_jobs, jobs) and
            len(runs) == len(previous_runs) + 1, 'previous evidence changed or request was repeated')
    run_id = next(iter(runs.keys() - previous_runs.keys()))
    run = runs[run_id]
    config = 'commit' if case in recipe.REFUSED_INPUTS else case
    require(run['workflow'] == workflow and run['key'] == recipe.WORKFLOW_KEYS[config]
            and exact(run['status'], TERMINAL.get(case, -1))
            and same_values(run.get('context', {}).get('data'), recipe.request(case)),
            'wrong stock workflow, exact request or terminal status')
    last = 'typed-intent' if case in recipe.REFUSED_INPUTS else recipe.LAST[case]
    end = next(i for i, (node, _) in enumerate(nodes) if node['title'] == last)
    new_jobs = [job for key, job in jobs.items() if key not in previous_jobs]
    require(len(new_jobs) == end + 1 and all(job['run'] == run_id for job in new_jobs),
            'missing, later, or foreign jobs in an exact stock result')
    scope = recipe.SCOPES[config]
    expected_queries = {
        'exact-department': {'id': scope.department}, 'exact-person': {'id': scope.person},
        'exact-position': {'id': scope.position}, 'exact-assignment': scope.assignment_match(),
        'exact-linked-employment': scope.employment_match(), 'old-workload': scope.old_match(),
        'read-closed-old': scope.old_match() | {'endsBefore': recipe.T}, 'read-successor': scope.new_values(),
    }
    predecessor = None
    for i, (job, (node, key)) in enumerate(zip(new_jobs, nodes[:end + 1], strict=True)):
        label, kind = node['title'], node['type']
        failed = i == end and case != 'commit'
        status = TERMINAL.get(case, -1) if failed else 1
        upstream = predecessor if kind == 'end' or (kind == 'condition' and not failed) else None
        require(job['node'] == key and job['nodeKey'] == node['key']
                and job['upstream'] == upstream and exact(job['status'], status),
                'unexpected native node sequence or status')
        predecessor = id_of(job)
        result = job['result']
        if kind == 'condition':
            require(result is (not failed), 'strict stock condition did not return the expected boolean')
        elif kind == 'update':
            require(exact(result, 1), 'stock old-row close did not affect exactly one as a number')
        elif kind == 'create' and failed:
            require(case == 'late' and exact(result, {'unique': True, 'parent23505': True,
                                                     'exactParentPK': True, 'exactField': True}),
                    'late Create is not a proved native collision at the precise primary key')
        elif kind == 'create':
            require(same_values(result, scope.new_values()), 'native Create trace lost the exact successor values')
        elif kind == 'end':
            require(result is None and not failed, 'unexpected End payload')
        elif label == 'competing-workload' and case in ('overlap', 'unknown-fact'):
            key = recipe.COMPETITOR if case == 'overlap' else recipe.UNDATED_COMPETITOR
            start = recipe.FUTURE_OVERLAP if case == 'overlap' else None
            require(same_values(result, {'id': key, 'assignmentId': scope.assignment, 'startsOn': start}),
                    'competing-workload query did not observe the precise future/undated row')
        elif label in expected_queries and not failed:
            require(same_values(result, expected_queries[label]), 'native Query read a different exact record')
        else:
            require(kind == 'query' and result is None, 'native absence or refusal was not observed')
    return now


class TestStand:
    def __init__(self, client, read, root):
        self.client, self.read, self.root = client, read, root
        self.ids = {}

    def call(self, action, **opts):
        return self.client.request(action, token=self.root, role='root', **opts)

    def get(self, table, key):
        row = response_data(self.call(table + ':get', query={'filterByTk': key}))
        require(type(row) is dict and row.get('id') == key, 'native primary-key readback lost exact string identity')
        return row

    def fixture(self):
        require_boundary(self.read)
        self.primary = primary_name(self.read)
        initial = db_document(self.read, tx(f"""SELECT jsonb_build_array(
            current_database(), to_regclass('public."{recipe.REQUESTS}"') IS NULL,
            NOT EXISTS(SELECT FROM ONLY public.collections WHERE name='{recipe.REQUESTS}'),
            NOT EXISTS(SELECT FROM ONLY public."dataSourcesCollections"
                       WHERE name='{recipe.REQUESTS}' AND "dataSourceKey"='main'),
            NOT EXISTS(SELECT FROM ONLY public.workflows WHERE {target_trigger(recipe.REQUESTS)})
        );"""))
        require(exact(initial, [DB, True, True, True, True]), 'not a fresh isolated scratch collection')
        fixture = recipe.seed_records()
        keys = tuple(x['id'] for _, x in fixture) + (*set(s.new for s in recipe.SCOPES.values()), *recipe.REQUEST_IDS.values())
        require(len(keys) == len(set(keys)) and all(2**53 < int(key) <= 2**63 - 1 for key in keys)
                and all(float(a) == float(b) for a, b in ((recipe.DEPARTMENT, recipe.LOOKALIKE),
                      (recipe.PERSON, recipe.NAMESAKE), (recipe.POSITION, recipe.LOOKALIKE_POSITION),
                      (recipe.EMPLOYMENT, recipe.OTHER_EMPLOYMENT), (recipe.ASSIGNMENT, recipe.OTHER_ASSIGNMENT),
                      (recipe.OLD, recipe.CONTROL), (recipe.NEW, recipe.COLLISION))),
                'missing exact bigint alias controls')
        for table in recipe.RESOURCES:
            expected = [v['id'] for resource, v in fixture if resource == table]
            if table == recipe.FACTS:
                expected.extend(sorted({s.new for s in recipe.SCOPES.values()}))
            require(not page(self.call(table + ':list', query={'page': 1, 'pageSize': PAGE,
                             'filter': json_text({'id': {'$in': expected}})})), 'known synthetic IDs not fresh')
        require_boundary(self.read)
        spec = recipe.request_collection()
        self.call('collections:apply', values=spec, expect=(200, 201))
        saved = response_data(self.call('collections:get', query=(('filterByTk', recipe.REQUESTS),
                                                                  ('appends[]', 'fields'))))
        require(same_values(saved, {k: spec[k] for k in ('name', 'title', 'logging')})
                and type(saved.get('fields')) is list
                and [field for field in saved['fields'] if field.get('name') == 'intent']
                and sum(same_values(field, spec['fields'][0]) for field in saved['fields']) == 1,
                'native scratch collection metadata differs')
        checked = db_document(self.read, tx(f"""SELECT to_jsonb(EXISTS (
          SELECT FROM pg_class c JOIN pg_attribute a ON a.attrelid=c.oid AND a.attname='intent'
          WHERE c.oid='public."{recipe.REQUESTS}"'::regclass AND c.relkind='r'
          AND NOT c.relrowsecurity AND NOT c.relispartition AND NOT a.attisdropped
          AND a.atttypid IN ('json'::regtype,'jsonb'::regtype)));"""))
        require(checked is True, 'native typed intent must be an ordinary JSON scratch field')
        require_boundary(self.read)
        for table, values in fixture:
            response = response_data(self.call(table + ':create', values=values, expect=(200, 201)))
            require(same_values(response, values) and same_values(self.get(table, values['id']), values),
                    'native synthetic inputs or exact links/amounts did not roundtrip')
        require_boundary(self.read)

    def provision(self, case):
        declared = recipe.trigger(case)
        workflow = id_of(response_data(self.call('workflows:create', values=declared, expect=(200, 201))))
        previous_id, nodes = None, []
        for spec in recipe.graph(case):
            payload = dict(spec)
            if previous_id is not None:
                payload['upstreamId'] = previous_id
            action = f'workflows/{workflow}/nodes:create'
            previous_id = id_of(response_data(self.call(action, values=payload, expect=(200, 201))))
            nodes.append((spec, previous_id))
        self.ids[case] = workflow
        self.verify_graph(case, nodes, False)
        return nodes

    def verify_graph(self, case, nodes, enabled):
        workflow = self.ids[case]
        actual = response_data(self.call('workflows:get', query={'filterByTk': workflow}))
        require(id_of(actual) == workflow
                and same_values(actual, recipe.trigger(case) | {'enabled': enabled, 'current': True}),
                'saved trigger type, main source, synchronous mode or revision differs')
        current = index(page(self.call(f'workflows/{workflow}/nodes:list', query={'page': 1, 'pageSize': PAGE})))
        require(set(current) == {key for _, key in nodes}, 'native graph inventory has missing or extra nodes')
        for i, (spec, key) in enumerate(nodes):
            raw = current[key]
            upstream = nodes[i-1][1] if i else None
            downstream = nodes[i+1][1] if i+1 < len(nodes) else None
            require(same_values(raw, spec) and id_of(raw, 'workflowId') == workflow and
                    'branchIndex' in raw and raw['branchIndex'] is None
                    and all(field in raw and (raw[field] is None if value is None else identity(raw[field]) == value)
                            for field, value in (('upstreamId', upstream), ('downstreamId', downstream))),
                    'native linear graph keys, references or config differ')

    def only_enabled(self, active=None):
        graphs = native_graphs(self.read)
        require(set(graphs) == set(self.ids.values())
                and all(same_values(graphs[key], {'key': recipe.WORKFLOW_KEYS[case], 'enabled': key == active,
                                                 'current': True}) for case, key in self.ids.items()),
                'unexpected enabled or competing request workflow')
        require_boundary(self.read)

    @contextmanager
    def armed(self, case, nodes):
        self.only_enabled()
        key = self.ids[case]
        self.verify_graph(case, nodes, False)
        try:
            self.call('workflows:update', query={'filterByTk': key}, values={'enabled': True})
            self.verify_graph(case, nodes, True)
            self.only_enabled(key)
            yield key
        finally:
            self.call('workflows:update', query={'filterByTk': key}, values={'enabled': False})
            self.verify_graph(case, nodes, False)
            self.only_enabled()


def check_seed(state, *, committed):
    for table, row in recipe.seed_records():
        changed = row | {'endsBefore': recipe.T} if committed and table == recipe.FACTS and row['id'] == recipe.OLD else row
        require(same_values(state[table].get(row['id']), stored(changed)), 'physical synthetic fact or control differs')
    for key in {s.new for s in recipe.SCOPES.values()} - ({recipe.NEW} if committed else set()):
        require(key not in state[recipe.FACTS], 'unexpected new workload present')
    if committed:
        success = recipe.request('commit')
        require(set(state[recipe.REQUESTS]) == {success['id']}
                and same_values(state[recipe.REQUESTS][success['id']], success)
                and same_values(state[recipe.FACTS].get(recipe.NEW), stored(recipe.PRIMARY.new_values())),
                'exact committed scratch request or new workload is missing')
    else:
        require(state[recipe.REQUESTS] == {}, 'unexpected scratch request or partial workflow')


def assert_cutover(before, after):
    check_seed(after, committed=True)
    for table in recipe.RESOURCES:
        touched = {recipe.NEW, recipe.OLD} if table == recipe.FACTS else set()
        require(exact({i: row for i, row in before[table].items() if i not in touched},
                      {i: row for i, row in after[table].items() if i not in touched}),
                'an unrelated native record or exact same-name control changed')
    require(exact({k: v for k, v in after[recipe.FACTS][recipe.OLD].items() if k not in AUDIT},
                  {k: v for k, v in (before[recipe.FACTS][recipe.OLD] | {'endsBefore': recipe.T}).items() if k not in AUDIT}),
            'old workload update changed something other than the exclusive end')


def positive_reader(client, reader, published):
    details = client.request('roles:check', token=reader, role=ROLE).get('data')
    site = identity(published.get('id'))
    matches = index(page(client.request('schoolSites:list', token=reader, role=ROLE,
                 query={'page': 1, 'pageSize': PAGE, 'filter': json_text({'id': site})})))
    require(same_values(details, {'role': ROLE, 'allowAll': False, 'allowConfigure': False})
            and set(matches) == {site} and matches[site].get('title') == published.get('title')
            and 'code' not in matches[site], 'reader is not the live scoped control')


def refuse(stand, case, workflow, nodes, prior, baseline):
    denied = stand.call(recipe.REQUESTS + ':create', values=recipe.request(case), expect=(422,))
    error(denied, 'WORKFLOW_ROLLBACK_ON_FAILURE')
    result = traces(stand.read, stand.primary)
    check_execution(prior, result, case, workflow, nodes)
    require(exact(database_state(stand.read), baseline), 'denied workflow altered request or real school rows')
    return result


def prove_late(stand, baseline, prior, graph):
    # Only permitted change in the negative graph is the compile-time PK in
    # the stock Create, after the unchanged positive absence/update guards.
    good, late = recipe.graph('commit'), recipe.graph('late')
    expected = json.loads(json_text(good))
    create, = (node for node in expected if node['type'] == 'create')
    create['config']['params']['values']['id'] = recipe.COLLISION
    require(exact(late, expected) and recipe.NEW not in baseline[recipe.FACTS]
            and same_values(baseline[recipe.FACTS].get(recipe.COLLISION),
                            {'id': recipe.COLLISION, 'assignmentId': recipe.LOOKALIKE_ASSIGNMENT,
                             'rate': recipe.LOOKALIKE_RATE})
            and recipe.COLLISION != recipe.NEW, 'late collision is not the exact other-assignment witness')
    with stand.armed('late', graph) as workflow:
        settled = refuse(stand, 'late', workflow, graph, prior, baseline)
    print('HR stock workload: native close=1 and old readback reached Create ERROR -2 at exact workload PK (23505); 422 rolled back request and all business rows',
          flush=True)
    return settled


def run_case(client, read, root, reader, published):
    stand = TestStand(client, read, root)
    stand.fixture()
    # Prove the real late error first. Do not provision unrelated variations
    # or attempt the positive mutation until the rollback is settled.
    late = stand.provision('late')
    baseline, before = database_state(read), traces(read, stand.primary)
    require(before == ({}, {}), 'scratch native workflow was already executed')
    check_seed(baseline, committed=False)
    pending = prove_late(stand, baseline, before, late)
    graphs = {name: stand.provision(name) for name in (*REFUSALS, 'commit')}
    stand.only_enabled()
    require(exact(database_state(read), baseline), 'disabled graph setup altered business')
    for case in REFUSALS:
        with stand.armed(case, graphs[case]) as workflow:
            pending = refuse(stand, case, workflow, graphs[case], pending, baseline)
    print('HR stock workload: stale bounds/rate/minutes, wrong person or short employment, future overlap and nullable competitor refused before writes',
          flush=True)

    with stand.armed('commit', graphs['commit']) as workflow:
        for case in recipe.REFUSED_INPUTS:
            pending = refuse(stand, case, workflow, graphs['commit'], pending, baseline)

        positive_reader(client, reader, published)
        for case, token, role, status in (('guest', None, None, 401), ('reader', reader, ROLE, 403)):
            denial = client.request(recipe.REQUESTS + ':create', values=recipe.request(case),
                                    token=token, role=role, expect=(status,))
            error(denial)
            unchanged = tuple(exact(current, earlier) for current, earlier in
                              zip(traces(read, stand.primary), pending, strict=True))
            require(exact(database_state(read), baseline) and all(unchanged),
                    'guest or live scoped reader wrote or triggered a job')
        positive_reader(client, reader, published)

        values = response_data(stand.call(recipe.REQUESTS + ':create', values=recipe.request('commit')))
        require(same_values(values, recipe.request('commit')), 'positive native request did not commit exactly once')
        check_execution(pending, traces(read, stand.primary), 'commit', workflow, graphs['commit'])
        assert_cutover(baseline, database_state(read))
        expected = recipe.PRIMARY
        require(same_values(stand.get(recipe.FACTS, recipe.OLD), expected.old_match() | {'endsBefore': recipe.T})
                and same_values(stand.get(recipe.FACTS, recipe.NEW), expected.new_values()),
                'native HTTPS old/new workload readback and recorded scalars differ')
        positive_reader(client, reader, published)
    require_boundary(read)
    require(all(row['enabled'] is False for row in native_graphs(read).values()), 'owned graph not disarmed')
    print('HR stock workload: live scoped reader/guest denied, one exact cutover and historical minutes/rates preserved; ACLs clear and all owned graphs disarmed',
          flush=True)


def exercise(native, root, reader, published):
    owned.owned(native)
    run_case(Native(native.opener), owned.pg_query, root, reader, published)


def restored_records(read, database):
    require(RESTORED.fullmatch(database), 'not a verified isolated HR workload copy')
    primary_name(read)
    require_boundary(read, database)
    check_seed(database_state(read, database), committed=True)
    graphs = native_graphs(read, database)
    require(len(graphs) == len(recipe.WORKFLOW_KEYS)
            and {row['key'] for row in graphs.values()} == set(recipe.WORKFLOW_KEYS.values())
            and all(row['enabled'] is False and row['current'] is True for row in graphs.values()),
            'restored native workflow inventory is not the disarmed revision')


def readers(database, *, runner=subprocess.run):
    """Original .57 public CLI; no replacement aggregate or minutes derivation."""
    require(RESTORED.fullmatch(database), 'not the verified isolated HR workload restore')
    sources = Path(__file__).resolve().parents[1] / 'scripts'
    with tempfile.TemporaryDirectory(prefix='hr-workload-change-ci-', dir='/tmp') as location:
        stage = Path(location)
        stage.chmod(0o755)
        for name in previous.SCRIPTS:
            shutil.copyfile(sources / name, stage / name)
            (stage / name).chmod(0o644)
        for department, day, want in ARCHIVE_CHECKS:
            cmd = ['runuser', '-u', 'postgres', '--', '/usr/bin/python3', '-B', str(stage / previous.SCRIPTS[0]),
                   *previous.args_for(database, department, day)]
            proc = runner(cmd, cwd=stage, capture_output=True, text=True, timeout=45, check=False)
            require((proc.returncode, proc.stdout, proc.stderr) == previous.expected(want),
                    'original .57 refused or the qualified native totals differ')
    print('HR stock workload: unchanged .57 on verified restore gives 2/2/0.7501 before and 2/2/0.5834 at/after date; physical minutes are separate',
          flush=True)


def verify_restored(pg, source, target):
    require(os.geteuid() == 0 and (os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT'))
            == ('true', 'github-hosted') and source == SOURCE and RESTORED.fullmatch(target),
            'not the hosted verified restored fixture')
    from report_snapshot_ci import await_restore_idle

    def read(statement):
        with tempfile.TemporaryFile() as sql:
            sql.write(statement.encode('ascii'))
            sql.seek(0)
            return pg('psql', '-XqAtw', '-v', 'ON_ERROR_STOP=1', '-d', target, stdin=sql)

    await_restore_idle(pg, target)
    restored_records(read, target)
    readers(target)
