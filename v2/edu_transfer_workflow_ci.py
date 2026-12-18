"""Native HTTPS/PG evidence for the fixed stock synchronous transfer fixture."""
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
import edu_transfer_workflow_recipe as recipe
from period_restore_ci import RESTORED, SOURCE
from pre_review_ci import exact, same_values
from site_selection_ci import identity


BASE = 'https://127.0.0.1:18443/api/'
DB = 'otkrytie_v2_ci'
ROLE = 'schoolCatalogReader'
LIMIT = 768 * 1024
PAGE = 64
INVENTORY = 128
RESOURCES = (recipe.YEARS, recipe.PEOPLE, recipe.CLASSES, recipe.KINDS, recipe.ENROLLMENTS, recipe.FORMS)
ACTIONS = {name + ':' + action for name in (*RESOURCES, recipe.REQUESTS)
           for action in ('get', 'list', 'create')}
ACTIONS.update(('collections:apply', 'collections:get', 'workflows:create', 'workflows:get',
                'workflows:update', 'roles:check', 'schoolSites:list'))
POSITIVE = {
    'exact-year': recipe.YEAR, 'exact-person': recipe.PERSON, 'source-class': recipe.SOURCE_CLASS,
    'target-class': recipe.TARGET_CLASS, 'exact-kind': recipe.KIND, 'old-enrollment': recipe.OLD,
    'original-form': recipe.OLD_FORM,
}
AUDIT = {'updatedAt', 'updatedById'}


def require(ok, reason):
    if not ok:
        raise ValueError('EDU stock workflow: ' + reason)


def id_of(row, field='id'):
    require(isinstance(row, dict), 'missing native record')
    return identity(row.get(field))


def json_text(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(',', ':'))


class Native:
    """Only the owned, separately TLS-verified loopback path can use this verifier."""
    def __init__(self, unopened):
        self.opener = unopened

    def request(self, action, *, token=None, role=None, query=(), values=None, expect=(200,)):
        require(action in ACTIONS or re.fullmatch(r'workflows/[1-9][0-9]{0,18}/nodes:(?:create|list)', action),
                'unexpected fixture action')
        require(role in (None, 'root', ROLE) and (role is None) == (token is None),
                'unexpected fixture principal')
        post = action.rsplit(':', 1)[1] in ('create', 'apply', 'update')
        require(post == (values is not None) and (not post or isinstance(values, dict)),
                'wrong fixture method')
        hdr = {'Accept': 'application/json', 'X-Locale': 'en-US',
               'X-Authenticator': 'basic', 'X-Data-Source': 'main'}
        if token is not None:
            hdr.update({'Authorization': 'Bearer ' + token, 'X-Role': role})
        data = None
        if post:
            hdr['Content-Type'] = 'application/json'
            data = json_text(values).encode('ascii')
        url = BASE + action + ('?' + urllib.parse.urlencode(query) if query else '')
        req = urllib.request.Request(url, data=data, headers=hdr)
        try:
            try:
                response = self.opener.open(req, timeout=30)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                require(response.status in expect and response.geturl() == url
                        and response.headers.get_content_type() == 'application/json',
                        'unexpected API status, path or media; no transaction replay')
                raw = response.read(LIMIT + 1)
                require(0 < len(raw) <= LIMIT, 'API document is unobserved or excessive')
                return decoded(raw)
        except (OSError, http.client.HTTPException):
            raise ValueError('EDU stock workflow: outcome unavailable; do not replay any transfer') from None


def response_data(doc):
    require(isinstance(doc, dict) and doc.keys() == {'data'}, 'unexpected native data envelope')
    return doc['data']


def page(doc):
    require(isinstance(doc, dict) and doc.keys() == {'data', 'meta'}
            and isinstance(doc['data'], list) and isinstance(doc['meta'], dict), 'missing native page')
    rows, meta = doc['data'], doc['meta']
    require(meta.keys() == {'count', 'page', 'pageSize', 'totalPage'}
            and all(type(x) is int for x in meta.values()) and meta['count'] == len(rows) < PAGE
            and meta['pageSize'] == PAGE and meta['page'] == 1 and meta['totalPage'] == bool(rows),
            'native page not complete')
    return rows


def index(rows):
    require(isinstance(rows, list), 'missing inventory')
    saved = {id_of(item): item for item in rows}
    require(len(saved) == len(rows), 'duplicate inventory key')
    return saved


def error(doc, code=None):
    errors = doc.get('errors') if isinstance(doc, dict) and doc.keys() == {'errors'} else None
    require(isinstance(errors, list) and len(errors) == 1 and isinstance(errors[0], dict)
            and errors[0].keys() <= {'message', 'code', 'title'} and 'message' in errors[0]
            and all(isinstance(x, str) and 0 < len(x) <= 256 for x in errors[0].values())
            and (code is None or errors[0].get('code') == code),
            'missing exact bounded native refusal')


def db_document(read, statement):
    raw = read(statement)
    require(isinstance(raw, bytes) and 0 < len(raw) <= LIMIT, 'unobserved or excessive PostgreSQL evidence')
    return decoded(raw)


def tx(body):
    return ("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;\n"
            "SET LOCAL search_path=pg_catalog; SET LOCAL row_security=off;\n"
            "SET LOCAL statement_timeout='4s'; SET LOCAL lock_timeout='2s';\n" + body + "\nCOMMIT;")


def request_acl_statement():
    # Stock 2.2.53 roles.resources targets dataSourcesRolesResources; the
    # data-source manager writes this exact main resource to the live ACL.
    # Its legacy ACL hooks still exist, so an explicit mapping in either
    # inventory is outside this fresh, uncustomized synthetic fixture.
    return tx(f"""
      SELECT jsonb_build_object('db',current_database(),
        'effectiveMainClear', NOT EXISTS(
          SELECT FROM ONLY public."dataSourcesRolesResources"
          WHERE name='{recipe.REQUESTS}' AND "dataSourceKey"='main'
        ),
        'legacyClear', NOT EXISTS(
          SELECT FROM ONLY public."rolesResources" WHERE name='{recipe.REQUESTS}'
        ));
    """)


def require_request_acl(read):
    observed = db_document(read, request_acl_statement())
    require(exact(observed, {'db': DB, 'effectiveMainClear': True, 'legacyClear': True}),
            'scratch request ACL is not the uncustomized stock main-source mapping')


def table_rows(table, *, limit=INVENTORY, predicate='true'):
    # Only constant tables/columns or exact built-in fixture selectors call this.
    columns = {
        recipe.CLASSES: ('yearId',), recipe.ENROLLMENTS: ('personId', 'classGroupId'),
        recipe.FORMS: ('enrollmentId', 'formKindId'),
    }
    identifiers = ", ".join(f"'{field}',r.\"{field}\"::text" for field in ('id', *columns.get(table, ())))
    return f"""coalesce((SELECT jsonb_agg(to_jsonb(r) || jsonb_build_object({identifiers}) ORDER BY r.id)
                 FROM (SELECT * FROM ONLY public."{table}" WHERE {predicate}
                   ORDER BY id LIMIT {limit + 1}) r), '[]'::jsonb)"""


def workflow_filter():
    return f"""type='collection' AND config->>'collection' IN ('main:{recipe.REQUESTS}','{recipe.REQUESTS}')"""


def business_statement():
    # Full bounded fact inventories + exact known same-title parent controls.
    seed_ids = {name: [item['id'] for relation, item in recipe.seed_records() if relation == name]
                for name in RESOURCES}
    table_map = {
        table: table_rows(table, predicate='id IN (' + ','.join(seed_ids[table]) + ')')
        for table in (recipe.PEOPLE, recipe.CLASSES, recipe.YEARS, recipe.KINDS)
    }
    for selection in (recipe.ENROLLMENTS, recipe.FORMS, recipe.REQUESTS):
        table_map[selection] = table_rows(selection)
    return tx("SELECT jsonb_build_object('db',current_database(),"
              "'pg17',current_setting('server_version_num')::int / 10000 = 17, "
              + ','.join(f"'{key}', {val}" for key, val in table_map.items()) + ');')


def database_state(read, database):
    state = db_document(read, business_statement())
    tables = {*RESOURCES, recipe.REQUESTS}
    require(isinstance(state, dict) and state.keys() == tables | {'db', 'pg17'}
            and state['db'] == database and state['pg17'] is True
            and all(isinstance(state[key], list) and len(state[key]) < INVENTORY for key in tables),
            'unexpected snapshot source, schema or row bound')
    return {key: index(state[key]) for key in tables}


def native_graphs(read):
    saved = db_document(read, tx(f"""SELECT jsonb_build_object('db',current_database(),
       'rows',coalesce((SELECT jsonb_agg(jsonb_build_object(
         'id', w.id::text, 'key', w.key, 'enabled', w.enabled, 'current', w.current
       ) ORDER BY w.id) FROM (
         SELECT id,key,enabled,current FROM ONLY public.workflows WHERE {workflow_filter()}
         ORDER BY id LIMIT 8
       ) w), '[]'::jsonb));"""))
    require(isinstance(saved, dict) and saved.keys() == {'db', 'rows'} and saved['db'] == DB
            and isinstance(saved['rows'], list) and len(saved['rows']) < 8, 'unobserved workflow inventory')
    return index(saved['rows'])


def diagnostics(read):
    # Workflow dispatch and exit save diagnostic rows outside the source
    # transaction on the pin. They are evidence, not business side effects.
    return db_document(read, tx(f"""
     WITH workflows AS MATERIALIZED (SELECT id FROM ONLY public.workflows WHERE {workflow_filter()} LIMIT 8),
     runs AS MATERIALIZED (
       SELECT e.id,e."workflowId",e.status,e.key,e.context FROM ONLY public.executions e
       JOIN workflows w ON w.id=e."workflowId" ORDER BY e.id LIMIT 12
     ), traces AS MATERIALIZED (
       SELECT j.id,j."executionId",j."nodeId",j."nodeKey",j."upstreamId",j.status,j.result
       FROM ONLY public.jobs j JOIN runs e ON e.id=j."executionId" ORDER BY j.id LIMIT 150
     )
     SELECT jsonb_build_object('db',current_database(),
       'runs',coalesce((SELECT jsonb_agg(jsonb_build_object('id',id::text,'workflow',"workflowId"::text,
             'status',status,'key',key,'context',context) ORDER BY id) FROM runs),'[]'::jsonb),
       'jobs',coalesce((SELECT jsonb_agg(jsonb_build_object('id',id::text,'run',"executionId"::text,
             'node',"nodeId"::text,'nodeKey',"nodeKey",'upstream',"upstreamId"::text,'status',status,
             'result',result) ORDER BY id) FROM traces),'[]'::jsonb));"""))


def traces(read):
    observed = diagnostics(read)
    require(isinstance(observed, dict) and observed.keys() == {'db', 'runs', 'jobs'}
            and observed['db'] == DB and isinstance(observed['runs'], list) and len(observed['runs']) < 12
            and isinstance(observed['jobs'], list) and len(observed['jobs']) < 150, 'workflow evidence was truncated')
    return (index(observed['runs']), index(observed['jobs']))


def same_prior(previous, now):
    return all(exact(now.get(key), row) for key, row in previous.items())


def check_execution(previous, current, case, workflow, nodes):
    runs, jobs = current
    prior_runs, prior_jobs = previous
    require(same_prior(prior_runs, runs) and same_prior(prior_jobs, jobs)
            and len(runs) == len(prior_runs) + 1, 'workflow replayed or changed prior diagnostics')
    next_id = next(iter(runs.keys() - prior_runs.keys()))
    run = runs[next_id]
    expected_status = 1 if case == 'commit' else -1
    saved_request = run.get('context', {}).get('data')
    require(run['workflow'] == workflow and run['key'] == recipe.WORKFLOW_KEYS[case if case != 'typed' else 'commit']
            and exact(run.get('status'), expected_status)
            and same_values(saved_request, recipe.request(case)), 'unexpected revision, request, or terminal status')
    expected_last = 'typed-intent' if case == 'typed' else recipe.LAST[case]
    keyed = [(node, key) for node, key in nodes]
    last = next(i for i, (node, _) in enumerate(keyed) if node['title'] == expected_last)
    new_jobs = [job for i, job in jobs.items() if i not in prior_jobs]
    require(len(new_jobs) == last + 1 and all(j.get('run') == next_id for j in new_jobs),
            'missing, extra or foreign workflow jobs')
    upstream = None
    scope = recipe.SCOPES[case if case != 'typed' else 'commit']
    expected_ids = dict(POSITIVE, **{'exact-person': scope.person, 'source-class': scope.source,
                        'target-class': scope.target, 'old-enrollment': scope.old,
                        'original-form': scope.form, 'exact-kind': scope.kind})
    for i, (job, (node, ident)) in enumerate(zip(new_jobs, keyed[:last + 1], strict=True)):
        label = node['title']
        kind = node['type']
        failed = i == last and expected_status < 0
        # Stock Query/Update/Create and a rejected Condition return no
        # job upstreamId. A resolved Condition and End do bind the previous
        # job. Order comes from the same run's jobs sorted by stock bigint ID.
        previous_job = upstream if (kind == 'end' or (kind == 'condition' and not failed)) else None
        require(job.get('node') == ident and job.get('nodeKey') == node['key']
                and job.get('upstream') == previous_job and exact(job.get('status'), -1 if failed else 1)
                and 'result' in job, 'unexpected workflow job order or result state')
        upstream = id_of(job)
        result = job['result']
        if kind == 'condition':
            require(result is (not failed), 'native strict workflow guard returned another result')
        elif kind == 'update':
            wanted = 0 if case == 'zero' and label == 'close-enrollment' else 1
            require(exact(result, wanted), 'stock update did not return the exact numeric count')
        elif kind == 'create':
            require(same_values(result, scope.new_values()), 'native creation trace did not use reviewed exact fields')
        elif kind == 'end':
            require(result is None, 'native End returned another payload')
        elif label in expected_ids and not failed:
            require(isinstance(result, dict) and result.get('id') == expected_ids[label],
                    'native query linked the wrong exact row')
        elif label == 'enrollment-overlap' and case == 'overlap':
            require(same_values(result, {'id': recipe.FUTURE, 'personId': scope.person,
                                         'classGroupId': recipe.FUTURE_CLASS, 'startsOn': recipe.AFTER}),
                    'refusal missed the different-class future overlap')
        else:
            require(kind == 'query' and result is None, 'native empty/truncated query not observed')


class TestStand:
    def __init__(self, client, read, root):
        self.client, self.read, self.root = client, read, root
        self.graph_ids = {}

    def call(self, action, **opts):
        return self.client.request(action, token=self.root, role='root', **opts)

    def get(self, table, key):
        item = response_data(self.call(table + ':get', query={'filterByTk': key}))
        require(isinstance(item, dict) and item.get('id') == key, 'native get did not retain exact high ID')
        return item

    def fixture(self):
        marker = db_document(self.read, tx(f"""SELECT jsonb_build_array(
           current_database(), current_setting('server_version_num')::int / 10000 = 17,
           to_regclass('public."{recipe.REQUESTS}"') IS NULL,
           NOT EXISTS(SELECT FROM ONLY public.collections WHERE name='{recipe.REQUESTS}'),
           NOT EXISTS(SELECT FROM ONLY public.workflows WHERE {workflow_filter()}));"""))
        require(exact(marker, [DB, True, True, True, True]), 'not a fresh owned synthetic fixture')
        # Refuse pre-existing ACL records before even applying the collection:
        # native fields.afterCreate may extend an existing grant's field list.
        require_request_acl(self.read)
        fixture = recipe.seed_records()
        keys = [x['id'] for _, x in fixture]
        all_keys = (*keys, recipe.NEW, recipe.BLOCKED_NEW, recipe.MISSING_UPDATE, *recipe.REQUEST_IDS.values())
        require(len(set(all_keys)) == len(all_keys)
                and all(2**53 < int(key) <= 2**63 - 1 for key in all_keys)
                and all(float(a) == float(b) for a, b in ((recipe.PERSON, recipe.NAMESAKE),
                      (recipe.KIND, recipe.SAME_TITLE_KIND), (recipe.SOURCE_CLASS, recipe.TARGET_CLASS),
                      (recipe.OLD, recipe.OTHER_OLD), (recipe.OLD_FORM, recipe.OTHER_FORM), (recipe.NEW, recipe.HISTORY))),
                'missing exact bigint near-neighbor controls')
        for table in RESOURCES:
            target = [row['id'] for relation, row in fixture if relation == table]
            if table == recipe.ENROLLMENTS:
                target.extend((recipe.NEW, recipe.BLOCKED_NEW, recipe.MISSING_UPDATE))
            require(not page(self.call(table + ':list', query={'page': 1, 'pageSize': PAGE,
                            'filter': json_text({'id': {'$in': target}})})), 'synthetic keys already occupied')
        spec = recipe.request_collection()
        self.call('collections:apply', values=spec, expect=(200, 201))
        saved = response_data(self.call('collections:get', query=(('filterByTk', recipe.REQUESTS),
                                                                  ('appends[]', 'fields'))))
        require(same_values(saved, {k: spec[k] for k in ('name', 'title', 'logging')})
                and isinstance(saved.get('fields'), list)
                and len([field for field in saved['fields'] if same_values(field, spec['fields'][0])]) == 1,
                'stock scratch collection metadata did not match')
        physical = db_document(self.read, tx(f"""SELECT to_jsonb(EXISTS(
           SELECT FROM pg_class c JOIN pg_attribute a ON a.attrelid=c.oid
             WHERE c.oid='public."{recipe.REQUESTS}"'::regclass AND c.relkind='r'
               AND NOT c.relrowsecurity AND NOT c.relispartition AND a.attname='intent'
               AND a.atttypid IN ('json'::regtype,'jsonb'::regtype) AND NOT a.attisdropped));"""))
        require(physical is True, 'unexpected stock scratch table or request field')
        require_request_acl(self.read)
        for table, vals in fixture:
            made = response_data(self.call(table + ':create', values=vals, expect=(200, 201)))
            require(same_values(made, vals) and same_values(self.get(table, vals['id']), vals),
                    'native fixture did not preserve exact links')

    def provision(self, case):
        declared = recipe.trigger(case)
        workflow = id_of(response_data(self.call('workflows:create', values=declared, expect=(200, 201))))
        nodes, previous = [], None
        for spec in recipe.graph(case):
            opts = dict(spec)
            if previous is not None:
                opts['upstreamId'] = previous
            name = f'workflows/{workflow}/nodes:create'
            created = response_data(self.call(name, values=opts, expect=(200, 201)))
            previous = id_of(created)
            nodes.append((spec, previous))
        self.graph_ids[case] = workflow
        self.check_graph(case, nodes, False)
        return nodes

    def check_graph(self, case, nodes, enabled):
        workflow = self.graph_ids[case]
        details = response_data(self.call('workflows:get', query={'filterByTk': workflow}))
        require(id_of(details) == workflow
                and same_values(details, recipe.trigger(case) | {'enabled': enabled, 'current': True}),
                'saved native trigger/revision differs')
        actual = index(page(self.call(f'workflows/{workflow}/nodes:list',
                           query={'page': 1, 'pageSize': PAGE})))
        require(set(actual) == {key for _, key in nodes}, 'saved graph incomplete or unexpected branches')
        for i, (announced, ident) in enumerate(nodes):
            row = actual[ident]
            up = nodes[i - 1][1] if i else None
            down = nodes[i + 1][1] if i + 1 < len(nodes) else None
            require(same_values(row, announced) and id_of(row, 'workflowId') == workflow
                    and row.get('branchIndex') is None and 'branchIndex' in row
                    and all((row[key] is None if expected is None else identity(row[key]) == expected)
                            for key, expected in (('upstreamId', up), ('downstreamId', down))),
                    'saved native topology/config is not the verified linear graph')

    def only_enabled(self, active=None):
        graphs = native_graphs(self.read)
        require(set(graphs) == set(self.graph_ids.values())
                and all(same_values(graphs[key], {'key': recipe.WORKFLOW_KEYS[case],
                       'enabled': key == active, 'current': True}) for case, key in self.graph_ids.items()),
                'unexpected enabled workflow or competing revision')

    @contextmanager
    def armed(self, case, nodes):
        self.only_enabled()
        key = self.graph_ids[case]
        self.check_graph(case, nodes, False)
        require_request_acl(self.read)
        try:
            self.call('workflows:update', query={'filterByTk': key}, values={'enabled': True})
            self.check_graph(case, nodes, True)
            self.only_enabled(key)
            yield key
        finally:
            # This is disarming an exact owned scratch graph, never a replay
            # or cleanup of possible business effects.
            self.call('workflows:update', query={'filterByTk': key}, values={'enabled': False})
            self.check_graph(case, nodes, False)
            self.only_enabled()


def assert_cutover(before, final):
    enrolled, formed, requests = recipe.ENROLLMENTS, recipe.FORMS, recipe.REQUESTS
    require(before[requests] == {} and set(final[requests]) == {recipe.REQUEST_IDS['commit']}
            and same_values(final[requests][recipe.REQUEST_IDS['commit']], recipe.request('commit')),
            'unexpected committed source request')
    allowed = {enrolled: (recipe.OLD, recipe.NEW), formed: (recipe.OLD_FORM,)}
    for name in RESOURCES:
        touched = allowed.get(name, ())
        require(exact({key: row for key, row in final[name].items() if key not in touched},
                      {key: row for key, row in before[name].items() if key not in touched}),
                'same-title decoy or unrelated stock row changed')
    for table, target in ((enrolled, recipe.OLD), (formed, recipe.OLD_FORM)):
        previous, closed = before[table].get(target), final[table].get(target)
        require(isinstance(previous, dict) and isinstance(closed, dict)
                and exact({key: val for key, val in closed.items() if key not in AUDIT},
                          {key: val for key, val in (previous | {'endsBefore': recipe.CUT}).items()
                           if key not in AUDIT}), 'positive update modified data beyond the exclusive end')
    require(recipe.NEW not in before[enrolled] and same_values(final[enrolled].get(recipe.NEW), recipe.PRIMARY.new_values())
            and not any(row.get('enrollmentId') == recipe.NEW for row in final[formed].values()), 'invalid new enrollment or a form was inferred')


def run_case(client, read, root, reader, published):
    stand = TestStand(client, read, root)
    stand.fixture()
    graph = {case: stand.provision(case) for case in recipe.SCOPES}
    stand.only_enabled()
    baseline = database_state(read, DB)
    tracks = traces(read)
    require(tracks == ({}, {}), 'the stock graph already ran')
    require(baseline[recipe.REQUESTS] == {} and recipe.NEW not in baseline[recipe.ENROLLMENTS],
            'synthetic request target already occupied')

    def blocked(case, workflow, nodes, previous):
        denial = stand.call(recipe.REQUESTS + ':create', values=recipe.request(case), expect=(422,))
        error(denial, 'WORKFLOW_ROLLBACK_ON_FAILURE')
        observed = traces(read)
        check_execution(previous, observed, case, workflow, nodes)
        require(exact(database_state(read, DB), baseline), 'workflow refusal left request or changed school rows')
        return observed

    for case in ('stale', 'wrong-kind', 'overlap', 'zero', 'late'):
        with stand.armed(case, graph[case]) as workflow:
            tracks = blocked(case, workflow, graph[case], tracks)
        print('EDU stock workflow: observed native refusal ' + case + ', business rows unchanged', flush=True)

    def reader_positive():
        envelope = client.request('roles:check', token=reader, role=ROLE)
        # Native roles:check may include authorization metadata alongside
        # data; bind role, non-root flags and the real scoped read below.
        details = envelope.get('data') if isinstance(envelope, dict) else None
        site = identity(published.get('id'))
        rows = index(page(client.request('schoolSites:list', token=reader, role=ROLE,
                     query={'page': 1, 'pageSize': PAGE, 'filter': json_text({'id': site})})))
        require(same_values(details, {'role': ROLE, 'allowAll': False, 'allowConfigure': False})
                and set(rows) == {site} and rows[site].get('title') == published.get('title'),
                'catalog reader was not a live positively authorized control')

    with stand.armed('commit', graph['commit']) as workflow:
        tracks = blocked('typed', workflow, graph['commit'], tracks)
        reader_positive()
        for case, token, role, expected in (('guest', None, None, 401), ('reader', reader, ROLE, 403)):
            denied = client.request(recipe.REQUESTS + ':create', token=token, role=role,
                                    values=recipe.request(case), expect=(expected,))
            error(denied)
            require(exact(database_state(read, DB), baseline) and all(exact(now, was) for now, was in zip(traces(read), tracks, strict=True)),
                    'unauthorized principal triggered workflow or left a request')
        reader_positive()
        positive = response_data(stand.call(recipe.REQUESTS + ':create', values=recipe.request('commit')))
        require(same_values(positive, recipe.request('commit')), 'native commit response did not match the one request')
        observed = traces(read)
        check_execution(tracks, observed, 'commit', workflow, graph['commit'])
        assert_cutover(baseline, database_state(read, DB))
        require(same_values(stand.get(recipe.ENROLLMENTS, recipe.OLD),
                            recipe.PRIMARY.old_match() | {'endsBefore': recipe.CUT})
                and same_values(stand.get(recipe.FORMS, recipe.OLD_FORM),
                                recipe.PRIMARY.form_match() | {'endsBefore': recipe.CUT})
                and same_values(stand.get(recipe.ENROLLMENTS, recipe.NEW), recipe.PRIMARY.new_values())
                and not page(stand.call(recipe.FORMS + ':list', query={'page': 1, 'pageSize': PAGE,
                         'filter': json_text({'enrollmentId': recipe.NEW})})), 'native cutover readback did not match')
        reader_positive()
    require_request_acl(read)
    print('EDU stock workflow: effective main-source request ACL remained uncustomized through final disarm', flush=True)
    print('EDU stock workflow: typed guard, real guest/live-reader denial, exact single synchronous cutover and no inferred form; all scratch graphs disabled',
          flush=True)


def exercise(native, root, reader, published):
    owned.owned(native)
    run_case(Native(native.opener), owned.pg_query, root, reader, published)


def readers(database, *, runner=subprocess.run):
    """Reuse the unchanged .39 and .43 entrypoints, never a reconstructed aggregate."""
    require(RESTORED.fullmatch(database), 'not a verified isolated restore')
    scripts = Path(__file__).resolve().parents[1] / 'scripts'
    with tempfile.TemporaryDirectory(prefix='edu-transfer-workflow-ci-', dir='/tmp') as temp:
        stage = Path(temp)
        stage.chmod(0o755)
        for name in ('pre_enrollment_as_of.py', 'edu_class_endpoints.py', 'edu_class_endpoints.sql',
                     'edu_form_readiness_as_of.py', 'edu_form_readiness_as_of.sql'):
            shutil.copyfile(scripts / name, stage / name)
            (stage / name).chmod(0o644)

        def verify(script, cls, args, expected):
            result = runner(['runuser', '-u', 'postgres', '--', 'python3', '-B', str(stage / script),
                             '--snapshot-db', database, '--class-id', cls, '--year-id', recipe.YEAR, *args],
                            cwd=stage, capture_output=True, text=True, timeout=45)
            require(result.returncode == 0 and not result.stderr and len(result.stdout) < 1500,
                    'restored reader refused or exceeded its private output bound')
            require(exact(decoded(result.stdout.encode('utf-8')),
                          expected | {'classId': cls, 'academicYearId': recipe.YEAR}), 'restored coverage differs')

        def endpoints(cls, first_day, second_day, first_only, second_only, both):
            verify('edu_class_endpoints.py', cls, ['--first-date', first_day, '--second-date', second_day], {
                'basis': 'internal-edu-class-endpoints-v1', 'firstDate': first_day, 'secondDate': second_day,
                'first': first_only + both, 'second': second_only + both, 'both': both,
                'onlyFirst': first_only, 'onlySecond': second_only,
            })

        def forms(cls, day, confirmed, missing):
            verify('edu_form_readiness_as_of.py', cls, ['--observed-on', day], {
                'basis': 'internal-edu-class-form-readiness-as-of-v1', 'observedOn': day,
                'activeEnrolledPeople': confirmed + missing, 'withOneConfirmedFormKind': confirmed,
                'withNoCurrentRecordedForm': missing, 'withMultipleConfirmedFormKinds': 0, 'withUnresolvedFormFacts': 0,
            })
        for cls, earlier, later in ((recipe.SOURCE_CLASS, (1, 0, 0), (0, 0, 0)),
                                     (recipe.TARGET_CLASS, (0, 1, 0), (0, 0, 1))):
            endpoints(cls, recipe.BEFORE, recipe.CUT, *earlier)
            endpoints(cls, recipe.CUT, recipe.AFTER, *later)
        for cls, matches in ((recipe.SOURCE_CLASS, ((1, 0), (0, 0), (0, 0))),
                             (recipe.TARGET_CLASS, ((0, 0), (0, 1), (0, 1)))):
            for day, values in zip((recipe.BEFORE, recipe.CUT, recipe.AFTER), matches, strict=True):
                forms(cls, day, *values)
    print('EDU stock workflow: unchanged .39/.43 readers verified both classes across cutoff on the verified restore',
          flush=True)


def verify_restored(pg, source, target):
    require(os.geteuid() == 0 and (os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT'))
            == ('true', 'github-hosted') and source == SOURCE and RESTORED.fullmatch(target),
            'not the hosted verified school restore')
    from report_snapshot_ci import await_restore_idle
    await_restore_idle(pg, target)
    readers(target)
