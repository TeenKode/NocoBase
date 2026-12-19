"""Bounded native DateField stale-deadline handoff in the private PRE test app."""
from datetime import datetime, timedelta, timezone
from dataclasses import dataclass
import http.client
import re
import time
import urllib.error
import urllib.parse
import urllib.request

import pre_review_ci as manual
import review_block_alert_ci as prior
from edu_graduation_batch_ci import decoded
from pre_review_ci import exact, native_id, same_values

REQUESTS = 'ciReviewDeadlineHandoffRequests'
WORKFLOW = 'ci_review_deadline_handoff_68'
QUERY, MANUAL = 'ci_live_deadline_68', 'ci_take_review_68'
TITLE = 'Синтетика: принять проверку по сроку'
PENDING, REVIEWED = 'pending', 'reviewed'
TASKS = manual.TASKS
A, B = '9007199254749504', '9007199254749505'
LIMIT = prior.LIMIT
APP_BUDGET = 225                       # Existing native fixture cap is 240s; stock cache reloads at 300s.
BEFORE_T0 = 13
BETWEEN = 10
ARRIVAL = 7
TZ = timezone.utc
EPOCH = datetime(1970, 1, 1, tzinfo=TZ)
STATUS_OK, STATUS_FAILED, STATUS_PENDING = 1, -1, 0
WRITE = frozenset({'collections:apply', 'workflows:create', 'workflows:update',
                   REQUESTS + ':create', REQUESTS + ':update', TASKS + ':listMine', TASKS + ':submit'})
READ = frozenset({'auth:check', 'roles:check', 'collections:get', 'workflows:get', REQUESTS + ':get', TASKS + ':get'})
GRAPH = {'workflows': 'id', 'flow_nodes': 'id', 'executions': 'id', 'jobs': 'id', TASKS: 'id',
         'workflowStats': 'key', 'workflowVersionStats': 'id', 'userWorkflowTaskStats': 'id'}
HISTORY = ('executions', 'jobs', TASKS)
STATS = ('workflowStats', 'workflowVersionStats', 'userWorkflowTaskStats')
OUTSIDE = (*[table for table in prior.UNAFFECTED if table != TASKS],
           prior.REQUESTS, prior.CHANNELS, prior.INBOX, prior.SEND_LOGS, 'asyncTasks')
REPLY_NO_DATA = (401, 403)
UTC_MS = re.compile(r'20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.000Z', re.ASCII)
READ_SCOPE = (('appends[]', 'execution.id'), ('appends[]', 'execution.context'))


def require(condition, reason):
    if not condition:
        raise ValueError('Review deadline: ' + reason)


def definitions():
    return {'name': REQUESTS, 'title': 'Синтетическая очередь сроков проверок', 'logging': False,
            'fields': [{'name': 'state', 'type': 'string', 'interface': 'input'},
                       {'name': 'dueAt', 'type': 'date', 'interface': 'datetime',
                        'uiSchema': {'type': 'string', 'title': 'Срок (UTC)', 'x-component': 'DatePicker',
                                     'x-component-props': {'showTime': True, 'utc': True}}}]}


def schedule():
    return {'key': WORKFLOW, 'title': TITLE, 'type': 'schedule', 'sync': False, 'enabled': False,
            'config': {'mode': 1, 'collection': 'main:' + REQUESTS, 'startsOn': {'field': 'dueAt', 'offset': 0}}}


def live_query():
    return {'key': QUERY, 'title': 'Проверить запись и действующий срок', 'type': 'query',
            'config': {'collection': 'main:' + REQUESTS, 'multiple': False, 'failOnEmpty': True,
                       'params': {'filter': {'$and': [
                           {'id': {'$eq': '{{$context.data.id}}'}},
                           {'state': {'$eq': PENDING}},
                           {'dueAt': {'$eq': '{{$context.date}}'}},
                       ]}}}}


def take_task(raw_assignee):
    # Stock submit uses strict equality against currentUser.id. Retain the
    # exact primitive type observed through the prior stock manual proof.
    prior.safe_account(raw_assignee)
    return {'key': MANUAL, 'title': TITLE, 'type': 'manual',
            'config': {'assignees': [raw_assignee], 'mode': 0, 'forms': {
                'handoff': {'type': 'custom', 'actions': [{'key': 'take', 'status': STATUS_OK}]}}}}


def utc_ms(epoch_ms):
    require(type(epoch_ms) is int and epoch_ms > 0 and epoch_ms % 1000 == 0, 'not an exact whole UTC second')
    out = (EPOCH + timedelta(milliseconds=epoch_ms)).isoformat(timespec='milliseconds').replace('+00:00', 'Z')
    require(UTC_MS.fullmatch(out), 'fixture timestamp outside admitted range')
    return out


def as_utc(value):
    require(type(value) is str and len(value) <= 35, 'missing native timestamp')
    try:
        t = datetime.fromisoformat(value)
    except ValueError:
        raise ValueError('Review deadline: malformed native timestamp') from None
    require(t.tzinfo is not None and t.utcoffset() == timedelta(0), 'not a native UTC timestamp')
    return t


def epoch_of(value):
    diff = as_utc(value) - EPOCH
    return (diff.days * 86400 + diff.seconds) * 1000 + diff.microseconds // 1000


def clock_ms(query):
    ms = prior.pg_read(query, prior.transaction(
        "SELECT to_jsonb(floor(extract(epoch FROM clock_timestamp())*1000)::bigint)"))
    require(type(ms) is int and abs(time.time_ns() // 1_000_000 - ms) < 1500,
            'local and PostgreSQL clocks do not agree')
    return ms


@dataclass(frozen=True)
class Timing:
    t0: int
    t1: int

    @classmethod
    def from_pg(cls, now):
        require(type(now) is int and now > 0, 'invalid real clock')
        first = (now // 1000 + BEFORE_T0) * 1000
        return cls(first, first + BETWEEN * 1000)

    def within_app(self, began, now):
        remaining_bound = (self.t1 - now) / 1000 + ARRIVAL + 8
        require(type(began) is float and 0 <= time.monotonic() - began
                and (time.monotonic() - began) + remaining_bound < APP_BUDGET,
                'not enough confirmed first-worker-window time; no clock or scheduler override')


def reply(action, status, headers, raw, url, returned, markers):
    if status in (401, 403):
        prior.parse_reply(action, status, headers, raw, url, returned)
        manual.empty_reply(headers, raw, 'error', markers)
        return None
    if action.endswith('/nodes:list') or action == TASKS + ':listMine':
        # Stock listMine has a proved complete small simple page; graph is a
        # separate ordinary two-row counted page.
        require(returned == url and len(headers.get_all('Content-Type', [])) == 1
                and headers.get_content_type() == 'application/json'
                and not any(k in headers for k in ('Location', 'Content-Location', 'Set-Cookie', 'X-New-Token',
                                                  'Content-Disposition', 'Content-Encoding'))
                and 0 < len(raw) <= LIMIT, 'unobserved native list or unexpected authentication side effect')
        result = decoded(raw)
        require(type(result) is dict and result.keys() == {'data', 'meta'} and type(result['data']) is list,
                'native list not complete')
        if action == TASKS + ':listMine':
            require(exact(result['meta'], {'hasNext': False, 'page': 1, 'pageSize': 8})
                    and len(result['data']) < 8, 'task list incomplete or unexpected pagination')
        else:
            require(exact(result['meta'], {'count': 2, 'page': 1, 'pageSize': 5, 'totalPage': 1})
                    and len(result['data']) == 2, 'saved graph must contain exactly two native nodes')
        return result['data']
    return prior.parse_reply(action, status, headers, raw, url, returned)


class Wire:
    """No retry, endpoint, origin, or arbitrary fixture graph input."""
    def __init__(self, opener):
        self.opener = opener
        self.taken = False

    def data(self, action, principal=None, *, query=None, values=None, status=(200,), markers=(), take=False):
        match = re.fullmatch(prior.NODE_PATH + r'(list|create)', action)
        get = action in READ or (match and match[1] == 'list')
        post = action in WRITE or (match and match[1] == 'create')
        require(bool(get) != bool(post) and (type(values) is dict if post else values is None),
                'unknown fixture API route/method')
        headers = {'Accept': 'text/event-stream', 'X-Data-Source': 'main', 'X-Authenticator': 'basic',
                   'X-Locale': 'en-US'}
        if principal is not None:
            require(type(principal) is dict and principal.keys() == {'token', 'role'}
                    and principal['role'] in ('root', manual.ROLE) and type(principal['token']) is str
                    and re.fullmatch(r'[A-Za-z0-9._-]{12,4096}', principal['token']),
                    'not a fixed synthetic bearer')
            headers.update({'Authorization': 'Bearer ' + principal['token'], 'X-Role': principal['role']})
        if take:
            require(action == TASKS + ':submit' and type(principal) is dict and principal['role'] == manual.ROLE
                    and status == (202,) and not self.taken, 'owner handoff already attempted; no replay')
            self.taken = True
        elif action == TASKS + ':submit':
            require(200 not in status and 202 not in status, 'never attempt another task acknowledgement')
        body = prior.to_json(values).encode('ascii') if post else None
        if body is not None:
            require(len(body) <= 8192, 'fixture request exceeds limit')
            headers['Content-Type'] = 'application/json'
        url = prior.BASE + action + ('?' + urllib.parse.urlencode(query) if query else '')
        req = urllib.request.Request(url, data=body, headers=headers, method='POST' if post else 'GET')
        try:
            try:
                response = self.opener.open(req, timeout=6)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                require(response.status in status, 'unexpected native route status; do not replay')
                return reply(action, response.status, response.headers, response.read(LIMIT + 1),
                             url, response.geturl(), markers)
        except (OSError, http.client.HTTPException):
            raise ValueError('Review deadline: HTTPS outcome unobserved; no replay') from None


def clear_acl_sql():
    # No changes to either effective main/native or legacy permission records.
    return (f"""(NOT EXISTS(SELECT FROM ONLY public."dataSourcesRolesResources"
                             WHERE "dataSourceKey"='main' AND name='{REQUESTS}')
                 AND NOT EXISTS(SELECT FROM ONLY public."rolesResources" WHERE name='{REQUESTS}'))""")


def inventory_sql(*, before_setup=False):
    projections = {name: prior.bounded_rows(name, key) for name, key in GRAPH.items()}
    # Only fixed tiny complete inventories; counts are checked after LIMIT+1,
    # never treat a truncated inventory as absence. Notifications are read only.
    comparisons = ','.join(
        f"'{table}',(SELECT jsonb_build_array(count(*),encode(sha256(convert_to("
        "coalesce(jsonb_agg(j ORDER BY j)::text,'[]'),'UTF8')),'hex')) "
        f'FROM (SELECT to_jsonb(r) AS j FROM ONLY public."{table}" r LIMIT 129) b)' for table in OUTSIDE)
    item = "'[]'::jsonb" if before_setup else prior.bounded_rows(REQUESTS)
    return prior.transaction('SELECT jsonb_build_object(' + ','.join(f"'{key}',{sql}" for key, sql in projections.items())
        + f""",'{REQUESTS}',{item},'unrelated',jsonb_build_object({comparisons}),
         'db',current_database(),'pg17',current_setting('server_version_num')::int / 10000 = 17,
         'aclClear',{clear_acl_sql()})""")


def scoped(query, database, *, before_setup=False):
    s = prior.pg_read(query, inventory_sql(before_setup=before_setup))
    require(type(s) is dict and s.keys() == set(GRAPH) | {REQUESTS, 'unrelated', 'db', 'pg17', 'aclClear'}
            and s['db'] == database and s['pg17'] is True and s['aclClear'] is True,
            'unexpected PostgreSQL source identity or resource override')
    for name, key in GRAPH.items():
        listed = s[name]
        require(type(listed) is list and len(listed) < 20 and all(type(row) is dict and key in row for row in listed)
                and len({identity(row, key) for row in listed}) == len(listed), 'incomplete or duplicate native history')
    rows = s[REQUESTS]
    require(type(rows) is list and len(rows) <= 2 and all(type(row) is dict for row in rows)
            and len({identity(r) for r in rows}) == len(rows), 'does not have the complete tiny native source')
    outside = s['unrelated']
    require(type(outside) is dict and outside.keys() == set(OUTSIDE)
            and all(type(row) is list and len(row) == 2 and type(row[0]) is int and 0 <= row[0] <= 128
                    and type(row[1]) is str and re.fullmatch('[a-f0-9]{64}', row[1]) for row in outside.values()),
            'unobserved bounded unrelated rows, inbox/logs or ACL')
    return s


def identity(record, field='id'):
    require(type(record) is dict and field in record, 'missing exact native identity')
    if field == 'key':
        require(type(record[field]) is str and 0 < len(record[field]) <= 80, 'unobserved native workflow key')
        return record[field]
    return native_id(record[field])


def active(state, key=None):
    enabled = [w for w in state['workflows'] if w.get('enabled') is True]
    require([identity(w) for w in enabled] == ([] if key is None else [key]),
            'unexpected armed workflow in private fixture')


def unchanged(before, after, *skip):
    require(before.keys() == after.keys() and all(exact(v, after[k]) for k, v in before.items() if k not in skip),
            'unrelated graph, tasks, notification records, source or ACL changed')


def workflow_toggle(before, after, revision, enabled):
    """Only this proven scheduled revision may change at arm or disarm."""
    require(type(enabled) is bool, 'invalid exact workflow transition')
    keep = lambda row: {k: v for k, v in row.items() if k != 'updatedAt'}
    previous = {identity(row): row for row in before['workflows']}
    observed = {identity(row): row for row in after['workflows']}
    require(len(previous) == len(before['workflows']) and len(observed) == len(after['workflows'])
            and set(previous) == set(observed) and revision in previous
            and all(exact(observed[k], row) for k, row in previous.items() if k != revision),
            'arming/disarming changed a prior or unrelated workflow')
    origin, changed = previous[revision], observed[revision]
    require(same_values(origin, schedule() | {'enabled': not enabled, 'current': True})
            and exact(keep(changed), keep(origin | {'enabled': enabled})),
            'owned workflow changed more than enabled and its update timestamp')


def adding(table, before, after, cap):
    key = GRAPH.get(table, 'id')
    earlier = {identity(r, key): r for r in before[table]}
    now = {identity(r, key): r for r in after[table]}
    require(len(earlier) == len(before[table]) and len(now) == len(after[table])
            and all(exact(now.get(i), row) for i, row in earlier.items())
            and 0 <= len(now) - len(earlier) <= cap, 'prior diagnostic or exact case inventory changed')
    return [row for i, row in now.items() if i not in earlier]


def clean_statistics(before, after, revision, assignee):
    for table, field, target in (('workflowStats', 'key', WORKFLOW),
                                  ('workflowVersionStats', 'id', revision),
                                  ('userWorkflowTaskStats', 'workflowKey', WORKFLOW)):
        def own(row):
            if field == 'workflowKey':
                return row.get(field) == target
            return identity(row, field) == target
        require(exact([r for r in after[table] if not own(r)], before[table]),
                'unrelated workflow or user counters changed')
        own_rows = [r for r in after[table] if own(r)]
        require(len(own_rows) <= 1 and (field != 'workflowKey' or all(
                    native_id(r.get('userId')) == native_id(assignee) and r.get('type') == 'manual'
                    for r in own_rows)), 'foreign user gained native task counters')


def case_data(item, row, state, due, *, pg=False):
    require(type(item) is dict and (native_id(item.get('id')) if pg else item.get('id')) == row
            and type(item.get('state')) is str and item['state'] == state
            and (as_utc(item.get('dueAt')) == EPOCH + timedelta(milliseconds=due)
                 if pg else item.get('dueAt') == utc_ms(due))
            and set(item) - manual.AUDIT == {'id', 'state', 'dueAt'}, 'not the exact pending/reviewed source and due')
    return item


def request_rows(state, timing, after_edit):
    got = {identity(r): r for r in state[REQUESTS]}
    require(got.keys() == {A, B}, 'two exact synthetic records not present')
    return (case_data(got[A], A, PENDING, timing.t1 if after_edit else timing.t0, pg=True),
            case_data(got[B], B, REVIEWED if after_edit else PENDING, timing.t0, pg=True))


def check_graph(client, root, key, ids, assignee, enabled):
    data = client.data
    saved = data('workflows:get', root, query={'filterByTk': key})
    require(identity(saved) == key and same_values(saved, schedule() | {'enabled': enabled, 'current': True}),
            'not the saved owned UTC date-field only revision')
    nodes = data(f'workflows/{key}/nodes:list', root, query={'page': 1, 'pageSize': 5})
    Q, M = ids
    records = {identity(node): node for node in nodes}
    require(records.keys() == {Q, M}, 'not exactly the two configured stock nodes')
    for ident, specification, up, down in (
        (Q, live_query(), None, M), (M, take_task(assignee), Q, None),
    ):
        row = records[ident]
        require(identity(row, 'workflowId') == key and same_values(row, specification)
                and 'branchIndex' in row and row['branchIndex'] is None
                and all(field in row and (row[field] is None if expected is None else native_id(row[field]) == expected)
                        for field, expected in (('upstreamId', up), ('downstreamId', down))),
                'native Query→Manual topology or exact filter/assignee differs')
    return saved, records


def inspect_event(run, revision, row, due, timing):
    require(identity(run, 'workflowId') == revision and run.get('key') == WORKFLOW
            and run.get('eventKey') == f'{revision}:{row}@{due}'
            and 'manually' in run and (run['manually'] is False or run['manually'] is None)
            and 'parentExecutionId' in run and run['parentExecutionId'] is None
            and 'reason' in run and run['reason'] is None
            and type(run.get('context')) is dict and run['context'].keys() == {'data', 'date'}
            and run['context']['date'] == utc_ms(due)
            and due <= epoch_of(run.get('createdAt')) < due + ARRIVAL * 1000,
            'not the exact genuine stock DateField event within its UTC window')
    case_data(run['context']['data'], row, PENDING if row == A else REVIEWED,
              timing.t1 if row == A else timing.t0)


def processed(run):
    require(run.get('dispatched') is True
            and epoch_of(run.get('createdAt')) <= epoch_of(run.get('startedAt')) <
            epoch_of(run['context']['date']) + ARRIVAL * 1000, 'event was not dispatched by stock in the admitted window')


def query_job(job, run, node, row, when, status):
    require(identity(job, 'nodeId') == node and job.get('nodeKey') == QUERY and identity(job, 'executionId') == identity(run)
            and 'upstreamId' in job and job['upstreamId'] is None
            and type(job.get('status')) is int and job['status'] == status and 'result' in job,
            'wrong native Query job, upstream or classified status')
    if status == STATUS_FAILED:
        require(job['result'] is None, 'stale Query must have genuinely found no row')
    else:
        case_data(job['result'], row, PENDING, when)


def manual_job(job, run, upstream, node, status):
    result = {'handoff': {}, '_': 'take'} if status == STATUS_OK else None
    require(identity(job, 'nodeId') == node and job.get('nodeKey') == MANUAL
            and identity(job, 'executionId') == identity(run) and identity(job, 'upstreamId') == identity(upstream)
            and type(job.get('status')) is int and job['status'] == status and 'result' in job
            and exact(job['result'], result), 'Manual job not linked directly to the one exact successful live Query')


def assigned(task, revision, manual_node, job_id, run_id, assignee, status):
    result = {'handoff': {}, '_': 'take'} if status == STATUS_OK else None
    require(identity(task, 'workflowId') == revision and identity(task, 'nodeId') == manual_node
            and identity(task, 'jobId') == job_id and identity(task, 'executionId') == run_id
            and identity(task, 'userId') == native_id(assignee) and task.get('title') == TITLE
            and type(task.get('status')) is int and task['status'] == status and 'result' in task
            and exact(task['result'], result), 'unexpected stored task lineage, native assignee or result')


def stale_events(previous, observed, revision, query_node, timing):
    runs = adding('executions', previous, observed, 2)
    jobs = adding('jobs', previous, observed, 2)
    require(not adding(TASKS, previous, observed, 0), 'stale DateField event created a task')
    by_event = {r.get('eventKey'): r for r in runs}
    require(len(by_event) == len(runs) and by_event.keys() <= {f'{revision}:{row}@{timing.t0}' for row in (A, B)},
            'unexpected, early, missing-exact-key or duplicate schedule event')
    seen = set()
    for row in (A, B):
        run = by_event.get(f'{revision}:{row}@{timing.t0}')
        if run is None:
            continue
        inspect_event(run, revision, row, timing.t0, timing)
        status = run.get('status')
        require(status is None or type(status) is int and status in (STATUS_PENDING, STATUS_FAILED),
                'stale schedule executed with wrong terminal reason')
        trace = [j for j in jobs if identity(j, 'executionId') == identity(run)]
        require(len(trace) <= 1, 'stale event reached a second node')
        if trace:
            query_job(trace[0], run, query_node, row, timing.t0, STATUS_FAILED)
            seen.add(identity(trace[0]))
        if status == STATUS_FAILED:
            processed(run)
            require(len(trace) == 1, 'failed timer does not have exact null Query evidence')
    require(seen == {identity(j) for j in jobs}, 'unexpected native job beside the two timing probes')
    return len(runs) == len(jobs) == 2 and all(r['status'] == STATUS_FAILED for r in runs)


def live_event(previous, observed, revision, nodes, timing, assignee, status):
    runs = adding('executions', previous, observed, 1)
    jobs = adding('jobs', previous, observed, 2)
    tasks = adding(TASKS, previous, observed, 1)
    if not runs:
        require(not jobs and not tasks, 'orphaned job or task without sole native live event')
        return None
    run = runs[0]
    inspect_event(run, revision, A, timing.t1, timing)
    current = run.get('status')
    require(current is None or type(current) is int and current in (STATUS_PENDING, status),
            'live timer did not reach its expected phase')
    if not jobs:
        require(not tasks and current != STATUS_OK, 'unobserved native Query')
        return None
    Q, M = nodes
    lookup = {identity(job, 'nodeId'): job for job in jobs}
    require(len(lookup) == len(jobs) and Q in lookup and lookup.keys() <= {Q, M}, 'unexpected native job topology')
    q = lookup[Q]
    query_job(q, run, Q, A, timing.t1, STATUS_OK)
    if M not in lookup or not tasks:
        require(current != STATUS_OK and (M in lookup or not tasks), 'lost exact manual task or parent job')
        return None
    if current != status or lookup[M].get('status') != status or tasks[0].get('status') != status:
        # Owned 202 asynchronously resumes a task; an incomplete but nonfailed
        # phase may be observed, never approve it as the finished action.
        require(status == STATUS_OK
                and type(lookup[M].get('status')) is int and lookup[M]['status'] in (STATUS_PENDING, STATUS_OK)
                and type(tasks[0].get('status')) is int and tasks[0]['status'] in (STATUS_PENDING, STATUS_OK),
                'wrong Manual status while waiting for the known handoff')
        return None
    processed(run)
    m = lookup[M]
    manual_job(m, run, q, M, status)
    t = tasks[0]
    assigned(t, revision, M, identity(m), identity(run), assignee, status)
    return run, q, m, t


def only_expected_edits(old, current, timing):
    old_a, old_b = request_rows(old, timing, False)
    a, b = request_rows(current, timing, True)
    projected = lambda row: {k: v for k, v in row.items() if k not in ('updatedAt', 'updatedById')}
    require(exact(projected(a), projected(old_a | {'dueAt': a['dueAt']}))
            and exact(projected(b), projected(old_b | {'state': REVIEWED})),
            'review or reschedule changed an unrelated source field')


def validate_intake(query, database):
    doc = prior.pg_read(query, prior.transaction(f"""SELECT jsonb_build_array(current_database(),
        current_setting('server_version_num')::int / 10000 = 17,
        to_regclass('public."{REQUESTS}"') IS NULL,
        NOT EXISTS(SELECT FROM ONLY public.collections WHERE name='{REQUESTS}'),
        NOT EXISTS(SELECT FROM ONLY public.workflows WHERE enabled IS TRUE OR key='{WORKFLOW}'),
        {clear_acl_sql()})"""))
    require(exact(doc, [database, True, True, True, True, True]),
            'expected exact PG17 private source and no previous/competing review schedule')


def clocked(query, cutoff, reason):
    now = clock_ms(query)
    require(now < cutoff, reason)
    return now


def stable(run_store, wanted, seconds=.7):
    end = time.monotonic() + seconds
    while True:
        unchanged(wanted, run_store())
        if time.monotonic() >= end:
            return
        time.sleep(.1)


def task_api(client, reviewer, peer, prior_owner, prior_peer, live, revision, manual_node, timing, assignee, take):
    run, q, job, task = live
    item, case = identity(task), identity(run)
    data = client.data
    by_id = {'filterByTk': item}
    markers = (TITLE, item, case, A, B, utc_ms(timing.t0), utc_ms(timing.t1))
    wanted = {'id': {'$eq': item}}
    filtered = manual.task_read_query(('pageSize', 8), filters=wanted)
    full = manual.task_read_query(('pageSize', 8))
    details = manual.task_read_query(('filterByTk', item))

    def mine(record, status):
        require(identity(record) == item, 'native reviewer did not get the exact task')
        assigned(record, revision, manual_node, identity(job), case, assignee, status)
        require(identity(record.get('execution')) == case and type(record['execution'].get('context')) is dict
                and record['execution']['context'].get('date') == utc_ms(timing.t1), 'native task lost attached timing context')
        case_data(record['execution']['context'].get('data'), A, PENDING, timing.t1)

    def listed(principal, query):
        return data(TASKS + ':listMine', principal, query=query, values={})

    def scoped_reads(status):
        actual = listed(reviewer, full)
        expected = {identity(r): r for r in prior_owner}
        untouched = {identity(r): r for r in actual if identity(r) != item}
        require(len(actual) == len(prior_owner) + 1 and exact(untouched, expected),
                'earlier owned tasks changed or one new task missing')
        mine(manual.exactly_one(listed(reviewer, filtered), 'owner exact task filter mismatch'), status)
        mine(data(TASKS + ':get', reviewer, query=details), status)
        require(exact(listed(peer, full), prior_peer) and exact(listed(peer, filtered), [])
                and data(TASKS + ':get', peer, query=details) is None,
                'same-role peer saw a foreign deadline task')
        data(TASKS + ':listMine', query=filtered, values={}, status=REPLY_NO_DATA, markers=markers)
        data(TASKS + ':get', query=details, status=REPLY_NO_DATA, markers=markers)
    scoped_reads(STATUS_PENDING)
    action = {'result': {'handoff': {}, '_': 'take'}}
    before = take()
    data(TASKS + ':submit', peer, query=by_id, values=action, status=(403,), markers=markers)
    data(TASKS + ':submit', query=by_id, values=action, status=REPLY_NO_DATA, markers=markers)
    unchanged(before, take())
    response = data(TASKS + ':submit', reviewer, query=by_id, values=action, status=(202,), take=True)
    require(identity(response) == item, 'native handoff response lost the exact original task')
    assigned(response, revision, manual_node, identity(job), case, assignee, STATUS_OK)
    return scoped_reads


def exercise(client, query, database, root, reviewers, began):
    """Owned caller supplies only this documented fresh synthetic runtime."""
    require(type(database) is str and prior.SCRATCH_DB.fullmatch(database)
            and type(reviewers) is tuple and len(reviewers) == 2, 'not the exact disposable workbook fixture')
    (assignee, reviewer), (other, peer) = reviewers
    owner = prior.safe_account(assignee)
    require(owner != prior.safe_account(other) and type(root) is dict and root.get('role') == 'root'
            and type(reviewer) is dict and type(peer) is dict and reviewer.get('role') == peer.get('role') == manual.ROLE
            and len({root.get('token'), reviewer.get('token'), peer.get('token')}) == 3, 'not two independent live reviewers')

    def live_roles():
        prior.active_principal(client, root)
        prior.active_principal(client, reviewer, owner=owner, account='ciPreReviewAssignee')
        prior.active_principal(client, peer, owner=prior.safe_account(other), account='ciPreReviewOther')
    live_roles()
    validate_intake(query, database)
    base = scoped(query, database, before_setup=True)
    active(base)
    require(len(base[TASKS]) == 2 and base['unrelated'][prior.INBOX][0] == 3
            and base['unrelated'][prior.SEND_LOGS][0] == 1, 'prior native .46/.67 proof not observed')
    require(int(B) != int(A) and float(B) == float(A) and int(A) > 2**53, 'missing exact neighboring string ID controls')
    data = client.data
    take = lambda: scoped(query, database)
    old_query = manual.task_read_query(('pageSize', 8))
    prior_owner = data(TASKS + ':listMine', reviewer, query=old_query, values={})
    prior_peer = data(TASKS + ':listMine', peer, query=old_query, values={})
    require({identity(t) for t in prior_owner} == {identity(t) for t in base[TASKS]}
            and len(prior_owner) == 2 and exact(prior_peer, []), 'prior same-role task history not independently present')

    declared = definitions()
    data('collections:apply', root, values=declared, status=(200, 201))
    saved = data('collections:get', root, query=[('filterByTk', REQUESTS), ('appends[]', 'fields')])
    require(same_values(saved, {k: v for k, v in declared.items() if k != 'fields'}) and type(saved.get('fields')) is list
            and all(len([f for f in saved['fields'] if same_values(f, spec)]) == 1 for spec in declared['fields']),
            'native date field definition or controlled request metadata differs')
    # Stock Sequelize PostgreSQL DATE.toSql emits unqualified timestamptz;
    # the gate enforces whole UTC seconds in the JSON values, not via typmod.
    shape = prior.pg_read(query, prior.transaction(f"""SELECT to_jsonb(EXISTS(
        SELECT FROM pg_class c JOIN pg_attribute a ON a.attrelid=c.oid
        WHERE c.oid='public."{REQUESTS}"'::regclass AND c.relkind='r' AND NOT c.relrowsecurity
        AND NOT c.relispartition AND NOT a.attisdropped AND a.attname='dueAt'
        AND a.atttypid='timestamptz'::regtype AND a.atttypmod=-1))"""))
    require(shape is True, 'expected a stock timestamp with time zone')
    unchanged(base, take())
    revision = identity(data('workflows:create', root, values=schedule(), status=(200, 201)))
    path = f'workflows/{revision}/nodes:create'
    q_id = identity(data(path, root, values=live_query(), status=(200, 201)))
    m_id = identity(data(path, root, values=take_task(assignee) | {'upstreamId': q_id}, status=(200, 201)))
    ids = (q_id, m_id)
    graph_before = check_graph(client, root, revision, ids, assignee, False)
    ready = take()
    active(ready)
    unchanged(base, ready, 'workflows', 'flow_nodes', *STATS)
    require(len(adding('workflows', base, ready, 1)) == 1 and len(adding('flow_nodes', base, ready, 2)) == 2,
            'unexpected synthetic graph additions')
    clean_statistics(base, ready, revision, assignee)

    try:
        data('workflows:update', root, query={'filterByTk': revision}, values={'enabled': True})
        check_graph(client, root, revision, ids, assignee, True)
        armed = take()
        active(armed, revision)
        unchanged(ready, armed, 'workflows', *STATS)
        workflow_toggle(ready, armed, revision, True)
        clean_statistics(base, armed, revision, assignee)
        now = clock_ms(query)
        timing = Timing.from_pg(now)
        timing.within_app(began, now)
        # Arm empty. Each ordinary stock create returns only after running its
        # afterSave hook and scheduling the exact future date. No waiting for
        # an asynchronous initial inspect or reading private scheduler logs.
        for row in (A, B):
            values = {'id': row, 'state': PENDING, 'dueAt': utc_ms(timing.t0)}
            created = data(REQUESTS + ':create', root, values=values, status=(200, 201))
            case_data(created, row, PENDING, timing.t0)
        both = take()
        request_rows(both, timing, False)
        unchanged(armed, both, REQUESTS)
        clocked(query, timing.t0 - 2400, 'old records not admitted safely before their genuine due time')
        data(REQUESTS + ':update', root, query={'filterByTk': B}, values={'state': REVIEWED})
        data(REQUESTS + ':update', root, query={'filterByTk': A}, values={'dueAt': utc_ms(timing.t1)})
        case_data(data(REQUESTS + ':get', root, query={'filterByTk': B}), B, REVIEWED, timing.t0)
        case_data(data(REQUESTS + ':get', root, query={'filterByTk': A}), A, PENDING, timing.t1)
        edited = take()
        unchanged(both, edited, REQUESTS)
        only_expected_edits(both, edited, timing)
        clocked(query, timing.t0 - 1200, 'edits and absence of early executions were not independently proved before T0')
        while True:
            observed = take()
            unchanged(edited, observed, *HISTORY, *STATS)
            clean_statistics(base, observed, revision, assignee)
            if stale_events(edited, observed, revision, q_id, timing):
                stale = observed
                break
            clocked(query, timing.t0 + ARRIVAL * 1000,
                    'both old stock timer events were not witnessed; no injection or replay')
            time.sleep(.13)
        clocked(query, timing.t1, 'old failures not fully observed before the new due time')
        print('PROC-01/DOC-01: two real old DateField events failed exact live Query with null; neither reached Manual',
              flush=True)

        while True:
            observed = take()
            unchanged(edited, observed, *HISTORY, *STATS)
            clean_statistics(base, observed, revision, assignee)
            live = live_event(stale, observed, revision, ids, timing, assignee, STATUS_PENDING)
            if live:
                waiting = observed
                break
            clocked(query, timing.t1 + ARRIVAL * 1000, 'no persisted next-deadline task; no retry')
            time.sleep(.13)
        print('PROC-01/DOC-01: genuine new DateField event loaded exact live record and persisted one assigned pending Manual task',
              flush=True)
        reread = task_api(client, reviewer, peer, prior_owner, prior_peer, live, revision, m_id, timing, assignee, take)
        ids_before = tuple(identity(r) for r in live)
        deadline = time.monotonic() + 6
        while True:
            final = take()
            unchanged(waiting, final, *HISTORY, *STATS)
            clean_statistics(base, final, revision, assignee)
            resolved = live_event(stale, final, revision, ids, timing, assignee, STATUS_OK)
            if resolved:
                require(tuple(identity(r) for r in resolved) == ids_before and exact(resolved[1], live[1]),
                        'handoff changed identity or an already resolved Query')
                break
            require(time.monotonic() < deadline, 'native own acknowledgement did not become terminal; no replay')
            time.sleep(.13)
        reread(STATUS_OK)
        live_roles()
        stable(take, final)
        require(client.taken, 'exact owner stock acknowledgement missing')
    finally:
        data('workflows:update', root, query={'filterByTk': revision}, values={'enabled': False})
        after_graph = check_graph(client, root, revision, ids, assignee, False)
        require(exact(after_graph[1], graph_before[1]) and exact(
                {k: v for k, v in after_graph[0].items() if k != 'updatedAt'},
                {k: v for k, v in graph_before[0].items() if k != 'updatedAt'}),
                'exact owned disarm changed a node or workflow settings')
        off = take()
        active(off)
    unchanged(final, off, 'workflows')
    workflow_toggle(final, off, revision, False)
    print('PROC-01/DOC-01: owner read and took only own task; peer/guest denied; prior workflows, source, inbox/history/ACL unchanged; schedule disarmed',
          flush=True)
