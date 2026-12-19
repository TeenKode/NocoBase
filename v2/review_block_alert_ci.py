"""One fixed review-block alert in the existing disposable stock fixture."""
import http.client
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from edu_graduation_batch_ci import decoded
from pre_review_ci import ROLE, exact, native_id, same_values

BASE = 'https://127.0.0.1:18443/api/'
REQUESTS = 'ciReviewBlockAlertRequests'
CHANNELS = 'notificationChannels'
INBOX = 'notificationInAppMessages'
SEND_LOGS = 'notificationSendLogs'
CHANNEL = 'ci_review_block_67'
CHANNEL_TYPE = 'in-app-message'
CHANNEL_TITLE = 'Синтетический закрытый канал'
TITLE = 'Синтетика: проверка заблокирована'
CONTENT = 'Откройте учебную очередь проверок. Данных школы в сообщении нет.'
TRIGGER = 'ci_review_block_alert_67'
NODE = 'ci_review_block_in_app_67'
DRAFT, BLOCKED = 'draft', 'review-blocked'
CONTROL_IDS = ('00000000-0000-4000-8000-000000000061', '00000000-0000-4000-8000-000000000062')
CONTROL_TITLE = 'Материал учебного контроля'
CONTROL_BODY = 'Эта строка существовала до запуска.'
ACLS = ('roles', 'rolesUsers', 'rolesResources', 'rolesResourcesActions', 'dataSourcesRoles',
        'dataSourcesRolesResources', 'dataSourcesRolesResourcesActions', 'dataSourcesRolesResourcesScopes',
        'departmentsUsers', 'systemSettings')
UNAFFECTED = (*ACLS, 'ciPreReviewRequests', 'workflowManualTasks', 'ciPreReconciliation',
              'schoolEducationFormKinds')
UUID = re.compile(r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}', re.ASCII)
SCRATCH_DB = re.compile(r'otkrytie_ci_xlsx_[a-f0-9]{16}', re.ASCII)
NODE_PATH = r'workflows/[1-9][0-9]{0,18}/nodes:'
GET = frozenset({'auth:check', 'roles:check', 'collections:get', 'workflows:get', 'notificationChannels:get',
                 REQUESTS + ':get', 'myInAppMessages:list'})
POST = frozenset({'collections:apply', 'workflows:create', 'workflows:update', 'notificationChannels:create',
                  REQUESTS + ':create', REQUESTS + ':update', INBOX + ':updateMyOwn'})
LIMIT = 128 * 1024
AUDIT = {'createdAt', 'updatedAt', 'createdById', 'updatedById'}
MAIL_FIELDS = {'id', 'userId', 'channelName', 'title', 'content', 'status', 'receiveTimestamp',
               'createdAt', 'updatedAt', 'options'}
HIST = ('executions', 'jobs', SEND_LOGS, INBOX)
KEYS = {REQUESTS, CHANNELS, 'workflows', *HIST, 'db', 'pg17', 'scratchClear', 'recipientRoles', 'prior'}


def require(ok, reason):
    if not ok:
        raise ValueError('Review block alert: ' + reason)


def safe_account(value):
    n = int(native_id(value))
    require(n <= 2**53 - 1, 'in-app recipients need an exact positive JavaScript-safe user ID')
    return n


def key_of(row):
    require(type(row) is dict and 'id' in row, 'missing identity')
    return native_id(row['id'])


def uuid4(value):
    return type(value) is str and UUID.fullmatch(value) is not None


def to_json(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(',', ':'))


def collection():
    return {'name': REQUESTS, 'title': 'Синтетическая очередь заблокированных проверок',
            'logging': False, 'fields': [{'name': 'state', 'type': 'string', 'interface': 'input'}]}


def channel():
    return {'name': CHANNEL, 'title': CHANNEL_TITLE, 'notificationType': CHANNEL_TYPE, 'options': {}}


def trigger():
    return {'key': TRIGGER, 'title': TITLE, 'type': 'collection', 'enabled': False, 'sync': False,
            'config': {'collection': 'main:' + REQUESTS, 'mode': 1, 'condition': {'state': {'$eq': BLOCKED}}}}


def node(owner):
    # A literal single-user selection. In-app's native Number conversion is safe here.
    require(type(owner) is int and owner == safe_account(owner), 'literal native recipient required')
    return {'key': NODE, 'title': TITLE, 'type': 'notification',
            'config': {'channelName': CHANNEL, 'ignoreFail': False, 'receivers': [owner],
                       'title': TITLE, 'content': CONTENT, 'options': {}}}


def parse_reply(action, status, headers, raw, url, returned):
    require(returned == url and len(headers.get_all('Content-Type', [])) == 1
            and headers.get_content_type() == 'application/json'
            and not any(x in headers for x in ('Location', 'Content-Location', 'Content-Disposition', 'Set-Cookie',
                                               'X-New-Token', 'Content-Encoding'))
            and type(raw) is bytes and 0 < len(raw) <= LIMIT, 'unexpected HTTPS body, renewal or redirect')
    doc = decoded(raw)
    if status in (401, 403):
        errors = doc.get('errors') if type(doc) is dict and set(doc) == {'errors'} else None
        require(type(errors) is list and 0 < len(errors) <= 2
                and all(type(e) is dict and 'message' in e and e.keys() <= {'message', 'code', 'title'}
                        and all(type(t) is str and 0 < len(t) <= 220
                                and not any(x in t for x in (TITLE, CONTENT, CHANNEL, CONTROL_TITLE, CONTROL_BODY))
                                and not re.search(UUID.pattern, t) for t in e.values()) for e in errors),
                'protected request returned content outside the bounded native refusal')
        return None
    if action.endswith('/nodes:list'):
        require(type(doc) is dict and doc.keys() == {'data', 'meta'}
                and exact(doc['meta'], {'count': 1, 'page': 1, 'pageSize': 5, 'totalPage': 1})
                and type(doc['data']) is list and len(doc['data']) == 1, 'graph is not one complete native node')
    elif action == 'roles:check':
        # Main data-source plugin adds metadata to this action only.
        require(type(doc) is dict and doc.keys() == {'data', 'meta'} and type(doc['meta']) is dict
                and doc['meta'].keys() == {'dataSources'} and type(doc['meta']['dataSources']) is dict
                and doc['meta']['dataSources'].keys() <= {'main'}, 'unexpected native main-source role envelope')
    else:
        require(type(doc) is dict and doc.keys() == {'data'}, 'unexpected native envelope')
    return doc['data']


class Wire:
    def __init__(self, opener):
        self.opener = opener
        self.positive_attempts = 0

    def request(self, action, principal=None, *, query=None, values=None, status=(200,)):
        dynamic = re.fullmatch(NODE_PATH + r'(list|create)', action)
        get = action in GET or dynamic and dynamic[1] == 'list'
        post = action in POST or dynamic and dynamic[1] == 'create'
        require(bool(get) != bool(post) and (type(values) is dict if post else values is None),
                'unexpected stock fixture action or method')
        # Consume the sole qualifying create before any transport operation.
        if action == REQUESTS + ':create' and exact(values, {'state': BLOCKED}) and principal is not None:
            require(self.positive_attempts == 0, 'qualified create already attempted; do not replay')
            self.positive_attempts += 1
        headers = {'Accept': 'text/event-stream', 'X-Data-Source': 'main', 'X-Authenticator': 'basic',
                   'X-Locale': 'en-US'}
        if principal is not None:
            require(type(principal) is dict and principal.keys() == {'token', 'role'}
                    and principal['role'] in ('root', ROLE) and type(principal['token']) is str
                    and re.fullmatch(r'[A-Za-z0-9._-]{12,4096}', principal['token']),
                    'unexpected scratch principal')
            headers.update({'Authorization': 'Bearer ' + principal['token'], 'X-Role': principal['role']})
        payload = None
        if post:
            headers['Content-Type'] = 'application/json'
            payload = to_json(values).encode('ascii')
            require(len(payload) <= 8192, 'unexpected controlled request magnitude')
        url = BASE + action + ('?' + urllib.parse.urlencode(query) if query else '')
        req = urllib.request.Request(url, data=payload, headers=headers, method='POST' if post else 'GET')
        try:
            try:
                response = self.opener.open(req, timeout=10)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                require(response.status in status, 'unexpected stock status for ' +
                        ('owned graph node' if dynamic else action) + '; do not replay')
                return response.status, parse_reply(action, response.status, response.headers,
                                                   response.read(LIMIT + 1), url, response.geturl())
        except (OSError, http.client.HTTPException):
            raise ValueError('Review block alert: transport outcome uncertain; do not replay') from None

    def data(self, *args, **kwargs):
        return self.request(*args, **kwargs)[1]


def transaction(sql):
    return ('BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY; '
            "SET LOCAL search_path=pg_catalog; SET LOCAL row_security=off; "
            "SET LOCAL statement_timeout='4s'; SET LOCAL lock_timeout='2s'; " + sql + '; COMMIT;')


def pg_read(query, sql):
    raw = query(sql)
    require(type(raw) is bytes and 0 < len(raw) <= LIMIT, 'unavailable or unbounded PostgreSQL evidence')
    return decoded(raw)


def bounded_rows(table, key='id', *, columns='*'):
    return (f"""(SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY "{key}"),'[]'::jsonb)
                 FROM (SELECT {columns} FROM ONLY public."{table}" ORDER BY "{key}" LIMIT 21) s)""")


def acl_clear():
    return (f"""(NOT EXISTS(SELECT FROM ONLY public."rolesResources"
                           WHERE name IN ('{REQUESTS}','{CHANNELS}','{INBOX}','myInAppMessages'))
          AND NOT EXISTS(SELECT FROM ONLY public."dataSourcesRolesResources"
                         WHERE "dataSourceKey"='main'
                         AND name IN ('{REQUESTS}','{CHANNELS}','{INBOX}','myInAppMessages')))""")


def initial_shape(query, database):
    row = pg_read(query, transaction(f"""SELECT jsonb_build_array(
        current_database(), current_setting('server_version_num')::int / 10000 = 17,
        NOT EXISTS(SELECT FROM ONLY public."{CHANNELS}"),
        NOT EXISTS(SELECT FROM ONLY public."{INBOX}"),
        NOT EXISTS(SELECT FROM ONLY public."{SEND_LOGS}"),
        NOT EXISTS(SELECT FROM ONLY public.workflows WHERE enabled IS TRUE OR key='{TRIGGER}'),
        to_regclass('public."{REQUESTS}"') IS NULL,
        NOT EXISTS(SELECT FROM ONLY public.collections WHERE name='{REQUESTS}'),
        {acl_clear()},
        (SELECT count(*)=3 FROM ONLY public."applicationPlugins"
           WHERE enabled IS TRUE AND "packageName" IN
           ('@nocobase/plugin-workflow-notification','@nocobase/plugin-notification-manager',
            '@nocobase/plugin-notification-in-app-message')))"""))
    require(exact(row, [database, True, True, True, True, True, True, True, True, True]),
            'admission needs empty in-app store, no provider/active workflow and no scratch ACL override')


def baseline_sql(owner, peer):
    for who in (owner, peer):
        require(type(who) is int and who == safe_account(who), 'invalid pre-arm control recipient')
    require(owner != peer, 'control recipients coincide')
    # Only two unrelated pre-arm fixtures. This never creates the tested UUID.
    controls = ",".join(f"""('{uid}',{who},'{CHANNEL}','{CONTROL_TITLE}','{CONTROL_BODY}',
                  'unread',1,'{{}}'::json,clock_timestamp(),clock_timestamp())"""
                  for uid, who in zip(CONTROL_IDS, (owner, peer), strict=True))
    return f"""BEGIN; SET LOCAL statement_timeout='3s'; SET LOCAL search_path=pg_catalog;
      INSERT INTO public."{INBOX}"
      (id,"userId","channelName",title,content,status,"receiveTimestamp",options,"createdAt","updatedAt")
      VALUES {controls}; COMMIT;"""


def state_sql(owner, peer, *, before_setup=False):
    for who in (owner, peer):
        require(type(who) is int and who == safe_account(who), 'invalid scoped snapshot principal')
    role_identity = (f"""(SELECT coalesce(jsonb_agg(jsonb_build_array(uid,roles,departments) ORDER BY uid),'[]'::jsonb)
          FROM (SELECT u.id AS uid, ARRAY(SELECT r."roleName" FROM ONLY public."rolesUsers" r
                WHERE r."userId"=u.id ORDER BY r."roleName" LIMIT 5) AS roles,
                (SELECT count(*) FROM ONLY public."departmentsUsers" d WHERE d."userId"=u.id) departments
                FROM ONLY public.users u WHERE u.id IN ({owner},{peer})
                AND u.username IN ('ciPreReviewAssignee','ciPreReviewOther')) s)""")
    fingerprints = ','.join(f"""'{table}',(SELECT jsonb_build_array(count(*),encode(sha256(
                    convert_to(coalesce(jsonb_agg(j ORDER BY j)::text,'[]'),'UTF8')),'hex'))
           FROM (SELECT to_jsonb(t) AS j FROM ONLY public."{table}" t LIMIT 129) w)""" for table in UNAFFECTED)
    items = {REQUESTS: "'[]'::jsonb" if before_setup else bounded_rows(REQUESTS),
             CHANNELS: bounded_rows(CHANNELS, 'name'),
             'workflows': bounded_rows('workflows', columns='id,key,type,enabled,current,sync,config'),
             **{t: bounded_rows(t) for t in HIST},
             'db': 'current_database()', 'pg17': "(current_setting('server_version_num')::int / 10000 = 17)",
             'scratchClear': acl_clear(), 'recipientRoles': role_identity,
             'prior': 'jsonb_build_object(' + fingerprints + ')'}
    return transaction('SELECT jsonb_build_object(' + ','.join(f"'{k}',{v}" for k, v in items.items()) + ')')


def snapshot(query, database, owner, peer, *, before_setup=False):
    state = pg_read(query, state_sql(owner, peer, before_setup=before_setup))
    require(type(state) is dict and state.keys() == KEYS and state['db'] == database and state['pg17'] is True
            and state['scratchClear'] is True
            and exact(state['recipientRoles'], [[who, [ROLE], 0] for who in sorted((owner, peer))]),
            'wrong synthetic database, persistent roles or effective scratch ACL')
    for table in (REQUESTS, CHANNELS, 'workflows', *HIST):
        data = state[table]
        key = 'name' if table == CHANNELS else 'id'
        require(type(data) is list and len(data) < 20 and all(type(row) is dict and key in row for row in data),
                'incomplete inventory')
        lookup = [ident(table, row) for row in data]
        require(len(set(lookup)) == len(lookup), 'duplicate inventory identity')
    fingerprints = state['prior']
    require(type(fingerprints) is dict and fingerprints.keys() == set(UNAFFECTED)
            and all(type(v) is list and len(v) == 2 and type(v[0]) is int and 0 <= v[0] <= 128
                    and type(v[1]) is str and re.fullmatch('[a-f0-9]{64}', v[1]) for v in fingerprints.values()),
            'scaled or malformed unrelated inventory')
    return state


def ident(table, row):
    if table == CHANNELS:
        require(type(row.get('name')) is str and bool(row['name']), 'missing channel identity')
        return row['name']
    if table in (INBOX, SEND_LOGS):
        require(type(row) is dict and uuid4(row.get('id')), 'noncanonical native message/log ID')
        return row['id']
    return key_of(row)


def table_delta(table, before, after, max_added):
    original = {ident(table, row): row for row in before[table]}
    current = {ident(table, row): row for row in after[table]}
    require(len(original) == len(before[table]) and len(current) == len(after[table])
            and all(exact(current.get(i), row) for i, row in original.items())
            and 0 <= len(current) - len(original) <= max_added,
            'prior rows changed or unexpected duplicate/replayed delivery')
    return [row for i, row in current.items() if i not in original]


def no_other(before, after, exceptions=()):
    require(all(exact(before[key], after[key]) for key in KEYS - set(exceptions)),
            'an unrelated native source, graph, channel, message or ACL changed')


def source_row(item, key, state):
    require(key_of(item) == key and set(item) - AUDIT == {'id', 'state'} and item['state'] == state,
            'incorrect physical or API review request')
    return item


def mail_shape(saved, *, uuid, owner, status, control=False):
    require(type(saved) is dict and set(saved) == MAIL_FIELDS and saved['id'] == uuid and uuid4(uuid)
            and safe_account(saved['userId']) == owner and saved['channelName'] == CHANNEL
            and saved['title'] == (CONTROL_TITLE if control else TITLE)
            and saved['content'] == (CONTROL_BODY if control else CONTENT)
            and saved['status'] == status and exact(saved['options'], {})
            and native_id(saved['receiveTimestamp']) and type(saved['createdAt']) is str
            and type(saved['updatedAt']) is str, 'wrong exact persisted in-app message, receiver, payload or state')
    return saved


def owned_list(client, principal, wanted, uuid=None):
    # Fixed stock list and exact UUID filter through the same handler.
    query = {'filter': to_json({'id': {'$eq': uuid}})} if uuid else None
    data = client.data('myInAppMessages:list', principal, query=query)
    require(type(data) is dict and data.keys() == {'messages'} and type(data['messages']) is list
            and len(data['messages']) == len(wanted) < 20, 'unexpected complete caller-owned inbox')
    observed = {}
    for row in data['messages']:
        key = ident(INBOX, row)
        expected = wanted.get(key)
        require(expected is not None and key not in observed, 'caller saw a foreign or duplicate message')
        who, state, control = expected
        mail_shape(row, uuid=key, owner=who, status=state, control=control)
        observed[key] = row
    require(observed.keys() == wanted.keys(), 'caller-owned inbox did not match exact IDs')
    return observed


def active_principal(client, principal, *, owner=None, account=None):
    role = 'root' if owner is None else ROLE
    grant = client.data('roles:check', principal)
    require(type(grant) is dict and grant.get('role') == role and grant.get('allowAll') is (owner is None)
            and grant.get('roleMode') == 'default'
            and (owner is None or grant.get('allowConfigure') is False), 'password bearer is not live in the expected role')
    if owner is not None:
        info = client.data('auth:check', principal)
        require(type(info) is dict and safe_account(info.get('id')) == owner and info.get('username') == account,
                'active native principal is not the exact existing synthetic reviewer')


def check_workflow(client, root, key, job_node, owner, enabled):
    saved = client.data('workflows:get', root, query={'filterByTk': key})
    require(key_of(saved) == key and same_values(saved, trigger() | {'enabled': enabled, 'current': True}),
            'saved workflow is not exact in-app-only async create mode')
    nodes = client.data(f'workflows/{key}/nodes:list', root, query={'page': 1, 'pageSize': 5})
    actual = nodes[0]
    require(key_of(actual) == job_node and native_id(actual.get('workflowId')) == key
            and same_values(actual, node(owner) | {'upstreamId': None, 'downstreamId': None, 'branchIndex': None}),
            'saved notification node, receiver or exact topology differs')


def enabled_exact(state, key=None):
    active = [row for row in state['workflows'] if row.get('enabled') is True]
    require(len(active) == (1 if key else 0) and (not key or key_of(active[0]) == key),
            'unrelated workflow armed or configured revision not active')


def correlated(before, after, workflow, job_node, request, owner):
    no_other(before, after, HIST)
    additions = [table_delta(table, before, after, 1) for table in HIST]
    run, job, sent, message = [data[0] if data else None for data in additions]
    if run is not None:
        require(native_id(run.get('workflowId')) == workflow and run.get('key') == TRIGGER
                and type(run.get('context')) is dict and run['context'].keys() == {'data'}
                and (run.get('status') is None or type(run['status']) is int and run['status'] in (0, 1)),
                'foreign, failed or malformed native execution')
        source_row(run['context']['data'], key_of(request), BLOCKED)
    if job is not None:
        require(run is not None and native_id(job.get('executionId')) == key_of(run)
                and native_id(job.get('nodeId')) == job_node and job.get('nodeKey') == NODE
                and 'upstreamId' in job and job['upstreamId'] is None
                and type(job.get('status')) is int and job['status'] in (0, 1),
                'foreign or failed notification job')
        if job['status'] == 1:
            require(exact(job.get('result'), {'status': 'success', 'triggerFrom': 'workflow',
                                             'channelName': CHANNEL, 'queued': False}),
                    'stock job did not use native direct in-app delivery')
    if sent is not None:
        require(same_values(sent, {'channelName': CHANNEL, 'channelTitle': CHANNEL_TITLE,
                                   'triggerFrom': 'workflow', 'notificationType': CHANNEL_TYPE,
                                   'status': 'success', 'reason': None})
                and exact(sent.get('message'), {k: v for k, v in node(owner)['config'].items() if k != 'ignoreFail'}),
                'send log not from fixed private in-app workflow and exact literal receiver')
    if message is not None:
        require(message['id'] not in CONTROL_IDS, 'baseline control could be mistaken for a native delivery')
        mail_shape(message, uuid=message['id'], owner=owner, status='unread')
    if run is not None and run['status'] == 1:
        require(job is not None and job['status'] == 1 and sent is not None and message is not None,
                'terminal status without exactly one committed native receipt and send log')
        return message
    return None


def marked(before, after, message, owner):
    no_other(before, after, (INBOX,))
    uid = message['id']
    def unrelated(state):
        return [r for r in state[INBOX] if r['id'] != uid]
    require(exact(unrelated(before), unrelated(after)), 'mark-read altered a prior inbox row')
    old = [r for r in before[INBOX] if r['id'] == uid]
    new = [r for r in after[INBOX] if r['id'] == uid]
    require(len(old) == len(new) == 1 and exact(old[0], message) and old[0]['status'] == 'unread',
            'read mark lost or duplicated the original receipt')
    saved = mail_shape(new[0], uuid=uid, owner=owner, status='read')
    require(exact({k: v for k, v in saved.items() if k != 'updatedAt'},
                  {k: v for k, v in (message | {'status': 'read'}).items() if k != 'updatedAt'}),
            'authorized mark changed more than exact read state and update timestamp')
    return saved


def settle(take, expected):
    # Bound the "no extra delivery" observation, not an exactly-once claim.
    until = time.monotonic() + 1.2
    while True:
        no_other(expected, take())
        if time.monotonic() >= until:
            return
        time.sleep(.15)


def exercise(client, query, database, root, synthetic):
    """Run only from the already verified disposable PRE workbook harness."""
    require(type(database) is str and SCRATCH_DB.fullmatch(database) and type(synthetic) is tuple
            and len(synthetic) == 2 and all(type(row) is tuple and len(row) == 2 for row in synthetic),
            'not the owned temporary PostgreSQL fixture or prior synthetic accounts')
    (owner_raw, reviewer), (peer_raw, peer) = synthetic
    owner, other = safe_account(owner_raw), safe_account(peer_raw)
    require(owner != other and type(root) is dict and root.get('role') == 'root'
            and type(reviewer) is dict and type(peer) is dict
            and reviewer.get('role') == peer.get('role') == ROLE
            and len({p.get('token') for p in (root, reviewer, peer)}) == 3, 'not two distinct same-role live bearers')

    def live():
        active_principal(client, root)
        active_principal(client, reviewer, owner=owner, account='ciPreReviewAssignee')
        active_principal(client, peer, owner=other, account='ciPreReviewOther')

    live()
    initial_shape(query, database)
    data = client.data
    take = lambda: snapshot(query, database, owner, other)
    before_setup = snapshot(query, database, owner, other, before_setup=True)
    declared = collection()
    data('collections:apply', root, values=declared, status=(200, 201))
    saved = data('collections:get', root, query=[('filterByTk', REQUESTS), ('appends[]', 'fields')])
    require(same_values(saved, {k: v for k, v in declared.items() if k != 'fields'})
            and type(saved.get('fields')) is list
            and len([f for f in saved['fields'] if same_values(f, declared['fields'][0])]) == 1,
            'wrong stock scratch request field')
    initial = take()
    enabled_exact(initial)
    no_other(before_setup, initial)
    require(not any(initial[t] for t in (REQUESTS, CHANNELS, INBOX, SEND_LOGS)), 'nonempty private starting inventory')
    require(same_values(data(CHANNELS + ':create', root, values=channel(), status=(200, 201)), channel())
            and same_values(data(CHANNELS + ':get', root, query={'filterByTk': CHANNEL}), channel()),
            'native in-app-only channel readback differs')
    # These are unrelated, fixed pre-existing control rows only. No SQL
    # mutations thereafter; do not call any stock send/test action.
    for principal in (None, peer):
        data(CHANNELS + ':get', principal, query={'filterByTk': CHANNEL}, status=(401, 403))
    query(baseline_sql(owner, other))
    base = take()
    no_other(initial, base, (INBOX, CHANNELS))
    require(len(base[CHANNELS]) == 1 and same_values(base[CHANNELS][0], channel())
            and base[CHANNELS][0].get('meta') is None
            and {msg['id'] for msg in base[INBOX]} == set(CONTROL_IDS), 'expected one private provider and two controls')
    controls = {row['id']: row for row in base[INBOX]}
    for uid, user in zip(CONTROL_IDS, (owner, other), strict=True):
        mail_shape(controls[uid], uuid=uid, owner=user, status='unread', control=True)
    own_control = {CONTROL_IDS[0]: (owner, 'unread', True)}
    other_control = {CONTROL_IDS[1]: (other, 'unread', True)}
    owned_list(client, reviewer, own_control)
    owned_list(client, peer, other_control)
    work = key_of(data('workflows:create', root, values=trigger(), status=(200, 201)))
    vertex = key_of(data(f'workflows/{work}/nodes:create', root, values=node(owner), status=(200, 201)))
    check_workflow(client, root, work, vertex, owner, False)
    pre = take()
    enabled_exact(pre)
    no_other(base, pre, ('workflows',))
    require(len(table_delta('workflows', base, pre, 1)) == 1, 'unexpected competing configured workflow')

    try:
        data('workflows:update', root, query={'filterByTk': work}, values={'enabled': True})
        check_workflow(client, root, work, vertex, owner, True)
        armed = take()
        enabled_exact(armed, work)
        no_other(pre, armed, ('workflows',))

        # Native record is deliberately not eligible. Confirm a real update
        # into the triggering state cannot fire a create-only workflow.
        create = REQUESTS + ':create'
        update = REQUESTS + ':update'
        decoy = key_of(data(create, root, values={'state': DRAFT}, status=(200, 201)))
        source_row(data(REQUESTS + ':get', root, query={'filterByTk': decoy}), decoy, DRAFT)
        drafted = take()
        no_other(armed, drafted, (REQUESTS,))
        added = table_delta(REQUESTS, armed, drafted, 1)
        require(len(added) == 1, 'draft not written as exact unrelated control')
        old = source_row(added[0], decoy, DRAFT)
        settle(take, drafted)
        data(update, root, query={'filterByTk': decoy}, values={'state': BLOCKED})
        source_row(data(REQUESTS + ':get', root, query={'filterByTk': decoy}), decoy, BLOCKED)
        after_update = take()
        no_other(armed, after_update, (REQUESTS,))
        require(len(after_update[REQUESTS]) == 1, 'draft update created another request')
        updated = source_row(after_update[REQUESTS][0], decoy, BLOCKED)
        require(exact({k: v for k, v in updated.items() if k not in {'updatedAt', 'updatedById'}},
                      {k: v for k, v in (old | {'state': BLOCKED}).items() if k not in {'updatedAt', 'updatedById'}}),
                'negative native update changed anything beyond its state')
        # No other request writers; guest and an actually logged-in same-role
        # peer must not be admitted to the admin-only scratch source.
        for principal in (None, peer):
            data(create, principal, values={'state': DRAFT}, status=(401, 403))
        settle(take, after_update)
        print('PROC-01: native nonmatching create and later blocked-state update produced no delivery; scratch create controls denied',
              flush=True)

        positive = key_of(data(create, root, values={'state': BLOCKED}, status=(200, 201)))
        require(positive != decoy and client.positive_attempts == 1, 'one distinct matching native create was not observed')
        source_row(data(REQUESTS + ':get', root, query={'filterByTk': positive}), positive, BLOCKED)
        observed = take()
        added = table_delta(REQUESTS, after_update, observed, 1)
        require(len(added) == 1, 'expected exactly one new positive source row')
        request = source_row(added[0], positive, BLOCKED)
        expected = after_update | {REQUESTS: observed[REQUESTS]}
        until = time.monotonic() + 12
        while True:
            receipt = correlated(expected, observed, work, vertex, request, owner)
            if receipt is not None:
                break
            require(time.monotonic() < until, 'no complete native workflow/log/message within deadline; do not replay')
            time.sleep(.12)
            observed = take()
        uid = receipt['id']
        mine = {uid: (owner, 'unread', False)}
        owned_list(client, reviewer, own_control | mine)
        owned_list(client, reviewer, mine, uuid=uid)
        owned_list(client, peer, other_control)
        owned_list(client, peer, {}, uuid=uid)
        filtered = {'filter': to_json({'id': {'$eq': uid}})}
        for query_arg in (None, filtered):
            data('myInAppMessages:list', query=query_arg, status=(401, 403))
        mark = INBOX + ':updateMyOwn'
        key = {'filterByTk': uid}
        data(mark, query=key, values={'status': 'read'}, status=(401, 403))
        peer_result = data(mark, peer, query=key, values={'status': 'read'})
        require(exact(peer_result, []), 'peer 200 mark must be an exact empty native update')
        settle(take, observed)
        owned_list(client, reviewer, mine, uuid=uid)
        print('PROC-01: async stock job and send log matched exactly one committed unread UUID; peer HTTP 200 mark was an unchanged no-op and guest was denied',
              flush=True)

        reply = data(mark, reviewer, query=key, values={'status': 'read'})
        require(type(reply) is list and len(reply) == 1, 'mark-own did not return exactly the owned receipt')
        mail_shape(reply[0], uuid=uid, owner=owner, status='read')
        final = take()
        marked(observed, final, receipt, owner)
        read = {uid: (owner, 'read', False)}
        owned_list(client, reviewer, own_control | read)
        owned_list(client, reviewer, read, uuid=uid)
        owned_list(client, peer, other_control)
        owned_list(client, peer, {}, uuid=uid)
        live()
        settle(take, final)
    finally:
        data('workflows:update', root, query={'filterByTk': work}, values={'enabled': False})
        check_workflow(client, root, work, vertex, owner, False)
        off = take()
        enabled_exact(off)
    no_other(final, off, ('workflows',))
    require(exact(off['workflows'], pre['workflows']), 'disarm changed the prior workflow inventory')
    print('PROC-01: native reviewer marked only own UUID; all prior rows and ACL unchanged; exact stock revision disarmed',
          flush=True)
