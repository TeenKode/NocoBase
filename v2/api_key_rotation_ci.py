"""Disposable stock HTTPS key-rotation evidence. No keys in files, CLI, SQL, or logs."""
from datetime import datetime, timedelta, timezone
import http.client
import json
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request

import catalog_role_retirement_ci as acl
import password_session_ci as sessions
import site_selection_ci as sites


BASE = 'https://127.0.0.1:18443/api/'
DB = re.compile(r'otkrytie_ci_key_[0-9a-f]{16}')
OWNER = 'school_api_key_rotation_ci'
ROLE = 'schoolCatalogReader'
ISSUER = 'admin'  # Stock protected root membership is not writable after startup.
LABELS = ('ci-synthetic-rotation-old', 'ci-synthetic-rotation-replacement')
TTL = '1d'  # Actual finite stock UI option, same scope and duration for both.
DAY_MS = 86_400_000
PAGE = {'page': 1, 'pageSize': 32, 'sort': 'id'}
LIMIT = 128 * 1024
KEY_FIELDS = ('id', 'name', 'createdById', 'roleName', 'expiresIn', 'createdAt')
GET_ACTIONS = ('roles:check', 'auth:check', 'apiKeys:list', 'schoolSites:list', 'schoolSites:get')
POST_ACTIONS = ('auth:signIn', 'users:create', 'apiKeys:create', 'apiKeys:destroy', 'schoolSites:export')
SAFE_REALM = ('Синтетическая площадка', 'Закрытая площадка')
HOSTED_PASSWORD = re.compile(r'Тест #= [0-9a-f]{48}')
INVENTORIES = {
    'roles': ('roles', 'name'), 'membership': ('rolesUsers', '"userId","roleName"'),
    'departments': ('departmentsUsers', '"userId","departmentId"'),
    'grants': ('dataSourcesRolesResources', 'id'),
    'grant_actions': ('dataSourcesRolesResourcesActions', 'id'),
    'grant_scopes': ('dataSourcesRolesResourcesScopes', 'id'),
    'source_roles': ('dataSourcesRoles', '"dataSourceKey","roleName"'),
    'legacy_grants': ('rolesResources', 'id'), 'legacy_actions': ('rolesResourcesActions', 'id'),
    'routes': ('desktopRoutes', 'id'), 'settings': ('systemSettings', 'id'),
    'tasks': ('asyncTasks', 'id'), 'workflows': ('workflows', 'id'),
}


def require(ok, reason):
    if not ok:
        raise ValueError('API key rotation: ' + reason)


class Wire:
    """Only the separately owned TLS gateway constructs this client."""
    def __init__(self, opener):
        self.opener = opener
        self.private = []

    def remember(self, secret, *, password=False):
        require(type(secret) is str and 16 <= len(secret) <= 4096 and
                (re.fullmatch(r'[A-Za-z0-9_.-]+', secret) or password and HOSTED_PASSWORD.fullmatch(secret)),
                'invalid private fixture credential')
        self.private.append(secret)
        return secret

    def request(self, path, *, status=(200,), token=None, role=None, query=(), values=None):
        name = path.removeprefix('/api/')
        require(path == '/api/' + name and role in (None, 'root', ISSUER) and (role is None or token)
                and (name in GET_ACTIONS and values is None or name in POST_ACTIONS and values is not None),
                'unexpected fixed request')
        if name.startswith('apiKeys:'):
            require(role == ISSUER and bool(token), 'native key management must use its owner admin session')
        if name == 'apiKeys:destroy':
            require(type(query) is dict and query.keys() == {'filterByTk'}
                    and exact_id(query['filterByTk']) and type(values) is dict and not values,
                    'not one exact owned stock retirement request')
        url = BASE + name + ('?' + urllib.parse.urlencode(query) if query else '')
        headers = {'Accept': 'text/event-stream', 'X-Authenticator': 'basic', 'X-Locale': 'en-US',
                   'X-Data-Source': 'main'}
        if token is not None:
            headers['Authorization'] = 'Bearer ' + token
        if role is not None:
            headers['X-Role'] = role
        payload = None
        if values is not None:
            headers['Content-Type'] = 'application/json'
            payload = json.dumps(values, ensure_ascii=True, allow_nan=False).encode('ascii')
        request = urllib.request.Request(url, data=payload, headers=headers, method='GET' if payload is None else 'POST')
        try:
            try:
                response = self.opener.open(request, timeout=10)
            except urllib.error.HTTPError as exc:
                response = exc
            with response:
                raw = response.read(LIMIT + 1)
                require(type(response.status) is int and 100 <= response.status <= 599, 'invalid native status')
                require(response.status in status, 'unexpected native ' + name + ' HTTP ' +
                        str(response.status) + '; no retry')
                require(response.geturl() == url and len(raw) <= LIMIT and
                        not any(k in response.headers for k in ('Location', 'Content-Location', 'X-New-Token')),
                        'unexpected native route, renewal or response; no retry')
                return response.status, response.headers, raw
        except (http.client.HTTPException, OSError):
            raise ValueError('API key rotation: native response unavailable; no retry') from None

    def reply(self, name, *, status=(200,), credential=None, **options):
        observed, hdr, raw = self.request('/api/' + name, status=status, **options)
        require(len(hdr.get_all('Content-Type', ())) == 1 and hdr.get_content_type() == 'application/json'
                and 'Content-Disposition' not in hdr and
                (credential == 'session' and observed == 200 or 'Set-Cookie' not in hdr),
                'unexpected native media or session replacement')
        if credential != 'session':
            require(all(value not in str(hdr) for value in self.private), 'unexpected credential in headers')
        document = sessions.document(raw, LIMIT + 1)
        require(type(document) is dict, 'invalid native envelope')
        visible = document
        if credential:
            visible = sessions.data(document)
            require(type(visible) is dict and visible.keys() ==
                    ({'token', 'user'} if credential == 'session' else {'token'}),
                    'unexpected native issuance envelope')
            visible = {k: v for k, v in visible.items() if k != 'token'}
        evidence = json.dumps(visible, ensure_ascii=False)
        require(sessions.safe_fields(visible) and all(value not in evidence for value in self.private),
                'unexpected credential in native reply')
        return observed, document

    def login(self, account, password):
        _, reply = self.reply('auth:signIn', values={'account': account, 'password': password}, credential='session')
        data = sessions.data(reply)
        return self.remember(data['token']), sites.identity(data['user'].get('id'))

    def issue(self, owner, label):
        require(type(label) is str and label in LABELS, 'unreviewed issuance label')
        _, reply = self.reply('apiKeys:create', token=owner, role=ISSUER, credential='key',
                              values={'name': label, 'role': {'name': ROLE}, 'expiresIn': TTL}, status=(200, 201))
        # Treat both server-generated secrets as opaque and compare only in memory.
        value = sessions.data(reply)['token']
        require(type(value) is str and value not in self.private, 'native key issuance was not distinct')
        return self.remember(value)


def exact_id(value):
    require(type(value) is str and sites.identity(value) == value, 'expected exact projected string identity')
    return value


def expected_key(row):
    require(type(row) is dict and row.keys() == set(KEY_FIELDS)
            and row['name'] in LABELS and row['roleName'] == ROLE and row['expiresIn'] == TTL
            and type(row['createdAt']) is str and re.fullmatch(
                r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z', row['createdAt']),
            'wrong or overbroad stock key metadata')
    try:
        parsed = datetime.fromisoformat(row['createdAt'].replace('Z', '+00:00'))
        stamp = (parsed - datetime(1970, 1, 1, tzinfo=timezone.utc)) // timedelta(milliseconds=1)
    except (ValueError, OverflowError):
        raise ValueError('API key rotation: invalid native issue time') from None
    require(sessions.instant(stamp), 'missing native issue time')
    return sites.identity(row['id']), sites.identity(row['createdById']), row['name'], stamp


def key_inventory(rows, owner):
    require(type(rows) is list and len(rows) <= 2, 'unexpected or incomplete owned key inventory')
    parsed = {}
    for row in rows:
        key, creator, label, created = expected_key(row)
        require(creator == owner and key not in parsed and label not in {r[0] for r in parsed.values()},
                'ambiguous key name, exact ID, or owner')
        parsed[key] = (label, created)
    return parsed


def counted(reply):
    require(type(reply) is dict and reply.keys() == {'data', 'meta'} and type(reply['data']) is list
            and len(reply['data']) < PAGE['pageSize'] and sites.exact(reply['meta'], {
                'page': 1, 'pageSize': PAGE['pageSize'], 'count': len(reply['data']),
                'totalPage': int(bool(reply['data']))}), 'unproven complete native page')
    return reply['data']


def key_list(client, session, owner):
    _, reply = client.reply('apiKeys:list', token=session, role=ISSUER, query=(
        *PAGE.items(), *(('fields[]', field) for field in KEY_FIELDS)))
    return key_inventory(counted(reply), owner)


class RetireOnce:
    def __init__(self):
        self.used = False

    def run(self, client, session, observed, requested, expected):
        require(not self.used, 'retirement already attempted; no replay')
        require(type(requested) is str and sites.identity(requested) == requested
                and type(expected) is dict and len(expected) == 2 and type(observed) is dict and observed == expected
                and all(type(pk) is str and sites.identity(pk) == pk and type(value) is tuple
                        and len(value) == 2 and type(value[0]) is str and value[0] in LABELS
                        and sessions.instant(value[1]) for pk, value in expected.items())
                and requested in expected and expected[requested][0] == LABELS[0]
                and {value[0] for value in expected.values()} == set(LABELS)
                and expected[requested][1] < max(value[1] for value in expected.values()),
                'invalid or ambiguous exact old key selection; no request')
        self.used = True  # Consume before request; no fallback even on uncertain transport.
        _, reply = client.reply('apiKeys:destroy', token=session, role=ISSUER,
                                query={'filterByTk': requested}, values={})
        count = sessions.data(reply)
        require(type(count) is int and count == 1, 'native retirement did not acknowledge one row; no replay')


def footprint(table, order, *, cap=512):
    require(type(table) is str and re.fullmatch(r'[A-Za-z][A-Za-z0-9]*', table), 'invalid fixture table name')
    # Fixed synthetic inventory only; no raw row/blob in the returned proof.
    return f"""(SELECT jsonb_build_array(count(*), encode(sha256(convert_to(coalesce(
       string_agg(to_jsonb(s)::text,E'\\n' ORDER BY to_jsonb(s)::text COLLATE "C"),''),'UTF8')),'hex'))
       FROM (SELECT * FROM ONLY public."{table}" ORDER BY {order} LIMIT {cap+1}) s)"""


def snapshot_sql(names):
    require(type(names) is tuple and 1 <= len(names) <= 96 and len(set(names)) == len(names)
            and all(type(n) is str and re.fullmatch(r'school[A-Z][A-Za-z0-9]*', n) for n in names),
            'unreviewed school inventory')
    inventory = ',\n'.join(f"('{name}',{footprint(table, order)})" for name, (table, order) in
                          (INVENTORIES | {n: (n, 'id') for n in names}).items())
    # Explicit projections: never read token/password values or denylist rows.
    return f"""BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL timezone='UTC';
SELECT jsonb_build_object(
 'db', current_database(), 'clock',floor(extract(epoch FROM clock_timestamp())*1000)::bigint,
 'key_count',(SELECT count(*) FROM ONLY public."apiKeys"),
 'quiet_workflows', NOT EXISTS (SELECT 1 FROM ONLY public.workflows WHERE enabled IS TRUE),
 'blocked_count',(SELECT count(*) FROM ONLY public."tokenBlacklist"),
 'keys', (SELECT coalesce(jsonb_agg(jsonb_build_object('id',id::text,'name',name,
    'createdById',"createdById"::text,'roleName',"roleName",'expiresIn',"expiresIn",
    'createdAt',to_char("createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')) ORDER BY id),'[]'::jsonb)
    FROM (SELECT id,name,"createdById","roleName","expiresIn","createdAt"
         FROM ONLY public."apiKeys" ORDER BY id LIMIT 3) k),
 'subjects', (SELECT coalesce(jsonb_agg(jsonb_build_array(id::text,username,"passwordChangeTz",
     "mainDepartmentId"::text) ORDER BY id),'[]'::jsonb)
     FROM (SELECT id,username,"passwordChangeTz","mainDepartmentId" FROM ONLY public.users ORDER BY id LIMIT 513) u),
 'owner_roles', (SELECT coalesce(jsonb_agg(r."roleName" ORDER BY r."roleName"),'[]'::jsonb)
     FROM ONLY public."rolesUsers" r JOIN ONLY public.users u ON u.id=r."userId" WHERE u.username='{OWNER}'),
 'owner_departments', (SELECT count(*) FROM ONLY public."departmentsUsers" d
     JOIN ONLY public.users u ON u.id=d."userId" WHERE u.username='{OWNER}'),
 'sessions', (SELECT coalesce(jsonb_agg(jsonb_build_array("userId"::text,jti::text,
    "issuedTime","signInTime",authenticator) ORDER BY "userId",jti),'[]'::jsonb)
    FROM (SELECT "userId",jti,"issuedTime","signInTime",authenticator
         FROM ONLY public."issuedTokens" ORDER BY "userId",jti LIMIT 513) i),
 'state',(SELECT jsonb_object_agg(name, witness) FROM (VALUES {inventory}) v(name,witness))
);
COMMIT;"""


def observe(query, database, names):
    require(type(database) is str and DB.fullmatch(database), 'unexpected credential rehearsal database')
    doc = sessions.document(query(snapshot_sql(names)), LIMIT)
    require(type(doc) is dict and doc.keys() == {'db', 'clock', 'keys', 'key_count', 'blocked_count', 'subjects',
            'owner_roles', 'owner_departments', 'sessions', 'state', 'quiet_workflows'}
            and doc['db'] == database and sessions.instant(doc['clock']) and doc['quiet_workflows'] is True
            and all(type(doc[key]) is int and 0 <= doc[key] <= 2 for key in ('key_count', 'blocked_count'))
            and type(doc['keys']) is list and doc['key_count'] == len(doc['keys'])
            and all(type(doc[k]) is list and 0 < len(doc[k]) <= 512 for k in ('subjects', 'sessions'))
            and type(doc['state']) is dict and doc['state'].keys() == INVENTORIES.keys() | set(names)
            and all(type(v) is list and len(v) == 2 and type(v[0]) is int and 0 <= v[0] <= 512
                    and type(v[1]) is str and re.fullmatch(r'[0-9a-f]{64}', v[1]) for v in doc['state'].values()),
            'unproved bounded scratch metadata')
    return doc


def unchanged(before, after, *, keys, blocked):
    require(after['clock'] >= before['clock'] and type(after['key_count']) is int
            and type(after['blocked_count']) is int and after['key_count'] == keys and after['blocked_count'] == blocked
            and sites.exact({k: v for k, v in before.items() if k not in ('clock', 'keys', 'key_count', 'blocked_count')},
                            {k: v for k, v in after.items() if k not in ('clock', 'keys', 'key_count', 'blocked_count')}),
            'unrelated role, session, ACL or school data changed')


def one_second_later(read_clock, old_created):
    target = (old_created // 1000 + 2) * 1000
    until = time.monotonic() + 5
    while time.monotonic() < until:
        now = read_clock()
        if now >= target:
            return now
        time.sleep(.08)
    raise ValueError('API key rotation: second independent issuance clock not observed')


def deny(reply, code=None):
    require(reply.keys() == {'errors'} and type(reply['errors']) is list and len(reply['errors']) == 1
            and type(reply['errors'][0]) is dict, 'denial supplied data')
    error = reply['errors'][0]
    require({'message'} <= error.keys() <= {'message', 'code', 'title'} and error.get('code') == code
            and all(type(v) is str and 0 < len(v) < 300 for v in error.values()), 'wrong native denial reason')


def clock(query, database):
    sql = ("SELECT jsonb_build_array(current_database(),"
           "floor(extract(epoch FROM clock_timestamp())*1000)::bigint);")
    doc = sessions.document(query(sql), 512)
    require(type(doc) is list and len(doc) == 2 and doc[0] == database and sessions.instant(doc[1]),
            'unexpected stock clock witness')
    return doc[1]


def password_scope(client, token, role):
    _, reply = client.reply('roles:check', token=token, role=role)
    if role == 'root':
        acl.role_grant(reply, 'root')
    else:
        grant = sites.at(reply, 'data')
        require(role == ISSUER and type(grant) is dict and grant.get('role') == ISSUER
                and grant.get('roleMode') == 'default' and grant.get('allowAll') is False
                and grant.get('allowConfigure') is True, 'wrong stock owner administration role')
    return client.reply('auth:check', token=token, role=role)[1]


def scoped(client, key, public, private):
    _, reply = client.reply('roles:check', token=key)  # Deliberately no X-Role.
    acl.role_grant(reply, ROLE)
    _, reply = client.reply('schoolSites:list', token=key, query=PAGE)
    rows = counted(reply)
    require(len(rows) == 1, 'API key did not have only the known visible site')
    acl.projections(public, rows[0])
    _, reply = client.reply('schoolSites:get', token=key, query={'filterByTk': sites.identity(public['id'])})
    acl.projections(public, sessions.data(reply))
    status, reply = client.reply('schoolSites:get', token=key, status=(200, 403, 404),
                                 query={'filterByTk': sites.identity(private['id'])})
    if status == 200:
        require(sessions.data(reply) is None, 'API key retrieved the private site')
    else:
        deny(reply)
    _, reply = client.reply('schoolSites:export', token=key, status=(403,), **acl.export_request(public, private))
    deny(reply)
    return rows[0]


def exercise(opener, query, database, holdings, login, guard):
    client = Wire(opener)
    # Run the hard, read-only sink/PG/server admission before any credential is minted.
    guard()
    root, root_id = client.login(login[0], client.remember(login[1], password=True))
    root_before = password_scope(client, root, 'root')
    require(sites.identity(sessions.data(root_before).get('id')) == root_id, 'wrong independent bootstrap principal')
    _, all_sites = client.reply('schoolSites:list', token=root, role='root', query=PAGE)
    catalog = sites.index(counted(all_sites))
    controls = [row for row in catalog.values() if row.get('code') in ('internal', 'closed')]
    known = {row['code']: row for row in controls}
    require(len(controls) == 2 and set(known) == {'internal', 'closed'}, 'known school sites absent or ambiguous')
    public, private = known['internal'], known['closed']
    require((public['title'], private['title']) == SAFE_REALM and public['published'] is True
            and private['published'] is False and sites.identity(public['id']) != sites.identity(private['id']),
            'unproved exact published and private site controls')
    _, reply = client.reply('schoolSites:get', token=root, role='root', query={'filterByTk': sites.identity(private['id'])})
    require(sessions.data(reply) == private, 'root could not read the precise private site')
    acl.positive_export(client, {'token': root, 'role': 'root'}, acl.export_request(public, private),
                        [r['title'] for r in sorted((public, private), key=lambda row: int(row['id']))], client.private)
    empty = observe(query, database, holdings)
    require(empty['key_count'] == empty['blocked_count'] == 0 and empty['owner_roles'] == []
            and all(row[1] != OWNER for row in empty['subjects']), 'fixture already contains owner or key material')

    passwd = client.remember(secrets.token_hex(32))
    _, created = client.reply('users:create', status=(200, 201), token=root, role='root', values={
        'username': OWNER, 'nickname': OWNER, 'email': OWNER + '@example.test', 'password': passwd,
        'roles': [ISSUER, ROLE],
    })
    subject = sites.identity(sessions.data(created).get('id'))
    until = time.monotonic() + 4
    while True:
        state = observe(query, database, holdings)
        rows = [row for row in state['subjects'] if row[:2] == [subject, OWNER]]
        require(len(rows) == 1 and rows[0][3] is None and state['owner_roles'] == [ISSUER, ROLE]
                and type(state['owner_departments']) is int and state['owner_departments'] == 0,
                'owner does not have exactly the expected initial direct memberships')
        cutoff = rows[0][2]
        if cutoff is None or sessions.instant(cutoff) and state['clock'] // 1000 * 1000 >= cutoff:
            break
        require(time.monotonic() < until, 'owner setup clock not established')
        time.sleep(.08)
    owner, owner_id = client.login(OWNER, passwd)
    before_user = password_scope(client, owner, ISSUER)
    baseline = observe(query, database, holdings)
    require(subject == owner_id == sites.identity(sessions.data(before_user).get('id')) and owner != root
            and root_id != owner_id
            and key_list(client, owner, subject) == {} and baseline['blocked_count'] == baseline['key_count'] == 0
            and len([s for s in baseline['sessions'] if s[0] == subject and s[4] == 'basic']) == 1,
            'owner password session or zero key baseline not proved')
    guard()
    before_issue = clock(query, database)
    old = client.issue(owner, LABELS[0])
    first = observe(query, database, holdings)
    one = key_inventory(first['keys'], subject)
    (old_id, (label, created_at)), = one.items()
    require(label == LABELS[0] and before_issue // 1000 <= created_at // 1000 <= first['clock'] // 1000
            and key_list(client, owner, subject) == one, 'first exact owner key metadata not proved')
    unchanged(baseline, first, keys=1, blocked=0)
    one_second_later(lambda: clock(query, database), created_at)
    replacement = client.issue(owner, LABELS[1])
    start = observe(query, database, holdings)
    pair = key_inventory(start['keys'], subject)
    unchanged(baseline, start, keys=2, blocked=0)
    require(old != replacement and pair.get(old_id) == (label, created_at)
            and any(p[0] == LABELS[1] and p[1] // 1000 > created_at // 1000 for p in pair.values())
            and key_list(client, owner, subject) == pair, 'distinct native active owned key metadata not proved')
    # Different keys, same actual reader scope. Native permissions apply to both independently.
    a, b = scoped(client, old, public, private), scoped(client, replacement, public, private)
    require(sites.exact(a, b) and password_scope(client, owner, ISSUER) == before_user, 'preflight principals differed')
    ready = observe(query, database, holdings)
    unchanged(start, ready, keys=2, blocked=0)
    require(key_inventory(ready['keys'], subject) == pair, 'changed owned key selection before retirement')
    guard()
    RetireOnce().run(client, owner, key_list(client, owner, subject), old_id, pair)
    # This must be the very first external observation after the exact stock destroy.
    _, reply = client.reply('schoolSites:list', token=old, query=PAGE, status=(401,))
    deny(reply, 'BLOCKED_TOKEN')
    # Replacement immediately uses its already opened key, not a rotation fallback.
    _, continued = client.reply('schoolSites:list', token=replacement, query=PAGE)
    require(sites.exact(counted(continued), [b]), 'replacement key did not continue')
    after = observe(query, database, holdings)
    unchanged(ready, after, keys=1, blocked=1)
    remaining = {key: row for key, row in pair.items() if key != old_id}
    require(key_inventory(after['keys'], subject) == key_list(client, owner, subject) == remaining
            and after['clock'] - before_issue < 120_000
            and before_issue // 1000 * 1000 + DAY_MS - after['clock'] > 3_600_000,
            'single exact removal or unexpired native retirement not proved')
    require(sites.exact(scoped(client, replacement, public, private), b)
            and password_scope(client, owner, ISSUER) == before_user and password_scope(client, root, 'root') == root_before,
            'replacement scope or unchanged password sessions not proved')
    final = observe(query, database, holdings)
    unchanged(after, final, keys=1, blocked=1)
    require(key_inventory(final['keys'], subject) == remaining, 'stock key metadata changed after readback')
    guard()
    print('SEC API key rotation: both finite native keys had the same narrow site access and no private read/export; '
          'one exact stock-admin owner retirement, first old request BLOCKED_TOKEN, replacement and same password session continued',
          flush=True)
    print('SEC API key rotation: exact metadata-only removal and one denylist count; unrelated native sessions, '
          'role/ACL state and school rows unchanged; no key files or key log evidence', flush=True)
