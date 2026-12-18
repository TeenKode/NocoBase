"""Synthetic HTTPS proof that removing one native catalog membership denies old sessions."""
from dataclasses import dataclass
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import urllib.error
import urllib.parse
import urllib.request

import password_session_ci as sessions
import pre_workbook_ci as workbook
import site_selection_ci as sites


BASE = 'https://127.0.0.1:18443/api/'
DATABASE = 'otkrytie_v2_ci'
ACTOR = 'school_reader_ci'
PEER = 'school_reader_peer_ci'
UPDATE_AUTH_READER = 'school_reader_update_probe_ci'
ROLE = sites.READER
RESOURCE = sites.SITES
REMOVE = f'roles/{ROLE}/users:remove'
REVOKED = 'USER_HAS_NO_ROLES_ERR'
EXPORT_TITLE = 'CI-catalog-role-control'
COLUMN = 'Название площадки'
READ = {'page': 1, 'pageSize': sites.SIZE, 'sort': 'id'}
FIXED = {'auth:signIn', 'auth:check', 'roles:check', 'users:list', 'users:create', REMOVE,
         *(f'{RESOURCE}:{action}' for action in ('list', 'get', 'export'))}
CLOCK_MARGIN_MS = 10_000
UUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')


def require(ok, reason):
    if not ok:
        raise ValueError('Catalog role retirement: ' + reason)


def owned(native):
    require((os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT'),
             os.environ.get('OTKRYTIE_TEST_VERIFY_HTTPS')) == ('true', 'github-hosted', '1')
            and native.BASE == BASE and bool(native.CA), 'not the owned native HTTPS smoke')
    ca = Path(native.CA)
    require(ca == Path(os.environ.get('NOCOBASE_TEST_HTTPS_CA', ''))
            and ca.name == 'replacement.crt' and ca.parent.parent == Path('/opt')
            and re.fullmatch(r'otkrytie-v2-ci\.[A-Za-z0-9]{6}', ca.parent.name),
            'not the owned native HTTPS smoke')


class Native:
    """Use the existing TLS-pinned, no-proxy/no-redirect fixture transport, without cookies."""
    def __init__(self, native):
        owned(native)
        self.opener = native.opener

    def request(self, path, *, status=(200,), token=None, role=None, query=(), values=None):
        name = path.removeprefix('/api/')
        require(path == '/api/' + name and (name in FIXED or re.fullmatch(r'users/[1-9][0-9]{0,18}/roles:list', name)),
                'unexpected native action')
        require(role in (None, 'root', ROLE) and (role is None or bool(token)), 'unexpected request role')
        url = BASE + name + ('?' + urllib.parse.urlencode(query) if query else '')
        hdr = {'Accept': 'application/json', 'X-Authenticator': 'basic', 'X-Locale': 'en-US'}
        if name.startswith(RESOURCE + ':'):
            hdr['X-Data-Source'] = 'main'
        if token is not None:
            hdr['Authorization'] = 'Bearer ' + token
        if role is not None:
            hdr['X-Role'] = role
        if values is not None:
            hdr['Content-Type'] = 'application/json'
        payload = json.dumps(values, ensure_ascii=True, allow_nan=False).encode('ascii') if values is not None else None
        request = urllib.request.Request(url, data=payload, headers=hdr)
        try:
            try:
                response = self.opener.open(request, timeout=12)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                observed, raw = response.status, response.read(workbook.LIMIT + 1)
                require(observed in status and response.geturl() == url and len(raw) <= workbook.LIMIT,
                        'unexpected native status or response; no replay')
                return observed, response.headers, raw
        except (OSError, http.client.HTTPException):
            raise ValueError('Catalog role retirement: native response not observed; no replay') from None


def sql(actor, peer):
    a, b = sites.identity(actor), sites.identity(peer)
    require(a != b, 'synthetic subject identities coincide')
    # The departments plugin uses departmentsUsers to attach inherited roles
    # before ACL. Read only those two actors' membership counts and pointers,
    # the active role-mode setting, precise links and minimal session metadata.
    return f"""BEGIN READ ONLY;
SELECT jsonb_build_object(
 'db', current_database(),
 'clock', floor(extract(epoch FROM pg_catalog.clock_timestamp())*1000)::bigint,
 'bindings', coalesce((SELECT jsonb_agg(jsonb_build_array("userId"::text, "roleName", "default",
     "createdAt", "updatedAt") ORDER BY "userId", "roleName") FROM ONLY public."rolesUsers"), '[]'::jsonb),
 'users', coalesce((SELECT jsonb_agg(jsonb_build_array(id::text, username, "passwordChangeTz",
     "mainDepartmentId"::text) ORDER BY id) FROM ONLY public.users WHERE id IN ({a},{b})), '[]'::jsonb),
 'departments', jsonb_build_array(
     (SELECT count(*) FROM ONLY public."departmentsUsers" WHERE "userId"={a}),
     (SELECT count(*) FROM ONLY public."departmentsUsers" WHERE "userId"={b})),
 'roleMode', coalesce((SELECT jsonb_agg(jsonb_build_array(id::text, "roleMode") ORDER BY id)
     FROM ONLY public."systemSettings"), '[]'::jsonb),
 'issued', coalesce((SELECT jsonb_agg(jsonb_build_array("userId"::text, jti::text, "issuedTime",
     "signInTime", authenticator) ORDER BY "userId", jti) FROM ONLY public."issuedTokens"
     WHERE "userId" IN ({a},{b})), '[]'::jsonb),
 'tasks', coalesce((SELECT jsonb_agg(id::text ORDER BY id) FROM ONLY public."asyncTasks"), '[]'::jsonb));
COMMIT;"""


def pg_query(statement):
    # Fixed database and Unix socket on the owned hosted runner; do not
    # inherit libpq overrides or echo SQL errors or authentication material.
    call = ['sudo', '-n', '-u', 'postgres', '/usr/bin/env', '-i', 'PATH=/usr/bin:/bin', 'LANG=C.UTF-8',
            '/usr/bin/psql', '-XqwAt', '-h', '/var/run/postgresql', '-p', '5432', '-d', DATABASE,
            '-v', 'ON_ERROR_STOP=1']
    try:
        result = subprocess.run(call, input=statement.encode('ascii'), capture_output=True,
                                timeout=6, check=False)
    except (OSError, subprocess.SubprocessError):
        raise ValueError('Catalog role retirement: read-only database evidence unavailable') from None
    require(result.returncode == 0 and not result.stderr, 'read-only database evidence unavailable')
    return result.stdout


@dataclass(frozen=True, repr=False)
class Snapshot:
    now: int
    bindings: dict
    users: dict
    issued: dict
    tasks: tuple
    departments: tuple
    role_mode: tuple


def observe(query, actor, peer, expected_sessions):
    value = sessions.document(query(sql(actor, peer)), 32 * 1024)
    require(isinstance(value, dict) and value.keys() ==
            {'db', 'clock', 'bindings', 'users', 'issued', 'tasks', 'departments', 'roleMode'}
            and value['db'] == DATABASE and sessions.instant(value['clock']), 'wrong native database or clock')
    require(sites.exact(value['departments'], [0, 0]), 'actor or peer has native department membership')
    modes = value['roleMode']
    require(isinstance(modes, list) and len(modes) == 1 and isinstance(modes[0], list) and len(modes[0]) == 2
            and isinstance(modes[0][0], str) and sites.identity(modes[0][0]) == modes[0][0]
            and modes[0][1] in (None, 'default'), 'unexpected native role mode setting')
    require(all(isinstance(value[key], list) and len(value[key]) < sites.SIZE
                for key in ('users', 'bindings', 'issued', 'tasks')), 'unbounded native witness inventory')
    now = value['clock']
    names = {actor: ACTOR, peer: PEER}
    users, bindings, issued = {}, {}, {}
    for row in value['users']:
        require(isinstance(row, list) and len(row) == 4, 'missing native subject witness')
        key, name, cutoff, main_department = row
        require(main_department is None, 'actor or peer has a main-department pointer')
        require(isinstance(key, str) and key in names and name == names[key] and key not in users
                and (cutoff is None or sessions.instant(cutoff) and cutoff <= now), 'changed synthetic subject')
        users[key] = tuple(row[1:])
    require(users.keys() == names.keys(), 'missing native subject witness')
    for row in value['bindings']:
        require(isinstance(row, list) and len(row) == 5 and isinstance(row[0], str) and sites.identity(row[0]) == row[0]
                and isinstance(row[1], str) and re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,63}', row[1])
                and (row[2] is None or type(row[2]) is bool)
                and all(type(field) is str and len(field) <= 40 for field in row[3:]),
                'malformed native membership')
        key = tuple(row[:2])
        require(key not in bindings, 'duplicate native membership')
        bindings[key] = tuple(row[2:])
    valid = {bearer.jti: (key, bearer) for key, bearer in expected_sessions}
    for row in value['issued']:
        require(isinstance(row, list) and len(row) == 5 and isinstance(row[1], str) and row[1] in valid
                and row[1] not in issued, 'unexpected/replaced issued session')
        key, bearer = valid[row[1]]
        require(row[0] == key and row[4] == 'basic' and all(sessions.instant(field) for field in row[2:4])
                and all(bearer.issued_ms <= field < bearer.issued_ms + 1000 and field <= now for field in row[2:4])
                and now + CLOCK_MARGIN_MS < bearer.expires_ms, 'bearer not fresh and live in the native clock')
        issued[row[1]] = tuple(row)
    require(issued.keys() == valid.keys(), 'missing/replaced issued session')
    tasks = value['tasks']
    require(isinstance(tasks, list) and all(isinstance(key, str) and UUID.fullmatch(key) for key in tasks)
            and len(set(tasks)) == len(tasks), 'malformed native export task inventory')
    return Snapshot(now, bindings, users, issued, tuple(tasks), tuple(value['departments']), tuple(modes[0]))


def unchanged(before, after, expected_bindings):
    def rows(bindings):
        return sorted((list(key), list(value)) for key, value in bindings.items())
    require(after.now >= before.now and after.users == before.users and after.issued == before.issued
            and after.tasks == before.tasks and after.departments == before.departments
            and after.role_mode == before.role_mode and sites.exact(rows(after.bindings), rows(expected_bindings)),
            'unproved exact membership change or changed role mode, subjects, sessions or export tasks')


def sole(snapshot, key):
    require({role for subject, role in snapshot.bindings if subject == key} == {ROLE},
            'fixture subject must have exactly the existing catalog reader role')


def role_grant(reply, role):
    details = sites.at(reply, 'data')
    # roles:check supplies the effective setting read by the stock server.
    require(isinstance(details, dict) and details.get('role') == role and details.get('roleMode') == 'default'
            and details.get('allowAll') is (role == 'root')
            and (role == 'root' or details.get('allowConfigure') is False), 'wrong effective role')


def projections(expected, record):
    require(isinstance(record, dict) and record.keys() <= sites.READER_FIELDS
            and sites.identity(record.get('id')) == sites.identity(expected.get('id'))
            and record.get('title') == expected['title'], 'missing, wrong or overbroad reader projection')


def inventory(reply, key):
    require(isinstance(reply, dict) and set(reply) == {'data', 'meta'} and isinstance(reply.get('data'), list),
            'unobserved exact native inventory')
    rows = reply['data']
    require(sites.exact(reply['meta'], {'page': 1, 'pageSize': sites.SIZE, 'count': len(rows),
                                       'totalPage': int(bool(rows))}) and len(rows) < sites.SIZE,
            'incomplete native inventory')
    if key == 'id':
        return sites.index(rows)
    require(all(isinstance(row, dict) and type(row.get(key)) is str for row in rows)
            and len({row[key] for row in rows}) == len(rows), 'invalid native inventory keys')
    return {row[key]: row for row in rows}


def export_request(public, hidden):
    ids = sorted((sites.identity(public['id']), sites.identity(hidden['id'])), key=int)
    return {
        'query': {'title': EXPORT_TITLE, 'sort': 'id', 'filter': json.dumps({'id': {'$in': ids}})},
        'values': {'columns': [{'dataIndex': ['title'], 'title': COLUMN}]},
    }


def positive_export(client, principal, request, titles, private):
    # Community action-export is synchronous (direct XLSX attachment).
    status, hdr, body = client.request('/api/' + RESOURCE + ':export', **principal, **request)
    require(status == 200 and len(hdr.get_all('Content-Type', [])) == 1
            and hdr.get_content_type() == 'application/octet-stream'
            and hdr.get_all('Content-Disposition', []) == ['attachment; filename=' + EXPORT_TITLE + '.xlsx']
            and not any(k in hdr for k in ('Content-Location', 'Location', 'X-New-Token', 'Set-Cookie'))
            and all(marker not in str(hdr) for marker in private), 'stock export was not the expected synchronous attachment')
    try:
        workbook.check_workbook(body, [(COLUMN,), *((title,) for title in titles)])
    except ValueError:
        raise ValueError('Catalog role retirement: wrong or invalid native workbook; no replay') from None


def remove_once(client, root, actor, private):
    status, hdr, body = client.request('/api/' + REMOVE, values=[actor], status=(200, 204), **root)
    require(not any(k in hdr for k in ('Content-Disposition', 'Content-Location', 'Location', 'X-New-Token', 'Set-Cookie'))
            and all(marker not in str(hdr) for marker in private), 'uncertain association response; no replay')
    if status == 204:
        require(not body, 'uncertain association response; no replay')
    else:
        require(hdr.get_content_type() == 'application/json'
                and sessions.document(body) in ({}, {'data': None}), 'uncertain association response; no replay')


def exercise(native, root, user, actor_password, reader, public, hidden, *, update_auth_reader, query=pg_query):
    client = Native(native)
    actor = sites.identity(user.get('id'))
    control = sites.identity(update_auth_reader.get('id'))
    require(user.get('username') == ACTOR and update_auth_reader.get('username') == UPDATE_AUTH_READER
            and actor != control and isinstance(actor_password, str) and len(actor_password) >= 32
            and sites.identity(public['id']) != sites.identity(hidden['id'])
            and (public.get('title'), public.get('code'), public.get('published')) ==
                ('Синтетическая площадка', 'internal', True)
            and (hidden.get('title'), hidden.get('code'), hidden.get('published')) ==
                ('Закрытая площадка', 'closed', False), 'unexpected owned synthetic actor or sites')
    root_principal = {'token': root, 'role': 'root'}
    private = [root, actor_password, reader, os.environ['INIT_ROOT_PASSWORD']]
    def json_call(action, status=200, principal=root_principal, **kw):
        return sessions.response(client, action, status, private=private, **principal, **kw)
    def role_read(principal, role):
        role_grant(json_call('roles:check', principal=principal), role)
    role_read(root_principal, 'root')
    root_id = sessions.subject(sessions.data(json_call('auth:check')))
    require(root_id not in (actor, control), 'fixture would target root')

    # Reuse the native positive collection, pre-existing catalog route and ACL.
    def desktop_routes():
        return sites.index(sites.complete(native, 'desktopRoutes', root, 'root', tree='false'))
    role_before = sites.role_state(native, root)
    routes_before = desktop_routes()
    require(role_before[1][ROLE] and role_before[1][ROLE] <= routes_before.keys(),
            'missing full catalog route inventory')
    site_before = inventory(json_call(RESOURCE + ':list', query=READ), 'id')
    visible, decoy = sites.identity(public['id']), sites.identity(hidden['id'])
    require({visible, decoy, *sites.CODES} <= site_before.keys()
            and {key for key, row in site_before.items() if row.get('published') is True} == {visible}
            and all(site_before[key].get('published') is False for key in {decoy, *sites.CODES})
            and all(site_before[key].get('title') == expected['title'] and site_before[key].get('code') == expected['code']
                    for key, expected in ((visible, public), (decoy, hidden))), 'missing API controls after the prior rehearsal')
    for key in (visible, decoy):
        require(sites.exact(sessions.data(json_call(RESOURCE + ':get', query={'filterByTk': key})), site_before[key]),
                'root native get did not observe the exact control row')

    def roles_of(key, expected):
        rows = inventory(json_call(f'users/{key}/roles:list', query={'page': 1, 'pageSize': sites.SIZE}), 'name')
        require(rows.keys() == expected, 'native API membership differs')

    roles_of(actor, {ROLE})
    roles_of(control, {ROLE})
    condition = {'username': {'$in': [ACTOR, PEER, UPDATE_AUTH_READER]}}
    by_name = inventory(json_call('users:list', query=[*READ.items(), ('fields[]', 'id'), ('fields[]', 'username'),
                                                      ('filter', json.dumps(condition))]), 'username')
    require(by_name.keys() == {ACTOR, UPDATE_AUTH_READER}
            and sites.identity(by_name[ACTOR].get('id')) == actor
            and sites.identity(by_name[UPDATE_AUTH_READER].get('id')) == control,
            'synthetic peer already exists or actor/update control differs; no replay')
    peer_password = secrets.token_hex(32)
    require(peer_password not in private, 'synthetic password collided')
    private.append(peer_password)
    created = sessions.data(json_call('users:create', values={
        'username': PEER, 'nickname': PEER, 'email': PEER + '@example.test',
        'password': peer_password, 'roles': [ROLE],
    }))
    peer = sessions.subject(created)
    require(peer not in (root_id, actor, control) and created.get('username') == PEER, 'wrong synthetic peer')

    def add_session(name, password, key):
        reply = sessions.data(sessions.response(client, 'auth:signIn', 200, sign_in=True, private=private,
                                                values={'account': name, 'password': password}))
        require(sessions.subject(reply['user']) == key and reply['user'].get('username') == name, 'wrong signed-in subject')
        bearer = sessions.bearer(reply['token'], key)
        private.append(bearer.value)
        return bearer
    a1, a2, b = sessions.bearer(reader, actor), add_session(ACTOR, actor_password, actor), add_session(PEER, peer_password, peer)
    require(len({t.value for t in (a1, a2, b)}) == len({t.jti for t in (a1, a2, b)}) == 3,
            'sessions or token identities are not distinct')
    participants = ((actor, a1), (actor, a2), (peer, b))

    def live_state():
        return observe(query, actor, peer, participants)
    before = live_state()
    sole(before, actor)
    sole(before, peer)
    sole(before, control)
    roles_of(peer, {ROLE})

    export = export_request(public, hidden)
    denial_private = (*private, *(row['title'] for row in site_before.values()),
                      *(row['code'] for row in site_before.values() if isinstance(row.get('code'), str) and row['code']))
    positive_export(client, root_principal, export, [site_before[key]['title'] for key in sorted((visible, decoy), key=int)], private)
    def principal(t, role):
        return {'token': t.value, **({'role': role} if role is not None else {})}
    def permitted(t, key):
        for role in (None, ROLE):
            who = principal(t, role)
            role_read(who, ROLE)
            subject = sessions.data(json_call('auth:check', principal=who))
            require(sessions.subject(subject) == key, 'incorrect bearer subject')
            rows = inventory(json_call(RESOURCE + ':list', principal=who, query=READ), 'id')
            require(rows.keys() == {visible}, 'reader must see the exact single public site')
            projections(public, rows[visible])
            projections(public, sessions.data(json_call(RESOURCE + ':get', principal=who, query={'filterByTk': visible})))
            absent = json_call(RESOURCE + ':get', principal=who, query={'filterByTk': decoy})
            require(absent in ({}, {'data': None}), 'reader saw the closed direct-ID control')
            sessions.refused(client, RESOURCE + ':export', 403, private=denial_private, **who, **export)

    for key, bearer in participants:
        permitted(bearer, key)
    ready = live_state()
    unchanged(before, ready, before.bindings)
    # One mutation. On anything uncertain, no second call and no restoration.
    remove_once(client, root_principal, actor, private)
    wanted = {key: row for key, row in before.bindings.items() if key != (actor, ROLE)}
    removed = live_state()  # Direct, read-only SQL cannot warm the server ACL cache.
    unchanged(ready, removed, wanted)
    for token, role in ((a1, None), (a2, ROLE), (a1, ROLE), (a2, None)):
        who = principal(token, role)
        for action, args in ((RESOURCE + ':list', {'query': READ}),
                             (RESOURCE + ':get', {'query': {'filterByTk': visible}}),
                             (RESOURCE + ':export', export),
                             ('auth:check', {}), ('roles:check', {})):
            sessions.refused(client, action, 401, code=REVOKED, private=denial_private, **who, **args)
    roles_of(actor, set())
    roles_of(peer, {ROLE})
    roles_of(control, {ROLE})
    permitted(b, peer)
    role_read(root_principal, 'root')
    require(sessions.subject(sessions.data(json_call('auth:check'))) == root_id, 'root control changed')
    sites.compare_sites(site_before, inventory(json_call(RESOURCE + ':list', query=READ), 'id'))
    role_after = sites.role_state(native, root)
    require(all(sites.exact(role_after[i], role_before[i]) for i in (0, 2, 3))
            and role_after[1] == role_before[1], 'catalog permissions or route bindings changed')
    require(sites.exact(desktop_routes(), routes_before), 'existing desktop route row changed')
    unchanged(removed, live_state(), wanted)
    print('SEC-02/05: exact live catalog role removal denied both bearers; scoped peer, source and no renewal verified',
          flush=True)
