"""Private synthetic proof of stock password-bearer retirement on NocoBase 2.2.53."""
from base64 import urlsafe_b64decode
from dataclasses import dataclass
import json
import re
import secrets
import subprocess
import time

import pre_workbook_ci as workbook


ROLE = 'ciPreWorkbookViewOnly'
ACCOUNTS = ('ciPasswordSessionActor', 'ciPasswordSessionPeer')
PROTECTED = workbook.COLLECTION + ':list'
READ = {'pageSize': 10, 'sort': 'id'}
SECRET_FIELDS = {'password', 'passwordhash', 'oldpassword', 'newpassword', 'confirmpassword',
                 'resettoken', 'token', 'accesstoken', 'refreshtoken', 'hash'}
VIEW_FIELDS = {*workbook.FIELDS, 'id', 'createdAt', 'updatedAt', 'createdById'}
SCOPE_MARKERS = (workbook.CANARY, workbook.DECOY)
WAIT = 3.0
MAX_MS = 253_402_300_799_999


def require(ok, reason):
    if not ok:
        raise ValueError('Password session proof: ' + reason)


def account_id(value):
    require(type(value) in (int, str), 'invalid synthetic account identity')
    key = str(value)
    require(re.fullmatch(r'[1-9][0-9]{0,18}', key) and int(key) <= 2**63 - 1,
            'invalid synthetic account identity')
    return key


def subject(record):
    require(isinstance(record, dict), 'missing synthetic subject')
    return account_id(record.get('id'))


def instant(value):
    return type(value) is int and 0 < value <= MAX_MS


def document(raw, limit=32 * 1024):
    def pairs(items):
        result = dict(items)
        require(len(result) == len(items), 'duplicate JSON key')
        return result

    require(type(raw) is bytes and 0 < len(raw) < limit, 'unexpected private reply size')
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=pairs)
    except (ValueError, RecursionError):
        raise ValueError('Password session proof: invalid private JSON') from None


@dataclass(frozen=True, repr=False)
class Bearer:
    value: str
    jti: str
    issued_ms: int
    expires_ms: int

    def principal(self):
        return {'token': self.value, 'role': ROLE}


def bearer(value, expected_subject):
    # Metadata witness only. The real auth and collection API, not this
    # parser, verify the signature/session. Never serialize or print a token.
    require(type(value) is str and len(value) <= 4096
            and re.fullmatch(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', value),
            'unexpected synthetic bearer shape')
    middle = value.split('.')[1]
    try:
        claims = document(urlsafe_b64decode(middle + '=' * (-len(middle) % 4)), 3072)
    except (ValueError, TypeError):
        raise ValueError('Password session proof: invalid bearer metadata') from None
    require(isinstance(claims, dict) and account_id(claims.get('userId')) == expected_subject
            and claims.get('temp') is True, 'token does not describe the expected password session')
    iat, exp, signed, jti = (claims.get(key) for key in ('iat', 'exp', 'signInTime', 'jti'))
    require(type(iat) is int and type(exp) is int and 0 < iat < exp <= MAX_MS // 1000 and instant(signed)
            and iat * 1000 <= signed < (iat + 1) * 1000
            and type(jti) is str and re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', jti),
            'unexpected stock password-bearer lifetime or session identity')
    return Bearer(value, jti, iat * 1000, exp * 1000)


def safe_fields(value):
    if isinstance(value, dict):
        return all(key.lower().replace('_', '').replace('-', '') not in SECRET_FIELDS and safe_fields(item)
                   for key, item in value.items())
    if isinstance(value, list):
        return all(safe_fields(item) for item in value)
    return True


def response(client, action, status, *, sign_in=False, private=(), **request):
    observed, headers, wire = client.request('/api/' + action, status=(status,), **request)
    prohibited = ('Content-Disposition', 'Content-Location', 'Location', 'X-New-Token')
    if not sign_in or status != 200:
        prohibited += ('Set-Cookie',)
    require(observed == status and len(headers.get_all('Content-Type', [])) == 1
            and headers.get_content_type() == 'application/json' and not any(key in headers for key in prohibited),
            'unexpected status, media or renewal on the private native route')
    reply = document(wire)
    # Never log these replies. Compare only against in-memory fixture values;
    # a hidden field or echoed credential is a fixed refusal, not evidence.
    require(isinstance(reply, dict), 'unexpected private reply envelope')
    user_data = reply
    if sign_in and status == 200:
        require(set(reply) == {'data'} and isinstance(reply['data'], dict)
                and set(reply['data']) == {'user', 'token'}, 'unexpected sign-in envelope')
        user_data = reply['data']['user']
    # A fresh stock sign-in may set its own cookie, but that new bearer is
    # not in private yet. Echoes of existing credentials still fail.
    evidence = json.dumps(user_data, ensure_ascii=False) + str(headers)
    require(safe_fields(user_data) and all(marker not in evidence for marker in private),
            'forbidden fixture material in a native reply')
    return reply


def refused(client, action, status, *, code=None, private=(), **request):
    reply = response(client, action, status, private=private, **request)
    errors = reply.get('errors')
    require(set(reply) == {'errors'} and isinstance(errors, list) and len(errors) == 1,
            'denial carried unexpected data')
    error = errors[0]
    require(isinstance(error, dict) and {'message'} <= error.keys() <= {'message', 'code', 'title'}
            and all(type(value) is str and 0 < len(value) <= 240 for value in error.values())
            and (error.get('code') == code if code is not None else 'code' not in error),
            'denial is not the expected native auth outcome')


def data(reply):
    require(set(reply) == {'data'}, 'unexpected subject reply envelope')
    return reply['data']


def scoped_role(reply):
    # The pinned data-source-manager adds bodyMeta only for roles:check.
    # A fresh CI app has at most the main data source; do not consult its
    # descriptive metadata for authority or accept extras on other actions.
    require(isinstance(reply, dict) and set(reply) == {'data', 'meta'} and isinstance(reply['meta'], dict)
            and set(reply['meta']) == {'dataSources'}, 'unexpected scoped role reply envelope')
    sources = reply['meta']['dataSources']
    require(isinstance(sources, dict) and sources.keys() <= {'main'}, 'unexpected scoped role data-source metadata')
    if 'main' in sources:
        main = sources['main']
        require(isinstance(main, dict) and set(main) == {'roles', 'strategy', 'actions', 'snippets', 'resources'}
                and isinstance(main['roles'], list) and isinstance(main['strategy'], dict)
                and (main['actions'] is None or isinstance(main['actions'], dict))
                and isinstance(main['snippets'], list)
                and (main['resources'] is None or isinstance(main['resources'], list)),
                'unexpected scoped main ACL metadata')
    grant = reply['data']
    require(isinstance(grant, dict) and grant.get('role') == ROLE
            and grant.get('allowAll') is False and grant.get('allowConfigure') is False,
            'ordinary scoped account resolved broader rights')


@dataclass(frozen=True)
class Clock:
    now: int
    actor: int | None
    peer: int | None


def clock_sql(actor, peer):
    actor, peer = account_id(actor), account_id(peer)
    require(actor != peer, 'synthetic accounts coincide')
    # Do not read the password/hash, account rows, token tables, or settings.
    return f"""BEGIN READ ONLY;
SELECT jsonb_build_array(floor(extract(epoch FROM pg_catalog.clock_timestamp())*1000)::bigint,
 (SELECT jsonb_build_array("passwordChangeTz") FROM ONLY public.users WHERE id={actor}),
 (SELECT jsonb_build_array("passwordChangeTz") FROM ONLY public.users WHERE id={peer}));
COMMIT;"""


def read_clock(query, sql, timeout=2.0):
    try:
        value = document(query(sql, timeout=timeout), 512)
    except (OSError, subprocess.SubprocessError):
        raise ValueError('Password session proof: private clock observation failed') from None
    require(isinstance(value, list) and len(value) == 3 and instant(value[0]), 'missing fixture clock')
    for cutoff in value[1:]:
        require(isinstance(cutoff, list) and len(cutoff) == 1
                and (cutoff[0] is None or instant(cutoff[0]) and cutoff[0] <= value[0]),
                'missing synthetic account or invalid cutoff')
    return Clock(value[0], value[1][0], value[2][0])


def live(sample, sessions):
    # JWT exp is in whole seconds. This is conservative relative to the stock
    # millisecond renewal threshold; also expect no renewal in HTTP headers.
    require(all(token.issued_ms <= sample.now < token.expires_ms for token in sessions),
            'natural bearer expiry or inconsistent fixture time')


def steady(before, after):
    require(before.now <= after.now and (before.actor, before.peer) == (after.actor, after.peer),
            'unexpected clock or password cutoff change')


def observe_until(query, sql, current, target):
    deadline = time.monotonic() + WAIT
    while current.now < target:
        remaining = deadline - time.monotonic()
        require(remaining > 0, 'required instant was not observed within the bounded window')
        time.sleep(min(0.10, remaining))
        remaining = deadline - time.monotonic()
        require(remaining > 0, 'required instant was not observed within the bounded window')
        after = read_clock(query, sql, min(remaining, 2.0))
        require(time.monotonic() <= deadline, 'fixture clock read exceeded the bounded window')
        steady(current, after)
        current = after
    return current


def scoped_rows(observed, expected):
    require(isinstance(observed, list) and [subject(row) for row in observed] == [subject(row) for row in expected],
            'scoped read did not return the exact allowed records')
    for actual, row in zip(observed, expected, strict=True):
        require(actual.keys() <= VIEW_FIELDS and all(type(actual.get(key)) is type(row[key])
                                                    and actual[key] == row[key] for key in workbook.FIELDS),
                'scoped read changed or exposed protected fields')


def exercise(client, login, rows, query):
    workbook.checked_rows(rows)
    root = client.login(*login, 'root')
    # Use the existing view-only scoped resource; never modify its policy.
    visible = client.api(PROTECTED, **root, query=READ)
    require(isinstance(visible, list) and len(visible) == 3
            and all(isinstance(item, dict) and item.get('note') == workbook.CANARY for item in visible)
            and [row.get('scenario') for row in visible] == [*workbook.LABELS, workbook.DECOY]
            and [row.get('included') for row in visible] == [True, True, False],
            'existing synthetic scope control missing')
    ids = [subject(row) for row in visible]
    require(len(set(ids)) == 3, 'existing synthetic scope identities coincide')
    for recorded, aggregate, label in zip(visible[:2], rows, workbook.LABELS, strict=True):
        desired = {**aggregate, 'scenario': label, 'basis': workbook.BASIS}
        require(all(type(recorded.get(key)) is type(val) and recorded[key] == val for key, val in desired.items()),
                'existing scoped data does not match the supplied synthetic projection')

    generated = tuple(secrets.token_hex(32) for _ in range(5))
    old, replacement, peer_password, wrong, guest = generated
    require(len(set(generated)) == len(generated), 'synthetic fixture values coincide')
    private = [*generated, login[1], root['token']]
    accounts = []
    for username, password in zip(ACCOUNTS, (old, peer_password), strict=True):
        created = client.api('users:create', **root, status=(200, 201), values={
            'username': username, 'nickname': username, 'email': username + '@example.test',
            'password': password, 'roles': [ROLE],
        })
        key = subject(created)
        membership = client.api(f'users/{key}/roles:list', **root, query={'pageSize': 5})
        require(isinstance(membership, list) and len(membership) == 1 and isinstance(membership[0], dict)
                and membership[0].get('name') == ROLE, 'unexpected native account role membership')
        accounts.append(key)
    actor, peer = accounts
    sql = clock_sql(actor, peer)
    baseline = read_clock(query, sql)

    def sign_in(username, password, key):
        result = data(response(client, 'auth:signIn', 200, sign_in=True, private=private,
                               values={'account': username, 'password': password}))
        require(subject(result.get('user')) == key, 'password sign-in returned a different subject')
        token = bearer(result.get('token'), key)
        private.append(token.value)
        return token

    def active(token, key, *, role=False):
        if role:
            scoped_role(response(client, 'roles:check', 200, private=private, **token.principal()))
        user = data(response(client, 'auth:check', 200, private=private, **token.principal()))
        require(subject(user) == key, 'auth check returned a different subject')
        observed = response(client, PROTECTED, 200, private=(*private, *SCOPE_MARKERS), query=READ,
                            **token.principal()).get('data')
        scoped_rows(observed, visible[:2])

    a1 = sign_in(ACCOUNTS[0], old, actor)
    a2 = sign_in(ACCOUNTS[0], old, actor)
    b = sign_in(ACCOUNTS[1], peer_password, peer)
    prior = (a1, a2, b)
    require(len({token.value for token in prior}) == len({token.jti for token in prior}) == 3,
            'expected distinct stock password sessions')
    for token, key in ((a1, actor), (a2, actor), (b, peer)):
        active(token, key, role=True)

    def change(old_value, new_value, confirmation):
        return {'oldPassword': old_value, 'newPassword': new_value, 'confirmPassword': confirmation}

    previous = baseline
    for proof, principal, status, code in (
        (change(wrong, replacement, replacement), a1.principal(), 401, None),
        (change(old, replacement, wrong), a1.principal(), 400, None),
        (change(wrong, guest, guest), {}, 401, 'EMPTY_TOKEN'),
    ):
        refused(client, 'auth:changePassword', status, code=code, private=private, values=proof, **principal)
        active(a1, actor)
        active(a2, actor)
        observed = read_clock(query, sql)
        steady(previous, observed)
        live(observed, prior)
        previous = observed

    old_floor = max(a1.issued_ms, a2.issued_ms)
    previous = observe_until(query, sql, previous, old_floor + 1)
    live(previous, prior)
    # Exactly one password update request. On any unexpected status/timeout
    # stop; neither password changing nor signing in is retried.
    ok = data(response(client, 'auth:changePassword', 200, private=private,
                       values=change(old, replacement, replacement), **a1.principal()))
    require(subject(ok) == actor, 'password change did not return the initiating account')
    del ok
    changed = read_clock(query, sql)
    require(instant(changed.actor) and changed.peer == previous.peer and previous.now <= changed.actor <= changed.now
            and (previous.actor is None or previous.actor < changed.actor)
            and old_floor < changed.actor, 'unproved millisecond password cutoff')
    live(changed, prior)

    def retired():
        for token in (a1, a2):
            refused(client, 'auth:check', 401, code='INVALID_TOKEN', private=private, **token.principal())
            refused(client, PROTECTED, 401, code='INVALID_TOKEN', private=(*private, *SCOPE_MARKERS),
                    query=READ, **token.principal())

    retired()
    active(b, peer)
    refused(client, 'auth:signIn', 401, private=private, values={'account': ACCOUNTS[0], 'password': old})
    after_denials = read_clock(query, sql)
    steady(changed, after_denials)
    live(after_denials, prior)
    next_second = (changed.actor // 1000 + 1) * 1000
    ready = observe_until(query, sql, after_denials, next_second)
    current = sign_in(ACCOUNTS[0], replacement, actor)
    require(current.issued_ms >= next_second > changed.actor and current.value not in {token.value for token in prior}
            and current.jti not in {token.jti for token in prior}, 'replacement bearer does not follow the cutoff')
    active(current, actor, role=True)
    active(b, peer)
    retired()
    final = read_clock(query, sql)
    steady(ready, final)
    live(final, (*prior, current))
    print('Password sessions: native cutoff retired both original scoped bearers before expiry without renewal; peer and replacement scoped access verified',
          flush=True)
