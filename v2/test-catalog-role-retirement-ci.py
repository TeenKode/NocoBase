"""Fail-closed role-retirement contract; no browser, real credentials or service."""
from base64 import urlsafe_b64encode
from copy import deepcopy
from email.message import Message
import io
import json
import os
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit

sys.dont_write_bytecode = True
import catalog_role_retirement_ci as ci


CA = '/opt/otkrytie-v2-ci.Ab123z/replacement.crt'
ENV = {'GITHUB_ACTIONS': 'true', 'RUNNER_ENVIRONMENT': 'github-hosted', 'OTKRYTIE_TEST_VERIFY_HTTPS': '1',
       'NOCOBASE_TEST_HTTPS_CA': CA, 'INIT_ROOT_PASSWORD': 'fake-root-only-for-tests-not-secret'}
ACTOR, PEER, CONTROL, ADMIN = '11', '12', '13', '1'
PUBLIC = {'id': '21', 'title': 'Синтетическая площадка', 'code': 'internal', 'published': True}
HIDDEN = {'id': '22', 'title': 'Закрытая площадка', 'code': 'closed', 'published': False}
AUTH = {'id': ACTOR, 'username': ci.ACTOR}
UPDATE_AUTH = {'id': CONTROL, 'username': ci.UPDATE_AUTH_READER}
PASSWORD = 'fake-actor-only-for-unit-test-not-a-credential'
ROOT = 'fake-native-root'
ISSUED, SIGNED, EXP = 100_000, 100_351, 500_000
OK_BOOK = b'PK-unit-controlled-xlsx-envelope'


def jti(n):
    return f'00000000-0000-4000-8000-{n:012d}'


def jwt(key, nonce, exp=EXP):
    value = {'userId': key, 'temp': True, 'iat': ISSUED // 1000, 'exp': exp // 1000,
             'jti': jti(nonce), 'signInTime': SIGNED}
    return 'e30.' + urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip('=') + '.fixture'


def fields(row):
    return {key: row[key] for key in ('id', 'title')}


class Receipt(io.BytesIO):
    def __init__(self, url, code=200, payload=None, *, raw=None, content_type='application/json', **extra):
        super().__init__(json.dumps(payload).encode('ascii') if raw is None else raw)
        self.url, self.status = url, code
        self.headers = Message()
        self.headers['Content-Type'] = content_type
        for key, value in extra.items():
            self.headers[key] = value

    def geturl(self):
        return self.url


class Fixture:
    BASE, CA = ci.BASE, CA

    def __init__(self, fault=None):
        self.fault = fault
        self.opener = SimpleNamespace(open=self.open)
        self.calls, self.sqls = [], []
        self.sites = {row['id']: deepcopy(row) for row in (PUBLIC, HIDDEN)}
        for key, code in ci.sites.CODES.items():
            self.sites[key] = {'id': key, 'title': ci.sites.TITLE, 'code': code, 'published': False}
        self.has_peer = False
        self.bindings = {
            (ADMIN, 'root'): (True, 'time', 'time'),
            (ACTOR, ci.ROLE): (None, 'time', 'time'),
            (CONTROL, ci.ROLE): (None, 'time', 'time'),
            ('15', 'member'): (False, 'time', 'time'),
        }
        self.issued = {ACTOR: [1], PEER: [], CONTROL: [4]}
        if fault == 'unknown-actor-jti':
            self.issued[ACTOR].append(9)
        if fault == 'unknown-peer-jti':
            self.issued[PEER].append(8)
        if fault == 'missing-update-control-role':
            del self.bindings[(CONTROL, ci.ROLE)]
        self.stale_token = jwt(ACTOR, 1, SIGNED + ci.CLOCK_MARGIN_MS + 500) if fault == 'expired' else jwt(ACTOR, 1)
        self.revoked = False
        self.role_state = ({}, {ci.ROLE: {'1001'}}, [], [])
        self.routes = [{'id': '1001', 'title': 'Catalog', 'schemaUid': 'abcdefghijk', 'hidden': False}]

    def call(self, action, *, token, role, query, with_payload):
        if not (action == 'desktopRoutes:list' and token == ROOT and role == 'root' and query.get('tree') == 'false' and with_payload):
            raise AssertionError('unexpected model witness call')
        self.calls.append((action, role, token, query, None))
        return deepcopy(self.page(self.routes))

    @staticmethod
    def page(rows):
        return {'data': rows, 'meta': {'count': len(rows), 'pageSize': ci.sites.SIZE, 'page': 1,
                                     'totalPage': int(bool(rows))}}

    def query(self, sql):
        self.sqls.append(sql)
        now = SIGNED + 5 * len(self.sqls)
        if self.revoked and self.fault == 'late-expiry':
            now = EXP
        # The SQL query selects all issued rows for both tested subjects,
        # not just known JTI values. The update-auth control is a third user.
        issued = [[key, jti(n), SIGNED, SIGNED, 'basic'] for key in (ACTOR, PEER) for n in self.issued[key]]
        if self.revoked and self.fault == 'replacement':
            issued[0][1] = jti(55)
        if self.revoked and self.fault == 'silent-session-deletion':
            issued.pop(0)
        payload = {'db': ci.DATABASE, 'clock': now, 'bindings': [[*keys, *rest] for keys, rest in self.bindings.items()],
                   'users': [[ACTOR, ci.ACTOR, None, None], [PEER, ci.PEER, None, None]],
                   'issued': issued, 'tasks': [], 'departments': [0, 0], 'roleMode': [['1', 'default']]}
        if self.fault == 'actor-department' or self.fault == 'new-department' and self.revoked:
            payload['departments'] = [1, 0]
        if self.fault == 'peer-department':
            payload['departments'] = [0, 1]
        if self.fault == 'orphan-main-department':
            payload['users'][1][3] = '23'
        if self.fault == 'non-default-role-mode':
            payload['roleMode'][0][1] = 'only-use-union'
        if self.fault == 'role-mode-changed' and self.revoked:
            # Same effective fallback today, still does not prove no setting changed.
            payload['roleMode'][0][1] = None
        if self.revoked and self.fault == 'async-task':
            payload['tasks'] = [jti(12)]
        return json.dumps(payload).encode()

    def open(self, req, *, timeout):
        u = urlsplit(req.full_url)
        params = parse_qs(u.query)
        action = u.path.removeprefix('/api/')
        role, token = req.get_header('X-role'), (req.get_header('Authorization') or '').removeprefix('Bearer ')
        values = json.loads(req.data) if req.data is not None else None
        self.calls.append((action, role, token, params, values))
        key = ADMIN if token == ROOT else PEER if token == jwt(PEER, 3) else ACTOR

        def reply(data):
            return Receipt(req.full_url, payload=data)

        def auth_error(code=ci.REVOKED, status=401, **extra):
            data = {'errors': [{'message': 'stock denial', **({'code': code} if code is not None else {})}]}
            if self.fault == 'error-data' and self.revoked and key == ACTOR:
                data['data'] = self.sites[PUBLIC['id']]
            if self.fault == 'error-echo' and self.revoked and key == ACTOR:
                data['errors'][0]['message'] = PASSWORD
            res = Receipt(req.full_url, status, data, **extra)
            raise HTTPError(req.full_url, status, '', res.headers, res)

        if action == 'auth:signIn':
            who = ACTOR if values['account'] == ci.ACTOR else PEER
            nonce = (1 if self.fault == 'duplicate' else 2) if who == ACTOR else 3
            self.issued[who].append(nonce)
            return reply({'data': {'user': {'id': who, 'username': values['account']}, 'token': jwt(who, nonce)}})
        if action == 'users:create':
            self.has_peer = True
            self.bindings[(PEER, ci.ROLE)] = (None, 'time', 'time')
            return reply({'data': {'id': PEER, 'username': ci.PEER}})
        if action == 'users:list':
            return reply(self.page([AUTH, UPDATE_AUTH] if not self.has_peer and self.fault != 'peer-exists'
                                   else [AUTH, UPDATE_AUTH, {'id': PEER, 'username': ci.PEER}]))
        if action.endswith('/roles:list'):
            who = action.split('/')[1]
            return reply(self.page([{'name': role} for user, role in self.bindings if user == who]))
        if action == ci.REMOVE:
            if self.fault == 'remove-uncertain':
                raise URLError(PASSWORD)
            self.revoked = True
            if self.fault != 'noop':
                del self.bindings[(ACTOR, ci.ROLE)]
            if self.fault == 'wrong-scope':
                del self.bindings[(PEER, ci.ROLE)]
            if self.fault == 'lost-update-control-role':
                del self.bindings[(CONTROL, ci.ROLE)]
            if self.fault == 'regrant':
                self.bindings[(ACTOR, 'member')] = (None, 'time', 'time')
            if self.fault == 'unrelated-row':
                self.sites[HIDDEN['id']]['title'] = 'wrong value'
            if self.fault == 'route-row-changed':
                self.routes[0]['title'] = 'changed but same route ID'
            if self.fault == 'bad-ack':
                return reply({'data': [ACTOR, PEER]})
            return reply({})
        if self.revoked and key == ACTOR and self.fault != 'stale-allows':
            if self.fault == 'generic-denial':
                auth_error(code=None)
            elif self.fault == 'expired-denial':
                auth_error(code='INVALID_TOKEN')
            elif self.fault == 'blocked-denial':
                auth_error(code='BLOCKED_TOKEN')
            elif self.fault == 'renewal':
                auth_error(**{'X-New-Token': 'fake-renewal-must-not-appear'})
            elif self.fault == 'cookie':
                auth_error(**{'Set-Cookie': 'fixture=bad'})
            auth_error()
        if self.revoked and key == PEER and self.fault == 'peer-denied':
            auth_error()
        if action == 'roles:check':
            return reply({'data': {'role': 'root' if key == ADMIN else ci.ROLE,
                                  'allowAll': key == ADMIN, 'allowConfigure': key == ADMIN,
                                  'roleMode': 'only-use-union' if self.fault == 'effective-mode-mismatch' else 'default'}})
        if action == 'auth:check':
            return reply({'data': {'id': key}})
        if action == ci.RESOURCE + ':list':
            rows = list(self.sites.values()) if key == ADMIN else [fields(PUBLIC)]
            if (key == ACTOR and not self.revoked and self.fault == 'empty-positive'
                    or key == PEER and self.fault == 'empty-peer'):
                rows = []
            return reply(self.page(rows))
        if action == ci.RESOURCE + ':get':
            row = self.sites[params['filterByTk'][0]]
            if key == ADMIN:
                return reply({'data': row})
            if not row['published']:
                return reply({'data': None})
            return reply({'data': fields(row)})
        if action == ci.RESOURCE + ':export':
            if key != ADMIN:
                auth_error(None, 403)
            if self.fault == 'async-export':
                return reply({'data': {'task': 'not-the-stock-synchronous-attachment'}})
            if self.fault == 'invalid-workbook':
                return Receipt(req.full_url, raw=b'bad', content_type='application/octet-stream',
                               **{'Content-Disposition': f'attachment; filename={ci.EXPORT_TITLE}.xlsx'})
            return Receipt(req.full_url, raw=OK_BOOK, content_type='application/octet-stream',
                           **{'Content-Disposition': f'attachment; filename={ci.EXPORT_TITLE}.xlsx'})
        raise AssertionError('unknown local unit action')


class RetirementTests(unittest.TestCase):
    def run_fixture(self, fixture, env=ENV):
        def validate_wb(raw, expected):
            if raw != OK_BOOK or expected != [(ci.COLUMN,), (PUBLIC['title'],), (HIDDEN['title'],)]:
                raise ValueError('invalid fake unit workbook')
        with patch.dict(os.environ, env), patch.object(ci.sites, 'role_state', return_value=fixture.role_state), patch.object(
                ci.workbook, 'check_workbook', side_effect=validate_wb), patch('builtins.print') as printed:
            ci.exercise(fixture, ROOT, AUTH, PASSWORD, fixture.stale_token, PUBLIC, HIDDEN,
                        update_auth_reader=UPDATE_AUTH, query=fixture.query)
        printed.assert_called_once()

    def mutations(self, f):
        return [item for item in f.calls if item[0] == ci.REMOVE]

    def test_exact_single_removal_and_strict_first_probe_for_both_sessions(self):
        f = Fixture()
        self.run_fixture(f)
        self.assertEqual(self.mutations(f), [(ci.REMOVE, 'root', ROOT, {}, [ACTOR])])
        i = next(i for i, row in enumerate(f.calls) if row[0] == ci.REMOVE)
        after = f.calls[i+1:]
        self.assertEqual((after[0][0], after[0][1], after[0][2]), (ci.RESOURCE + ':list', None, jwt(ACTOR, 1)))
        for token, role in ((jwt(ACTOR, 1), None), (jwt(ACTOR, 1), ci.ROLE),
                            (jwt(ACTOR, 2), None), (jwt(ACTOR, 2), ci.ROLE)):
            self.assertEqual({a for a,r,t,_,_ in after if (r,t) == (role,token)},
                             {ci.RESOURCE+':list',ci.RESOURCE+':get',ci.RESOURCE+':export','roles:check','auth:check'})
        exports = [(c[3],c[4]) for c in f.calls if c[0] == ci.RESOURCE + ':export']
        self.assertTrue(exports)
        self.assertTrue(all(ex == exports[0] for ex in exports))
        self.assertEqual(json.loads(exports[0][0]['filter'][0]), {'id': {'$in': [PUBLIC['id'], HIDDEN['id']]}})
        self.assertTrue(any(row[2] == jwt(PEER,3) for row in after))
        self.assertEqual(set(f.bindings), {(ADMIN,'root'),(PEER,ci.ROLE),(CONTROL,ci.ROLE),('15','member')})
        self.assertEqual(f.issued, {ACTOR:[1,2],PEER:[3],CONTROL:[4]})

    def test_third_actor_or_unrecognized_peer_session_stops_before_removal(self):
        for fault in ('unknown-actor-jti', 'unknown-peer-jti'):
            with self.subTest(fault=fault):
                f = Fixture(fault)
                with self.assertRaisesRegex(ValueError, 'unexpected/replaced issued session'):
                    self.run_fixture(f)
                self.assertEqual(self.mutations(f), [])

    def test_bad_scope_empty_records_and_no_positive_export_never_remove(self):
        for fault in ('empty-positive', 'empty-peer', 'async-export', 'invalid-workbook',
                      'duplicate', 'expired', 'peer-exists', 'actor-department', 'peer-department',
                      'orphan-main-department', 'non-default-role-mode', 'effective-mode-mismatch',
                      'missing-update-control-role'):
            with self.subTest(fault=fault):
                f = Fixture(fault)
                with self.assertRaises(ValueError):
                    self.run_fixture(f)
                self.assertEqual(self.mutations(f), [])

    def test_no_other_success_category_or_renewal_can_stand_in_for_role_denial(self):
        for fault in ('stale-allows', 'generic-denial', 'expired-denial', 'blocked-denial',
                      'renewal', 'cookie', 'error-data', 'error-echo', 'late-expiry', 'peer-denied'):
            with self.subTest(fault=fault):
                f = Fixture(fault)
                with self.assertRaises(ValueError) as err:
                    self.run_fixture(f)
                self.assertEqual(len(self.mutations(f)), 1)
                self.assertNotIn(PASSWORD, str(err.exception))
                self.assertNotIn('fake-renewal', str(err.exception))

    def test_http_ack_without_exact_persisted_single_edge_and_readback_cannot_pass(self):
        for fault in ('noop', 'wrong-scope', 'regrant', 'unrelated-row', 'replacement',
                      'silent-session-deletion', 'async-task', 'bad-ack', 'remove-uncertain',
                      'route-row-changed', 'role-mode-changed', 'new-department', 'lost-update-control-role'):
            with self.subTest(fault=fault):
                f = Fixture(fault)
                with self.assertRaises(ValueError):
                    self.run_fixture(f)
                self.assertEqual(len(self.mutations(f)), 1)
                self.assertFalse(any(a in ('users:update', 'roles:update', 'roles:create',
                                           f'roles/{ci.ROLE}/users:add') for a, *_ in f.calls))

    def test_only_owned_hosted_https_fixture_can_start(self):
        for env in ({**ENV, 'GITHUB_ACTIONS':'false'}, {**ENV,'NOCOBASE_TEST_HTTPS_CA':'/etc/prod/ca.crt'}):
            f = Fixture()
            with self.assertRaisesRegex(ValueError, 'not the owned'):
                self.run_fixture(f, env)
            self.assertEqual(f.calls, [])
        f = Fixture()
        f.BASE = 'https://outside.invalid:18443/api/'
        with self.assertRaisesRegex(ValueError, 'not the owned'):
            self.run_fixture(f)
        self.assertEqual(f.calls, [])

    def test_sql_is_read_only_numeric_and_uses_explicit_columns(self):
        s = ci.sql(ACTOR, PEER)
        self.assertTrue(s.startswith('BEGIN READ ONLY;'))
        self.assertTrue(s.endswith('COMMIT;'))
        self.assertIn('WHERE "userId" IN (11,12)', s)
        self.assertIn('FROM ONLY public."departmentsUsers" WHERE "userId"=11', s)
        self.assertIn('FROM ONLY public."departmentsUsers" WHERE "userId"=12', s)
        self.assertIn('jsonb_build_array(id::text, "roleMode") ORDER BY id', s)
        for item in ('SELECT *', 'passwordHash', 'jwt_secret'):
            self.assertNotIn(item, s)
        for key in (True, '01', "11); SELECT 'unexpected';", ACTOR):
            with self.assertRaises(ValueError):
                ci.sql(ACTOR, key)

    def test_path_status_and_request_credentials_are_bounded(self):
        f = Fixture()
        with patch.dict(os.environ, ENV):
            client = ci.Native(f)
        for path in ('/api/roles/other/users:remove', '/api/auth:signOut',
                     '/api/schoolSites:destroy', '//example.invalid/api/auth:check', '/api/users/00/roles:list'):
            with self.assertRaisesRegex(ValueError, 'unexpected native action'):
                client.request(path, token=ROOT, role='root')
        self.assertEqual(f.calls, [])


if __name__ == '__main__':
    unittest.main()
