"""Deterministic synthetic guard tests; authoritative sessions run in hosted native CI."""
from base64 import urlsafe_b64encode
from collections import Counter
from email.message import Message
import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
import password_session_ci as ci
import pre_workbook_ci as workbook


ACTOR, PEER = '11', '12'


def blob(value):
    return json.dumps(value).encode('ascii')


def example_token(user=ACTOR, nonce=1, **changes):
    # This is a deliberately unsigned-in-practice mock of claim shape, not an
    # auth credential. Only real successful native HTTP signals verify auth.
    claims = {'userId': user, 'temp': True, 'iat': 100, 'exp': 1000, 'signInTime': 100_715,
              'jti': f'00000000-0000-4000-8000-{nonce:012x}', **changes}
    return 'e30.' + urlsafe_b64encode(blob(claims)).decode().rstrip('=') + '.fixture'


def headers(**extra):
    result = Message()
    result['Content-Type'] = 'application/json'
    for key, value in extra.items():
        result[key] = value
    return result


class GuardTests(unittest.TestCase):
    def test_jwt_shape_has_distinct_stock_subject_kind_and_actual_lifetime(self):
        observed = ci.bearer(example_token(), ACTOR)
        self.assertEqual((observed.issued_ms, observed.expires_ms), (100_000, 1_000_000))
        self.assertNotEqual(observed.jti, ci.bearer(example_token(nonce=2), ACTOR).jti)
        self.assertNotIn(observed.value, repr(observed))
        for value in ('x.e30.fixture', 'x.!.z', 'a.a.a', 'a.b.c.d', example_token(temp=1),
                      example_token(temp=False), example_token(user=PEER), example_token(exp=100),
                      example_token(signInTime=101_000), example_token(iat='100'), example_token(jti='')):
            with self.subTest(kind=type(value)), self.assertRaisesRegex(ValueError, '^Password session proof:'):
                ci.bearer(value, ACTOR)

    def test_natural_expiry_and_cutoff_drift_do_not_prove_retirement(self):
        session = ci.bearer(example_token(), ACTOR)
        ci.live(ci.Clock(999_999, 101_567, None), (session,))
        for when in (99_999, 1_000_000, 1_000_001):
            with self.assertRaisesRegex(ValueError, 'natural bearer expiry'):
                ci.live(ci.Clock(when, None, None), (session,))
        start = ci.Clock(102_000, 101_456, None)
        ci.steady(start, ci.Clock(102_001, 101_456, None))
        for later in (ci.Clock(101_999, 101_456, None), ci.Clock(102_001, 101_457, None),
                      ci.Clock(102_001, 101_456, 101_450)):
            with self.assertRaisesRegex(ValueError, 'cutoff change'):
                ci.steady(start, later)

    def test_observation_selects_only_two_cutoff_timestamps_and_clock(self):
        statement = ci.clock_sql(ACTOR, PEER)
        self.assertTrue(statement.startswith('BEGIN READ ONLY;'))
        self.assertTrue(statement.endswith('COMMIT;'))
        self.assertEqual(statement.count('clock_timestamp()'), 1)
        self.assertEqual(statement.count('SELECT jsonb_build_array("passwordChangeTz") FROM ONLY public.users'), 2)
        self.assertIn('WHERE id=11', statement)
        self.assertIn('WHERE id=12', statement)
        self.assertNotIn('SELECT *', statement)
        for selector in ('11 OR 1=1', '001', True, 0, 2**63, PEER):
            with self.assertRaises(ValueError):
                ci.clock_sql(selector, PEER)
        run = Mock(return_value=b'[102000,[101123],[null]]')
        self.assertEqual(ci.read_clock(run, statement, 0.6), ci.Clock(102_000, 101_123, None))
        run.assert_called_once_with(statement, timeout=0.6)
        for raw in (b'[102000,null,[null]]', b'[102000,[101123],null]', b'[102000,[true],[null]]',
                    b'[true,[101123],[null]]', b'[102000,[102001],[null]]', b'[102000,[101123],[null],0]', b'\xff'):
            with self.assertRaises(ValueError):
                ci.read_clock(Mock(return_value=raw), statement)
        with self.assertRaisesRegex(ValueError, 'clock observation failed'):
            ci.read_clock(Mock(side_effect=subprocess.TimeoutExpired('not-output', 0.5)), statement)

    def test_next_second_is_observed_without_unbounded_sleep_or_clock_change(self):
        start = ci.Clock(101_980, 101_701, None)
        query = Mock(return_value=b'[102041,[101701],[null]]')
        with patch.object(ci.time, 'monotonic', side_effect=[5.0, 5.01, 5.11, 5.20]), patch.object(ci.time, 'sleep') as sleep:
            self.assertEqual(ci.observe_until(query, 'read-only', start, 102_000), ci.Clock(102_041, 101_701, None))
        sleep.assert_called_once_with(0.10)
        query.assert_called_once_with('read-only', timeout=2.0)
        no_query = Mock()
        with patch.object(ci.time, 'monotonic', side_effect=[5.0, 8.0]), patch.object(ci.time, 'sleep') as sleep:
            with self.assertRaisesRegex(ValueError, 'bounded window'):
                ci.observe_until(no_query, 'read-only', start, 102_000)
        sleep.assert_not_called()
        no_query.assert_not_called()
        with patch.object(ci.time, 'monotonic', side_effect=[5.0, 5.01, 7.7, 8.01]), patch.object(ci.time, 'sleep'):
            with self.assertRaisesRegex(ValueError, 'exceeded the bounded window'):
                ci.observe_until(query, 'read-only', start, 102_000)

    def test_actual_error_category_media_and_no_renewal_headers_required(self):
        auth = {'errors': [{'message': 'Sign in again.', 'code': 'INVALID_TOKEN'}]}
        ok = Mock()
        ok.request.return_value = (401, headers(), blob(auth))
        ci.refused(ok, 'auth:check', 401, code='INVALID_TOKEN')
        ok.request.assert_called_once_with('/api/auth:check', status=(401,))
        for status, hdr, result in (
            (401, headers(**{'X-New-Token': 'not-an-actual-token'}), auth),
            (401, headers(**{'Set-Cookie': 'synthetic=deny'}), auth),
            (401, headers(**{'Content-Disposition': 'attachment'}), auth),
            (401, headers(), {'errors': [{'message': 'Expired session', 'code': 'EXPIRED_SESSION'}]}),
            (401, headers(), {'errors': [{'message': 'wrong'}], 'data': {}}),
            (401, headers(), {'errors': [{'message': 'wrong', 'token': 'sentinel'}]}),
            (401, headers(**{'X-Failure-Detail': 'known-private-canary'}), auth),
            (401, headers(), {'errors': [{'message': 'known-private-canary', 'code': 'INVALID_TOKEN'}]}),
            (403, headers(), auth),
        ):
            client = Mock()
            client.request.return_value = (status, hdr, blob(result))
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr), self.assertRaises(ValueError) as failure:
                ci.refused(client, 'auth:check', 401, code='INVALID_TOKEN', private=('known-private-canary',))
            self.assertNotIn('known-private-canary', str(failure.exception))
            self.assertEqual((stdout.getvalue(), stderr.getvalue()), ('', ''))

    def test_only_roles_check_accepts_the_pinned_data_source_metadata_envelope(self):
        grant = {'role': ci.ROLE, 'allowAll': False, 'allowConfigure': False}
        main = {'roles': [ci.ROLE], 'strategy': {}, 'actions': {}, 'snippets': [], 'resources': []}
        def wrapped(data=grant, **sources):
            return {'data': data, 'meta': {'dataSources': sources}}
        for reply in (wrapped(), wrapped(main=main)):
            ci.scoped_role(reply)
            # No global data() loosening for sign-in, auth:check or change.
            with self.assertRaisesRegex(ValueError, 'subject reply envelope'):
                ci.data(reply)
        for reply in (None, {'data': grant}, {**wrapped(), 'other': {}},
                      {'data': grant, 'meta': []}, {'data': grant, 'meta': {'dataSources': {}, 'note': 'unexpected'}},
                      {'data': grant, 'meta': {'dataSources': []}}, wrapped(external=main),
                      wrapped(main={**main, 'auth': {}}), wrapped(main={**main, 'resources': True}),
                      wrapped(data={**grant, 'allowConfigure': True}), wrapped(data={**grant, 'allowAll': 0}),
                      wrapped(data={**grant, 'role': 'root'})):
            with self.assertRaises(ValueError):
                ci.scoped_role(reply)
        for outside in (wrapped(main={**main, 'actions': {'unexpected': 'private-marker-fixture'}}),
                        wrapped(main={**main, 'actions': {'unexpected': {'password': 'field-is-forbidden'}}})):
            client = Mock()
            client.request.return_value = (200, headers(), blob(outside))
            with self.assertRaisesRegex(ValueError, 'forbidden fixture material'):
                ci.scoped_role(ci.response(client, 'roles:check', 200, private=('private-marker-fixture',)))

    def test_success_reply_cannot_return_hidden_auth_fields_or_echo_passwords(self):
        client = Mock()
        mock_login = {'data': {'user': {'id': ACTOR}, 'token': example_token()}}
        client.request.return_value = (200, headers(**{'Set-Cookie': 'fixture=stock'}), blob(mock_login))
        self.assertEqual(ci.response(client, 'auth:signIn', 200, sign_in=True, private=('known-old-secret',)),
                         mock_login)
        client.request.return_value = (200, headers(**{'Set-Cookie': 'fixture=known-old-secret'}), blob(mock_login))
        with self.assertRaisesRegex(ValueError, 'forbidden fixture material'):
            ci.response(client, 'auth:signIn', 200, sign_in=True, private=('known-old-secret',))
        for invalid in ({'id': ACTOR, 'password': 'known-private-canary'},
                        {'id': ACTOR, 'passwordHash': 'known-private-canary'},
                        {'id': ACTOR, 'reset_token': 'known-private-canary'},
                        {'id': ACTOR, 'nickname': 'known-private-canary'},
                        {'id': ACTOR, 'nested': [{'refreshToken': 'known-private-canary'}]}):
            client.request.return_value = (200, headers(), blob({'data': invalid}))
            with self.assertRaisesRegex(ValueError, 'forbidden fixture material'):
                ci.response(client, 'auth:changePassword', 200, private=('known-private-canary',))

    def test_scoped_projection_refuses_unknown_fields_and_hidden_metadata(self):
        expected = {'id': '21', 'scenario': workbook.LABELS[0], 'basis': workbook.BASIS, 'observedOn': workbook.DAY,
                    **dict(zip((key for key, _ in workbook.METRICS), workbook.GOLDEN[0], strict=True))}
        ci.scoped_rows([{**expected, 'createdById': 1}], [expected])
        for changed in ({'note': ''}, {'included': True}, {'unexpected': None}, {'activeDepartments': True},
                        {'id': '23'}):
            with self.assertRaises(ValueError):
                ci.scoped_rows([{**expected, **changed}], [expected])
        client = Mock()
        for marker in ci.SCOPE_MARKERS:
            client.request.return_value = (200, headers(), blob({'data': [expected], 'meta': {'unexpected': marker}}))
            with self.assertRaisesRegex(ValueError, 'forbidden fixture material'):
                ci.response(client, ci.PROTECTED, 200, private=ci.SCOPE_MARKERS)

    def test_unqualified_rows_fail_before_root_login_or_any_fixture_action(self):
        client, query = Mock(), Mock()
        with self.assertRaises(ValueError):
            ci.exercise(client, ('unused', 'unused'), [], query)
        self.assertEqual(client.mock_calls, [])
        query.assert_not_called()


class Fixture:
    """Protocol shape control, not a substitute for native authentication."""
    def __init__(self, *, uncertain=False):
        self.now, self.cutoff, self.uncertain = 100_900, None, uncertain
        self.names = {ci.ACCOUNTS[0]: ACTOR, ci.ACCOUNTS[1]: PEER}
        self.passwords, self.tokens, self.outcomes = {}, {}, Counter()
        self.rows = [{'observedOn': workbook.DAY, **dict(zip((k for k, _ in workbook.METRICS), n, strict=True))}
                     for n in workbook.GOLDEN]
        self.visible = [{'id': key, **row, 'scenario': label, 'basis': workbook.BASIS}
                        for key, row, label in zip(('21', '22'), self.rows, workbook.LABELS, strict=True)]

    def login(self, account, password, role):
        if role != 'root':
            raise AssertionError('fixture root only')
        return {'token': 'fixture-root-control', 'role': role}

    def api(self, name, **args):
        if name == ci.PROTECTED:
            return [{**row, 'included': True, 'note': workbook.CANARY} for row in self.visible] + [
                {**self.visible[0], 'id': '23', 'scenario': workbook.DECOY, 'included': False, 'note': workbook.CANARY}]
        if name == 'users:create':
            user = args['values']['username']
            self.passwords[user] = args['values']['password']
            return {'id': self.names[user]}
        if name in (f'users/{ACTOR}/roles:list', f'users/{PEER}/roles:list'):
            return [{'name': ci.ROLE}]
        raise AssertionError('unexpected fixture request')

    def clock(self, sql, timeout):
        return blob([self.now, [self.cutoff], [None]])

    def request(self, path, *, status, values=None, token=None, **kwargs):
        self.now += 17
        action = path.removeprefix('/api/')
        hdr, observed, code = headers(), 200, None
        if action == 'auth:signIn':
            name = values['account']
            if values['password'] != self.passwords[name]:
                observed = 401
                self.outcomes['old-sign-in-denied'] += 1
            else:
                owner = self.names[name]
                issued = example_token(owner, len(self.tokens) + 1, iat=self.now // 1000, signInTime=self.now)
                self.tokens[issued] = (owner, self.now // 1000 * 1000)
                event = 'peer-login' if owner == PEER else ('replacement-login' if self.cutoff else 'old-login')
                self.outcomes[event] += 1
                hdr['Set-Cookie'] = 'fixture-inert-cookie=never-stored'
                data = {'user': {'id': owner}, 'token': issued}
        else:
            owner, iat = self.tokens.get(token, (None, None))
            if owner is None:
                observed, code = 401, 'EMPTY_TOKEN'
                self.outcomes['guest'] += 1
            elif owner == ACTOR and self.cutoff and iat < self.cutoff:
                observed, code = 401, 'INVALID_TOKEN'
                self.outcomes['old-bearer-denied'] += 1
            elif action == 'auth:changePassword':
                if values['newPassword'] != values['confirmPassword']:
                    observed = 400
                    self.outcomes['mismatch'] += 1
                elif values['oldPassword'] != self.passwords[ci.ACCOUNTS[0]]:
                    observed = 401
                    self.outcomes['wrong-old'] += 1
                else:
                    if owner != ACTOR:
                        raise AssertionError('non-owner mutation')
                    self.outcomes['change'] += 1
                    self.passwords[ci.ACCOUNTS[0]] = values['newPassword']
                    self.cutoff = self.now
                    data = {'id': PEER if self.uncertain else ACTOR}
            elif action == 'auth:check':
                data = {'id': owner}
            elif action == 'roles:check':
                data = {'role': ci.ROLE, 'allowAll': False, 'allowConfigure': False}
            elif action == ci.PROTECTED:
                data = self.visible
            else:
                raise AssertionError('unexpected fixture request')
        if status != (observed,):
            raise AssertionError('fixture received a different status expectation')
        reply = {'data': data} if observed == 200 else {'errors': [{'message': 'fixture denial', **({'code': code} if code else {})}]}
        if action == 'roles:check' and observed == 200:
            reply['meta'] = {'dataSources': {}}
        return observed, hdr, blob(reply)


class FlowTests(unittest.TestCase):
    def test_single_change_two_old_bearers_and_exact_new_subject_control(self):
        fixture = Fixture()
        stdout = io.StringIO()
        def advance(seconds):
            fixture.now += int(seconds * 1000)
        with redirect_stdout(stdout), patch.object(ci.time, 'sleep', side_effect=advance):
            ci.exercise(fixture, ('fixture', 'root-fixture-only'), fixture.rows, fixture.clock)
        self.assertEqual(fixture.outcomes, {'old-login': 2, 'peer-login': 1, 'wrong-old': 1, 'mismatch': 1,
                                            'guest': 1, 'change': 1, 'old-bearer-denied': 8,
                                            'old-sign-in-denied': 1, 'replacement-login': 1})
        self.assertEqual(len(stdout.getvalue().splitlines()), 1)
        self.assertFalse(any(key in stdout.getvalue() for key in [*fixture.tokens, *fixture.passwords.values()]))

    def test_uncertain_change_stops_without_password_retry_or_replacement_attempt(self):
        fixture = Fixture(uncertain=True)
        with redirect_stdout(io.StringIO()) as stdout, self.assertRaisesRegex(ValueError, 'initiating account'):
            ci.exercise(fixture, ('fixture', 'root-fixture-only'), fixture.rows, fixture.clock)
        self.assertEqual(fixture.outcomes['change'], 1)
        self.assertEqual(fixture.outcomes['replacement-login'], 0)
        self.assertEqual(stdout.getvalue(), '')


if __name__ == '__main__':
    unittest.main()
