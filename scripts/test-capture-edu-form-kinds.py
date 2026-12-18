"""Offline operator admission/refusal guards; native HTTPS is checked separately."""
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from email.message import Message
import hashlib
import io
import json
import os
from pathlib import Path
import signal
import ssl
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
import capture_edu_form_kinds as capture


IDS = ('9007199254782400', '9007199254782401')
ROWS = ((7, '0000400162', 'Малая запись'), (IDS[0], '90071992547823143091', 'Длинный код'),
        (IDS[1], 'last', 'Та же величина Number, другая запись'))
TOKEN = 'private.synthetic.bearer'
CERT = b'deliberately synthetic opaque TLS peer'
PIN = hashlib.sha256(CERT).hexdigest()
ROLE = {'data': {'role': 'root', 'roleMode': 'default', 'allowAll': True}, 'meta': {'dataSources': {}}}


def page(rows=ROWS):
    return {'data': [dict(zip(capture.FIELDS, row, strict=True)) for row in rows],
            'meta': {'page': 1, 'pageSize': capture.PAGE_SIZE, 'totalPage': 1, 'count': len(rows)}}


class Response:
    version = 11

    def __init__(self, obj, *, status=200, extra=(), body=None, length=None):
        self.status = status
        self.raw = json.dumps(obj).encode('ascii') if body is None else body
        self.headers = Message()
        self.headers['Content-Type'] = 'application/json; charset=utf-8'
        self.headers['Content-Length'] = str(len(self.raw) if length is None else length)
        for key, value in extra:
            self.headers[key] = value
        self.reads = []

    def read(self, n):
        self.reads.append(n)
        return self.raw[:n]

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass


class Peer:
    def __init__(self, cert=CERT, address=(capture.HOST, capture.PORT)):
        self.cert = cert
        self.address = address

    def getpeercert(self, *, binary_form):
        assert binary_form is True
        return self.cert

    def getpeername(self):
        return self.address


class Connection:
    def __init__(self, replies, peer=None, close_on=None):
        self.sock = None
        self.peer = peer if peer is not None else Peer()
        self.replies = iter(replies)
        self.connects = 0
        self.closed = False
        self.close_on = close_on
        self.requests = []

    def connect(self):
        self.connects += 1
        self.sock = self.peer

    def request(self, method, path, *, headers):
        assert self.sock is self.peer and self.auto_open == 0
        self.requests.append((method, path, dict(headers)))

    def getresponse(self):
        if len(self.requests) == self.close_on:
            self.sock = None
        return next(self.replies)

    def close(self):
        self.closed = True


class Guards(unittest.TestCase):
    def test_native_page_keeps_small_number_and_high_exact_strings(self):
        self.assertEqual(float(IDS[0]), float(IDS[1]))
        self.assertEqual(capture.native_page(page(), 3), ROWS)
        for change in (False, 0, -1, 9007199254782400, 7.0, '07', '-7', '9223372036854775808'):
            with self.subTest(change=change), self.assertRaisesRegex(capture.Refused, 'catalog_row_identity_invalid'):
                raw = page()
                raw['data'][0]['id'] = change
                capture.native_page(raw, 3)

    def test_standard_counted_not_partial_missing_unpaginated_or_simple(self):
        ordinary = page()
        wrong = [[], {'data': ordinary['data']}, {'data': ordinary['data'], 'meta': {'hasNext': False}},
                 page(())]
        for key, value in (('count', 4), ('totalPage', 2), ('page', True), ('pageSize', 24), ('count', '3')):
            changed = deepcopy(ordinary)
            changed['meta'][key] = value
            wrong.append(changed)
        # Even a reported exact cap-sized page is not admitted at the boundary.
        wrong.append(page(tuple((n, str(n), 'synthetic') for n in range(1, capture.PAGE_SIZE + 1))))
        for case in wrong:
            with self.subTest(meta=type(case).__name__), self.assertRaisesRegex(capture.Refused, 'catalog_page_incomplete'):
                capture.native_page(case, 3)
        with self.assertRaisesRegex(capture.Refused, 'catalog_page_incomplete'):
            capture.native_page(ordinary, 2)  # independently checked expectation

    def test_exact_sorted_no_repeated_identity_even_across_wire_types(self):
        for rows in ((ROWS[1], ROWS[0], ROWS[2]), (ROWS[0], ('7', 'other', 'same id'), ROWS[2]),
                     (ROWS[0], ROWS[1], (IDS[0], 'another', 'same id'))):
            with self.assertRaisesRegex(capture.Refused, 'catalog_row_identity_invalid'):
                capture.native_page(page(rows), 3)

    def test_exact_projection_and_preparer_literal_guards(self):
        value = page()
        value['data'][0]['createdById'] = 7
        with self.assertRaisesRegex(capture.Refused, 'catalog_row_invalid'):
            capture.native_page(value, 3)
        for key, bad in (('code', 22), ('title', 'space '), ('code', '=formula'), ('title', 'a_X0042_b'),
                         ('title', '\ud800'), ('title', 'ᅠ\nfilled')):
            raw = page()
            raw['data'][1][key] = bad
            with self.assertRaisesRegex(capture.Refused, 'catalog_row_not_literal'):
                capture.native_page(raw, 3)
        raw = page()
        raw['data'][1]['code'] = ROWS[0][1]
        with self.assertRaisesRegex(capture.Refused, 'catalog_duplicate_code'):
            capture.native_page(raw, 3)

    def test_closed_utf8_json_no_duplicate_keys_or_nan(self):
        for bad in (b'{"data":[],"data":[]}', b'{"x":{"a":1,"a":2}}', b'{"x":NaN}',
                    b'{"x":Infinity}', b'\xff', b'\xef\xbb\xbf{}', b'[' * 3000):
            with self.assertRaisesRegex(capture.Refused, 'native_json_invalid'):
                capture.document(bad)

    def operate(self, replies, peer=None, pin=PIN, close_on=None):
        c = Connection(replies, peer, close_on)
        ctx = object()
        with patch.object(capture.http.client, 'HTTPSConnection', return_value=c) as transport:
            try:
                return capture.capture(ctx, pin, TOKEN, 3), c
            finally:
                self.connection = c
                transport.assert_called_once_with('127.0.0.1', 18443, context=ctx, timeout=capture.SOCKET_SECONDS)

    def test_only_fixed_gets_on_one_verified_peer_without_auth_renewal(self):
        rows, conn = self.operate([Response(ROLE), Response(page()), Response(page()), Response(ROLE)])
        self.assertEqual(rows, ROWS)
        self.assertEqual(conn.connects, 1)
        self.assertTrue(conn.closed)
        expected = '/api/schoolEducationFormKinds:list?page=1&pageSize=25&sort=id&fields%5B%5D=id&fields%5B%5D=code&fields%5B%5D=title'
        self.assertEqual([(method, path) for method, path, _ in conn.requests],
                         [('GET', p) for p in ('/api/roles:check', expected, expected, '/api/roles:check')])
        self.assertTrue(all(h == {'Authorization': 'Bearer ' + TOKEN, 'X-Role': 'root',
                                 'X-Data-Source': 'main', 'Accept': 'text/event-stream', 'X-Authenticator': 'basic',
                                 'Accept-Encoding': 'identity', 'Cache-Control': 'no-store, no-cache'} for _, _, h in conn.requests))

    def test_peer_fingerprint_and_address_precede_any_bearer(self):
        for peer, pin in ((Peer(cert=b'different'), PIN), (Peer(address=('127.0.0.2', 18443)), PIN),
                          (Peer(), 'a' * 64)):
            with self.assertRaisesRegex(capture.Refused, 'native_tls_peer_mismatch'):
                self.operate([], peer, pin)
            self.assertEqual(self.connection.requests, [])
            self.assertTrue(self.connection.closed)

    def test_no_redirect_response_data_credentials_or_unverified_reconnect(self):
        for response, why in ((Response(ROLE, status=308, extra=(('Location', 'https://127.0.0.2:18443'),)),
                              'native_unexpected_status'),
                             (Response(ROLE, extra=(('X-New-Token', TOKEN),)), 'native_unexpected_headers'),
                             (Response(ROLE, extra=(('Set-Cookie', 'token=private'),)), 'native_unexpected_headers'),
                             (Response(ROLE, extra=(('Content-Encoding', 'gzip'),)), 'native_unexpected_headers'),
                             (Response(ROLE, extra=(('Transfer-Encoding', 'chunked'),)), 'native_unexpected_headers'),
                             (Response(ROLE, extra=(('Link', '</different>; rel="next"'),)), 'native_unexpected_headers'),
                             (Response(ROLE, extra=(('Content-Length', '43'),)), 'native_unexpected_headers'),
                             (Response(ROLE, length=capture.MAX_BODY + 1), 'native_response_limit')):
            with self.assertRaisesRegex(capture.Refused, why):
                self.operate([response])
            self.assertEqual(len(self.connection.requests), 1)
            self.assertEqual(response.reads, [])
        with self.assertRaisesRegex(capture.Refused, 'native_connection_changed'):
            self.operate([Response(ROLE)], close_on=1)
        self.assertEqual(len(self.connection.requests), 1)
        self.assertEqual(self.connection.connects, 1)

    def test_truncated_body_and_non_root_deny_before_reading_catalog(self):
        for reply, why in ((Response(ROLE, length=10000), 'native_response_incomplete'),
                           (Response(ROLE, status=403), 'native_root_required'),
                           (Response({'data': {'role': 'root', 'roleMode': 'default', 'allowAll': 1},
                                      'meta': {'dataSources': {}}}), 'native_root_required'),
                           (Response({'data': {'role': 'root', 'roleMode': 'union', 'allowAll': True},
                                      'meta': {'dataSources': {}}}), 'native_root_required'),
                           (Response({'data': ROLE['data'], 'meta': {'dataSources': {'not-main': {}}}}),
                            'native_root_required')):
            with self.assertRaisesRegex(capture.Refused, why):
                self.operate([reply])
            self.assertEqual(len(self.connection.requests), 1)
        with self.assertRaisesRegex(capture.Refused, 'native_root_required'):
            self.operate([Response(ROLE), Response(page()), Response(page()), Response(ROLE, status=401)])

    def test_identity_title_or_type_change_not_masked_by_same_count(self):
        title = list(ROWS)
        title[1] = (IDS[0], ROWS[1][1], 'different title')
        identity = list(ROWS)
        identity[2] = ('9007199254782402', *ROWS[2][1:])
        type_drift = list(ROWS)
        type_drift[0] = ('7', *ROWS[0][1:])
        for after in (title, identity, type_drift):
            with self.assertRaisesRegex(capture.Refused, 'catalog_changed_between_reads'):
                self.operate([Response(ROLE), Response(page()), Response(page(after))])

    def test_whole_session_timeout_not_just_socket_timeout(self):
        old = signal.getsignal(signal.SIGALRM)
        with patch.object(capture, 'SESSION_SECONDS', .02):
            with self.assertRaisesRegex(capture.Refused, 'native_deadline_exceeded'):
                with capture.total_deadline():
                    time.sleep(.4)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0, 0))
        self.assertEqual(signal.getsignal(signal.SIGALRM), old)

    def test_auth_private_file_modes_non_links_and_no_injection(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            token = root / 'root.jws'
            token.write_bytes((TOKEN + '\n').encode())
            token.chmod(0o600)
            self.assertEqual(capture.read_token(token), TOKEN)
            for content in (b'', b'a.b.c\r\n', b'a.b.c\n\n', b'a.b.c\nAuthorization: x.y.z',
                            b' ' + TOKEN.encode(), b'a' * 4096 + b'.b.c'):
                token.write_bytes(content)
                with self.assertRaisesRegex(capture.Refused, 'private_root_token_required'):
                    capture.read_token(token)
            token.write_text(TOKEN)
            (root / 'symbolic').symlink_to(token)
            with self.assertRaisesRegex(capture.Refused, 'private_root_token_required'):
                capture.read_token(root / 'symbolic')
            os.link(token, root / 'hard')
            with self.assertRaisesRegex(capture.Refused, 'private_root_token_required'):
                capture.read_token(token)
            (root / 'hard').unlink()
            token.chmod(0o644)
            with self.assertRaisesRegex(capture.Refused, 'private_root_token_required'):
                capture.read_token(token)
            token.chmod(0o600)
            root.chmod(0o755)
            with self.assertRaisesRegex(capture.Refused, 'private_root_token_required'):
                capture.read_token(token)

    def test_ca_context_has_no_ambient_keylog_or_trust_roots(self):
        with tempfile.TemporaryDirectory() as d:
            pem = Path(d) / 'root.pem'
            keylog = Path(d) / 'should-not-exist'
            pem.write_text('-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n')
            empty = {'x509': 0, 'x509_ca': 0, 'crl': 0}
            single = {'x509': 1, 'x509_ca': 1, 'crl': 0}
            with patch.dict(os.environ, {'SSLKEYLOGFILE': str(keylog)}), \
                    patch.object(capture.ssl.SSLContext, 'cert_store_stats', side_effect=(empty, single)), \
                    patch.object(capture.ssl.SSLContext, 'load_verify_locations') as load:
                tls = capture.trusted_context(pem)
                load.assert_called_once_with(cadata=pem.read_text())
            with patch.object(capture.ssl.SSLContext, 'cert_store_stats', return_value=single), \
                    patch.object(capture.ssl.SSLContext, 'load_verify_locations') as load:
                with self.assertRaisesRegex(capture.Refused, 'explicit_trusted_ca_required'):
                    capture.trusted_context(pem)
                load.assert_not_called()
            self.assertEqual(tls.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(tls.check_hostname)
            self.assertIsNone(tls.keylog_filename)
            self.assertFalse(keylog.exists())

    def test_public_output_exact_shape_private_mode_no_replace_and_safe_errors(self):
        with tempfile.TemporaryDirectory() as d:
            parent = Path(d)
            output = parent / 'catalog.json'
            token = parent / 'secret.jws'
            argv = ['--verified-tiny-synthetic-stand', '--expected-count', '3', '--ca-file', str(parent / 'ca'),
                    '--server-cert-sha256', PIN, '--root-token-file', str(token), '--output', str(output)]

            def invoke():
                stdout, stderr = io.StringIO(), io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    status = capture.main(argv)
                return status, stdout.getvalue(), stderr.getvalue()

            with patch.object(capture, 'trusted_context', return_value=object()), \
                    patch.object(capture, 'read_token', return_value=TOKEN), \
                    patch.object(capture, 'capture', return_value=ROWS) as network:
                status, raw, err = invoke()
                self.assertEqual((status, err), (0, ''))
                data = output.read_bytes()
                inode = output.stat()
                self.assertEqual(inode.st_mode & 0o777, 0o600)
                self.assertEqual(inode.st_nlink, 1)
                self.assertEqual(json.loads(raw), {'capturedRows': 3, 'inventorySha256': hashlib.sha256(data).hexdigest()})
                self.assertNotIn(IDS[0].encode(), data)
                self.assertNotIn(TOKEN.encode(), data)
                self.assertEqual(capture.preparation.inventory_codes(data), {row[1] for row in ROWS})
                self.assertEqual(invoke(), (1, '', capture.PREFIX + 'output_exists\n'))
                self.assertEqual(output.read_bytes(), data)
                self.assertEqual(output.stat().st_ino, inode.st_ino)
                output.unlink()
                output.symlink_to('not-there')
                self.assertEqual(invoke(), (1, '', capture.PREFIX + 'output_exists\n'))
                self.assertTrue(output.is_symlink())
                output.unlink()
                network.side_effect = capture.Refused('catalog_changed_between_reads')
                self.assertEqual(invoke(), (1, '', capture.PREFIX + 'catalog_changed_between_reads\n'))
                self.assertEqual(set(parent.iterdir()), set())
                self.assertEqual(network.call_count, 2)

    def test_known_no_replace_atomic_even_if_name_appears_after_network(self):
        with tempfile.TemporaryDirectory() as d:
            parent = Path(d)
            output = parent / 'catalog.json'
            argv = ['--verified-tiny-synthetic-stand', '--expected-count', '3', '--ca-file', str(parent / 'ca'),
                    '--server-cert-sha256', PIN, '--root-token-file', str(parent / 'key'), '--output', str(output)]

            def during_request(*_):
                output.write_bytes(b'new owner contents')
                return ROWS

            stdout, stderr = io.StringIO(), io.StringIO()
            with patch.object(capture, 'trusted_context', return_value=object()), \
                    patch.object(capture, 'read_token', return_value=TOKEN), \
                    patch.object(capture, 'capture', side_effect=during_request), \
                    redirect_stdout(stdout), redirect_stderr(stderr):
                result = capture.main(argv)
            self.assertEqual((result, stdout.getvalue(), stderr.getvalue()),
                             (1, '', capture.PREFIX + 'output_exists\n'))
            self.assertEqual(output.read_bytes(), b'new owner contents')
            self.assertEqual(set(parent.iterdir()), {output})

    def test_native_witness_is_importable_and_reads_both_exact_metadata_stores(self):
        home = Path(__file__).resolve().parents[1]
        with patch.object(sys, 'path', [str(home / 'v2'), *sys.path]):
            import form_kind_capture_ci as fixture
        query = fixture.query_inventory()
        self.assertTrue(query.startswith('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;'))
        self.assertIn('ONLY public."collections" WHERE name=', query)
        self.assertIn('ONLY public."dataSourcesCollections" WHERE name=', query)
        self.assertIn('ONLY public."dataSourcesRolesResources"', query)
        bootstrap = (home / 'v2/test-school-acl.py').read_text()
        armed = 'form_kind_capture_ci.exercise(native, root, reader, public)'
        retirement = 'catalog_role_retirement_ci.exercise(native, root, user, password, reader, public, private,'
        self.assertEqual(bootstrap.count(armed), 1)
        self.assertLess(bootstrap.index(armed), bootstrap.index(retirement))

    def test_unknown_arguments_and_bad_count_do_not_echo_or_start_network(self):
        for args in (['--arbitrary-url', 'https://should-not-echo.example'], ['--expected-count', '025'],
                     ['--expected-count', '25'], ['--expected-count', '0']):
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr), patch.object(capture, 'capture') as access:
                with self.assertRaises(SystemExit) as result:
                    capture.main(args)
            self.assertEqual(result.exception.code, 2)
            self.assertEqual(stdout.getvalue(), '')
            self.assertNotIn('should-not-echo', stderr.getvalue())
            self.assertTrue(stderr.getvalue().endswith(capture.PREFIX + 'invalid_arguments\n'))
            access.assert_not_called()


if __name__ == '__main__':
    unittest.main()
