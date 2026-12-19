"""Owned stock HTTPS: one unread-body upload, and independent same-content CRUD."""
from contextlib import contextmanager
import csv
import errno
import hashlib
import http.client
import io
import os
import pwd
import re
import signal
import socket
from pathlib import Path
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

import form_kind_capture_ci as capture_fixture
import form_kind_import_ci as stock
import form_kind_prepare_ci as prepare_fixture

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import reconcile_edu_form_kind_import as reconcile
import pre_review_xlsx as runtime_pin


BASE = 'https://127.0.0.1:18443'
ENV = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'TZ': 'UTC'}
NEW = (('00000640990124', 'Синтетическая форма; «первая» & учебная'),
       ('90071992547826442001', 'Синтетическая форма "вторая"'))
WRONG_TITLE = 'Подменённое синтетическое название'
CRUD_IDS = ('9007199254796401', '9007199254796400')
EXTRA = {'id': '9007199254796404', 'code': 'ci-edu-form-reconcile-extra', 'title': 'Посторонняя синтетическая строка'}
RESOURCE = stock.COLLECTION
DB_NAME = re.compile(r'otkrytie_ci_xlsx_[0-9a-f]{16}')
APP_PORT, HTTPS_PORT = 13003, 18443
GET_ROUTES = ('/api/roles:check', '/api/' + RESOURCE + ':list')
POST_ROUTES = ('/api/' + RESOURCE + ':create', '/api/' + RESOURCE + ':update',
               '/api/' + RESOURCE + ':destroy', stock.ROUTE)
STATE_LISTS = {
    'rows', 'legacyMetadata', 'mainMetadata', 'roles', 'memberships', 'legacyGrants', 'legacyActions',
    'sourceRoles', 'sourceGrants', 'sourceActions', 'sourceScopes', 'tasks', 'sessions', 'roleMode',
}


def require(ok, reason):
    if not ok:
        raise ValueError('EDU import reconciliation: ' + reason)


class OneShot:
    """Only the owned CI fixture supplies this no-proxy/no-redirect TLS opener."""
    def __init__(self, opener, token):
        self.opener, self.token = opener, token
        self.attempts = 0

    def upload_unread(self, blob, literals):
        require(self.attempts == 0, 'test already attempted stock import; no replay')
        wire = stock.literal_multipart(blob, (stock.HEADERS, *literals))
        require(wire.count(blob) == 1 and bool(self.token), 'stock multipart not bound to the exact workbook bytes')
        request = urllib.request.Request(BASE + stock.ROUTE, method='POST', data=wire, headers={
            'Authorization': 'Bearer ' + self.token, 'X-Role': 'root', 'X-Data-Source': 'main',
            'X-Authenticator': 'basic', 'Accept': 'text/event-stream',
            'Content-Type': 'multipart/form-data; boundary=' + stock.BOUNDARY.decode('ascii'),
        })
        self.attempts += 1  # Consume before any possible transport or HTTP failure.
        try:
            try:
                response = self.opener.open(request, timeout=18)
            except urllib.error.HTTPError as exc:
                response = exc
            try:
                require(response.status == 200 and response.geturl() == BASE + stock.ROUTE
                        and response.headers.get_content_type() == 'application/json'
                        and not any(key in response.headers for key in
                                    ('Content-Disposition', 'X-New-Token', 'Set-Cookie', 'Location')),
                        'native upload status/authority uncertain; no replay')
                # Deliberate response-body-loss simulation: no read, decode,
                # successCount check, real outage, or second POST.
            finally:
                response.close()
        except (OSError, http.client.HTTPException):
            raise ValueError('EDU import reconciliation: upload outcome uncertain; no replay') from None


class Case:
    """Closed commands exercised through the actual operator entry points."""
    def __init__(self, private, ca, app, node, token):
        self.private, self.ca, self.app, self.node = private, ca, app, node
        self.pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(ca.read_text(encoding='ascii'))).hexdigest()
        self.token_path = private / 'root.jws'
        capture_fixture.write_private(self.token_path, token.encode('ascii'))

    def cli(self, script, args, *, env=ENV):
        return subprocess.run(['/usr/bin/python3', '-B', str(ROOT / 'scripts' / script), *args],
                              cwd=self.private, env=env, capture_output=True, timeout=35, check=False)

    def capture(self, name, state, *, after=None):
        if after:
            started = reconcile.utc(after['recordedAtUtc'], 'bad_test_clock')
            cutoff = time.monotonic() + 4
            while reconcile.now_utc() <= started:
                require(time.monotonic() < cutoff, 'fixture cannot observe a later current capture')
                time.sleep(.05)
        destination = self.private / (name + '.json')
        result = self.cli('capture_edu_form_kinds.py', [
            '--verified-tiny-synthetic-stand', '--expected-count', str(state['count']), '--ca-file', str(self.ca),
            '--server-cert-sha256', self.pin, '--root-token-file', str(self.token_path), '--output', str(destination),
        ])
        require(result.returncode == 0 and not result.stderr, 'unchanged .62 native capture refused')
        raw = capture_fixture.inspect_private(destination)
        captured = stock.document(raw, reconcile.preparation.MAX_INVENTORY)
        expected = [{'code': code, 'title': title} for _, code, title in capture_fixture.projection(state)]
        require(captured['rows'] == expected and captured['totalCount'] == state['count']
                and all(row.keys() == {'code', 'title'} for row in captured['rows'])
                and stock.document(result.stdout) ==
                {'capturedRows': state['count'], 'inventorySha256': hashlib.sha256(raw).hexdigest()},
                'exact .62 capture is not the observed complete native catalog')
        return destination

    def csv(self, name, rows):
        stream = io.StringIO(newline='')
        csv.writer(stream, delimiter=';').writerows([stock.HEADERS, *rows])
        target = self.private / (name + '.csv')
        capture_fixture.write_private(target, stream.getvalue().encode('utf-8'))
        return target

    def prepare(self, name, inputs):
        workbook = self.private / (name + '.xlsx')
        result = self.cli('prepare_edu_form_kinds.py', [
            '--csv', str(inputs['csv']), '--inventory', str(inputs['baseline']), '--app', str(self.app),
            '--output', str(workbook), '--reviewed-complete-catalog'],
                          env=ENV | {'PATH': str(self.node.parent) + ':' + ENV['PATH']})
        require(result.returncode == 0 and not result.stderr, 'unchanged .55 preparation refused')
        receipt = self.private / (name + '.receipt')
        capture_fixture.write_private(receipt, result.stdout)
        return inputs | {'xlsx': workbook, 'receipt': receipt}

    def reconcile(self, command, case, inputs, *, after=None, why=None):
        args = [command, '--case', str(case)]
        for field in reconcile.LIMITS:
            args += ['--' + field, str(inputs[field])]
        if command == 'freeze':
            args += ['--verified-idle-synthetic-baseline']
        else:
            require(after is not None, 'missing fresh native capture')
            args += ['--after', str(after), '--verified-fresh-same-idle-synthetic-source']
        result = self.cli('reconcile_edu_form_kind_import.py', args)
        if why is not None:
            require((result.returncode, result.stdout, result.stderr) ==
                    (1, b'', (reconcile.PREFIX + why + '\n').encode('ascii')),
                    'operator did not return the strict expected STOP')
        else:
            want = reconcile.FROZEN if command == 'freeze' else reconcile.MATCH
            require(result.returncode == 0 and not result.stderr
                    and stock.document(result.stdout) == {'status': want},
                    'operator did not return its sole qualified status')

    def freeze(self, filename, inputs):
        path = self.private / filename
        self.reconcile('freeze', path, inputs)
        raw = capture_fixture.inspect_private(path)
        doc = stock.document(raw, reconcile.MAX_CASE)
        require(doc.get(reconcile.FROZEN) is True and doc['inputSha256'] ==
                {key: hashlib.sha256(capture_fixture.inspect_private(item)).hexdigest() for key, item in inputs.items()},
                'private case is not bound to the exact generated inputs')
        return path, raw, doc


def qualified_catalog(actual, original, expected):
    capture_fixture.same_context(original, actual)
    old = {row['code']: row for row in original['rows']}
    new = {row['code']: row for row in actual['rows']}
    require(len(new) == actual['count'] and len(old) == original['count'] and
            all(new.get(code) == row for code, row in old.items())
            and {code: row['title'] for code, row in new.items() if code not in old} == dict(expected),
            'whole native catalog or pre-existing physical rows differ')
    return {code: new[code] for code, _ in expected}


def observed(query, database):
    # Reuse the exact .62 snapshot query, but admit only the isolated .49/.55
    # database and ordinary tiny catalog, not the protected main fixture.
    got = stock.document(query(capture_fixture.query_inventory()), capture_fixture.DOC_LIMIT)
    require(type(got) is dict and got.keys() == STATE_LISTS | {'db', 'pg17', 'encoded', 'count', 'ordinary'}
            and DB_NAME.fullmatch(database) and got['db'] == database and got['pg17'] is True
            and got['encoded'] is True and got['ordinary'] is True, 'outside owned ordinary native catalog')
    require(all(type(got[key]) is list and len(got[key]) <= capture_fixture.ACL_LIMIT for key in STATE_LISTS)
            and type(got['count']) is int and 0 < got['count'] == len(got['rows']) <= reconcile.CAP
            and len(got['legacyMetadata']) == 1 and len(got['mainMetadata']) <= 1
            and all((row.get('options') is None or type(row['options']) is dict and
                     row['options'].get('simplePaginate', False) is False)
                    for row in got['legacyMetadata'] + got['mainMetadata'])
            and len(got['roleMode']) == 1 and got['roleMode'][0][1] in (None, 'default')
            and bool(got['sessions']), 'incomplete native catalog or ACL metadata')
    for key in ('sourceGrants', 'legacyGrants'):
        require(not any(row['name'] == RESOURCE and row['roleName'] != 'root' for row in got[key]),
                'stock import fixture has unrelated explicit catalog grants')
    projection = capture_fixture.projection(got)
    for identity, code, title in projection:
        require(type(identity) is str and stock.key({'id': identity}) == identity
                and type(code) is str and type(title) is str, 'invalid physical catalog projection')
    require(sorted({i for i, _, _ in projection}, key=int) == [i for i, _, _ in projection]
            and len({code for _, code, _ in projection}) == len(projection),
            'physical catalog ordering or identities differ')
    return got


def run_case(opener, query, database, root, ca, app, node, storage, layout, private):
    require(DB_NAME.fullmatch(database) and ca.resolve(strict=True) == ca and app.resolve(strict=True) == app
            and node.resolve(strict=True) == node and storage.resolve(strict=True) == storage
            and app.parent == storage.parent and layout[1] == (app / 'storage' / 'tmp', storage / 'tmp')
            and private.stat().st_uid == os.geteuid() and stat.S_IMODE(private.stat().st_mode) == 0o700,
            'outside owned TLS application, spool, or private fixture')
    require(query(stock.PROVEN_SCHEMA).strip() == query(prepare_fixture.DETERMINISTIC).strip() == b't'
            and capture_fixture.capture.MAX_ROWS == reconcile.CAP
            and float(CRUD_IDS[0]) == float(CRUD_IDS[1]), 'native schema or exact near-neighbor witness differs')
    stock.empty_tmp(layout)

    def state():
        return observed(query, database)

    def stock_case(action, *, args=None, payload, status=(200,)):
        _, raw = capture_fixture.status_only(opener, f'/api/{RESOURCE}:{action}' + (args or ''),
                                            expect=status, token=root, role='root', data=payload)
        obj = stock.document(raw)
        require(type(obj) is dict and obj.keys() == {'data'}, 'fixture stock CRUD response differs')
        return obj['data']

    def create(rows):
        saved = stock_case('create', payload=rows, status=(200, 201))
        require(type(saved) is list and len(saved) == len(rows) and
                all({key: row[key] for key in wanted} == wanted for row, wanted in zip(saved, rows, strict=True)),
                'exact synthetic CRUD creation differs')

    def remove(rows):
        for row in rows:
            count = stock_case('destroy', args='?filterByTk=' + stock.key(row), payload={})
            require(type(count) is int and count == 1, 'test-owned exact key removal not observed')

    original = state()
    require(0 < original['count'] <= reconcile.CAP - 3
            and not {row['id'] for row in original['rows']} & {*CRUD_IDS, EXTRA['id']}
            and not {row['code'] for row in original['rows']} & {NEW[0][0], NEW[1][0], EXTRA['code']},
            'native fixture not a fresh small known scope')
    operator = Case(private, ca, app, node, root)
    baseline = operator.capture('a-baseline', original)
    csv_main = operator.csv('original', NEW)
    a = operator.prepare('a-prepared', {'baseline': baseline, 'csv': csv_main})
    a_case, a_bytes, a_meta = operator.freeze('a-case.json', a)
    require(state() == original, 'freeze changed native catalog or metadata')
    operator.reconcile('freeze', a_case, a, why='case_exists')

    changed = (NEW[0], (NEW[1][0], WRONG_TITLE))
    csv_special = operator.csv('different', changed)
    operator.reconcile('freeze', private / 'wrong-csv.json', a | {'csv': csv_special},
                       why='xlsx_literals_differ_from_csv')
    actual_alternate = operator.prepare('different', {'baseline': baseline, 'csv': csv_special})
    operator.reconcile('freeze', private / 'wrong-xlsx.json', actual_alternate | {'csv': csv_main},
                       why='xlsx_literals_differ_from_csv')
    require(not (private / 'wrong-csv.json').exists() and not (private / 'wrong-xlsx.json').exists()
            and capture_fixture.inspect_private(a_case) == a_bytes, 'mismatched freeze left an artifact')

    # One authorized fixture POST only, using the literal exact case-bound
    # blob; the unrelated CRUD lane will never reach this sender.
    blob = capture_fixture.inspect_private(a['xlsx'])
    require(hashlib.sha256(blob).hexdigest() == a_meta['inputSha256']['xlsx'], 'case-bound upload bytes differ')
    stock.empty_tmp(layout)
    upload = OneShot(opener, root)
    upload.upload_unread(blob, NEW)
    stock.empty_tmp(layout)
    after_upload = state()
    uploaded = qualified_catalog(after_upload, original, NEW)
    require(len({stock.key(item) for item in uploaded.values()}) == 2
            and not {stock.key(item) for item in uploaded.values()} & {*CRUD_IDS, EXTRA['id']},
            'stock import lacks separate exact native identities')
    a_after = operator.capture('a-current', after_upload, after=a_meta)
    operator.reconcile('reconcile', a_case, a, after=a_after)
    operator.reconcile('reconcile', a_case, a, after=baseline, why='after_not_later_than_case')
    require(state() == after_upload and capture_fixture.inspect_private(a_case) == a_bytes,
            'read-only reconciliation changed native catalog or case')
    print('EDU import reconciliation: one exact stock HTTPS XLSX POST, body deliberately unread, fresh .62 and physical catalog matched with no resend',
          flush=True)

    # Exact test-owned cleanup between the two independent lanes. This is
    # NOT available in the operator command and not recovery advice.
    remove(uploaded.values())
    require(state() == original, 'native A test cleanup did not restore the unchanged baseline')
    b_baseline = operator.capture('b-baseline', original, after=a_meta)
    operator.reconcile('reconcile', a_case, a, after=b_baseline, why='current_catalog_does_not_match')
    b = operator.prepare('b-prepared', {'baseline': b_baseline, 'csv': csv_main})
    b_case, b_bytes, b_meta = operator.freeze('b-case.json', b)
    b_blob = capture_fixture.inspect_private(b['xlsx'])
    require(b_blob != blob, 'separate stock .55 preparation did not yield different compatible bytes')
    reconcile.xlsx.validate(b_blob, NEW)
    operator.reconcile('reconcile', a_case, a | {'xlsx': b['xlsx']}, after=a_after, why='frozen_input_bytes_changed')
    operator.reconcile('freeze', private / 'wrong-receipt.json', a | {'xlsx': b['xlsx']},
                       why='preparation_receipt_mismatch')
    require(not (private / 'wrong-receipt.json').exists(), 'swapped compatible workbook left a case')

    # Distinct CRUD produces the same observed literal map with different
    # IDs and insertion order. Partial, replaced title and extra rows STOP
    # before anyone can mistake the matching counts for observed evidence.
    create([{'id': CRUD_IDS[0], 'code': NEW[0][0], 'title': NEW[0][1]}])
    partial = state()
    qualified_catalog(partial, original, NEW[:1])
    partial_file = operator.capture('b-partial', partial, after=b_meta)
    operator.reconcile('reconcile', b_case, b, after=partial_file, why='current_catalog_does_not_match')

    create([{'id': CRUD_IDS[1], 'code': NEW[1][0], 'title': WRONG_TITLE}])
    same_count = state()
    wrong = qualified_catalog(same_count, original, changed)
    wrong_file = operator.capture('b-wrong-title', same_count, after=b_meta)
    operator.reconcile('reconcile', b_case, b, after=wrong_file, why='current_catalog_does_not_match')
    require(stock.key(wrong[NEW[1][0]]) == CRUD_IDS[1], 'wrong-title control lost exact native key')

    changed_rows = stock_case('update', args='?filterByTk=' + CRUD_IDS[1], payload={'title': NEW[1][1]})
    require(type(changed_rows) is list and len(changed_rows) == 1 and
            stock.key(changed_rows[0]) == CRUD_IDS[1] and changed_rows[0].get('title') == NEW[1][1],
            'stock exact synthetic title update readback differs')
    same_literals = state()
    created = qualified_catalog(same_literals, original, NEW)
    require(tuple(stock.key(created[code]) for code, _ in NEW) == CRUD_IDS
            and {stock.key(item) for item in uploaded.values()}.isdisjoint(CRUD_IDS),
            'stock CRUD and stock import did not produce demonstrably distinct exact IDs')
    b_after = operator.capture('b-current', same_literals, after=b_meta)
    operator.reconcile('reconcile', b_case, b, after=b_after)
    operator.reconcile('reconcile', a_case, a, after=b_after)
    require(state() == same_literals, 'matching no-send case changed native state')
    create([EXTRA])
    extra = state()
    extra_rows = qualified_catalog(extra, original, (*NEW, (EXTRA['code'], EXTRA['title'])))
    extra_file = operator.capture('b-extra', extra, after=b_meta)
    operator.reconcile('reconcile', b_case, b, after=extra_file, why='current_catalog_does_not_match')
    remove([extra_rows[EXTRA['code']], *created.values()])
    stock.empty_tmp(layout)
    require(state() == original and upload.attempts == 1
            and capture_fixture.inspect_private(a_case) == a_bytes and capture_fixture.inspect_private(b_case) == b_bytes,
            'catalog/ACL/metadata, one-shot counter, or frozen files changed unexpectedly')
    print('EDU import reconciliation: no-upload stock CRUD with distinct IDs matched only content; absent/partial/wrong-title/extra/stale/swapped controls STOP',
          flush=True)
    print('EDU import reconciliation: exact preexisting physical rows, collection metadata/ACL and both native upload spools preserved',
          flush=True)


def gateway_config(folder):
    """A test-only HTTPS facade for the six exact owned native routes."""
    require(folder.is_absolute() and re.fullmatch(r'/[A-Za-z0-9_./-]+', str(folder)),
            'unsupported fixture HTTPS directory')
    actions = ''.join(
        f'        location = {route} {{ if ($request_method != {method}) {{ return 405; }}\n'
        f'            proxy_pass http://127.0.0.1:{APP_PORT}; }}\n'
        for method, routes in (('GET', GET_ROUTES), ('POST', POST_ROUTES)) for route in routes)
    return f"""worker_processes 1;
pid {folder}/https.pid;
error_log stderr crit;
events {{ worker_connections 64; }}
http {{
    access_log off;
    client_body_temp_path {folder}/body;
    proxy_temp_path {folder}/proxy;
    fastcgi_temp_path {folder}/fastcgi;
    uwsgi_temp_path {folder}/uwsgi;
    scgi_temp_path {folder}/scgi;
    server {{
        listen 127.0.0.1:{HTTPS_PORT} ssl;
        server_name 127.0.0.1;
        ssl_certificate {folder}/trust.pem;
        ssl_certificate_key {folder}/fixture.key;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_session_tickets off;
        if ($host != 127.0.0.1) {{ return 421; }}
        client_max_body_size 160k;
        client_body_timeout 6s;
        proxy_connect_timeout 3s;
        proxy_read_timeout 22s;
        proxy_send_timeout 12s;
        proxy_http_version 1.1;
        proxy_next_upstream off;
        proxy_set_header Host 127.0.0.1:{HTTPS_PORT};
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Connection "";
        proxy_buffering off;
{actions}        location / {{ return 404; }}
    }}
}}
"""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


def https_listener():
    try:
        with socket.socket() as port:
            port.settimeout(.3)
            status = port.connect_ex(('127.0.0.1', HTTPS_PORT))
            require(status in (0, errno.ECONNREFUSED), 'could not verify dedicated TLS port')
            return status == 0
    except OSError:
        raise ValueError('EDU import reconciliation: could not verify dedicated TLS port') from None


def private_gateway_directory(folder):
    res = folder.resolve(strict=True)
    require(res == folder and folder.is_dir() and folder.stat().st_uid == os.geteuid()
            and stat.S_IMODE(folder.stat().st_mode) == 0o700, 'unexpected private gateway directory')
    return res


@contextmanager
def private_https(folder, nginx):
    """No app or shared service edits. Only an unprivileged owned sidecar."""
    private_gateway_directory(folder)
    require(os.geteuid() != 0 and nginx.is_file() and nginx.resolve(strict=True) == nginx
            and not https_listener(), 'dedicated HTTPS port/executable unavailable')
    for label in ('body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'):
        (folder / label).mkdir(mode=0o700)
    ca = folder / 'trust.pem'
    cert = subprocess.run(['/usr/bin/openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                           '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
                           '-addext', 'extendedKeyUsage=serverAuth', '-out', str(ca),
                           '-keyout', str(folder / 'fixture.key')],
                          cwd=folder, env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          timeout=20, check=False)
    require(cert.returncode == 0 and stat.S_IMODE((folder / 'fixture.key').stat().st_mode) == 0o600,
            'could not generate genuinely private fixture certificate')
    conf = folder / 'nginx.conf'
    capture_fixture.write_private(conf, gateway_config(folder).encode('ascii'))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=str(ca))
    peer = ssl.PEM_cert_to_DER_cert(ca.read_text(encoding='ascii'))
    proc = subprocess.Popen([str(nginx), '-e', 'stderr', '-p', str(folder), '-c', str(conf), '-g', 'daemon off;'],
                            cwd=folder, env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True)
    try:
        until = time.monotonic() + 8
        while True:
            require(proc.poll() is None and time.monotonic() < until, 'dedicated HTTPS listener did not start')
            try:
                with socket.create_connection(('127.0.0.1', HTTPS_PORT), timeout=.4) as plain:
                    with context.wrap_socket(plain, server_hostname='127.0.0.1') as tls:
                        require(tls.getpeercert(binary_form=True) == peer, 'dedicated HTTPS peer differs')
                break
            except OSError:
                time.sleep(.05)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                            urllib.request.HTTPSHandler(context=context))
        yield opener, ca
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=4)
        require(not https_listener(), 'dedicated HTTPS listener not confirmed stopped')


def run_isolated(database, app, storage, node, layout, root, query, nginx):
    require(DB_NAME.fullmatch(database) and type(root) is dict and root.keys() == {'role', 'token'}
            and root['role'] == 'root' and type(root['token']) is str and bool(root['token'])
            and app.parent == storage.parent and app.name == 'app' and storage.name == 'storage',
            'outside the existing private import fixture')
    parent = private_gateway_directory(app.parent)
    with tempfile.TemporaryDirectory(prefix='edu-reconcile64-', dir=parent) as temp:
        folder = Path(temp)
        with private_https(folder, nginx) as (opener, ca):
            inputs = folder / 'private'
            inputs.mkdir(mode=0o700)
            run_case(opener, query, database, root['token'], ca, app, node, storage, layout, inputs)


def admitted_unit(properties, app, uid, name):
    expected = {b'ActiveState', b'MainPID', b'WorkingDirectory', b'User', b'ProtectSystem', b'ReadWritePaths'}
    path = os.fsencode(app)
    return (properties.keys() == expected and properties[b'ActiveState'] == b'active'
            and bool(re.fullmatch(rb'[1-9][0-9]{0,11}', properties[b'MainPID']))
            and properties[b'WorkingDirectory'] == path
            and properties[b'User'] in (str(uid).encode('ascii'), name.encode('ascii'))
            and properties[b'ProtectSystem'] == b'strict'
            and properties[b'ReadWritePaths'] == os.fsencode(app.parent))


def verify_isolated(database, app, storage, node, layout, root, query, unit):
    """Hosted hook: the original service/profile is never made writable."""
    from pre_workbook_runtime_ci import listener, query as pg_query, run, unit_properties
    require(os.geteuid() != 0 and (os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT'))
            == ('true', 'github-hosted') and DB_NAME.fullmatch(database), 'not the owned hosted disposable runtime')
    suffix = database.removeprefix('otkrytie_ci_xlsx_')
    fixture = app.parent
    top = fixture.parent.parent
    require(fixture.name == 'pre-workbook' and fixture.parent.name == 'period-lifecycle'
            and top.parent == Path('/opt') and re.fullmatch(r'otkrytie-v2-ci\.[A-Za-z0-9]{6}', top.name)
            and Path.cwd() == top / 'app' and not listener(13000) and not listener(13002)
            and unit == 'otkrytie-pre-xlsx-ci-' + suffix + '-server.service',
            'outside the separate existing import service')
    props = {b'ActiveState', b'MainPID', b'WorkingDirectory', b'User', b'ProtectSystem', b'ReadWritePaths'}

    def check_runtime():
        raw = run(['sudo', 'systemctl', 'show', '--property=' + ','.join(p.decode('ascii') for p in sorted(props)),
                   unit], timeout=12)
        require(admitted_unit(unit_properties(raw, props), app, os.geteuid(), pwd.getpwuid(os.geteuid()).pw_name)
                and [line.split()[3] for line in listener(APP_PORT)] == [b'127.0.0.1:13003']
                and not listener(HTTPS_PORT)
                and pg_query('postgres', f"SELECT DISTINCT usename FROM pg_stat_activity WHERE datname='{database}' "
                                        "AND backend_type='client backend'") == database.encode('ascii'),
                'hosted service, app write boundary, owned database or TLS port differs')
        stock.empty_tmp(layout)

    check_runtime()
    require(node.resolve(strict=True) == node and node.stat().st_size == runtime_pin.NODE_LEN,
            'native isolated test executable does not match the pin')
    with node.open('rb') as stream:
        require(hashlib.file_digest(stream, 'sha256').hexdigest() == runtime_pin.NODE_SHA, 'native Node not pinned')
    run_isolated(database, app, storage, node, layout, root, query, Path('/usr/sbin/nginx'))
    check_runtime()
    print('EDU import reconciliation: separate owned hosted app kept its original bounded write scope; the TLS sidecar stopped',
          flush=True)
