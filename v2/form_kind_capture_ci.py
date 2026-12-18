"""Exact operator inventory, stock XLSX cross-check, and live synthetic controls."""
import contextlib
import csv
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import unittest.mock
import urllib.error
import urllib.parse
import urllib.request

import catalog_role_retirement_ci as owned
import form_kind_import_ci as importer
import pre_workbook_ci as workbook

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import capture_edu_form_kinds as capture
import pre_review_xlsx as review

RESOURCE = capture.preparation.COLLECTION
READER = owned.ROLE
BASE = 'https://127.0.0.1:18443'
DOC_LIMIT = 256 * 1024
RECORD_LIMIT = capture.PAGE_SIZE + 2
ACL_LIMIT = 128
RESOURCE_SCOPE = f"name IN ('{RESOURCE}','schoolSites')"
ROLE_SCOPE = "name IN ('root','anonymous','schoolCatalogReader')"
SUBJECT_ROLES = "\"roleName\" IN ('root','anonymous','schoolCatalogReader')"
NUMERIC_IDS = ('9007199254782400', '9007199254782401')
SPECIAL = (
    {'id': NUMERIC_IDS[0], 'code': '00040090074162', 'title': 'Синтетическая форма захвата с нулями'},
    {'id': NUMERIC_IDS[1], 'code': '90071992547823143091', 'title': 'Синтетическая форма захвата с длинным кодом'},
)
DRIFT = ('9007199254782420', '9007199254782421')
NEW = (('00004007541362', 'Синтетическая новая форма: первая'),
       ('90071992547823143093', 'Синтетическая новая форма: вторая'))
EXPORT = 'CI-education-form-catalog'
SITE_LIST = '/api/schoolSites:list?page=1&pageSize=2&filter='


def require(ok, reason):
    if not ok:
        raise ValueError('EDU form-kind capture: ' + reason)


def table_snapshot(table, *, where='true', order='id', limit=ACL_LIMIT, id_text=False):
    object_ = "to_jsonb(s) || jsonb_build_object('id',s.id::text)" if id_text else 'to_jsonb(s)'
    return (f"""(SELECT coalesce(jsonb_agg({object_} ORDER BY {order}),'[]'::jsonb)
                  FROM (SELECT * FROM ONLY public."{table}" WHERE {where}
                    ORDER BY {order} LIMIT {limit + 1}) s)""")


def query_inventory():
    main = "\"dataSourceKey\"='main'"
    roles = "SELECT id FROM ONLY public.\"rolesResources\" WHERE " + RESOURCE_SCOPE
    effective = "SELECT id FROM ONLY public.\"dataSourcesRolesResources\" WHERE " + main + ' AND ' + RESOURCE_SCOPE
    snapshots = {
        'rows': table_snapshot(RESOURCE, limit=RECORD_LIMIT, id_text=True),
        'legacyMetadata': table_snapshot('collections', where=f"name='{RESOURCE}'", order='name', limit=1),
        'mainMetadata': table_snapshot('dataSourcesCollections', where=f"name='{RESOURCE}' AND {main}",
                                      order='key', limit=1),
        'roles': table_snapshot('roles', where=ROLE_SCOPE, order='name'),
        'memberships': table_snapshot('rolesUsers', where=SUBJECT_ROLES, order='"userId","roleName"'),
        'legacyGrants': table_snapshot('rolesResources', where=RESOURCE_SCOPE),
        'legacyActions': table_snapshot('rolesResourcesActions', where='"rolesResourceId" IN (' + roles + ')'),
        'sourceRoles': table_snapshot('dataSourcesRoles', where=main + ' AND ' + SUBJECT_ROLES),
        'sourceGrants': table_snapshot('dataSourcesRolesResources', where=main + ' AND ' + RESOURCE_SCOPE),
        'sourceActions': table_snapshot('dataSourcesRolesResourcesActions',
                                       where='"rolesResourceId" IN (' + effective + ')'),
        'sourceScopes': table_snapshot('dataSourcesRolesResourcesScopes',
                                      where=main + f" AND \"resourceName\" IN ('{RESOURCE}','schoolSites')"),
        'tasks': table_snapshot('asyncTasks'),
    }
    tables = ',\n'.join(f"'{key}', {expr}" for key, expr in snapshots.items())
    return f"""BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout = '4s';
SELECT jsonb_build_object(
  'db',current_database(), 'pg17',current_setting('server_version_num')::int / 10000 = 17,
  'encoded',current_setting('server_encoding')='UTF8',
  'count',(SELECT count(*) FROM ONLY public."{RESOURCE}"),
  'ordinary', (SELECT c.relkind='r' AND NOT c.relispartition AND NOT c.relrowsecurity
      AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
      AND c.reltuples::bigint BETWEEN -1 AND 300000
      FROM pg_catalog.pg_class c
      WHERE c.oid='public."{RESOURCE}"'::regclass),
  'sessions', (SELECT coalesce(jsonb_agg(raw ORDER BY "userId",jti),'[]'::jsonb)
      FROM (SELECT "userId",jti,jsonb_build_array("userId"::text,jti::text,"issuedTime","signInTime",authenticator) raw
            FROM ONLY public."issuedTokens" ORDER BY "userId",jti LIMIT {ACL_LIMIT + 1}) tokens),
  'roleMode',(SELECT jsonb_agg(jsonb_build_array(id::text,"roleMode") ORDER BY id) FROM ONLY public."systemSettings"),
  {tables});
COMMIT;"""


def observed(query):
    doc = importer.document(query(query_inventory()), DOC_LIMIT)
    require(type(doc) is dict and doc['db'] == owned.DATABASE and doc['pg17'] is True and doc['encoded'] is True
            and doc['ordinary'] is True, 'catalog not the owned admitted synthetic PG17 table')
    require(type(doc['count']) is int and 0 < doc['count'] == len(doc['rows']) <= RECORD_LIMIT,
            'native catalog state missing or truncated')
    require(len(doc['legacyMetadata']) == 1 and len(doc['mainMetadata']) <= 1
            and all((row.get('options') is None or type(row['options']) is dict and
                     row['options'].get('simplePaginate', False) is False)
                    for row in doc['legacyMetadata'] + doc['mainMetadata']),
            'native configured simple pagination does not support this test')
    require(all(type(rows) is list and len(rows) <= ACL_LIMIT for key, rows in doc.items()
                if key not in ('db', 'encoded', 'pg17', 'ordinary', 'count'))
            and len(doc['roleMode']) == 1 and doc['roleMode'][0][1] in (None, 'default')
            and len(doc['sessions']) >= 2, 'ACL or token witness missing or truncated')
    require(no_grant(doc['legacyGrants']) and no_grant(doc['sourceGrants'])
            and any(r['name'] == 'schoolSites' and r['roleName'] == READER for r in doc['sourceGrants']),
            'unexpected native school catalog ACL')
    ordered = tuple((row['id'], row['code'], row['title']) for row in doc['rows'])
    require(all(type(i) is str and re.fullmatch(r'[1-9][0-9]{0,18}', i) and
                type(code) is str and type(title) is str for i, code, title in ordered)
            and sorted({row[0] for row in ordered}, key=int) == [row[0] for row in ordered]
            and len({row[1] for row in ordered}) == len(ordered), 'invalid native DB inventory')
    return doc


def no_grant(rows):
    return not any(r['name'] == RESOURCE and r['roleName'] in (READER, 'anonymous') for r in rows)


def projection(state):
    return tuple((row['id'], row['code'], row['title']) for row in state['rows'])


def same_context(before, after):
    require({key: before[key] for key in before.keys() - {'rows', 'count'}}
            == {key: after[key] for key in after.keys() - {'rows', 'count'}},
            'catalog configuration, effective ACL, native sessions or tasks changed')


def status_only(opener, path, *, expect, token=None, role=None, data=None):
    allowed = {capture.ROLE, capture.LIST, f'/api/{RESOURCE}:create',
               f'/api/{RESOURCE}:export?title={EXPORT}&sort=id'}
    site_read = (token is not None and role == READER and data is None and
                 re.fullmatch(re.escape(SITE_LIST) + r'%7B%22id%22%3A%22[1-9][0-9]{0,18}%22%7D', path))
    exact_mutation = (token is not None and role == 'root' and isinstance(data, dict) and
                      re.fullmatch(r'/api/' + RESOURCE + r':(?:update|destroy)\?filterByTk=[1-9][0-9]{0,18}', path))
    require(path in allowed or site_read or exact_mutation, 'unexpected native test action')
    headers = {'Accept': 'text/event-stream', 'X-Authenticator': 'basic',
               'X-Locale': 'en-US', 'X-Data-Source': 'main'}
    if token is not None:
        headers['Authorization'] = 'Bearer ' + token
    if role is not None:
        headers['X-Role'] = role
    if data is not None:
        headers['Content-Type'] = 'application/json'
    url = BASE + path
    body = None if data is None else json.dumps(data, ensure_ascii=True, allow_nan=False).encode('ascii')
    request = urllib.request.Request(url, data=body, headers=headers, method='GET' if body is None else 'POST')
    try:
        try:
            response = opener.open(request, timeout=12)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            raw = response.read(workbook.LIMIT + 1)
            require(response.status in expect and response.geturl() == url and len(raw) <= workbook.LIMIT
                    and not any(header in response.headers for header in
                                ('X-New-Token', 'Set-Cookie', 'Location', 'Content-Location')),
                    'unexpected native HTTP response, replacement session or redirect')
            return response.headers, raw
    except (OSError, http.client.HTTPException):
        raise ValueError('EDU form-kind capture: native private fixture response unavailable') from None


def denied_list(opener, token=None, role=None):
    headers, body = status_only(opener, capture.LIST, expect=(401, 403), token=token, role=role)
    message = importer.document(body)
    require(headers.get_content_type() == 'application/json' and 'Content-Disposition' not in headers
            and type(message) is dict and message.keys() == {'errors'} and type(message['errors']) is list
            and len(message['errors']) == 1 and type(message['errors'][0]) is dict
            and set(message['errors'][0]) <= {'message', 'code', 'title'}
            and type(message['errors'][0].get('message')) is str, 'native denial exposed catalog fields')


def write_private(path, content):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as f:
        f.write(content)


def inspect_private(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_uid == os.geteuid() and info.st_nlink == 1 and 0 < info.st_size <= capture.MAX_BODY,
            'unexpected private fixture output mode or size')
    return path.read_bytes()


def exercise_workbook(opener, token, raw, expected, storage_tmp, app, node, private, observed_state):
    def files():
        require(storage_tmp.parent.resolve(strict=True) == storage_tmp.parent
                and not storage_tmp.is_symlink(), 'native export temporary path unavailable')
        if not storage_tmp.exists():
            return ()
        require(storage_tmp.resolve(strict=True) == storage_tmp and storage_tmp.is_dir() and
                storage_tmp.stat().st_uid == os.geteuid(), 'native export temporary directory unavailable')
        return tuple(sorted(path.name for path in storage_tmp.iterdir()))

    before = files()
    headers, from_stock = status_only(opener, f'/api/{RESOURCE}:export?title={EXPORT}&sort=id',
                                      expect=(200,), token=token, role='root',
                                      data={'columns': [{'dataIndex': [key], 'title': title}
                                                        for key, title in zip(importer.FIELDS, importer.HEADERS,
                                                                              strict=True)]})
    require(headers.get_content_type() == 'application/octet-stream'
            and headers.get('Content-Disposition') == 'attachment; filename=' + EXPORT + '.xlsx',
            'stock exporter did not return an exact XLSX attachment')
    workbook.check_workbook(from_stock, (importer.HEADERS, *expected))
    until = time.monotonic() + 4
    while files() != before:
        require(time.monotonic() < until, 'stock cross-check left temporary output')
        time.sleep(.05)

    inventory = private / 'catalog.json'
    source = private / 'proposed.csv'
    destination = private / 'prepared.xlsx'
    runner = [sys.executable, '-B', str(ROOT / 'scripts/prepare_edu_form_kinds.py'),
              '--csv', str(source), '--inventory', str(inventory), '--app', str(app),
              '--output', str(destination), '--reviewed-complete-catalog']
    env = {'PATH': str(node.parent) + ':/usr/bin:/bin', 'LANG': 'C.UTF-8', 'TZ': 'UTC'}

    def prepare(rows):
        buffer = io.StringIO(newline='')
        csv.writer(buffer, delimiter=';').writerows([importer.HEADERS, *rows])
        if source.exists():
            source.unlink()
        write_private(source, buffer.getvalue().encode('utf-8'))
        require(inspect_private(inventory) == raw, 'capture bytes substituted before .55 preparation')
        proc = subprocess.run(runner, env=env, cwd=private, capture_output=True, timeout=35, check=False)
        require(inspect_private(inventory) == raw, 'original captured inventory was changed')
        return proc

    before_state = observed_state()
    duplicate = prepare((NEW[0], next(row for row in expected if row[0] == SPECIAL[0]['code'])))
    require((duplicate.returncode, duplicate.stdout, duplicate.stderr) ==
            (1, b'', b'EDU XLSX preparation refused: code_already_in_inventory\n')
            and not destination.exists() and observed_state() == before_state,
            'exact captured bytes failed to block an existing code')
    success = prepare(NEW)
    require(success.returncode == 0 and not success.stderr, 'unchanged .55 preparer failed on new codes')
    artifact = inspect_private(destination)
    require(importer.document(success.stdout) ==
            {'preparedRows': 2, 'reviewedInventoryRows': len(expected),
             'xlsxSha256': hashlib.sha256(artifact).hexdigest()} and observed_state() == before_state,
            '.55 receipt, private output or catalog changed')
    workbook.check_workbook(artifact, (importer.HEADERS, *NEW))
    # Deliberately no import POST in .62. The .55 native upload stays separate.
    print('EDU capture: actual stock two-column XLSX matches private inventory; exact same bytes block duplicate and prepare literal new codes in unchanged .55',
          flush=True)


def run_case(opener, query, root, reader, published, ca, app, node, storage_tmp, private):
    # Only the admitted hosted wrapper or the owned local synthetic component
    # calls this helper. The public capture itself cannot write/change fixture rows.
    require(float(NUMERIC_IDS[0]) == float(NUMERIC_IDS[1]) and float(DRIFT[0]) == float(DRIFT[1]),
            'missing Number-collision controls')
    require(private.stat().st_uid == os.geteuid() and stat.S_IMODE(private.stat().st_mode) == 0o700
            and ca.resolve(strict=True) == ca and app.resolve(strict=True) == app and
            node.resolve(strict=True) == node, 'unexpected private test inputs')
    site = str(published.get('id'))
    require(re.fullmatch(r'[1-9][0-9]{0,18}', site) and root != reader, 'missing live distinct reader control')
    require(query(importer.PROVEN_SCHEMA).strip() == b't', 'unexpected pinned physical catalog fields/uniqueness')

    def before():
        return observed(query)

    def live_reader():
        _, permission = status_only(opener, capture.ROLE, expect=(200,), token=reader, role=READER)
        roles = importer.document(permission, workbook.LIMIT)['data']
        require(roles.get('role') == READER and roles.get('allowAll') is False and roles.get('allowConfigure') is False,
                'reader is not a live scoped role')
        path = SITE_LIST + urllib.parse.quote(json.dumps({'id': site}, separators=(',', ':')), safe='')
        _, visible = status_only(opener, path, expect=(200,), token=reader, role=READER)
        page = importer.document(visible, workbook.LIMIT)
        require(len(page['data']) == 1 and str(page['data'][0]['id']) == site
                and 'code' not in page['data'][0] and 'organizationId' not in page['data'][0],
                'reader did not retain its positive schoolSites scope')

    def create(rows):
        _, raw = status_only(opener, f'/api/{RESOURCE}:create', expect=(200,), role='root', token=root, data=list(rows))
        saved = importer.document(raw, workbook.LIMIT).get('data')
        require(type(saved) is list and len(saved) == len(rows) and
                all({k: row[k] for k in capture.FIELDS} == expected for row, expected in zip(saved, rows, strict=True)),
                'native synthetic dictionary rows not created exactly')

    def remove(rows):
        for row in rows:
            _, raw = status_only(opener, f'/api/{RESOURCE}:destroy?filterByTk={row["id"]}',
                                 expect=(200,), token=root, role='root', data={})
            result = importer.document(raw).get('data')
            require(type(result) is int and result == 1, 'native solely owned row removal not observed')

    initial = before()
    require(initial['count'] <= capture.MAX_ROWS - 3 and
            not {row['id'] for row in initial['rows']} & {*NUMERIC_IDS, *DRIFT} and
            not {row['code'] for row in initial['rows']} & {r['code'] for r in SPECIAL},
            'initial synthetic dictionary unexpected')
    create(SPECIAL)
    original = before()
    same_context(initial, original)
    require(original['count'] == initial['count'] + len(SPECIAL)
            and [row for row in original['rows'] if row['id'] not in NUMERIC_IDS] == initial['rows']
            and all(row in [dict(zip(capture.FIELDS, r, strict=True)) for r in projection(original)] for row in SPECIAL),
            'synthetic controls did not preserve the pre-existing catalog')

    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(ca.read_text(encoding='ascii'))).hexdigest()
    for name, value in (('root.jws', root), ('reader.jws', reader), ('guest.jws', '')):
        write_private(private / name, value.encode('ascii'))
    env = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'TZ': 'UTC'}

    def args(name, *, count=original['count'], principal='root', fingerprint=pin):
        return ['--verified-tiny-synthetic-stand', '--expected-count', str(count), '--ca-file', str(ca),
                '--server-cert-sha256', fingerprint, '--root-token-file', str(private / (principal + '.jws')),
                '--output', str(private / name)]

    def cli(name, **kw):
        return subprocess.run(['/usr/bin/python3', '-B', str(ROOT / 'scripts/capture_edu_form_kinds.py'), *args(name, **kw)],
                              cwd=private, env=env, capture_output=True, timeout=24, check=False)

    def refusal(proc, name, why, state):
        require((proc.returncode, proc.stdout, proc.stderr) == (1, b'', (capture.PREFIX + why + '\n').encode())
                and not (private / name).exists() and before() == state,
                'capture refusal left a file or changed the checked native state')

    live_reader()
    denied_list(opener)
    denied_list(opener, reader, READER)
    refusal(cli('guest.json', principal='guest'), 'guest.json', 'private_root_token_required', original)
    refusal(cli('reader.json', principal='reader'), 'reader.json', 'native_root_required', original)
    refusal(cli('untrusted.json', fingerprint='0' * 64), 'untrusted.json', 'native_tls_peer_mismatch', original)
    live_reader()
    positive = cli('catalog.json')
    require(positive.returncode == 0 and not positive.stderr, 'verified operator capture did not succeed')
    raw = inspect_private(private / 'catalog.json')
    doc = importer.document(raw, capture.MAX_BODY)
    snapshot = projection(original)
    expected = tuple((code, title) for _, code, title in snapshot)
    require(doc.keys() == {'format', 'collection', 'dataSource', 'capturedAtUtc', 'complete', 'totalCount', 'rows'}
            and doc['format'] == capture.preparation.FORMAT and doc['collection'] == RESOURCE
            and doc['dataSource'] == 'main' and doc['complete'] is True and
            type(doc['totalCount']) is int and doc['totalCount'] == original['count'] and
            [(row.get('code'), row.get('title')) for row in doc['rows']] == list(expected)
            and all(row.keys() == {'code', 'title'} for row in doc['rows'])
            and capture.preparation.inventory_codes(raw) == {code for code, _ in expected}
            and importer.document(positive.stdout) ==
            {'capturedRows': original['count'], 'inventorySha256': hashlib.sha256(raw).hexdigest()}
            and before() == original, 'private id-free inventory does not match real complete catalog')
    no_clobber = cli('catalog.json')
    require((no_clobber.returncode, no_clobber.stdout, no_clobber.stderr) ==
            (1, b'', (capture.PREFIX + 'output_exists\n').encode()) and
            inspect_private(private / 'catalog.json') == raw and before() == original, 'existing inventory was changed')
    exercise_workbook(opener, root, raw, expected, storage_tmp, app, node, private, before)

    # Counted but actually incomplete stock first page, not a manufactured
    # shortened array or the operator's checked one-page case.
    extras = tuple({'id': str(9007199254782500 + i), 'code': f'ci-capture-overflow-{i}', 'title': 'Синтетическое переполнение'}
                   for i in range(capture.PAGE_SIZE + 1 - original['count']))
    create(extras)
    crowded = before()
    same_context(original, crowded)
    require(crowded['count'] == capture.PAGE_SIZE + 1, 'missing true multi-page native inventory')
    _, page_raw = status_only(opener, capture.LIST, expect=(200,), token=root, role='root')
    page = importer.document(page_raw, capture.MAX_BODY)
    require(len(page['data']) == capture.PAGE_SIZE and page['meta'] ==
            {'count': capture.PAGE_SIZE + 1, 'page': 1, 'pageSize': capture.PAGE_SIZE, 'totalPage': 2},
            'negative did not encounter the real counted first page of two')
    refusal(cli('incomplete.json'), 'incomplete.json', 'catalog_page_incomplete', crowded)
    remove(extras)
    require(before() == original, 'native capacity control affected existing catalog')

    def drift(kind):
        # Verification-only barrier ahead of the second GET, with genuine
        # stock native fixture writes on their own authorized HTTPS request.
        # Both original capture responses are actual stock HTTPS JSON bytes,
        # and no callbacks, writes or fault switches exist in the public CLI.
        row = {'id': DRIFT[0], 'code': 'ci-capture-same-count-drift', 'title': 'Синтетическая запись для сверки'}
        create((row,))
        start = before()
        calls, native_rows = [], []
        after = [start]
        changed = dict(row)
        if kind == 'title':
            changed['title'] = 'Синтетическая запись после изменения'
        else:
            changed['id'] = DRIFT[1]
        original_get = capture.ReadSession.get

        def barrier(session, path):
            if path == capture.LIST:
                calls.append(path)
                if len(calls) == 2:
                    if kind == 'title':
                        status_only(opener, f'/api/{RESOURCE}:update?filterByTk={row["id"]}', expect=(200,),
                                    token=root, role='root', data={'title': changed['title']})
                    else:
                        remove((row,))
                        create((changed,))
                    after[0] = before()
            payload = original_get(session, path)
            if path == capture.LIST:
                native_rows.append(tuple((str(r['id']), r['code'], r['title']) for r in payload['data']))
            return payload

        stdout, stderr = io.StringIO(), io.StringIO()
        name = 'changed-' + kind + '.json'
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr), \
                unittest.mock.patch.object(capture.ReadSession, 'get', barrier):
            exited = capture.main(args(name, count=start['count']))
        require((exited, stdout.getvalue(), stderr.getvalue()) ==
                (1, '', capture.PREFIX + 'catalog_changed_between_reads\n') and len(calls) == 2
                and not (private / name).exists() and after[0] == before()
                and start['count'] == after[0]['count'] == original['count'] + 1
                and native_rows == [projection(start), projection(after[0])]
                and set(native_rows[0]) - set(native_rows[1]) == {(row['id'], row['code'], row['title'])}
                and set(native_rows[1]) - set(native_rows[0]) == {(changed['id'], changed['code'], changed['title'])},
                'same-count stock drift was not proved and refused')
        same_context(start, after[0])
        remove((changed,))
        require(before() == original, 'adverse stock control affected existing catalog')

    drift('title')
    drift('identity')
    live_reader()
    denied_list(opener)
    denied_list(opener, reader, READER)
    require(inspect_private(private / 'catalog.json') == raw, 'settled private inventory was modified')
    require({p.name for p in private.iterdir()} ==
            {'root.jws', 'reader.jws', 'guest.jws', 'catalog.json', 'proposed.csv', 'prepared.xlsx'},
            'a refusal left an extra local artifact')
    remove(SPECIAL)
    require(before() == initial, 'existing catalog, native ACL, metadata, tasks or sessions changed')
    print('EDU capture: genuine counted TLS negative cases (incomplete, same count title/opaque ID changes), live reader/guest denied, no renewal or catalog/ACL/metadata change',
          flush=True)


def exercise(native, root, reader, published):
    owned.owned(native)
    ca, app = Path(native.CA), Path.cwd()
    node = Path('/opt/hostedtoolcache/node/24.22.3/x64/bin/node')
    storage = ca.parent / 'storage'
    require(app == ca.parent / 'app' and Path(os.environ.get('STORAGE_PATH', '')) == storage and
            node.resolve(strict=True) == node and node.stat().st_size == review.NODE_LEN,
            'not the owned hosted application')
    with node.open('rb') as stream:
        require(hashlib.file_digest(stream, 'sha256').hexdigest() == review.NODE_SHA, 'native Node not the pinned test runtime')
    with tempfile.TemporaryDirectory(prefix='form-kind-capture-', dir=ca.parent) as location:
        run_case(native.opener, owned.pg_query, root, reader, published, ca, app, node, storage / 'tmp', Path(location))
