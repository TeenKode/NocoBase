"""One stock Community XLSX import rehearsal for a synthetic non-person dictionary."""
import http.client
import json
import os
import re
import stat
import subprocess
import urllib.error
import urllib.request

import pre_workbook_ci as workbook


COLLECTION = 'schoolEducationFormKinds'
ROUTE = '/api/' + COLLECTION + ':importXlsx'
BASE = ('ci-edu-kind-xlsx-existing', 'Синтетический вид обучения: контроль')
NEW = (('00000040020573', 'Синтетический вид обучения: первый'),
       ('ci-edu-kind-xlsx-second', 'Синтетический вид обучения: второй'))
COLLISION = (('ci-edu-kind-xlsx-not-saved', 'Синтетический вид обучения: не записывать'),
             (BASE[0], 'Синтетическая строка: не заменять контроль'))
FIELDS = ('code', 'title')
HEADERS = ('Код', 'Название')
BAD_HEADER = 'Лишняя синтетическая подпись'
UNKNOWN_FIELD = 'ciUnknownImportField'
CASES = {'good': (HEADERS, *NEW), 'header': ((HEADERS[0], BAD_HEADER), *NEW),
         'collision': (HEADERS, *COLLISION)}
VIEW_ROLE = 'ciPreWorkbookViewOnly'
ENDPOINT = 'http://127.0.0.1:13003'
MIME = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
BOUNDARY = b'otkrytie-ci-native-kind-2b5f700ab18f'
WRITER = r"""
const fs = require('node:fs');
const path = require('node:path');
const pkg = path.resolve('node_modules/@nocobase/plugin-action-import/dist');
const pinned = require('node:module').createRequire(path.join(pkg, 'server/services/template-creator.js'));
const manifest = pinned.resolve('exceljs/package.json');
if (fs.realpathSync(manifest) !== fs.realpathSync(path.join(pkg, 'node_modules/exceljs/package.json'))
    || pinned('exceljs/package.json').version !== '4.4.0') process.exit(1);
const Excel = pinned('exceljs');
const { PassThrough } = require('node:stream');
const rows = JSON.parse(fs.readFileSync(0,'utf8'));
const stream = new PassThrough();
const chunks = [];
stream.on('data', (chunk) => chunks.push(chunk));
(async () => {
  const workbook = new Excel.stream.xlsx.WorkbookWriter({ stream, useStyles: true, useSharedStrings: false });
  const sheet = workbook.addWorksheet('Data', { properties: {defaultRowHeight: 20} });
  sheet.columns = rows[0].map((header, index) => ({key: 'c' + index, header}));
  sheet.getRow(1).font = { bold: true };
  sheet.getRow(1).commit();
  for (const row of rows.slice(1)) sheet.addRow(row).commit();
  sheet.commit();
  await workbook.commit();
  process.stdout.write(Buffer.concat(chunks));
})().catch(() => { process.exitCode = 1; });
"""

PROVEN_SCHEMA = f"""SELECT
 EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
     WHERE attrelid = 'public."{COLLECTION}"'::regclass
       AND attname = 'id' AND atttypid = 'pg_catalog.int8'::regtype AND attnotnull AND NOT attisdropped)
 AND (SELECT count(*) = 2 FROM pg_catalog.pg_attribute
     WHERE attrelid = 'public."{COLLECTION}"'::regclass
       AND attname IN ('code','title') AND atttypid = 'pg_catalog.varchar'::regtype AND attnotnull AND NOT attisdropped)
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_attribute a
       ON a.attrelid = i.indrelid AND a.attname = 'code'
     WHERE i.indrelid = 'public."{COLLECTION}"'::regclass
       AND i.indisvalid AND i.indisready AND i.indisunique AND i.indimmediate
       AND i.indnatts = 1 AND i.indkey[0] = a.attnum AND i.indpred IS NULL AND i.indexprs IS NULL);"""
STATE = f"""BEGIN READ ONLY;
SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.id), '[]'::jsonb)
 FROM (SELECT * FROM ONLY public."{COLLECTION}" ORDER BY id LIMIT 8) AS s;
COMMIT;"""


def require(ok, reason):
    if not ok:
        raise ValueError('EDU form-kind import: ' + reason)


def document(raw, limit=16 * 1024):
    def unique(items):
        result = dict(items)
        require(len(result) == len(items), 'duplicate private JSON key')
        return result

    require(type(raw) is bytes and 0 < len(raw) <= limit, 'unexpected private response size')
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise ValueError('EDU form-kind import: malformed private JSON') from None


def key(row):
    require(isinstance(row, dict) and type(row.get('id')) in (str, int), 'missing native dictionary identity')
    value = str(row['id'])
    require(re.fullmatch(r'[1-9][0-9]{0,18}', value) and int(value) <= 2**63 - 1,
            'invalid native dictionary identity')
    return value


def dictionary_rows(rows, pairs):
    require(isinstance(rows, list) and len(rows) == len(pairs)
            and all(isinstance(row, dict) and type(row.get('code')) is str and type(row.get('title')) is str
                    for row in rows), 'unexpected dictionary row inventory')
    by_code = {row['code']: row for row in rows}
    require(len(by_code) == len(rows) == len({key(row) for row in rows})
            and {code: row['title'] for code, row in by_code.items()} == dict(pairs),
            'unexpected dictionary values or duplicate identities')
    return by_code


def make_workbook(case, node, app, env):
    require(case in CASES, 'unknown synthetic workbook')
    table = CASES[case]
    try:
        result = subprocess.run([node, '-e', WRITER], input=json.dumps(table).encode('ascii'), cwd=app, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        raise ValueError('EDU form-kind import: pinned workbook generation failed') from None
    require(result.returncode == 0, 'pinned workbook writer failed')
    # Reuse the strict pinned XLSX verifier: exact sheet, addresses/types and
    # literal cells, no extra columns, hidden features, links or formulas.
    workbook.check_workbook(result.stdout, table)
    return result.stdout


def multipart(blob, case, *, unknown=False):
    require(case in CASES, 'unknown synthetic workbook')
    return literal_multipart(blob, CASES[case], unknown=unknown)


def literal_multipart(blob, table, *, unknown=False):
    require(type(blob) is bytes and BOUNDARY not in blob, 'unexpected synthetic multipart input')
    workbook.check_workbook(blob, table)
    fields = FIELDS if not unknown else (FIELDS[0], UNKNOWN_FIELD)
    columns = json.dumps([{'dataIndex': [field], 'title': title}
                          for field, title in zip(fields, HEADERS, strict=True)], ensure_ascii=True).encode('ascii')
    parts = (
        b'Content-Disposition: form-data; name="columns"\r\n\r\n' + columns,
        b'Content-Disposition: form-data; name="file"; filename="ci-form-kinds.xlsx"\r\nContent-Type: '
        + MIME.encode('ascii') + b'\r\n\r\n' + blob,
    )
    return b''.join(b'--' + BOUNDARY + b'\r\n' + part + b'\r\n' for part in parts) + b'--' + BOUNDARY + b'--\r\n'


def private_path(path):
    try:
        info, resolved = path.lstat(), path.resolve(strict=True)
    except (OSError, RuntimeError):
        raise ValueError('EDU form-kind import: private upload storage could not be verified') from None
    require(resolved == path and stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
            'upload storage is not a private owned canonical directory')
    return (info.st_dev, info.st_ino)


def prepare_tmp(app, storage):
    # Stock Multer uses cwd/storage/tmp, not STORAGE_PATH/tmp. The path stays
    # inside the existing private and writable fixture tree.
    spool, tmp = app / 'storage', app / 'storage' / 'tmp'
    try:
        require(app.resolve(strict=True) == app and storage.resolve(strict=True) == storage
                and app.parent == storage.parent and storage != spool,
                'upload fixture paths are not independent')
        spool.mkdir(mode=0o700, exist_ok=True)
        private_path(spool)
        tmp.mkdir(mode=0o700)
    except (OSError, RuntimeError):
        raise ValueError('EDU form-kind import: private upload directory could not be prepared') from None
    check = {path: private_path(path) for path in (spool, tmp, storage, storage / 'tmp')}
    require(len(set(check.values())) == len(check), 'upload storage aliases the export fixture')
    return check, (tmp, storage / 'tmp')


def empty_tmp(layout):
    checks, directories = layout
    try:
        clean = all(private_path(path) == identity for path, identity in checks.items()) and all(
            not any(path.iterdir()) for path in directories)
    except OSError:
        raise ValueError('EDU form-kind import: private upload inventory could not be verified') from None
    require(clean, 'known synthetic upload left temporary output or changed private storage')


def upload(client, body, principal):
    # Never accept a URL or arbitrary file from a caller/user. Only the
    # already admitted loopback fixture and internally validated ZIP bytes.
    require(client.base == ENDPOINT, 'unexpected native loopback import endpoint')
    headers = {'X-Authenticator': 'basic', 'X-Locale': 'en-US',
               'Content-Type': 'multipart/form-data; boundary=' + BOUNDARY.decode('ascii')}
    if principal:
        require(set(principal) == {'token', 'role'}, 'unexpected synthetic import principal')
        headers['Authorization'] = 'Bearer ' + principal['token']
        headers['X-Role'] = principal['role']
    try:
        request = urllib.request.Request(ENDPOINT + ROUTE, data=body, headers=headers, method='POST')
        try:
            response = client.opener.open(request, timeout=15)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, response.headers, response.read(16 * 1024 + 1)
    except (OSError, ValueError, http.client.HTTPException):
        raise ValueError('EDU form-kind import: private loopback request could not be verified') from None


def check_reply(status, headers, body, outcome, tokens=(), duplicate=()):
    require(len(headers.get_all('Content-Type', [])) == 1 and headers.get_content_type() == 'application/json'
            and not any(header in headers for header in ('Content-Disposition', 'Location', 'Content-Location',
                                                          'X-New-Token', 'Set-Cookie')),
            'unexpected attachment, redirect or auth material from native import')
    reply = document(body)
    require(isinstance(reply, dict), 'unexpected native import envelope')
    evidence = json.dumps(reply, ensure_ascii=False) + str(headers)
    require(all(value not in evidence for value in tokens), 'credential material in native import reply')
    if outcome == 'success':
        require(status == 200 and set(reply) == {'data', 'meta'} and all(
            isinstance(r, dict) and set(r) == {'successCount'} and type(r['successCount']) is int
            and r['successCount'] == len(NEW) for r in reply.values()), 'native import did not account for both rows')
        return
    errors = reply.get('errors')
    require(set(reply) == {'errors'} and isinstance(errors, list) and len(errors) == 1 and isinstance(errors[0], dict)
            and {'message'} <= errors[0].keys() <= {'message', 'code', 'title'}
            and all(type(value) is str and 0 < len(value) < 512 for value in errors[0].values()),
            'native import refusal contained unexpected data')
    message = errors[0]['message']
    if outcome == 'denied':
        markers = (cell for row in (BASE, *NEW, *COLLISION) for cell in row)
        require(status in (401, 403) and all(value not in evidence for value in markers),
                'valid dictionary upload was not denied without data')
    elif outcome == 'headers':
        require(status == 400 and message == 'Headers not found. Expected headers: Код, Название',
                'malformed header did not hit the stock header check')
    elif outcome == 'field':
        require(status == 400 and message == 'Field not found: ' + UNKNOWN_FIELD,
                'unknown mapping did not hit the stock field check')
    else:
        prefix = 'Unique constraint error, fields: '
        require(outcome == 'duplicate' and status == 500 and message.startswith(prefix),
                'expected duplicate-specific native refusal')
        details = document(message.removeprefix(prefix).encode('utf-8'), 256)
        require(isinstance(details, dict) and set(details) == {'code'} and details['code'] in duplicate,
                'native duplicate refusal did not identify the expected unique code field')


def exercise(client, login, viewer, node, app, env, layout, query, model):
    empty_tmp(layout)
    root = client.login(*login, 'root')
    tokens = (root['token'], viewer['token'])
    grant = client.api('roles:check', **viewer)
    require(isinstance(grant, dict) and grant.get('role') == viewer.get('role') == VIEW_ROLE
            and grant.get('allowAll') is False and grant.get('allowConfigure') is False,
            'the existing workbook viewer is not the expected ordinary role')
    view_query = {'pageSize': 10, 'sort': 'id'}
    reader_before = client.api(workbook.COLLECTION + ':list', **viewer, query=view_query)
    require(isinstance(reader_before, list) and len(reader_before) == 2
            and [row.get('scenario') for row in reader_before] == list(workbook.LABELS)
            and all('note' not in row for row in reader_before),
            'existing viewer does not have the positive scoped workbook read')

    require(query(f"""SELECT pg_catalog.to_regclass('public."{COLLECTION}"') IS NULL;""") == b't',
            'dictionary must be absent on the fresh synthetic fixture')
    definitions = [model.collection(*definition) for definition in model.REGISTRIES if definition[0] == COLLECTION]
    require(len(definitions) == 1 and {item['name'] for item in definitions[0]['fields']} == set(FIELDS),
            'reviewed school dictionary definition changed')
    definition = definitions[0]
    model.verify_collection(definition, {'data': client.api('collections:apply', **root, values=definition)})
    require(query(PROVEN_SCHEMA) == b't', 'native required and unique dictionary fields were not installed')
    require(document(query(STATE)) == [], 'native dictionary unexpectedly contains records')
    baseline = client.api(COLLECTION + ':create', **root, status=(200, 201), values=dict(zip(FIELDS, BASE, strict=True)))
    before = document(query(STATE))
    require(key(dictionary_rows(before, (BASE,))[BASE[0]]) == key(baseline), 'baseline dictionary identity differs')

    good = make_workbook('good', node, app, env)
    valid_upload = multipart(good, 'good')
    wrong_header = multipart(make_workbook('header', node, app, env), 'header')
    wrong_field = multipart(good, 'good', unknown=True)
    collision = multipart(make_workbook('collision', node, app, env), 'collision')

    def run_upload(payload, principal, outcome, *, unchanged=None, duplicate=()):
        empty_tmp(layout)
        result = upload(client, payload, principal)
        check_reply(*result, outcome, tokens=tokens, duplicate=duplicate)
        empty_tmp(layout)
        current = document(query(STATE))
        if unchanged is not None:
            require(current == unchanged, 'denied or failed native import changed dictionary rows')
        return current

    for principal in ({}, viewer):
        run_upload(valid_upload, principal, 'denied', unchanged=before)
    run_upload(wrong_header, root, 'headers', unchanged=before)
    run_upload(wrong_field, root, 'field', unchanged=before)
    imported = run_upload(valid_upload, root, 'success')
    known = dictionary_rows(imported, (BASE, *NEW))
    require(known[BASE[0]] == before[0], 'successful import changed the preexisting record')
    run_upload(valid_upload, root, 'duplicate', unchanged=imported, duplicate=tuple(code for code, _ in NEW))
    run_upload(collision, root, 'duplicate', unchanged=imported, duplicate=(BASE[0],))
    for code, title in (BASE, *NEW):
        row = client.api(COLLECTION + ':get', **root, query={'filterByTk': key(known[code])})
        require(key(row) == key(known[code]) and row.get('code') == code and row.get('title') == title,
                'native dictionary readback lost a stored identity or value')
    require(client.api(workbook.COLLECTION + ':list', **viewer, query=view_query) == reader_before,
            'existing scoped reader changed after dictionary import')
    empty_tmp(layout)
    print('EDU XLSX import: native two literal dictionary rows and stable IDs, permission and validation refusals, duplicate chunk unchanged; tested temporary paths clean',
          flush=True)
    return root, imported
