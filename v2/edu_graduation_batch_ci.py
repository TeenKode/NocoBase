"""One stock graduation create array in the isolated native HTTPS rehearsal."""
import argparse
import http.client
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request

import catalog_role_retirement_ci as owned
import edu_graduation_roster_ci as roster
from period_restore_ci import RESTORED, SOURCE
from site_selection_ci import identity


BASE = 'https://127.0.0.1:18443/api/'
OUTCOMES, PROGRAMS, PEOPLE = 'schoolGraduationResults', 'schoolEducationPrograms', 'schoolPeople'
READER = 'schoolCatalogReader'
PAGE, MAX_BYTES = 64, 131_072
PROGRAM, OTHER = '9007199254742344', '9007199254742345'
PEOPLE_IDS = ('9007199254742323', '9007199254742324')
ROW_IDS = ('9007199254742304', '9007199254742305')
CONTROL_IDS = ('9007199254742307', '9007199254742309', '9007199254742311')
DAY, BEFORE, AFTER = '2027-07-10', '2027-07-09', '2027-07-11'
LABEL = 'Синтетический пакетный выпуск'
BASE_DB = 'otkrytie_v2_ci'
PK = 'schoolGraduationResults_pkey'
# Exact controlled en-US native response: a generic 400 is not rollback evidence.
PK_ERROR = {'errors': [{'message': 'Выпуск: ID already exists'}]}
ACTIONS = {name + ':' + action for name in (OUTCOMES, PROGRAMS, PEOPLE) for action in ('list', 'get', 'create')}
ACTIONS.update(('schoolSites:list', 'roles:check'))

# The whole bounded synthetic graduation table is independently witnessed in
# one read-only PostgreSQL snapshot, not inferred from the two native page counts.
SNAPSHOT = r"""
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = off;
SET LOCAL statement_timeout = '4s';
SET LOCAL lock_timeout = '2s';
WITH limited AS MATERIALIZED (
    SELECT * FROM ONLY public."schoolGraduationResults" ORDER BY id LIMIT 65
)
SELECT jsonb_build_object(
    'database', current_database(),
    'shape', (
       SELECT c.relkind = 'r' AND NOT c.relispartition AND NOT c.relrowsecurity
          AND NOT c.relforcerowsecurity
          AND NOT EXISTS (SELECT FROM pg_inherits i WHERE i.inhrelid = c.oid OR i.inhparent = c.oid)
          AND (SELECT count(*) = 3 FROM pg_attribute a
               WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                 AND ((a.attname IN ('personId','programId') AND a.atttypid = 'int8'::regtype)
                   OR (a.attname = 'graduatedOn' AND a.atttypid = 'date'::regtype)))
       FROM pg_class c WHERE c.oid = 'public."schoolGraduationResults"'::regclass
    ),
    'pk', (SELECT c.conname FROM pg_constraint c JOIN pg_attribute a ON a.attrelid = c.conrelid
           WHERE c.conrelid = 'public."schoolGraduationResults"'::regclass
             AND c.contype = 'p' AND c.convalidated AND c.conkey = ARRAY[a.attnum]
             AND a.attname = 'id' AND a.atttypid = 'int8'::regtype AND a.attnotnull),
    'rows', coalesce((SELECT jsonb_agg(
       to_jsonb(r) || jsonb_build_object('id', r.id::text, 'personId', r."personId"::text,
                                      'programId', r."programId"::text) ORDER BY r.id)
       FROM limited r), '[]'::jsonb)
);
COMMIT;
"""


def require(ok, reason):
    if not ok:
        raise ValueError('Native graduation batch: ' + reason)


def decoded(raw):
    def unique(pairs):
        data = {}
        for key, value in pairs:
            if key in data:
                raise ValueError
            data[key] = value
        return data

    def invalid(_):
        raise ValueError

    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=invalid)
    except (UnicodeError, ValueError, RecursionError):
        raise ValueError('Native graduation batch: invalid response envelope') from None


class Native:
    """The same TLS-verified, no-redirect/no-proxy opener as the owned smoke."""
    def __init__(self, opener):
        self.opener = opener
        self.posts = 0

    def call(self, action, *, token=None, role=None, query=None, values=None, expect=200, discard=False):
        require(action in ACTIONS and role in (None, 'root', READER) and (role is None or bool(token)),
                'unexpected fixture request')
        require((values is not None) == action.endswith(':create')
                and (not discard or (action, role, expect) == (OUTCOMES + ':create', 'root', 200)),
                'unexpected native write boundary')
        url = BASE + action + ('?' + urllib.parse.urlencode(query) if query else '')
        hdr = {'Accept': 'application/json', 'X-Locale': 'en-US', 'X-Authenticator': 'basic'}
        if action.startswith('school'):
            hdr['X-Data-Source'] = 'main'
        if token is not None:
            hdr['Authorization'] = 'Bearer ' + token
        if role:
            hdr['X-Role'] = role
        body = None
        if values is not None:
            hdr['Content-Type'] = 'application/json'
            body = json.dumps(values, ensure_ascii=True, allow_nan=False).encode('ascii')
        request = urllib.request.Request(url, data=body, headers=hdr)
        if values is not None:
            self.posts += 1
        try:
            try:
                response = self.opener.open(request, timeout=15)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                require(response.status == expect and response.geturl() == url
                        and response.headers.get_content_type() == 'application/json',
                        'unexpected status or route; no replay')
                if discard:
                    # Deliberate response-body-loss simulation, not an induced
                    # network failure. Do not call read(), parse or retry.
                    return None
                raw = response.read(MAX_BYTES + 1)
                require(0 < len(raw) <= MAX_BYTES, 'response limit')
                return decoded(raw)
        except (OSError, http.client.HTTPException):
            raise ValueError('Native graduation batch: response not observed; no replay') from None


def page(payload):
    require(isinstance(payload, dict) and payload.keys() == {'data', 'meta'}, 'unexpected page envelope')
    rows, meta = payload['data'], payload['meta']
    require(isinstance(rows, list) and isinstance(meta, dict)
            and meta.keys() == {'page', 'pageSize', 'count', 'totalPage'}
            and all(type(meta[key]) is int for key in meta)
            and meta['page'] == 1 and meta['pageSize'] == PAGE and meta['count'] == len(rows) < PAGE
            and meta['totalPage'] == (1 if rows else 0), 'incomplete bounded page')
    return indexed(rows)


def indexed(rows):
    require(isinstance(rows, list) and all(isinstance(row, dict) for row in rows), 'invalid inventory')
    out = {}
    for row in rows:
        item = dict(row)
        for field in ('id', 'personId', 'programId'):
            if field == 'id' or item.get(field) is not None:
                item[field] = identity(item.get(field))
        require(item['id'] not in out, 'duplicate native record identity')
        out[item['id']] = item
    return out


def values(ident, program, day, person):
    return {'id': ident, 'programId': program, 'graduatedOn': day, 'personId': person, 'title': LABEL}


def scope(program=PROGRAM, day=DAY):
    return {'$and': [{'programId': program}, {'graduatedOn': day}]}


def run_case(client, read_sql, root, reader, published):
    """No other writer: only the owned fresh fixture calls this routine."""
    require(float(PROGRAM) == float(OTHER) and float(ROW_IDS[0]) == float(ROW_IDS[1])
            and float(PEOPLE_IDS[0]) == float(PEOPLE_IDS[1])
            and len({PROGRAM, OTHER, *ROW_IDS, *PEOPLE_IDS, *CONTROL_IDS}) == 9, 'missing exact bigint witness')

    def root_call(action, **opts):
        return client.call(action, token=root, role='root', **opts)

    def listing(resource, filters=None):
        query = {'page': 1, 'pageSize': PAGE, 'sort': 'id'}
        if filters is not None:
            query['filter'] = json.dumps(filters, separators=(',', ':'))
        return page(root_call(resource + ':list', query=query))

    def single(resource, ident):
        payload = root_call(resource + ':get', query={'filterByTk': ident})
        require(isinstance(payload, dict) and payload.keys() == {'data'} and isinstance(payload['data'], dict),
                'missing exact positive native get')
        selected = indexed([payload['data']])
        require(set(selected) == {ident}, 'exact native get returned a different identity')
        return selected[ident]

    def create(resource, record):
        root_call(resource + ':create', values=record)
        found = single(resource, record['id'])
        require(all(found.get(key) == value for key, value in record.items()), 'synthetic setup readback differs')
        return found

    def db_inventory():
        raw = read_sql(SNAPSHOT)
        require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_BYTES, 'PG inventory limit')
        obj = decoded(raw)
        require(isinstance(obj, dict) and obj.keys() == {'database', 'shape', 'pk', 'rows'}
                and obj['database'] == BASE_DB and obj['shape'] is True and obj['pk'] == PK
                and isinstance(obj['rows'], list) and len(obj['rows']) < PAGE,
                'unknown source, primary key or truncated PostgreSQL inventory')
        return indexed(obj['rows'])

    def data_projection(rows):
        fields = ('id', 'personId', 'programId', 'graduatedOn', 'title')
        require(all(row.keys() >= set(fields) for row in rows.values()), 'missing physical/native projected fields')
        return {key: {f: row[f] for f in fields} for key, row in rows.items()}

    def live_reader():
        role = client.call('roles:check', token=reader, role=READER)
        require(isinstance(role, dict) and isinstance(role.get('data'), dict)
                and role['data'].get('role') == READER and role['data'].get('allowAll') is False
                and role['data'].get('allowConfigure') is False, 'missing live ordinary scoped role')
        site = identity(published.get('id'))
        assigned = page(client.call('schoolSites:list', token=reader, role=READER,
                         query={'page': 1, 'pageSize': PAGE, 'filter': json.dumps({'id': site})}))
        require(set(assigned) == {site} and assigned[site]['title'] == published.get('title'), 'live scoped reader missing')

    require(not listing(PROGRAMS, {'id': {'$in': [PROGRAM, OTHER]}})
            and not listing(PEOPLE, {'id': {'$in': list(PEOPLE_IDS)}})
            and not listing(OUTCOMES, {'id': {'$in': [*ROW_IDS, *CONTROL_IDS]}}), 'fixture keys already occupied')
    programs = {ident: create(PROGRAMS, {'id': ident, 'title': 'Одна и та же синтетическая программа'})
                for ident in (PROGRAM, OTHER)}
    people = {ident: create(PEOPLE, {'id': ident, 'title': 'Одна и та же синтетическая карточка'})
              for ident in PEOPLE_IDS}
    controls = [values(CONTROL_IDS[0], OTHER, DAY, PEOPLE_IDS[0]),
                values(CONTROL_IDS[1], PROGRAM, BEFORE, PEOPLE_IDS[1]),
                values(CONTROL_IDS[2], PROGRAM, AFTER, PEOPLE_IDS[0])]
    for control in controls:
        create(OUTCOMES, control)

    prior, before_db = listing(OUTCOMES), db_inventory()
    require(prior.keys() >= set(CONTROL_IDS) and not any(key in prior for key in ROW_IDS)
            and data_projection(prior) == data_projection(before_db)
            and not listing(OUTCOMES, scope()), 'exact slice not empty or independent snapshots differ')
    for control in controls:
        got = listing(OUTCOMES, scope(control['programId'], control['graduatedOn']))
        require(got == {control['id']: prior[control['id']]}, 'filter did not return its known distinct control')

    # Check that no possible selected-program/date record is hidden solely by
    # incomplete attribution. All this synthetic fixture's program IDs fit a page.
    known_programs = listing(PROGRAMS)
    require(all(known_programs.get(ident) == programs[ident] for ident in programs),
            'program scope inventory conflicts with the setup reads')
    for row in prior.values():
        linked, on = row.get('programId'), row.get('graduatedOn')
        if linked in known_programs and linked != PROGRAM:
            continue
        try:
            if isinstance(on, str) and roster_day(on) != DAY:
                continue
        except argparse.ArgumentTypeError:
            pass
        raise ValueError('Native graduation batch: slice not certainly empty')

    wanted = [values(ROW_IDS[i], PROGRAM, DAY, PEOPLE_IDS[i]) for i in range(2)]

    class Occupied(ValueError):
        pass

    def submit_if_empty(program, day, batch, **options):
        if listing(OUTCOMES, scope(program, day)):
            raise Occupied('selected slice occupied; no request')
        require(isinstance(batch, list) and len(batch) == 2 and all(
                (row['programId'], row['graduatedOn']) == (program, day) for row in batch),
                'array does not match verified scope')
        return root_call(OUTCOMES + ':create', values=batch, **options)

    before_attempts = client.posts
    try:
        submit_if_empty(OTHER, DAY, [dict(row, programId=OTHER) for row in wanted])
    except Occupied:
        require(client.posts == before_attempts, 'occupied preflight sent a POST')
    else:
        raise ValueError('Native graduation batch: occupied preflight did not stop')

    def unchanged():
        require(listing(OUTCOMES) == prior and db_inventory() == before_db and not listing(OUTCOMES, scope()),
                'a refused request changed the scoped or prior outcome records')

    unchanged()
    live_reader()
    for token, role, status in ((None, None, 401), (reader, READER, 403)):
        denied = client.call(OUTCOMES + ':create', token=token, role=role, values=wanted, expect=status)
        require(isinstance(denied, dict) and denied.keys() == {'errors'} and denied['errors'],
                'missing ordinary native authorization denial')
        unchanged()
    live_reader()

    # First row is exactly the valid payload used below. Only the second
    # row's key collides, against the verified alternate-program control.
    conflict = [wanted[0], dict(wanted[1], id=CONTROL_IDS[0])]
    rejected = submit_if_empty(PROGRAM, DAY, conflict, expect=400)
    require(rejected == PK_ERROR, 'not the pinned native PK rejection')
    unchanged()
    require(single(OUTCOMES, CONTROL_IDS[0]) == prior[CONTROL_IDS[0]], 'PK control was replaced')

    submit_if_empty(PROGRAM, DAY, wanted, discard=True)
    scoped = listing(OUTCOMES, scope())
    final, after_db = listing(OUTCOMES), db_inventory()
    require(set(scoped) == set(ROW_IDS) and scoped == {key: final.get(key) for key in ROW_IDS}
            and data_projection(scoped) == {row['id']: row for row in wanted}
            and all(single(OUTCOMES, key) == scoped[key] for key in ROW_IDS),
            'unread response did not reconcile to both exact native records; no replay')
    require({key: val for key, val in final.items() if key not in ROW_IDS} == prior
            and {key: val for key, val in after_db.items() if key not in ROW_IDS} == before_db
            and data_projection(final) == data_projection(after_db),
            'scope neighbors or prior records changed, or PG evidence disagrees; no replay')
    require(listing(PROGRAMS) == known_programs
            and all(single(PROGRAMS, key) == saved for key, saved in programs.items())
            and all(single(PEOPLE, key) == saved for key, saved in people.items()),
            'program or person controls changed; no replay')
    live_reader()
    require(client.posts == before_attempts + 4, 'array request replay or missing authorization control')
    print('EDU graduation batch: occupied preflight 0 POST, exact empty preflight, second-row PK rollback, live reader/guest refusal, '
          'one unread success and exact complete native/PG reconciliation', flush=True)


def roster_day(raw):
    # Same civil date grammar as .58; no assumption about null/nonfinite native values.
    from datetime import date
    try:
        if date.fromisoformat(raw).isoformat() == raw:
            return raw
    except ValueError:
        pass
    raise argparse.ArgumentTypeError('not a finite canonical day')


def exercise(native, root, reader, published):
    owned.owned(native)
    run_case(Native(native.opener), owned.pg_query, root, reader, published)


def verify_restored(pg, source, target):
    require(os.geteuid() == 0 and (os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT'))
            == ('true', 'github-hosted') and source == SOURCE and RESTORED.fullmatch(target),
            'not the verified isolated restore')
    from report_snapshot_ci import await_restore_idle
    scripts = Path(__file__).resolve().parents[1] / 'scripts'
    with tempfile.TemporaryDirectory(prefix='edu-graduation-batch-ci-', dir='/tmp') as directory:
        stage = Path(directory)
        stage.chmod(0o755)
        for name in roster.SCRIPTS:
            shutil.copyfile(scripts / name, stage / name)
            (stage / name).chmod(0o644)
        actor = pwd.getpwnam('postgres')
        private = stage / 'private'
        private.mkdir(mode=0o700)
        os.chown(private, actor.pw_uid, actor.pw_gid)
        path = private / 'reviewed.json'
        raw = roster.manifest(PROGRAM, DAY, PEOPLE_IDS)
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as f:
            f.write(raw)
            os.fchown(f.fileno(), actor.pw_uid, actor.pw_gid)
        before = path.stat()
        await_restore_idle(pg, target)
        cmd = ['runuser', '-u', 'postgres', '--', '/usr/bin/python3', '-B', str(stage / roster.SCRIPTS[0]),
               *roster.args_for(target, PROGRAM, DAY, path)]
        proc = subprocess.run(cmd, cwd=stage, capture_output=True, text=True, timeout=45, check=False)
        require((proc.returncode, proc.stdout, proc.stderr) == roster.expected((2, 0, 0))
                and path.read_bytes() == raw and path.stat().st_ctime_ns == before.st_ctime_ns,
                '.58 did not reconcile the reviewed restored batch exactly')
    print('EDU graduation batch: unchanged .58 comparator reconciled 2 matched, 0 missing, 0 unexpected on verified restore',
          flush=True)
