"""CF-02: stock Backup Manager upload and cold boot on exclusive synthetic CI labs."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time
import urllib.error

import native_backup_api_ci as api
from native_backup_lab_ci import Lab, PORTS, Refused, closed_local_endpoint, listener, private_file, run, staging


HERE = Path(__file__).resolve().parent
AUTO_ENABLED = frozenset(('@nocobase/plugin-ai', '@nocobase/plugin-mcp-server'))
STOCK_PRESET = '@nocobase/preset-nocobase'
TABLES = ('schoolSites', 'schoolPeople', 'schoolOrganizations', 'users', 'roles', 'rolesUsers',
          'rolesResources', 'rolesResourcesActions', 'rolesResourcesScopes', 'attachments', 'departments',
          'collections', 'fields', 'storages')
OWNED_SEQUENCES = {b'attachments_id_seq', b'rolesResourcesActions_id_seq', b'rolesResourcesScopes_id_seq',
                   b'rolesResources_id_seq', b'users_id_seq'}
FILE = re.compile(r'[A-Za-z0-9_-]{1,180}\.(?:txt|png)')
CONFIG_EMPTY = ('llmServices', 'aiMcpClients', 'aiMcpToolPermissions', 'aiConversations',
                'aiWorkflowTasks', 'aiContextDatasources', 'usersAiEmployees', 'usersAiWorkflowTasks',
                'aiEmployees', 'apiKeys', 'oauthClients', 'workflows')
SYNC_DB = b'Database restored successfully'
UPGRADE = b'NocoBase has been upgraded to v2.2.53'
FAIL = re.compile(rb'Error restoring backup|Trying to revert|Reverting the database restore|'
                  rb'ignoring the error|Something went wrong|Error handling restore failure', re.I)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def private_bytes(path, limit, *, sealed=False):
    if path.resolve(strict=True) != path:
        raise Refused('fixture file escaped its private directory')
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or (sealed and stat.S_IMODE(info.st_mode) != 0o600) or not 0 < info.st_size <= limit):
            raise Refused('unexpected fixture file type, ownership or size')
        data = stream.read(limit + 1)
        if len(data) != info.st_size:
            raise Refused('fixture file changed while reading')
        return data


def exists(lab, table, database=None):
    if re.fullmatch(r'[A-Za-z][A-Za-z0-9]+', table) is None:
        raise Refused('unknown native fixture table name')
    return lab.sql(f"""SELECT to_regclass('public."{table}"') IS NOT NULL;""", database=database) == b't'


def no_connections_configured(lab, database=None):
    # Include the independent pg_restore of the exact archive, not just source UI
    # settings. A stock default local-storage row is not a configured provider.
    for table in CONFIG_EMPTY:
        if exists(lab, table, database) and lab.sql(
                f'SELECT count(*) FROM ONLY public."{table}";', database=database) != b'0':
            raise Refused('configured credentials, provider, MCP client, workflow or AI activity found')
    if exists(lab, 'aiSettings', database) and lab.sql("""
      SELECT count(*) FROM ONLY public."aiSettings"
       WHERE "defaultLLMService" IS NOT NULL OR "defaultModel" IS NOT NULL
          OR (options IS NOT NULL AND options <> '{"storage":"local"}'::jsonb);
    """, database=database) != b'0':
        raise Refused('nondefault AI settings are not admitted')
    if lab.sql("""SELECT count(*) FROM ONLY public."dataSources" WHERE key <> 'main';""",
               database=database) != b'0':
        raise Refused('unexpected configured external data source')
    if lab.sql("SELECT count(*) FROM ONLY public.storages WHERE name IS DISTINCT FROM 'local' "
               "OR type IS DISTINCT FROM 'local';", database=database) != b'0':
        raise Refused('unexpected configured external storage')
    file_layout(lab, database)
    if lab.sql("""SELECT count(*) FROM ONLY public."backupSettings"
       WHERE scheduled IS TRUE OR "storageId" IS NOT NULL OR NULLIF("encryptionPassword",'') IS NOT NULL;""",
               database=database) != b'0':
        raise Refused('unexpected configured backup job, remote storage or archive password')
    for root in (lab.storage, lab.home, lab.temp):
        for path in (root / 'ai' / 'mcp' / 'servers.json', root / '.config' / 'mcp', root / '.npmrc',
                     root / '.netrc', root / '.pgpass'):
            if path.exists() or path.is_symlink():
                raise Refused('unexpected MCP file or inherited credential file')


def profile(lab, database=None):
    rows = api.decode(lab.sql("""
      SELECT json_agg(json_build_array("packageName",enabled,to_jsonb(t)-ARRAY['enabled','updatedAt']))
      FROM ONLY public."applicationPlugins" t;
    """, database=database))
    if not isinstance(rows, list) or not rows:
        raise Refused('missing native plugin inventory')
    state = {}
    for name, enabled, identity in rows:
        if not isinstance(name, str) or type(enabled) is not bool or not isinstance(identity, dict) or name in state:
            raise Refused('invalid native plugin identity')
        state[name] = (enabled, identity)
    return state


def enabled(state):
    return {name for name, (is_enabled, _) in state.items() if is_enabled}


def allowed_delta(before, after):
    if before.keys() != after.keys() or any(after[name][1] != before[name][1] for name in before):
        raise Refused('stock upgrade changed a plugin identity, version or configuration')
    on_before, on_after = enabled(before), enabled(after)
    if not on_before <= on_after or on_after - on_before - AUTO_ENABLED:
        raise Refused('stock plug-in activation exceeded the permitted enabled flags')
    return on_after - on_before


def require_baseline(state, native_profile):
    on = enabled(state)
    required = {'@nocobase/plugin-' + name for group in native_profile['groups'].values() for name in group}
    disabled = {'@nocobase/plugin-' + name for name in native_profile['disabled']}
    if native_profile.get('platformVersion') != '2.2.53' or not required <= on or on & disabled:
        raise Refused('fresh stock package profile does not match the project baseline')


def snapshot(lab, database=None):
    grants = lab.sql("SELECT relname FROM pg_class WHERE relnamespace='public'::regnamespace "
                     "AND relkind IN ('r','p') AND (relname LIKE 'roles%' OR relname LIKE 'dataSourcesRoles%' "
                     "OR relname IN ('roleAclActions','uiButtonSchemasRoles','customRequestsRoles','departmentsRoles')) ORDER BY relname;", database=database)
    names = tuple(sorted(set(TABLES) | set(grants.decode('ascii').splitlines())))
    if any(re.fullmatch(r'[A-Za-z][A-Za-z0-9]+', name) is None for name in names):
        raise Refused('unexpected persisted ACL relation in the fixture')
    target = database or lab.db
    args = [f'--table=public."{name}"' for name in names]
    ddl = lab.pg('pg_dump', '-w', '--schema-only', '--no-owner', '--no-privileges', '--strict-names',
                 '-d', target, *args)
    ddl = b'\n'.join(line for line in ddl.splitlines()
                      if not re.fullmatch(rb'\\(?:un)?restrict [A-Za-z0-9]+', line))
    if not ddl:
        raise Refused('missing known-table schema witness')
    rows = {}
    for name in names:
        rows[name] = lab.sql(f"""
          SELECT count(*),md5(COALESCE(string_agg(h, '' ORDER BY h), ''))
          FROM (SELECT md5(to_jsonb(t)::text) h FROM ONLY public."{name}" t) v;
        """, database=target)
    # Sequences on the selected records plus their exact last value/is_called,
    # without claiming identity of excluded runtime tables in the stock dump.
    quoted = ','.join("'" + name + "'" for name in names)
    sequences = lab.sql(rf"""
      SELECT format('SELECT %L,last_value,is_called FROM %s;', s.relname, s.oid::regclass)
      FROM pg_class s JOIN pg_depend d ON d.objid=s.oid AND d.classid='pg_class'::regclass
         AND d.refclassid='pg_class'::regclass AND d.deptype IN ('a','i')
      JOIN pg_class t ON d.refobjid=t.oid
      WHERE s.relkind='S' AND s.relnamespace='public'::regnamespace
        AND t.relnamespace='public'::regnamespace AND t.relname IN ({quoted})
      ORDER BY s.relname
      \gexec
    """, database=target)
    if not OWNED_SEQUENCES <= {line.split(b'|', 1)[0] for line in sequences.splitlines()}:
        raise Refused('missing populated-schema native sequence witnesses')
    return sha(ddl), rows, sequences


def file_layout(lab, database=None):
    row = api.decode(lab.sql("""
      SELECT json_agg(json_build_array("baseUrl",path,options->>'documentRoot',options->'public'))
      FROM ONLY public.storages WHERE type='local' AND name='local';
    """, database=database))
    if row not in ([['/storage/uploads', None, 'storage/uploads', None]],
                   [['/storage/uploads', '', 'storage/uploads', None]],
                   [['/storage/uploads', None, 'storage/uploads', False]],
                   [['/storage/uploads', '', 'storage/uploads', False]]):
        raise Refused('unexpected local attachment path or public permission')


def upload_files(lab, filename):
    file_layout(lab)
    items = api.decode(lab.sql("""
      SELECT json_agg(json_build_array(a.filename,a.path,a.size))
      FROM ONLY public.attachments a JOIN ONLY public.storages s ON s.id=a."storageId"
      WHERE s.name='local' AND s.type='local';
    """))
    if not isinstance(items, list) or not 1 <= len(items) <= 2:
        raise Refused('unexpected local attachment inventory')
    out = {}
    for name, folder, size in items:
        if (not isinstance(name, str) or not FILE.fullmatch(name) or name in out
                or (name != filename and not name.endswith('.png'))
                or folder not in (None, '') or type(size) is not int or not 0 < size <= 131072):
            raise Refused('unexpected native fixture attachment metadata')
        data = private_bytes(lab.storage / 'uploads' / name, 131072)
        if (len(data) != size or (name != filename and not data.startswith(b'\x89PNG\r\n\x1a\n'))):
            raise Refused('local fixture attachment differs')
        out[name] = sha(data)
    if out.get(filename) != sha(api.FILE_BODY):
        raise Refused('source attachment bytes not observed')
    return out


def aes(lab):
    path = lab.storage / 'apps' / 'main' / 'aes_key.dat'
    return private_bytes(path, 4096) if path.exists() or path.is_symlink() else None


def ready(lab, client, timeout=85):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            status, body = client.send('/api/departments:list', query={'pageSize': 1}, timeout=3)
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            time.sleep(0.5)
            continue
        if status in api.DENIED:
            errors = api.decode(body).get('errors')
            if not isinstance(errors, list) or not errors:
                raise Refused('native guest readiness did not prove authorization')
            return lab.verify_app()
        if status not in (502, 503, 504):
            raise Refused('unexpected native readiness response')
        time.sleep(0.5)
    raise Refused('fresh isolated native application did not reach readiness')


def completed_generation(trace):
    if FAIL.search(trace) or trace.count(UPGRADE) > 1 or trace.count(SYNC_DB) > 1:
        raise Refused('stock target reported a restore error, fallback or repeat')
    if UPGRADE in trace:
        if SYNC_DB not in trace or trace.index(SYNC_DB) >= trace.index(UPGRADE):
            raise Refused('stock upgrade did not follow the target database restore')
        return True
    return False


def wait_restore(target, client, old_token, task, offset):
    status_seen = False
    deadline = time.monotonic() + 155
    while time.monotonic() < deadline:
        try:
            status, data = client.action('backups:restoreStatus', session=old_token, query={'task': task},
                                    expected=(200, 204, 401, 403, 502, 503, 504), with_status=True)
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            status, data = None, None
        if status == 200:
            if not isinstance(data, dict) or type(data.get('inProgress')) is not bool or data.get('message'):
                raise Refused('stock restore task returned an invalid HTTP 200 or reported failure')
            status_seen |= data['inProgress'] is False
        elif data is not None:
            raise Refused('stock restore returned an unexpected status envelope')
        if completed_generation(target.trace('app', offset)):
            ready(target, client, timeout=20)
            if not completed_generation(target.trace('app', offset)):
                raise Refused('stock upgrade evidence disappeared')
            return status_seen
        time.sleep(0.5)
    raise Refused('stock restore and upgrade did not complete; never replay the POST')


def offline_archive(source, archive, state, plugins):
    name = 'cf02_archive_' + source.nonce
    source.verify_db()
    source.pg('createdb', '-w', '-T', 'template0', '-E', 'UTF8', '-O', source.user, name)
    try:
        source.pg('pg_restore', '-w', '--exit-on-error', '--single-transaction', '--no-owner', '--no-privileges',
                  '-d', name, data=archive.data, owner=True, timeout=90)
        if snapshot(source, name) != state or profile(source, name) != plugins:
            raise Refused('independent archive restore does not match selected source schema, rows or ACL')
        no_connections_configured(source, name)
    finally:
        source.pg('dropdb', '-w', name)


def guard_upload(source, lab, archive, path):
    allowed_roles = {None, api.READER} if lab.kind == 'refusal' else {api.ROOT_ROLE}

    def admit(kind, supplied, role):
        if (role not in allowed_roles or role in lab.upload_roles or supplied is not archive or kind != lab.kind or kind == 'source'
                or lab is source or not lab.hide or source.directory not in lab.hide
                or lab.ident.split(b'|')[0] == source.ident.split(b'|')[0]
                or lab.app_key is None or lab.app_key == source.app_key or lab.user == source.user
                or source.units or (source.data / 'postmaster.pid').exists()
                or listener(source.app_port) or listener(source.pg_port)
                or private_bytes(path, api.MAX_ARCHIVE, sealed=True) != archive.payload
                or (lab.storage / 'uploads' / archive.filename).exists()
                or any((lab.storage / 'tmp' / 'backups').rglob('before-restore'))):
            raise Refused('one-shot stock upload admission refused')
        lab.verify_app()
        no_connections_configured(lab)
        lab.upload_roles.add(role)  # Count before sending; never repeat on an uncertain response.

    return admit


def open_lab(lab, native_profile):
    lab.init()
    require_baseline(profile(lab), native_profile)
    no_connections_configured(lab)
    client = api.NativeApi(lab.kind)
    lab.start_app()
    ready(lab, client)
    file_layout(lab)
    return client


def reader_membership(client, root, evidence):
    roles = client.action(f"users/{evidence['reader']}/roles:list", session=root)
    if not isinstance(roles, list) or [role.get('name') for role in roles] != [api.READER]:
        raise Refused('synthetic reader does not have exactly its scoped role')


def rejected(lab, native_profile, model, source, archive, path):
    client = open_lab(lab, native_profile)
    root = client.login(lab.login, api.ROOT_ROLE)
    reader_login = ('reader_' + lab.nonce, secrets.token_hex(32))
    evidence = api.seed(client, model, root, reader_login, upload=False)
    reader_membership(client, root, evidence)
    reader = client.login(reader_login, api.READER)
    api.check_reader(client, reader, evidence)
    before, plugins = snapshot(lab), profile(lab)
    admit = guard_upload(source, lab, archive, path)
    offset = len(lab.trace('app'))
    for actor in (None, reader):
        if client.upload_archive(archive, actor, admit=admit, expected=api.DENIED) is not None:
            raise Refused('unauthorized client obtained a native restore task')
        if snapshot(lab) != before or profile(lab) != plugins:
            raise Refused('denied upload changed synthetic target ACL or data')
    if completed_generation(lab.trace('app', offset)) or (lab.storage / 'uploads' / archive.filename).exists():
        raise Refused('denied synthetic upload started native restoration')
    lab.verify_app()
    print('CF-02 online: genuine archive POST denied to guest and scoped reader on independent refusal target', flush=True)


def restored(lab, client, source, source_reader, evidence, archive, path, state, plugins, uploads):
    operator = client.login(lab.login, api.ROOT_ROLE)
    client.login(source.login, api.ROOT_ROLE, should_work=False)
    decoy = api.record_id(client.action('departments:create', session=operator, values={'title': api.DECOY},
                                       expected=(200, 201)))
    # Establish the target-only witness before the one destructive, native
    # action. No force, override schema, manual repair, or follow-up upload.
    decoy_get = client.action('departments:get', session=operator, query={'filterByTk': decoy})
    if (api.record_id(decoy_get) != decoy or decoy_get.get('title') != api.DECOY or exists(lab, 'schoolSites')
            or (lab.storage / 'uploads' / archive.filename).exists()
            or lab.verify_app() != lab.app_pid):
        raise Refused('fresh target failed its pre-restore identity witness')
    offset = len(lab.trace('app'))
    task = client.upload_archive(archive, operator, admit=guard_upload(source, lab, archive, path))
    saw_archive_terminal = wait_restore(lab, client, operator, task, offset)
    lab.verify_app()
    actual = profile(lab)
    delta = allowed_delta(plugins, actual)
    no_connections_configured(lab)
    if snapshot(lab) != state or upload_files(lab, archive.filename) != uploads or aes(lab) != archive.aes:
        raise Refused('actual stock restore changed expected schema, rows, sequences, ACL or archived file witness')
    if lab.sql(f"SELECT count(*) FROM ONLY public.departments WHERE id={decoy} AND title='CI CF-02 replacement target';") != b'0':
        raise Refused('stock restore did not replace the target-only marker')

    # Stop both native processes. Cold boot the same independently verified
    # cluster and target runtime under fresh, independently observed kernel
    # fences. A cached HTTP token or in-memory task result cannot satisfy this.
    previous_app_pid = lab.verify_app()
    previous_pg_pid = lab.pid('pg', lab.pg_port)
    lab.stop('app')
    lab.stop('pg')
    lab.start_pg()
    lab.verify_db()
    no_connections_configured(lab)
    if profile(lab) != actual or snapshot(lab) != state:
        raise Refused('stopped restored target differs before cold start')
    lab.start_app()
    if ready(lab, client) == previous_app_pid or lab.pid('pg', lab.pg_port) == previous_pg_pid:
        raise Refused('cold boot did not prove new app and PostgreSQL processes')
    if profile(lab) != actual or snapshot(lab) != state:
        raise Refused('cold target changed the checked stock profile, schema, records or ACL')
    no_connections_configured(lab)

    client.login(lab.login, api.ROOT_ROLE, should_work=False)
    root = client.login(source.login, api.ROOT_ROLE)
    reader = client.login(source_reader, api.READER)
    reader_membership(client, root, evidence)
    api.check_root_records(client, root, evidence)
    api.check_reader(client, reader, evidence, task=task)
    api.check_attachment(client, root, evidence)
    ddl, rows, sequences = snapshot(lab)
    if (ddl != state[0] or sequences != state[2]
            or any(value != state[1].get(name) for name, value in rows.items() if name != 'users')
            or upload_files(lab, archive.filename) != uploads or aes(lab) != archive.aes
            or profile(lab) != actual):
        raise Refused('cold boot API validation changed restored data or ACL')
    print('CF-02 online: one stock upload and upgrade, cold app/PG boot, fresh scoped sessions and exact attachment verified',
          flush=True)
    print('CF-02 online: only permitted AI/MCP flags; no configured provider, MCP client or tool grant',
          flush=True)
    if delta:
        print('CF-02 online: permitted native plugin flag activation observed', flush=True)
    print('CF-02 online: ' + ('native archive-stage status observed; upgrade verified separately'
                            if saw_archive_terminal else 'terminal polling not observed; upgrade verified separately'),
          flush=True)


def exercise(parent, code, endpoint):
    model = staging.load_module('cf02_school_model', 'school-model.py')
    native_profile = json.loads((HERE / 'plugin-profile.json').read_bytes())
    with ExitStack() as stack:
        source = Lab(parent, 'source', code, endpoint)
        stack.callback(source.close)
        client = open_lab(source, native_profile)
        root = client.login(source.login, api.ROOT_ROLE)
        reader_login = ('reader_' + source.nonce, secrets.token_hex(32))
        evidence = api.seed(client, model, root, reader_login)
        reader_membership(client, root, evidence)
        api.check_root_records(client, root, evidence)
        api.check_reader(client, client.login(reader_login, api.READER), evidence)
        api.check_attachment(client, root, evidence)
        uploads = upload_files(source, evidence['filename'])
        backup_name, archive = api.capture(client, root, evidence['filename'], uploads, aes(source))
        source.stop('app')
        source.verify_db()
        no_connections_configured(source)
        state, plugins = snapshot(source), profile(source)
        require_baseline(plugins, native_profile)
        if archive.plugins != enabled(plugins) | {STOCK_PRESET}:
            raise Refused('native archive plugin list does not match the stopped source')
        original = source.storage / 'backups' / 'main' / backup_name
        if private_bytes(original, api.MAX_ARCHIVE) != archive.payload:
            raise Refused('native download does not match the fixture archive on disk')
        offline_archive(source, archive, state, plugins)
        source.stop('pg')
        path = parent / 'verified.nbdata'
        private_file(path, archive.payload)
        print('CF-02 online: newly sealed archive independently restored and checked; isolated source stopped', flush=True)

        # Failure also gets the independent source check, but only after
        # proven teardown of every disposable target. Never restart the source
        # while a target unit's state is unknown.
        targets = []
        try:
            refusal = Lab(parent, 'refusal', code, endpoint, hide=(source.directory, path))
            targets.append(refusal)
            try:
                rejected(refusal, native_profile, model, source, archive, path)
            finally:
                refusal.close()
            target = Lab(parent, 'restore', code, endpoint, hide=(source.directory, path))
            targets.append(target)
            try:
                target_client = open_lab(target, native_profile)
                target.app_pid = target.verify_app()
                restored(target, target_client, source, reader_login, evidence, archive, path, state, plugins, uploads)
            finally:
                target.close()
        finally:
            if not any(lab.units for lab in targets) and not any(
                    listener(port) for kind in ('refusal', 'restore') for port in PORTS[kind]):
                source.start_pg()
                source.verify_db()
                no_connections_configured(source)
                if (snapshot(source) != state or profile(source) != plugins
                        or upload_files(source, archive.filename) != uploads or aes(source) != archive.aes
                        or private_bytes(path, api.MAX_ARCHIVE, sealed=True) != archive.payload
                        or private_bytes(original, api.MAX_ARCHIVE) != archive.payload):
                    raise Refused('independent original source or exact sealed archive changed')
                source.stop('pg')
                print('CF-02 online: independent source and original/sealed archive unchanged', flush=True)
            else:
                raise Refused('target teardown unverified; original stays stopped') from None


def main(argv):
    if (os.geteuid() == 0 or (os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT'))
            != ('true', 'github-hosted') or len(argv) != 1):
        raise Refused('disposable hosted native runner only')
    code = Path(argv[0])
    work = code.parent
    if (code.name != 'app' or code.resolve(strict=True) != code or work.parent != Path('/opt')
            or not re.fullmatch(r'otkrytie-v2-ci\.[A-Za-z0-9]{6}', work.name)
            or work.stat().st_uid != os.geteuid() or work.stat().st_mode & 0o077
            or (code / '.env').exists() or (code / '.env').is_symlink() or any(listener(port) for pair in PORTS.values() for port in pair)):
        raise Refused('unexpected shared native fixture boundary')
    os.umask(0o077)
    # Separate from smoke-ci.sh's existing work tree. Dispose only after
    # confirmed success/stop; a failure retains the private synthetic lab
    # until GitHub discards this runner, never as an Actions artifact.
    dirname = run(['sudo', '-n', 'mktemp', '-d', '/opt/otkrytie-v2-cf02.XXXXXX']).strip().decode('ascii')
    if not re.fullmatch(r'/opt/otkrytie-v2-cf02\.[A-Za-z0-9]{6}', dirname):
        raise Refused('invalid new synthetic lab root')
    parent = Path(dirname)
    run(['sudo', '-n', 'chown', f'{os.getuid()}:{os.getgid()}', dirname])
    for name in ('plugin-backups', 'plugin-ai', 'plugin-mcp-server'):
        staging.assert_pinned_package(code / 'node_modules' / '@nocobase' / name, name)
    before = staging.shared_source_state(code)
    try:
        with closed_local_endpoint() as endpoint:
            exercise(parent, code, endpoint)
    finally:
        if staging.shared_source_state(code) != before:
            raise Refused('reviewed source packages changed during native backup rehearsal')
    if (parent.resolve(strict=True) != parent or parent.stat().st_uid != os.geteuid()
            or parent.stat().st_mode & 0o077):
        raise Refused('unexpected synthetic lab root on cleanup')
    shutil.rmtree(parent)


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except Refused as problem:
        raise SystemExit('CF-02 online synthetic rehearsal refused: ' + str(problem)) from None
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError, subprocess.SubprocessError):
        raise SystemExit('CF-02 online synthetic rehearsal refused; private diagnostics withheld, no fallback or retry') from None
