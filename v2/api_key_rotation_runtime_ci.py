"""Host the key proof only in an unarchived, logging-silent disposable stock clone."""
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request

import api_key_rotation_ci as proof
import form_kind_reconcile_ci as isolated
import period_model_reapply_ci as model
from plugin_activation_ci import assert_contained_links
import pre_workbook_runtime_ci as native


HERE = Path(__file__).resolve().parent
PG_ROLE = 'otkrytie_v2_ci'
PRIMARY_TEMPLATE = 'otkrytie_v2_ci'
APP_PORT = 13004
HTTPS_PORT = 18443
FIXED_ENV = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'TZ': 'UTC'}
LOG_SETTINGS = {
    'log_statement': 'none', 'log_min_messages': 'panic', 'log_min_error_statement': 'panic',
    'log_error_verbosity': 'terse', 'log_parameter_max_length': '0', 'log_parameter_max_length_on_error': '0',
    'log_duration': 'off', 'log_min_duration_statement': '-1', 'log_min_duration_sample': '-1',
    'log_statement_sample_rate': '0', 'log_transaction_sample_rate': '0',
}
STOCK = HERE / 'api-key-rotation-stock.cjs'
PRELOAD_SQL = ("SELECT current_setting('shared_preload_libraries')='' AND "
               "current_setting('session_preload_libraries')='' AND current_setting('local_preload_libraries')='';")
MARKER = b'stock-silent-v1\n'
UNIT = re.compile(r'otkrytie-key-ci-([0-9a-f]{16})\.service')
DB_ARGS = ('-w', '-h', '/var/run/postgresql', '-p', '5432')
STOP_PROPS = {b'LoadState', b'ActiveState', b'MainPID', b'ControlPID'}
PROFILE_ROWS = 'SELECT "packageName",enabled FROM public."applicationPlugins" ORDER BY "packageName";'
CONTROL_ROWS = """BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='5s';
SELECT jsonb_build_object(
 'db', current_database(),
 'keys', (SELECT count(*) FROM ONLY public."apiKeys"),
 'denials', (SELECT count(*) FROM ONLY public."tokenBlacklist"),
 'issuerRoles', (SELECT count(*) FROM ONLY public.roles WHERE name IN ('admin','schoolCatalogReader')),
 'issuerUsers', (SELECT count(*) FROM ONLY public.users WHERE username='school_api_key_rotation_ci'),
 'enabledWorkflows', (SELECT count(*) FROM ONLY public.workflows WHERE enabled IS TRUE),
 'visibleCount', (SELECT count(*) FROM ONLY public."schoolSites" WHERE published IS TRUE),
 'sites', (SELECT coalesce(jsonb_agg(jsonb_build_array(id::text,code,published) ORDER BY code),'[]'::jsonb)
            FROM (SELECT id,code,published FROM ONLY public."schoolSites"
                  WHERE code IN ('internal','closed') ORDER BY code LIMIT 3) s));
COMMIT;"""


@dataclass(frozen=True, repr=False)
class Origin:
    oid: str
    profile: bytes
    sites: tuple[tuple[str, str, bool], ...]


@dataclass(repr=False)
class Prepared:
    root: Path
    workspace: Path
    identity: tuple[int, int]
    database: str
    unit: str
    source: Origin
    admitted: Origin | None = None
    created: bool = False
    launch_attempted: bool = False
    launch_acknowledged: bool = False
    entered: bool = False

require = proof.require


def quiet_db_commands(database):
    require(type(database) is str and proof.DB.fullmatch(database), 'unowned scratch logging configuration')
    return '\n'.join(f"ALTER DATABASE {database} SET {key} TO '{value}';" for key, value in LOG_SETTINGS.items())


def server_env(private):
    return FIXED_ENV | {
        'APP_ENV_PATH': str(private / 'runtime.env'), 'STORAGE_PATH': str(private / 'storage'),
        'HOME': str(private / 'home'), 'TMPDIR': str(private / 'tmp'), 'NODE_ENV': 'production', 'CI': 'true',
        'APP_HOST': '127.0.0.1', 'APP_PORT': str(APP_PORT), 'APP_ENV': 'production',
        'LOGGER_SILENT': 'true', 'LOGGER_TRANSPORT': 'console', 'DB_LOGGING': 'off',
    }


def gateway_config(folder):
    require(folder.is_absolute() and re.fullmatch(r'/[A-Za-z0-9_./-]+', str(folder)), 'unsafe TLS fixture path')
    routes = ''.join(f'location = /api/{action} {{ if ($request_method != {method}) {{ return 405; }} '
                     f'proxy_pass http://127.0.0.1:{APP_PORT}; }}\n'
                     for method, group in (('GET', proof.GET_ACTIONS), ('POST', proof.POST_ACTIONS)) for action in group)
    temp = '\n'.join(f'{name} {folder}/tmp;' for name in ('client_body_temp_path', 'proxy_temp_path',
                                  'fastcgi_temp_path', 'uwsgi_temp_path', 'scgi_temp_path'))
    return f"""worker_processes 1;
pid {folder}/tls.pid;
error_log /dev/null crit;
events {{ worker_connections 64; }}
http {{
 access_log off;
 {temp}
 server {{
  listen 127.0.0.1:{HTTPS_PORT} ssl;
  server_name 127.0.0.1;
  ssl_certificate {folder}/trust.pem;
  ssl_certificate_key {folder}/fixture.key;
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_session_tickets off;
  if ($host != 127.0.0.1) {{ return 421; }}
  client_max_body_size 16k;
  client_body_timeout 5s;
  proxy_http_version 1.1;
  proxy_set_header X-Forwarded-Proto https;
  proxy_set_header Host 127.0.0.1:{HTTPS_PORT};
  proxy_set_header Connection "";
  proxy_pass_request_body on;
  proxy_request_buffering off;
  proxy_next_upstream off;
  proxy_connect_timeout 3s;
  proxy_read_timeout 10s;
  proxy_buffering off;
  {routes}
  location / {{ return 404; }}
 }}
}}
"""


@contextmanager
def tls_sidecar(parent, nginx):
    require(os.geteuid() != 0 and nginx.is_file() and nginx.resolve(strict=True) == nginx
            and not isolated.https_listener(), 'independent loopback TLS gateway unavailable')
    # The caller retains every fixture file if listener or app shutdown
    # is uncertain. Do not delete even this transport directory on that path.
    folder = isolated.private_gateway_directory(Path(tempfile.mkdtemp(prefix='quiet-tls-', dir=parent)))
    (folder / 'tmp').mkdir(mode=0o700)
    trust = folder / 'trust.pem'
    key = folder / 'fixture.key'
    config = folder / 'nginx.conf'
    made = subprocess.run(['/usr/bin/openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
          '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
          '-addext', 'extendedKeyUsage=serverAuth', '-out', trust, '-keyout', key],
          env=FIXED_ENV, cwd=folder, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
          timeout=15, check=False)
    require(made.returncode == 0 and stat.S_IMODE(key.stat().st_mode) == 0o600,
            'private TLS fixture certificate generation failed')
    with config.open('x') as out:
        out.write(gateway_config(folder))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=str(trust))
    pin = ssl.PEM_cert_to_DER_cert(trust.read_text(encoding='ascii'))
    process = subprocess.Popen([nginx, '-e', '/dev/null', '-p', folder, '-c', config, '-g', 'daemon off;'],
          env=FIXED_ENV, cwd=folder, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
          start_new_session=True)
    try:
        deadline = time.monotonic() + 8
        while True:
            require(time.monotonic() < deadline and process.poll() is None, 'private TLS gateway did not start')
            try:
                with socket.create_connection(('127.0.0.1', HTTPS_PORT), timeout=.4) as sock:
                    with context.wrap_socket(sock, server_hostname='127.0.0.1') as tls:
                        require(tls.getpeercert(binary_form=True) == pin, 'different private TLS authority')
                break
            except OSError:
                time.sleep(.08)
        yield urllib.request.build_opener(urllib.request.ProxyHandler({}), isolated.NoRedirect(),
                                           urllib.request.HTTPSHandler(context=context))
    finally:
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=4)
            except ProcessLookupError:
                process.wait(timeout=4)
        require(not isolated.https_listener(), 'private TLS listener not stopped')

def sink_check(private, *, local_memory=None):
    marker = private / 'stock-sink.ready'
    require(marker.is_file() and not marker.is_symlink() and marker.stat().st_uid == os.geteuid()
            and stat.S_IMODE(marker.stat().st_mode) == 0o600 and marker.stat().st_size == len(MARKER)
            and marker.read_bytes() == MARKER, 'actual stock log sink admission not observed')
    # The app's in-process witness proved the real log destination is tmpfs.
    # The hosted mount isn't visible from here: its disk placeholder stays empty.
    # Never open raw log files, including on failure.
    outer = private / 'storage/logs'
    if local_memory is None:
        require(outer.is_dir() and outer.resolve(strict=True) == outer and not any(outer.iterdir()),
                'persistent log placeholder was used; do not inspect')
    else:
        require(local_memory.parent == Path('/dev/shm') and outer.is_symlink() and
                outer.resolve(strict=True) == local_memory and local_memory.stat().st_uid == os.geteuid()
                and stat.S_IMODE(local_memory.stat().st_mode) == 0o700, 'local temporary log binding changed')
    for logdir in (private / 'app/storage/logs', private / 'home/.nocobase/logs'):
        if logdir.exists() or logdir.is_symlink():
            require(logdir.is_dir() and logdir.resolve(strict=True) == logdir and
                    all(path.is_dir() and not path.is_symlink() for path in logdir.rglob('*')),
                    'persistent log destination not empty; do not inspect')


def observable_start(opener, private, *, local_memory=None):
    # Real native request, containing no credentials, before the first
    # password or API-key issuance. Nothing reads logs.
    wire = proof.Wire(opener)
    wire.request('/api/roles:check', status=(200, 401, 403))
    sink_check(private, local_memory=local_memory)


def stopped_evidence(exit_code, raw, jobs):
    props = native.unit_properties(raw, STOP_PROPS)
    phase = props.get(b'ActiveState')
    if jobs.strip() or phase not in (b'inactive', b'failed'):
        return False
    if props.get(b'LoadState') == b'not-found':
        return (phase == b'inactive' and exit_code in (0, 5)
                and all(props.get(key, b'0') == b'0' for key in (b'MainPID', b'ControlPID')))
    return (props.keys() == STOP_PROPS and props[b'LoadState'] == b'loaded' and exit_code == 0
            and props[b'MainPID'] == props[b'ControlPID'] == b'0')


def stop_service(unit):
    require(type(unit) is str and UNIT.fullmatch(unit), 'unowned fixture service')
    try:
        stopped = native.run(['sudo', 'systemctl', 'stop', unit], timeout=40, must_pass=False)
        info = native.run(['sudo', 'systemctl', 'show', '--property=LoadState,ActiveState,MainPID,ControlPID', unit],
                          timeout=10)
        jobs = native.run(['sudo', 'systemctl', 'list-jobs', '--no-pager', '--no-legend', '--full', unit], timeout=10)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
    return stopped_evidence(stopped, info, jobs)


def staging_root(root):
    value = os.environ.get('RUNNER_TEMP')
    require(type(value) is str and value.startswith('/'), 'missing owned runner temporary directory')
    folder = Path(value)
    require(folder.name == '_temp' and folder.is_dir() and folder.resolve(strict=True) == folder
            and folder.stat().st_uid == os.getuid() and stat.S_IMODE(folder.stat().st_mode) & 0o022 == 0
            and not folder.is_relative_to(root.parent) and not root.parent.is_relative_to(folder),
            'unowned or nonindependent runner temporary directory')
    return folder


def retain_dependency_source(source, workspace, source_state):
    # This scope survives the original smoke '$work' EXIT cleanup on ambiguity.
    # Copy reviewed program/manifests only, never source storage, logs or env.
    review = workspace / 'pinned-source'
    review.mkdir(mode=0o700)
    for leaf in ('package.json', 'yarn.lock', 'tsconfig.json', 'tsconfig.server.json'):
        prior = source / leaf
        require(prior.is_file() and prior.resolve(strict=True) == prior, 'unverified retained manifest')
        shutil.copyfile(prior, review / leaf)
    modules = source / 'node_modules'
    require(modules.is_dir() and modules.resolve(strict=True) == modules, 'unverified retained module source')
    native.run(['/bin/cp', '-a', '--reflink=auto', '--', str(modules), str(review / 'node_modules')], timeout=180)
    assert_contained_links(review)
    require(native.shared_source_state(review) == source_state, 'retained dependency source differs')
    return review


def finish(workspace, identity, unit, database, *, created, launch_attempted, launch_acknowledged):
    # Parent smoke may remove its original '$work'; this path is independent.
    # A failed stop, uncertain listener/backend, or failed drop is not a
    # license to remove anything that could still be used by a live process.
    try:
        nonce = UNIT.fullmatch(unit)
        require(nonce and database == 'otkrytie_ci_key_' + nonce[1] and
                workspace.name.startswith('otkrytie-key-ci-' + nonce[1] + '-') and
                isolated.private_gateway_directory(workspace) == workspace,
                'unowned key cleanup scope')
        actual = workspace.stat()
        require((actual.st_dev, actual.st_ino) == identity, 'key fixture workspace changed identity')
        if launch_attempted:
            require(stop_service(unit) and launch_acknowledged, 'native launch or exact stock shutdown remains uncertain')
        require(not native.listener(APP_PORT) and not native.listener(HTTPS_PORT)
                and not isolated.https_listener(), 'a private fixture listener is still present')
        require(native.query('postgres', f"SELECT count(*) FROM pg_stat_activity WHERE datname='{database}'") == b'0',
                'owned key fixture database still has activity')
        if created:
            native.postgres('dropdb', *DB_ARGS, database)  # Never force disconnect or drop.
        require(native.query('postgres', f"SELECT count(*) FROM pg_database WHERE datname='{database}'") == b'0',
                'owned key fixture database drop not confirmed')
        shutil.rmtree(workspace)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        raise ValueError('API key rotation: isolated runtime retained on uncertain shutdown or cleanup; no force') from None


def launch(private, app, node, unit):
    command = ['sudo', 'systemd-run', '--quiet', '--unit=' + unit,
               '--uid=' + str(os.getuid()), '--gid=' + str(os.getgid()), '--working-directory=' + str(app),
               '--property=IPAddressDeny=any', '--property=IPAddressAllow=localhost',
               '--property=NoNewPrivileges=yes', '--property=CapabilityBoundingSet=',
               '--property=PrivateTmp=yes', '--property=ProtectSystem=strict', '--property=ReadWritePaths=' + str(private),
               '--property=ReadOnlyPaths=' + str(private.parent / 'pinned-source'),
               '--property=TemporaryFileSystem=' + str(private / 'storage/logs') +
               f':rw,nosuid,nodev,noexec,size=8M,mode=0700,uid={os.getuid()},gid={os.getgid()}',
               '--property=RuntimeMaxSec=155', '--property=TimeoutStopSec=8', '--property=KillMode=control-group',
               '--property=LimitCORE=0', '--property=StandardOutput=null', '--property=StandardError=null',
               '--property=UMask=0077', '/usr/bin/env', '-i', *(f'{k}={v}' for k, v in server_env(private).items()),
               node, '--preserve-symlinks', str(STOCK)]
    native.run(command, timeout=20)


def owned(root):
    return (os.geteuid() != 0 and (os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT'))
            == ('true', 'github-hosted') and root.name == 'period-lifecycle' and root.resolve(strict=True) == root
            and root.parent.parent == Path('/opt') and re.fullmatch(r'otkrytie-v2-ci\.[A-Za-z0-9]{6}', root.parent.name)
            and Path.cwd() == root.parent / 'app' and not any(native.listener(p) for p in (13000, 13002, 13003, 13004, 18443)))


def physical_origin(postgres, database):
    require(database == PRIMARY_TEMPLATE or type(database) is str and proof.DB.fullmatch(database),
            'outside fixed pre-upgrade key fixture provenance')
    statement = ("SELECT jsonb_build_array(oid::text,datname,pg_get_userbyid(datdba),"
                 "pg_encoding_to_char(encoding),datistemplate,datallowconn,"
                 "(SELECT count(*) FROM pg_stat_activity a WHERE a.datid=d.oid)) "
                 f"FROM pg_database d WHERE datname='{database}';")
    row = proof.sessions.document(postgres(statement), 512)
    require(type(row) is list and len(row) == 7 and type(row[0]) is str
            and re.fullmatch(r'[1-9][0-9]{0,9}', row[0])
            and proof.sites.exact(row[1:], [database, PG_ROLE, 'UTF8', False, True, 0]),
            'not the stopped owned pre-upgrade native database')
    return row[0]


def inspect_origin(postgres, query, database, profile):
    oid = physical_origin(postgres, database)
    rows = query(PROFILE_ROWS)
    require(type(rows) is bytes and 0 < len(rows) <= 24 * 1024 and rows.isascii(),
            'unbounded or invalid pre-upgrade plugin projection')
    # Use the unchanged closed-profile check on that exact projection. Public
    # package names/flags are compared in memory, not dumped into CI.
    def profile_read(statement):
        require(statement == PROFILE_ROWS, 'unexpected profile query')
        return rows
    model.check_profile(profile_read, profile)
    doc = proof.sessions.document(query(CONTROL_ROWS), 4096)
    require(type(doc) is dict and doc.keys() ==
            {'db', 'keys', 'denials', 'issuerRoles', 'issuerUsers', 'enabledWorkflows', 'visibleCount', 'sites'}
            and doc['db'] == database and proof.sites.exact(
                [doc[n] for n in ('keys', 'denials', 'issuerRoles', 'issuerUsers', 'enabledWorkflows', 'visibleCount')],
                [0, 0, 2, 0, 0, 1]), 'pre-upgrade role, key-free inventory, or quiet site controls differ')
    sites = doc['sites']
    require(type(sites) is list and len(sites) == 2 and all(type(row) is list and len(row) == 3
            and type(row[0]) is str and proof.sites.identity(row[0]) == row[0] for row in sites)
            and sites[0][0] != sites[1][0]
            and proof.sites.exact([row[1:] for row in sites], [['closed', False], ['internal', True]])
            and physical_origin(postgres, database) == oid, 'pre-upgrade isolated exact site anchors differ')
    return Origin(oid, rows, tuple(tuple(row) for row in sites))


def matching_preparation(source, clone):
    require(type(source) is Origin and type(clone) is Origin and source.oid != clone.oid
            and source.profile == clone.profile and source.sites == clone.sites,
            'owned pre-upgrade rotation clone does not match its primary synthetic source')


@contextmanager
def prepare(root):
    """Pin a separate, stopped, key-free clone before any lifecycle upgrade."""
    require(owned(root), 'not the stopped owned hosted fixture')
    profile = model.load_module('key_preupgrade_profile', 'configure-plugins.py')
    postgres = lambda statement: native.query('postgres', statement)
    before = inspect_origin(postgres, lambda sql: native.query(PRIMARY_TEMPLATE, sql), PRIMARY_TEMPLATE, profile)
    nonce = secrets.token_hex(8)
    database = 'otkrytie_ci_key_' + nonce
    unit = 'otkrytie-key-ci-' + nonce + '.service'
    workspace = isolated.private_gateway_directory(Path(tempfile.mkdtemp(
        prefix='otkrytie-key-ci-' + nonce + '-', dir=staging_root(root))))
    info = workspace.stat()
    plan = Prepared(root, workspace, (info.st_dev, info.st_ino), database, unit, before)
    try:
        native.postgres('createdb', *DB_ARGS, '-T', PRIMARY_TEMPLATE, '-O', PG_ROLE, database)
        plan.created = True
        pg = lambda statement: native.query(database, statement)
        pg(quiet_db_commands(database))
        require(pg(PRELOAD_SQL) == b't', 'unexpected PostgreSQL preload setting')
        plan.admitted = inspect_origin(postgres, pg, database, profile)
        matching_preparation(before, plan.admitted)
        print('SEC API key rotation: independent pre-upgrade synthetic clone pinned, key-free and stopped', flush=True)
        yield plan
    finally:
        finish(workspace, plan.identity, unit, database, created=plan.created, launch_attempted=plan.launch_attempted,
               launch_acknowledged=plan.launch_acknowledged)
        require(inspect_origin(postgres, lambda sql: native.query(PRIMARY_TEMPLATE, sql),
                               PRIMARY_TEMPLATE, profile) == before, 'stopped primary pre-upgrade source changed')
    print('SEC API key rotation: quiet sinks, stopped unit/listeners and drained backends; key database discarded without archive',
          flush=True)


def verify(root, names, plan):
    """Run only on that pre-upgrade clone, after the other restore gates."""
    require(owned(root) and type(plan) is Prepared and plan.root == root and plan.created and not plan.entered
            and plan.admitted is not None, 'missing closed pre-upgrade key fixture provenance')
    plan.entered = True
    database, unit, workspace = plan.database, plan.unit, plan.workspace
    nonce = UNIT.fullmatch(unit)
    require(nonce and database == 'otkrytie_ci_key_' + nonce[1]
            and workspace.name.startswith('otkrytie-key-ci-' + nonce[1] + '-')
            and isolated.private_gateway_directory(workspace) == workspace,
            'prepared key fixture identity differs')
    info = workspace.stat()
    require((info.st_dev, info.st_ino) == plan.identity, 'prepared key workspace was replaced')
    pg = lambda statement: native.query(database, statement)
    postgres = lambda statement: native.query('postgres', statement)
    profile = model.load_module('key_recheck_profile', 'configure-plugins.py')
    primary_now = inspect_origin(postgres, lambda sql: native.query(PRIMARY_TEMPLATE, sql), PRIMARY_TEMPLATE, profile)
    clone_now = inspect_origin(postgres, pg, database, profile)
    matching_preparation(primary_now, clone_now)
    require(primary_now == plan.source and clone_now == plan.admitted and pg(PRELOAD_SQL) == b't',
            'source or held pre-upgrade rotation clone changed; no launch')
    print('SEC API key rotation: exact pre-upgrade source/profile still pinned after separate lifecycle gates', flush=True)
    # Do not stage the post-upgrade copy of the app either.
    source = root.parent / 'app'
    native.assert_pinned_package(source / 'node_modules/@nocobase/plugin-api-keys', 'plugin-api-keys')
    node = Path(shutil.which('node') or '/dev/null').resolve(strict=True)
    require(node.is_file() and node.stat().st_size == isolated.runtime_pin.NODE_LEN, 'native runtime not pinned')
    with node.open('rb') as stream:
        require(hashlib.file_digest(stream, 'sha256').hexdigest() == isolated.runtime_pin.NODE_SHA,
                'native runtime not pinned')
    source_before = native.shared_source_state(source)
    bootstrap = model.load_module('key_quiet_bootstrap', 'bootstrap-app.py')
    login = (os.environ.get('INIT_ROOT_USERNAME'), os.environ.get('INIT_ROOT_PASSWORD'))
    password = os.environ.get('DB_PASSWORD')
    require(login[0] == 'School_ci' and type(password) is str and re.fullmatch(r'[0-9a-f]{48,128}', password)
            and type(login[1]) is str and proof.HOSTED_PASSWORD.fullmatch(login[1]),
            'unexpected synthetic fixture credentials')
    try:
        private = workspace / 'live'
        private.mkdir(mode=0o700)
        review = retain_dependency_source(source, workspace, source_before)
        app = native.prepare_app(private, review)
        for name in ('storage', 'home', 'tmp'):
            (private / name).mkdir(mode=0o700)
        (private / 'storage/tmp').mkdir(mode=0o700)
        (private / 'storage/logs').mkdir(mode=0o700)
        bootstrap.write_runtime(private / 'runtime.env', bootstrap.runtime_values(database, PG_ROLE, APP_PORT, password, login[0]))
        plan.launch_attempted = True
        launch(private, app, node, unit)
        plan.launch_acknowledged = True
        try:
            native.run([sys.executable, str(HERE / 'api-readiness.py'), '--port', str(APP_PORT), '--wait', '70'],
                       timeout=85)
        except (OSError, ValueError, subprocess.SubprocessError):
            evidence = native.run(['sudo', 'systemctl', 'show', '-p', 'ExecMainStatus', unit], timeout=8)
            code = native.unit_properties(evidence, {b'ExecMainStatus'}).get(b'ExecMainStatus', b'')
            category = code.decode('ascii') if re.fullmatch(rb'2[1-8]', code) else 'undetermined'
            raise ValueError('API key rotation: private stock startup refused (' + category + ')') from None

        def guard():
            sink_check(private)
            props = {b'ActiveState', b'MainPID', b'WorkingDirectory', b'User', b'ProtectSystem', b'ReadWritePaths',
                     b'ReadOnlyPaths', b'StandardOutput', b'StandardError', b'LimitCORE'}
            raw = native.run(['sudo', 'systemctl', 'show', '--property=' +
                              ','.join(k.decode('ascii') for k in sorted(props)), unit], timeout=12)
            observed = native.unit_properties(raw, props)
            require(observed.keys() == props and observed[b'ActiveState'] == b'active'
                    and re.fullmatch(rb'[1-9][0-9]{0,11}', observed[b'MainPID'])
                    and observed[b'WorkingDirectory'] == os.fsencode(app)
                    and observed[b'User'] in (str(os.getuid()).encode(), os.fsencode(pwd.getpwuid(os.getuid()).pw_name))
                    and observed[b'ProtectSystem'] == b'strict' and observed[b'ReadWritePaths'] == os.fsencode(private)
                    and observed[b'ReadOnlyPaths'] == os.fsencode(review)
                    and observed[b'StandardOutput'] == observed[b'StandardError'] == b'null'
                    and observed[b'LimitCORE'] == b'0' and
                    [line.split()[3] for line in native.listener(APP_PORT)] == [b'127.0.0.1:13004']
                    and native.query('postgres', f"SELECT DISTINCT usename FROM pg_stat_activity "
                                                 f"WHERE datname='{database}' AND backend_type='client backend'") ==
                    PG_ROLE.encode('ascii'), 'native quiet app is not the exact owned fixture')
        guard()
        with tls_sidecar(private, Path('/usr/sbin/nginx')) as opener:
            observable_start(opener, private)
            proof.exercise(opener, pg, database, names, login, guard)
    finally:
        require(native.shared_source_state(source) == source_before, 'shared stock runtime changed')
    print('SEC API key rotation: native evidence complete; shutdown and owned cleanup remain mandatory', flush=True)
