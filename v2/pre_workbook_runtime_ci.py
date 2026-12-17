"""Private, fresh, native export runtime for the hosted synthetic PRE proof."""
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import time

import pre_workbook_ci as workbook
from period_model_reapply_ci import load_module


PORT = 13003
HERE = Path(__file__).resolve().parent
NATIVE_ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8',
              'PGCONNECT_TIMEOUT': '5', 'PGPASSFILE': '/dev/null'}
TEMP_MARKER = 'ci-pre-temp-unavailable'
TEMP_BYTES = b'ci-pre-private-byte-sentinel-ca4b'


def run(args, *, data=None, timeout=60, must_pass=True):
    result = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout)
    if must_pass and result.returncode:
        raise ValueError('Unexpected native PRE workbook runtime command result')
    return result.stdout if must_pass else result.returncode


def postgres(*args, data=None):
    env = ['env', '-i', *(f'{key}={value}' for key, value in NATIVE_ENV.items())]
    return run(['sudo', '-u', 'postgres', '--', *env, *args], data=data)


def query(database, sql):
    return postgres('psql', '-XqAtw', '-h', '/var/run/postgresql', '-p', '5432', '-v', 'ON_ERROR_STOP=1',
                    '-d', database, '-c', sql).strip()


def listener(port):
    return run(['ss', '-H', '-ltn', f'sport = :{port}']).splitlines()


def prepare_app(fixture, code):
    """Share only the reviewed package installation; the service makes it read-only."""
    app = fixture / 'app'
    app.mkdir(mode=0o700)
    (app / 'packages/plugins').mkdir(parents=True, mode=0o700)
    # The pinned CLI loads the e2e command at startup even for install/start.
    # It requires a file to parse; no test credentials or overrides are used.
    (app / '.env.e2e').touch(mode=0o600, exist_ok=False)
    for name in ('package.json', 'yarn.lock', 'tsconfig.json', 'tsconfig.server.json'):
        source = code / name
        if source.is_symlink() or not source.is_file():
            raise ValueError('Missing reviewed NocoBase app file')
        shutil.copyfile(source, app / name)
    modules = code / 'node_modules'
    if modules.is_symlink() or not modules.is_dir():
        raise ValueError('Missing reviewed NocoBase dependencies')
    (app / 'node_modules').symlink_to(modules, target_is_directory=True)
    package = json.loads((app / 'package.json').read_bytes())
    plugin_name = '@nocobase/plugin-action-export'
    plugin = json.loads((modules / plugin_name / 'package.json').read_bytes())
    if (package['dependencies']['@nocobase/app'] != '2.2.53'
            or (plugin['name'], plugin['version'], plugin['nocobase']['editionLevel']) != (plugin_name, '2.2.53', 0)):
        raise ValueError('Expected pinned Community exporter')
    return app


def exercise_runtime(client, login, rows, storage, task_count):
    temp = storage / 'tmp'
    if (temp.is_symlink() or temp.stat().st_mode & 0o777 != 0o700
            or {path.name for path in temp.iterdir()} != {TEMP_MARKER} or task_count() != b'0'):
        raise ValueError('Native PRE workbook fixture is not private or fresh')
    try:
        def guest_static(name):
            status, headers, body = client.request('/storage/tmp/' + name, status=(200, 401, 403, 404))
            mime = headers.get_content_type()
            disposition = headers.get('Content-Disposition', '').lower()
            if (body.startswith(b'PK') or TEMP_BYTES in body or name in disposition
                    or disposition.startswith('attachment') or mime == 'application/octet-stream'):
                raise ValueError('Synthetic export temporary storage is exposed')
            # The pinned SPA may return inline HTML for both paths.
            return status, mime, disposition, body

        if guest_static(TEMP_MARKER) != guest_static('ci-pre-missing-static-control'):
            raise ValueError('Guest detected synthetic export temporary storage')
        workbook.exercise(client, login, rows)
        until = time.monotonic() + 5
        while {path.name for path in temp.iterdir()} != {TEMP_MARKER}:
            if time.monotonic() >= until:
                raise ValueError('Native PRE exporter left temporary files')
            time.sleep(0.1)
        if task_count() != b'0':
            raise ValueError('Community export created a separate task')
    finally:
        (temp / TEMP_MARKER).unlink()
    print('PRE XLSX: native Community attachment, qualified zero and six exact counts, scoped rows/fields and refused access; no task or remaining temporary output', flush=True)


def verify(code, rows):
    workbook.checked_rows(rows)
    if (os.geteuid() == 0 or (os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT'))
            != ('true', 'github-hosted')):
        raise ValueError('Disposable native GitHub runner only')
    code = code.resolve(strict=True)
    parent = code.parent
    if (code.name != 'app' or parent.name != 'period-lifecycle' or parent.parent.parent != Path('/opt')
            or not parent.parent.name.startswith('otkrytie-v2-ci.') or Path.cwd() != parent.parent / 'app'
            or any(listener(port) for port in (13000, 13002, PORT))):
        raise ValueError('Unexpected native PRE export fixture boundary')
    suffix = secrets.token_hex(8)
    database = 'otkrytie_ci_xlsx_' + suffix
    unit = 'otkrytie-pre-xlsx-ci-' + suffix
    password = secrets.token_hex(32)
    login = ('PreWorkbookCI', secrets.token_hex(32))
    fixture = parent / 'pre-workbook'
    fixture.mkdir(mode=0o700)
    app = prepare_app(fixture, code)
    runtime, storage, home, temporary = (fixture / name for name in ('runtime.env', 'storage', 'home', 'tmp'))
    for directory in (storage, home, temporary):
        directory.mkdir(mode=0o700)
    (storage / 'tmp').mkdir(mode=0o700)
    (storage / 'tmp' / TEMP_MARKER).write_bytes(TEMP_BYTES)
    bootstrap = load_module('pre_xlsx_bootstrap', 'bootstrap-app.py')
    bootstrap.write_runtime(runtime, bootstrap.runtime_values(database, database, PORT, password, login[0]))
    # Pass the first-use password only in the private EnvironmentFile, never argv.
    initial = fixture / 'initial.env'
    bootstrap.write_runtime(initial, {'INIT_ROOT_PASSWORD': login[1]})
    environ = {'PATH': os.environ['PATH'], 'HOME': str(home), 'TMPDIR': str(temporary),
               'APP_ENV_PATH': str(runtime), 'STORAGE_PATH': str(storage),
               'APP_ENV': 'production', 'APP_HOST': '127.0.0.1', 'APP_PORT': str(PORT), 'CI': 'true'}

    def launch(label, args, *, server=False, first=False):
        executable = shutil.which(args[0], path=environ['PATH'])
        if not executable or not Path(executable).is_absolute():
            raise ValueError('Missing pinned native PRE executable')
        command = ['sudo', 'systemd-run', '--quiet', '--collect', '--unit=' + unit + '-' + label,
                   '--uid=' + str(os.getuid()), '--gid=' + str(os.getgid()), '--working-directory=' + str(app),
                   '--property=IPAddressDeny=any', '--property=IPAddressAllow=localhost',
                   '--property=NoNewPrivileges=yes', '--property=CapabilityBoundingSet=',
                   '--property=PrivateTmp=yes', '--property=ProtectSystem=strict',
                   '--property=ReadWritePaths=' + str(fixture), '--property=RuntimeMaxSec=240',
                   '--property=StandardOutput=append:' + str(fixture / (label + '.log')),
                   '--property=StandardError=inherit', '--property=UMask=0077']
        if not server:
            command.append('--wait')
        if first:
            command.append('--property=EnvironmentFile=' + str(initial))
        command.extend('--setenv=' + key + '=' + value for key, value in environ.items())
        run([*command, executable, *args[1:]], timeout=260 if not server else 30)

    owned_role = owned_db = server_started = False
    try:
        postgres('psql', '-Xqw', '-h', '/var/run/postgresql', '-p', '5432', '-v', 'ON_ERROR_STOP=1', '-d', 'postgres',
                 data=(f"CREATE ROLE {database} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                       f"NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{password}';").encode('ascii'))
        owned_role = True
        postgres('createdb', '-w', '-h', '/var/run/postgresql', '-p', '5432',
                 '-T', 'template0', '-E', 'UTF8', '-O', database, database)
        owned_db = True
        bootstrap.verify_empty_db(database, database, password, app, NATIVE_ENV)
        try:
            launch('install', ['yarn', 'nocobase', 'install', '--lang=ru-RU'], first=True)
        finally:
            initial.unlink()
        launch('profile', [sys.executable, str(HERE / 'configure-plugins.py'), '--app', str(app), '--fresh-install'])
        server_started = True
        launch('server', ['yarn', 'start', '--launch-mode', 'node'], server=True)
        run([sys.executable, str(HERE / 'api-readiness.py'), '--port', str(PORT), '--wait', '120'], timeout=135)
        run(['sudo', 'systemctl', 'is-active', '--quiet', unit + '-server.service'])
        if ([line.split()[3] for line in listener(PORT)] != [f'127.0.0.1:{PORT}'.encode()]
                or query('postgres', f"SELECT DISTINCT usename FROM pg_stat_activity WHERE datname='{database}' "
                                      "AND backend_type='client backend'") != database.encode()):
            raise ValueError('Native PRE export did not start on the isolated database and loopback port')
        exercise_runtime(workbook.Native(PORT), login, rows, storage,
                         lambda: query(database, 'SELECT count(*) FROM public."asyncTasks"'))
    finally:
        if server_started:
            run(['sudo', 'systemctl', 'stop', unit + '-server.service'], must_pass=False)
            if listener(PORT) or run(['sudo', 'systemctl', 'is-active', '--quiet', unit + '-server.service'],
                                     must_pass=False) == 0:
                raise ValueError('Native PRE workbook fixture listener did not stop')
        if owned_db:
            postgres('dropdb', '-w', '-h', '/var/run/postgresql', '-p', '5432', database)
        if owned_role:
            postgres('dropuser', '-w', '-h', '/var/run/postgresql', '-p', '5432', database)
