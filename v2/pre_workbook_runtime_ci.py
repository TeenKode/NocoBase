"""Private, fresh, native export runtime for the hosted synthetic PRE proof."""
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

import pre_workbook_ci as workbook
from period_model_reapply_ci import load_module


PORT = 13003
RETAIN = '.retain-private-pre-xlsx'
DB_RE = re.compile(r'otkrytie_ci_xlsx_([a-f0-9]{16})', re.ASCII)
HERE = Path(__file__).resolve().parent
NATIVE_ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8',
              'PGCONNECT_TIMEOUT': '5', 'PGPASSFILE': '/dev/null'}
TEMP_MARKER = 'ci-pre-temp-unavailable'
TEMP_BYTES = b'ci-pre-private-byte-sentinel-ca4b'
LOG_TAIL = 32 * 1024
FAILURE_KINDS = (
    ('manager-unavailable', (b'failed to connect to bus', b'failed to connect to system scope bus')),
    ('transient-property', (b'unknown assignment', b'cannot set property', b'failed to set unit properties')),
    ('environment-file', (b'failed to load environment files', b'failed to read environment file')),
    ('filesystem-sandbox', (b'failed to set up mount namespacing', b'failed to apply mount namespace')),
    ('read-only-filesystem', (b'erofs', b'read-only file system')),
    ('workdir', (b'changing to the requested working directory failed', b'step chdir')),
    ('command-exec', (b'failed to locate executable', b'failed to find executable', b'step exec', b'error command not found')),
    ('yarn-cache', (b'yarn hasn\'t been able to find a cache folder',)),
    ('database-login', (b'28p01', b'password authentication failed', b'no pg_hba.conf entry')),
    ('database-permission', (b'42501', b'permission denied to create extension')),
    ('database-connection', (b'econnrefused', b'could not connect to server')),
    ('module-load', (b'module_not_found', b'cannot find module')),
    ('missing-file', (b'enoent', b'no such file or directory')),
    ('permission', (b'eacces', b'permission denied', b'operation not permitted')),
)
PRIVATE_PACKAGES = ('app', 'cli-v1')
CLI = Path('node_modules/@nocobase/cli-v1/bin/index.js')
CLI_UTIL = Path('node_modules/@nocobase/cli-v1/src/util.js')
APP_SOURCE = Path('node_modules/@nocobase/app/src/index.ts')
HTML = Path('node_modules/@nocobase/app/dist/client/index.html')
HTML_TEMPLATE = HTML.with_name('index.html.tpl')


def run(args, *, data=None, timeout=60, must_pass=True):
    result = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout)
    if must_pass and result.returncode:
        raise ValueError('Unexpected native PRE workbook runtime command result')
    return result.stdout if must_pass else result.returncode


def private_log_tail(path, identity):
    """Read bounded evidence, never expose a native request, env value or path."""
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        with os.fdopen(os.open(path, flags), 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                    or identity != (info.st_dev, info.st_ino)):
                return 'unavailable', b''
            stream.seek(max(info.st_size - LOG_TAIL, 0))
            tail = stream.read(LOG_TAIL)
            return ('present' if tail else 'empty'), tail
    except FileNotFoundError:
        return 'absent', b''
    except OSError:
        return 'unavailable', b''


def unit_properties(raw, allowed):
    if len(raw) > 4096:
        return {}
    found = {}
    for line in raw.splitlines():
        name, separator, value = line.partition(b'=')
        if name in allowed:
            if not separator or name in found:
                return {}
            found[name] = value
    return found


def launch_failure(phase, launcher, service, log_state, log, unit):
    # Evidence crosses the CI log boundary only as these fixed labels and
    # process numbers. Keep the full stderr and service output private.
    if phase not in ('install', 'profile', 'server'):
        raise ValueError('Unknown native PRE runtime phase')
    result_codes = {b'exit-code', b'signal', b'timeout', b'resources', b'protocol',
                    b'core-dump', b'watchdog', b'oom-kill', b'start-limit-hit', b'success'}
    observed = unit_properties(unit, {b'LoadState', b'Result', b'ExecMainCode', b'ExecMainStatus'})
    safe = {}
    if observed.get(b'LoadState') == b'loaded':
        result = observed.get(b'Result')
        if result in result_codes:
            safe[b'Result'] = result.decode('ascii')
        for name in (b'ExecMainCode', b'ExecMainStatus'):
            if re.fullmatch(rb'[0-9]{1,3}', observed.get(name, b'')):
                safe[name] = str(int(observed[name]))
    evidence = (service[-LOG_TAIL:] + b'\n' + log[-LOG_TAIL:]).lower()
    kind = next((label for label, matches in FAILURE_KINDS if any(term in evidence for term in matches)), 'unclassified')
    if log_state not in ('present', 'empty', 'absent', 'unavailable'):
        log_state = 'unavailable'
    if launcher is None:
        code = 'timeout'
    elif type(launcher) is int and -255 <= launcher <= 255:
        code = str(launcher)
    else:
        code = 'unknown'
    return (f'Native PRE workbook {phase} failed: launcher={code}, '
            f'unit={safe.get(b"Result", "unobserved")}, '
            f'main={safe.get(b"ExecMainCode", "?")}/{safe.get(b"ExecMainStatus", "?")}, '
            f'cause-class={kind}, private-log={log_state}')


def stop_fixture_unit(name):
    # A timeout in systemd-run kills the waiter, not its transient service.
    # Never touch the fixture database until this exact service/job is gone.
    if not re.fullmatch(r'otkrytie-pre-xlsx-ci-[0-9a-f]{16}-(install|profile|server)\.service', name):
        raise ValueError('Invalid native PRE workbook fixture unit')
    try:
        stopped = run(['sudo', 'systemctl', 'stop', name], timeout=40, must_pass=False)
        state = run(['sudo', 'systemctl', 'show', '--property=LoadState,ActiveState,MainPID,ControlPID', name],
                    timeout=10)
        jobs = run(['sudo', 'systemctl', 'list-jobs', '--no-pager', '--no-legend', '--full', name], timeout=10)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
    fields = unit_properties(state, {b'LoadState', b'ActiveState', b'MainPID', b'ControlPID'})
    load, active = fields.get(b'LoadState'), fields.get(b'ActiveState')
    if jobs.strip() or active not in (b'inactive', b'failed'):
        return False
    if load == b'not-found':
        return active == b'inactive' and all(fields.get(key, b'0') == b'0' for key in (b'MainPID', b'ControlPID'))
    if load != b'loaded' or stopped != 0 or any(fields.get(key) != b'0' for key in (b'MainPID', b'ControlPID')):
        return False
    if active == b'failed':
        try:
            run(['sudo', 'systemctl', 'reset-failed', name], timeout=10, must_pass=False)
        except (OSError, subprocess.SubprocessError):
            pass  # Its inactivity was independently confirmed above.
    return True


def postgres(*args, data=None, timeout=60):
    env = ['env', '-i', *(f'{key}={value}' for key, value in NATIVE_ENV.items())]
    return run(['sudo', '-u', 'postgres', '--', *env, *args], data=data, timeout=timeout)


def query(database, sql, *, timeout=60):
    return postgres('psql', '-XqAtw', '-h', '/var/run/postgresql', '-p', '5432', '-v', 'ON_ERROR_STOP=1',
                    '-d', database, '-c', sql, timeout=timeout).strip()


def listener(port):
    return run(['ss', '-H', '-ltn', f'sport = :{port}']).splitlines()


def database_state(database):
    if not DB_RE.fullmatch(database):
        raise ValueError('Unowned or malformed private workbook database')
    raw = query('postgres', "SELECT jsonb_build_array(d.oid::text,pg_get_userbyid(d.datdba),"
                "pg_encoding_to_char(d.encoding),d.datistemplate,d.datallowconn,"
                "(SELECT count(*) FROM pg_stat_activity a WHERE a.datid=d.oid)) "
                f"FROM pg_database d WHERE d.datname='{database}'", timeout=4)
    if raw == b'':
        return None
    state = json.loads(raw)
    if (type(state) is not list or len(state) != 6 or type(state[0]) is not str
            or not re.fullmatch(r'[1-9][0-9]{0,9}', state[0])
            or state[1:3] != [database, 'UTF8'] or state[3] is not False or state[4] is not True
            or type(state[5]) is not int or state[5] < 0):
        raise ValueError('Owned private workbook database identity differs')
    return state[0], state[5]


def retire_workbook(pending, database, oid, owned_role, owned_db):
    acquired = DB_RE.fullmatch(database)
    if acquired is None:
        raise ValueError('Unowned private workbook retirement')
    names = {f'otkrytie-pre-xlsx-ci-{acquired[1]}-{kind}.service' for kind in ('install', 'profile', 'server')}
    if not pending <= names:
        raise ValueError('Unowned private workbook units')
    # Stop every exact owned unit, even if a peer stop failed. Never drop or
    # remove the workspace if any stop, listener or PostgreSQL check is uncertain.
    try:
        stopped = [stop_fixture_unit(name) for name in sorted(pending)]
        if not all(stopped) or listener(PORT) or listener(18443):
            raise ValueError('Private native app or TLS listener remains')
        deadline = time.monotonic() + 6
        while True:
            live = database_state(database)
            if not owned_db:
                if live is not None:
                    raise ValueError('Unacknowledged private database creation')
                break
            if live is None or oid is None or oid != live[0]:
                raise ValueError('Owned private workbook database differs')
            if live[1] == 0:
                break
            if time.monotonic() >= deadline:
                raise ValueError('Owned workbook backends did not drain')
            time.sleep(.12)
        # The name, owner and physical OID are pinned. Ordinary drop only:
        # PostgreSQL still refuses a new conflicting session after this check.
        if owned_db:
            postgres('dropdb', '-w', '-h', '/var/run/postgresql', '-p', '5432', database)
            if database_state(database) is not None:
                raise ValueError('Owned private workbook database drop unconfirmed')
        role = f"SELECT count(*) FROM pg_roles WHERE rolname='{database}'"
        if owned_role:
            postgres('dropuser', '-w', '-h', '/var/run/postgresql', '-p', '5432', database)
        if query('postgres', role, timeout=4) != b'0':
            raise ValueError('Private workbook database role retirement unconfirmed')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ValueError('Private workbook fixture retained on uncertain shutdown; no force') from None


def retention_marker(work):
    # The resident fixture service can only write inside the nested
    # pre-workbook directory, never to this freshly owned smoke scratch root.
    if (work.parent != Path('/opt') or not re.fullmatch(r'otkrytie-v2-ci\.[A-Za-z0-9]{6}', work.name)
            or work.resolve(strict=True) != work):
        raise ValueError('Unexpected workbook retention root')
    root = work.lstat()
    if (not stat.S_ISDIR(root.st_mode) or stat.S_IMODE(root.st_mode) != 0o700 or root.st_uid != os.geteuid()):
        raise ValueError('Workbook retention root is not the owned private fixture')
    target = work / RETAIN
    with os.fdopen(os.open(target, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600), 'wb') as handle:
        handle.write(b'owned private workbook runtime pending retirement\n')
        handle.flush()
        os.fsync(handle.fileno())
        info = os.fstat(handle.fileno())
    return target, (info.st_dev, info.st_ino)


def release_retention(marker):
    target, identity = marker
    info = target.lstat()
    if (info.st_dev, info.st_ino) != identity or not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
        raise ValueError('Private workbook retention marker differs')
    target.unlink()


def finish_workbook(pending, database, oid, owned_role, owned_db, marker):
    retire_workbook(pending, database, oid, owned_role, owned_db)
    release_retention(marker)


def file_digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').digest()


def package_state(package):
    """Fingerprint ordinary package bytes and links without following symlinks."""
    if not package.is_dir() or package.is_symlink():
        raise ValueError('Missing reviewed NocoBase package directory')
    state = []
    for part in sorted(package.rglob('*')):
        attr = part.lstat()
        if stat.S_ISLNK(attr.st_mode):
            value = ('link', os.readlink(part))
        elif stat.S_ISREG(attr.st_mode):
            value = ('file', file_digest(part))
        elif stat.S_ISDIR(attr.st_mode):
            value = ('directory',)
        else:
            raise ValueError('Unexpected object in reviewed NocoBase package')
        state.append((part.relative_to(package).as_posix(), stat.S_IMODE(attr.st_mode), value))
    return tuple(state)


def shared_source_state(code):
    # In addition to the app and CLI trees, an older CLI hook may try to
    # regenerate the tsx link. In this fixture its alias is separately private.
    watched = code / 'node_modules/.bin/tsx'
    if watched.is_symlink():
        shim = ('link', os.readlink(watched))
    elif watched.is_file():
        shim = ('file', file_digest(watched))
    elif not watched.exists():
        shim = None
    else:
        raise ValueError('Unexpected shared CLI alias')
    return (tuple(package_state(code / 'node_modules/@nocobase' / name) for name in PRIVATE_PACKAGES),
            file_digest(code / 'package.json'), file_digest(code / 'yarn.lock'), shim)


def readonly_link(source, destination, code):
    resolved = source.resolve(strict=True)
    if not resolved.is_relative_to(code) or not (resolved.is_file() or resolved.is_dir()):
        raise ValueError('Shared NocoBase dependency link escapes the reviewed app')
    destination.symlink_to(resolved, target_is_directory=resolved.is_dir())


def assert_pinned_package(path, name):
    manifest = path / 'package.json'
    if path.is_symlink() or not path.is_dir() or manifest.is_symlink() or not manifest.is_file():
        raise ValueError('Missing reviewed native NocoBase package manifest')
    observed = json.loads(manifest.read_bytes())
    if (not isinstance(observed, dict)
            or (observed.get('name'), observed.get('version')) != ('@nocobase/' + name, '2.2.53')):
        raise ValueError('Unexpected pin for staged native NocoBase package')


def assert_private_app(app, node):
    for name in (CLI, CLI_UTIL, APP_SOURCE, HTML, HTML_TEMPLATE):
        file = app / name
        if (name == HTML_TEMPLATE and not file.exists() and not file.is_symlink()):
            continue  # Stock CLI generates it next to index.html when absent.
        if not file.is_file() or file.is_symlink():
            raise ValueError('Writable NocoBase app file is not private')
        info = file.lstat()
        if (file.resolve(strict=True) != file or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid() or info.st_nlink != 1):
            raise ValueError('Writable NocoBase app file is not private')
    if (app / 'node_modules/.bin/nocobase-v1').resolve(strict=True) != app / CLI:
        raise ValueError('Official NocoBase launcher does not resolve inside the fixture')
    # Check the exact lookup the pinned generateAppDir() will perform, not
    # merely that a similarly named private package is present.
    command = [node, '-e', 'const {createRequire}=require("node:module");'
               'process.stdout.write(createRequire(process.argv[1]).resolve("@nocobase/app/src/index.ts"))',
               str(app / CLI_UTIL)]
    result = subprocess.run(command, cwd=app, env=NATIVE_ENV, capture_output=True, timeout=15, check=False)
    if result.returncode or result.stdout != os.fsencode(app / APP_SOURCE):
        raise ValueError('Pinned NocoBase CLI did not resolve the private application package')


def prepare_app(fixture, code):
    """Keep runtime-generated app files private without opening the shared packages."""
    fixture, code = fixture.resolve(strict=True), code.resolve(strict=True)
    if fixture.is_relative_to(code) or code.is_relative_to(fixture):
        raise ValueError('Native PRE fixture must not contain the reviewed app')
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
    if any(not path.is_dir() or path.resolve(strict=True) != path
           for path in (modules, modules / '@nocobase', modules / '.bin')):
        raise ValueError('Missing reviewed NocoBase dependencies')
    package = json.loads((app / 'package.json').read_bytes())
    plugin_name = '@nocobase/plugin-action-export'
    plugin = json.loads((modules / plugin_name / 'package.json').read_bytes())
    if (package['dependencies']['@nocobase/app'] != '2.2.53'
            or (plugin['name'], plugin['version'], plugin['nocobase']['editionLevel']) != (plugin_name, '2.2.53', 0)):
        raise ValueError('Expected pinned Community exporter')
    private_modules = app / 'node_modules'
    private_modules.mkdir(mode=0o700)
    for part in modules.iterdir():
        if part.name not in ('@nocobase', '.bin'):
            readonly_link(part, private_modules / part.name, code)
    scope = private_modules / '@nocobase'
    scope.mkdir(mode=0o700)
    for part in (modules / '@nocobase').iterdir():
        dest = scope / part.name
        if part.name in PRIVATE_PACKAGES:
            assert_pinned_package(part, part.name)
            before = package_state(part)
            shutil.copytree(part, dest, symlinks=True)
            if package_state(dest) != before:
                raise ValueError('Private NocoBase package bytes or links do not match the pin')
        else:
            readonly_link(part, dest, code)
    bins = private_modules / '.bin'
    bins.mkdir(mode=0o700)
    for part in (modules / '.bin').iterdir():
        if part.resolve(strict=True) == code / CLI:
            (bins / part.name).symlink_to('../@nocobase/cli-v1/bin/index.js')
        else:
            readonly_link(part, bins / part.name, code)
    # The two stock packages contain relative bin links to each other and
    # to shared dependencies. They may not lead to any other location.
    for name in PRIVATE_PACKAGES:
        for part in (scope / name).rglob('*'):
            if part.is_symlink():
                resolved = part.resolve(strict=True)
                if not (resolved.is_relative_to(private_modules) or resolved.is_relative_to(code)):
                    raise ValueError('Private NocoBase package link escapes the fixture and reviewed app')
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
        viewer = workbook.exercise(client, login, rows)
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
    return viewer


def verify(code, rows):
    import form_kind_import_ci
    import form_kind_prepare_ci
    import password_session_ci
    import pre_review_ci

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
    source_state = shared_source_state(code)
    for plugin in ('plugin-workflow', 'plugin-workflow-manual', 'plugin-auth', 'plugin-users', 'plugin-action-import',
                   'plugin-workflow-notification', 'plugin-notification-manager', 'plugin-notification-in-app-message'):
        assert_pinned_package(code / 'node_modules/@nocobase' / plugin, plugin)

    def assert_unchanged_source():
        if shared_source_state(code) != source_state:
            raise ValueError('Shared NocoBase package or launcher changed during the PRE workbook rehearsal')

    try:
        app = prepare_app(fixture, code)
        node = shutil.which('node')
        if not node or not Path(node).is_absolute():
            raise ValueError('Missing pinned native PRE Node executable')
        assert_private_app(app, node)
    finally:
        assert_unchanged_source()
    runtime, storage, home, temporary = (fixture / name for name in ('runtime.env', 'storage', 'home', 'tmp'))
    for directory in (storage, home, temporary):
        directory.mkdir(mode=0o700)
    (storage / 'tmp').mkdir(mode=0o700)
    import_tmp = form_kind_import_ci.prepare_tmp(app, storage)
    (storage / 'tmp' / TEMP_MARKER).write_bytes(TEMP_BYTES)
    bootstrap = load_module('pre_xlsx_bootstrap', 'bootstrap-app.py')
    bootstrap.write_runtime(runtime, bootstrap.runtime_values(database, database, PORT, password, login[0]))
    # Pass the first-use password only in the private EnvironmentFile, never argv.
    initial = fixture / 'initial.env'
    bootstrap.write_runtime(initial, {'INIT_ROOT_PASSWORD': login[1]})
    environ = {'PATH': os.environ['PATH'], 'HOME': str(home), 'TMPDIR': str(temporary),
               'APP_ENV_PATH': str(runtime), 'STORAGE_PATH': str(storage),
               'APP_ENV': 'production', 'APP_HOST': '127.0.0.1', 'APP_PORT': str(PORT), 'CI': 'true'}
    pending = set()

    def launch_unit(label, args, *, server=False, first=False):
        executable = shutil.which(args[0], path=environ['PATH'])
        if not executable or not Path(executable).is_absolute():
            raise ValueError('Missing pinned native PRE executable')
        name = unit + '-' + label + '.service'
        logfile = fixture / (label + '.log')
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
            with os.fdopen(os.open(logfile, flags, 0o600), 'wb') as stream:
                os.fchmod(stream.fileno(), 0o600)
                info = os.fstat(stream.fileno())
                identity = (info.st_dev, info.st_ino)
        except OSError:
            raise ValueError('Could not initialize private native PRE workbook launch evidence') from None
        command = ['sudo', 'systemd-run', '--quiet', '--unit=' + name,
                   '--uid=' + str(os.getuid()), '--gid=' + str(os.getgid()), '--working-directory=' + str(app),
                   '--property=IPAddressDeny=any', '--property=IPAddressAllow=localhost',
                   '--property=NoNewPrivileges=yes', '--property=CapabilityBoundingSet=',
                   '--property=PrivateTmp=yes', '--property=ProtectSystem=strict',
                   '--property=ReadWritePaths=' + str(fixture), '--property=RuntimeMaxSec=240',
                   '--property=KillMode=control-group',
                   '--property=StandardOutput=append:' + str(logfile),
                   '--property=StandardError=inherit', '--property=UMask=0077']
        if server:
            command.append('--collect')
        else:
            # Keep a failed synchronous unit until its exact exit status has
            # been recorded. It is reset below, always with the fresh nonce.
            command.append('--wait')
        if first:
            command.append('--property=EnvironmentFile=' + str(initial))
        command.extend('--setenv=' + key + '=' + value for key, value in environ.items())
        pending.add(name)
        try:
            launched = subprocess.run([*command, executable, *args[1:]], stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, timeout=260 if not server else 30, check=False)
            if launched.returncode == 0:
                if not server:
                    pending.remove(name)  # --wait confirmed the successful exit.
                return
            status = launched.returncode
            output = launched.stdout + launched.stderr
        except subprocess.TimeoutExpired as exc:
            status = None
            output = (exc.stdout or b'') + (exc.stderr or b'')
        except OSError:
            raise ValueError(f'Could not spawn native PRE workbook {label} launcher') from None
        kind, private = private_log_tail(logfile, identity)
        try:
            unit_data = run(['sudo', 'systemctl', 'show', '--property=LoadState,Result,ExecMainCode,ExecMainStatus',
                             name], timeout=10)
        except (OSError, ValueError, subprocess.SubprocessError):
            unit_data = b''
        raise ValueError(launch_failure(label, status, output, kind, private, unit_data))

    def launch(*args, **options):
        assert_unchanged_source()
        try:
            launch_unit(*args, **options)
        finally:
            assert_unchanged_source()

    owned_role = owned_db = False
    oid = None
    hold = retention_marker(parent.parent)
    try:
        postgres('psql', '-Xqw', '-h', '/var/run/postgresql', '-p', '5432', '-v', 'ON_ERROR_STOP=1', '-d', 'postgres',
                 data=(f"CREATE ROLE {database} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                       f"NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{password}';").encode('ascii'))
        owned_role = True
        postgres('createdb', '-w', '-h', '/var/run/postgresql', '-p', '5432',
                 '-T', 'template0', '-E', 'UTF8', '-O', database, database)
        owned_db = True
        admitted = database_state(database)
        if admitted is None or admitted[1] != 0:
            raise ValueError('Owned empty workbook database not observed')
        oid = admitted[0]
        bootstrap.verify_empty_db(database, database, password, app, NATIVE_ENV)
        try:
            launch('install', ['yarn', 'nocobase', 'install', '--lang=ru-RU'], first=True)
        finally:
            initial.unlink()
        launch('profile', [sys.executable, str(HERE / 'configure-plugins.py'), '--app', str(app), '--fresh-install'])
        launch('server', ['yarn', 'start', '--launch-mode', 'node'], server=True)
        run([sys.executable, str(HERE / 'api-readiness.py'), '--port', str(PORT), '--wait', '120'], timeout=135)
        run(['sudo', 'systemctl', 'is-active', '--quiet', unit + '-server.service'])
        if ([line.split()[3] for line in listener(PORT)] != [f'127.0.0.1:{PORT}'.encode()]
                or query('postgres', f"SELECT DISTINCT usename FROM pg_stat_activity WHERE datname='{database}' "
                                      "AND backend_type='client backend'") != database.encode()):
            raise ValueError('Native PRE export did not start on the isolated database and loopback port')
        client = workbook.Native(PORT)
        viewer = exercise_runtime(client, login, rows, storage,
                                  lambda: query(database, 'SELECT count(*) FROM public."asyncTasks"'))
        # Reuse only the exact synthetic projection and the already isolated
        # runtime. The native manual task is a separate collection and no
        # report, source archive, or historical receipt is opened for writing.
        reviewers = pre_review_ci.exercise(client, login, rows, lambda sql: query(database, sql))
        password_session_ci.exercise(client, login, rows, lambda sql, timeout: query(database, sql, timeout=timeout))
        school = load_module('import_dictionary_school_model', 'school-model.py')
        dictionary_query = lambda sql: query(database, sql)
        root, prior = form_kind_import_ci.exercise(client, login, viewer, node, app, NATIVE_ENV, import_tmp,
                                                   dictionary_query, school)
        form_kind_prepare_ci.exercise(client, root, prior, node, app, NATIVE_ENV, import_tmp, dictionary_query)
        # INT-02 requires the native Multer spool under this entirely private
        # app. Never run it in the protected main smoke application.
        import form_kind_reconcile_ci
        form_kind_reconcile_ci.verify_isolated(database, app, storage, Path(node), import_tmp, root,
                                               dictionary_query, unit + '-server.service')
        # Startup, approval controls, ACLs and import remain the ordinary
        # preceding checks. No archive is taken from this sandbox.
        import review_block_alert_runtime_ci
        review_block_alert_runtime_ci.verify(database, app, root, reviewers, dictionary_query, unit + '-server.service')
        import review_deadline_runtime_ci
        review_deadline_runtime_ci.verify(database, app, root, reviewers, dictionary_query, unit + '-server.service')
    finally:
        try:
            finish_workbook(pending, database, oid, owned_role, owned_db, hold)
        finally:
            assert_unchanged_source()
    print('PROC-01: stopped private unit and listeners, drained and discarded owned database/role; no archive',
          flush=True)
