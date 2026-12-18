"""Fixed synthetic CI runtime: no caller-supplied DB, credentials or restore file."""
from contextlib import contextmanager
import errno
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import time

import pre_workbook_runtime_ci as staging
import native_backup_fence_ci as fence

HERE = Path(__file__).resolve().parent
PG = Path('/usr/lib/postgresql/17/bin')
PORTS = {'source': (13431, 15431), 'refusal': (13432, 15432), 'restore': (13434, 15434)}
FENCE = b'CF02 fixture kernel network fence verified'
ADMIN = 'cf02_cluster_owner'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'PGCONNECT_TIMEOUT': '5',
       'PGPASSFILE': '/dev/null'}
UNITS = fence.UNIT


class Refused(ValueError):
    """Fixed, non-sensitive diagnostics are the only ones emitted in CI."""


def run(argv, *, data=None, env=ENV, timeout=40, expected=(0,)):
    try:
        result = subprocess.run(argv, env=env, input=data, capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        raise Refused('native fixture command did not complete') from None
    if result.returncode not in expected:
        raise Refused('native fixture command refused')
    return result.stdout


def listener(port):
    return run(['ss', '-H', '-ltnp', f'sport = :{port}']).splitlines()


UNIT_EVIDENCE = {b'LoadState', b'Result', b'ExecMainCode', b'ExecMainStatus', b'IPAddressAllow', b'IPAddressDeny',
                 b'ProtectHome', b'PrivateTmp', b'ProtectSystem'}
NAMESPACE_STATUS = b'226'
NAMESPACE_ROOT = b'/run/systemd/mount-rootfs'
MOUNT_ERRNO = {
    b'No such file or directory': 'missing', b'Not a directory': 'not-directory',
    b'Permission denied': 'permission', b'Operation not permitted': 'not-permitted',
    b'Operation not supported': 'unsupported', b'Function not implemented': 'unsupported',
    b'Invalid argument': 'invalid', b'Device or resource busy': 'busy',
    b'Read-only file system': 'read-only', b'Too many levels of symbolic links': 'symlink',
}


MOUNT_FAMILIES = frozenset((
    'no-path', 'sealed-archive', 'source-mask', 'fixture-writable', 'namespace-root',
    'host-run-mask', 'inaccessible-node', 'other-runtime', 'private-tmp', 'home',
    'system-mount', 'other-path',
))


def safe_namespace_label(label):
    if not isinstance(label, str):
        return 'unobserved'
    if label in ('not-applicable', 'ambiguous', 'unobserved'):
        return label
    family, separator, error = label.partition('/')
    if separator and family in MOUNT_FAMILIES and error in set(MOUNT_ERRNO.values()) | {'unknown-errno'}:
        return family + '/' + error
    return 'unobserved'


def path_family(path, fixture, hidden):
    if not path.startswith(b'/'):
        return 'no-path'
    if path == NAMESPACE_ROOT:
        return 'namespace-root'
    if path.startswith(NAMESPACE_ROOT + b'/'):
        path = path.removeprefix(NAMESPACE_ROOT)
    for known in hidden:
        raw = os.fsencode(known)
        if path == raw or path.startswith(raw + b'/'):
            return 'sealed-archive' if known.name == 'verified.nbdata' else 'source-mask'
    if path == fixture or path.startswith(fixture + b'/'):
        return 'fixture-writable'
    if path in (b'/run', b'/var/run'):
        return 'host-run-mask'
    if path.startswith((b'/run/systemd/inaccessible/', b'/var/run/systemd/inaccessible/')):
        return 'inaccessible-node'
    if path.startswith((b'/run/', b'/var/run/')):
        return 'other-runtime'
    if path in (b'/tmp', b'/var/tmp') or path.startswith((b'/tmp/', b'/var/tmp/')):
        return 'private-tmp'
    if path in (b'/home', b'/root') or path.startswith((b'/home/', b'/root/')):
        return 'home'
    systems = (b'/usr', b'/etc', b'/sys', b'/proc', b'/dev', b'/boot', b'/efi')
    if path == b'/' or any(path == root or path.startswith(root + b'/') for root in systems):
        return 'system-mount'
    return 'other-path'


def namespace_evidence(status, fixture, hidden):
    # systemd logs mount setup against the unit, separately from the child
    # stdout file. Never expose the unit's journal text or raw path/errno string.
    evidence = set()
    for line in status[-32768:].splitlines():
        start = b'Failed to set up mount namespacing: '
        if start not in line:
            continue
        tail = line.split(start, 1)[1].strip()
        path, sep, error = tail.rpartition(b': ')
        if not sep:
            path, error = b'', tail
        evidence.add((path_family(path, os.fsencode(fixture), hidden),
                      MOUNT_ERRNO.get(error, 'unknown-errno')))
    if len(evidence) == 1:
        path_kind, error_kind = next(iter(evidence))
        return path_kind + '/' + error_kind
    return 'ambiguous' if evidence else 'unobserved'


def namespace_config(fields):
    enums = (
        ('protect-home', b'ProtectHome', (b'no', b'yes', b'tmpfs', b'read-only')),
        ('private-tmp', b'PrivateTmp', (b'no', b'yes', b'disconnected')),
        ('protect-system', b'ProtectSystem', (b'no', b'yes', b'full', b'strict')),
    )
    return ' '.join(label + '=' + (fields[key].decode('ascii') if fields.get(key) in allowed else 'unobserved')
                    for label, key, allowed in enums)


def namespace_required_paths(directory, working, hidden):
    for path in (Path('/run'), Path('/tmp'), Path('/var/tmp')):
        if not path.is_dir():
            raise Refused('required systemd host runtime/temp directory absent; no namespace launch')
    for path in {directory, working}:
        if (not path.is_dir() or path.resolve(strict=True) != path or path.stat().st_uid != os.geteuid()
                or path.stat().st_mode & 0o077 or not path.is_relative_to(directory)):
            raise Refused('required systemd fixture/working directory not private and canonical')
    for path in hidden:
        try:
            info = path.lstat()
        except FileNotFoundError:
            raise Refused('required source or sealed archive mask is absent') from None
        if path.parent != directory.parent or info.st_uid != os.geteuid() or path.resolve(strict=True) != path:
            raise Refused('required source or sealed archive mask has unexpected topology')
        if path.name == 'verified.nbdata':
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
                raise Refused('required sealed archive mask is not an owned private file')
        elif (not re.fullmatch(r'source-[0-9a-f]{16}', path.name) or not stat.S_ISDIR(info.st_mode)
              or info.st_mode & 0o077):
            raise Refused('required stopped source mask is not an owned private directory')



def launcher_result(argv, timeout):
    # Never return unbounded command output or format a subprocess exception
    # which could contain the fixture's paths, addresses or configuration.
    try:
        result = subprocess.run(argv, env=ENV, capture_output=True, timeout=timeout, check=False)
        return result.returncode, result.stderr[-32768:]
    except subprocess.TimeoutExpired as error:
        return 'timeout', (error.stderr or b'')[-32768:]
    except OSError:
        return 'spawn-refused', b''


def launch_diagnostic(phase, outcome, trace, unit, namespace='not-applicable'):
    if phase not in ('pg', 'install', 'profile', 'app'):
        raise Refused('invalid fixture diagnostic phase')
    status, stderr = outcome
    if not (type(status) is int and -255 <= status <= 255 or status in ('timeout', 'spawn-refused')):
        status = 'unobserved'
    allowed_results = {b'success', b'exit-code', b'signal', b'timeout', b'resources', b'protocol',
                       b'core-dump', b'watchdog', b'oom-kill', b'start-limit-hit'}
    fields = staging.unit_properties(unit, UNIT_EVIDENCE)
    loaded = fields.get(b'LoadState')
    load = loaded.decode('ascii') if loaded in (b'loaded', b'not-found', b'masked', b'error') else 'unobserved'
    result = fields.get(b'Result')
    result = result.decode('ascii') if loaded == b'loaded' and result in allowed_results else 'unobserved'
    main = []
    for key in (b'ExecMainCode', b'ExecMainStatus'):
        raw = fields.get(key, b'')
        main.append(str(int(raw)) if loaded == b'loaded' and re.fullmatch(rb'[0-9]{1,3}', raw) else '?')
    if loaded == b'loaded' and all(key in fields for key in (b'IPAddressAllow', b'IPAddressDeny')):
        rules = 'configured' if fields[b'IPAddressAllow'] and fields[b'IPAddressDeny'] else 'missing'
    else:
        rules = 'unobserved'
    # Rule strings are only configuration evidence. A real positive/negative
    # socket witness in the same owned systemd cgroup is still mandatory.
    bounded = (stderr[-32768:] + b'\n' + trace[-32768:]).lower()
    category = next((name for name, tokens in (
        ('privilege', (b'password is required', b'not allowed to execute sudo')),
        ('manager', (b'failed to connect to bus', b'not been booted with systemd')),
        ('nonce-collision', (b'already exists',)),
        ('unsupported-policy', (b'bpf/cgroup', b'ip firewalling is not supported')),
        ('property', (b'unknown assignment', b'failed to set unit properties', b'unrecognized option')),
        ('permission', (b'permission denied', b'operation not permitted')),
        ('read-only', (b'read-only file system',)),
        ('missing', (b'no such file or directory',)),
    ) if any(token in bounded for token in tokens)), 'unclassified')
    events = []
    refusals = []
    for line in trace.splitlines():
        if line.startswith(fence.STAGE_PREFIX.encode()):
            events.append(line.removeprefix(fence.STAGE_PREFIX.encode()))
        if line.startswith(fence.VERDICT_PREFIX.encode()):
            refusals.append(line.removeprefix(fence.VERDICT_PREFIX.encode()))
    if not events:
        progress = 'not-observed'
    elif len(set(events)) != len(events) or any(event not in {s.encode() for s in fence.STAGES} for event in events):
        progress = 'unrecognized'
    else:
        progress = events[-1].decode('ascii')
    denial = (refusals[0].decode('ascii') if len(refusals) == 1
              and refusals[0] in {s.encode() for s in fence.VERDICTS} else 'unobserved')
    witness = 'verified' if trace.splitlines().count(FENCE) == 1 else 'not-observed'
    return (f'fixture startup refused: phase={phase} launcher={status} unit={load}/{result} '
            f'main={"/".join(main)} rules={rules} fence={witness} stage={progress} '
            f'refusal={denial} diagnostic={category} mount={safe_namespace_label(namespace)} '
            + namespace_config(fields))


def stop_unit(name):
    if not UNITS.fullmatch(name):
        raise Refused('invalid disposable unit stop request')
    run(['sudo', '-n', 'systemctl', 'stop', name], expected=(0, 1, 5))
    props = (b'LoadState', b'ActiveState', b'MainPID', b'ControlPID')
    fields = staging.unit_properties(run(['sudo', '-n', 'systemctl', 'show',
                                          '--property=LoadState,ActiveState,MainPID,ControlPID', name]), set(props))
    jobs = run(['sudo', '-n', 'systemctl', 'list-jobs', '--no-legend', '--no-pager', '--full', name])
    if (jobs.strip() or fields.get(b'LoadState') not in (b'loaded', b'not-found')
            or fields.get(b'ActiveState') not in (b'inactive', b'failed')
            or any(fields.get(k, b'0' if fields.get(b'LoadState') == b'not-found' else b'') != b'0'
                   for k in props[2:])):
        raise Refused('disposable fixture unit stop remained unverified')


def private_file(path, content):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open(path, flags, 0o600), 'wb') as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(content)
        info = os.fstat(stream.fileno())
    return info.st_dev, info.st_ino


def private_log(path, identity, offset=0):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600 or (info.st_dev, info.st_ino) != identity
                or not 0 <= offset <= info.st_size or info.st_size - offset > 4 * 1024 * 1024):
            raise Refused('invalid private runtime log witness')
        stream.seek(offset)
        return stream.read(4 * 1024 * 1024 + 1)


@contextmanager
def closed_local_endpoint():
    """No external routing; a controlled UDP socket on our own IPv4 never replies."""
    data = json.loads(run(['ip', '-j', '-4', 'address', 'show', 'scope', 'global']))
    addresses = sorted({str(ipaddress.IPv4Address(info['local'])) for interface in data
                        for info in interface.get('addr_info', []) if info.get('scope') == 'global'})
    if not addresses:
        raise Refused('no owned non-loopback address for the kernel network witness')
    address = addresses[0]
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as closed:
        closed.bind((address, 0))
        port = closed.getsockname()[1]
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as check:
            check.settimeout(3)
            if check.connect_ex((address, port)) != errno.ECONNREFUSED:
                raise Refused('owned non-loopback routing control did not match')
        # Same protocol/address control. This socket never replies to anyone
        # and the local route is to an address assigned on this runner.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as inbound:
            inbound.bind((address, port))
            inbound.settimeout(3)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as check:
                check.sendto(b'CF02 own-address UDP witness', (address, port))
            data, peer = inbound.recvfrom(64)
            if data != b'CF02 own-address UDP witness' or peer[0] != address:
                raise Refused('unconfined UDP local-route witness did not match')
            yield address, port


def fence_environment(argv, env, endpoint, initial, hidden, unit):
    return ['/usr/bin/env', '-i', *(f'{key}={value}' for key, value in env.items()),
            '/usr/bin/python3', '-I', '-B', str(HERE / 'native_backup_fence_ci.py'),
            str(os.getuid()), str(os.getgid()), unit, endpoint[0], str(endpoint[1]),
            str(initial) if initial else '-', *map(str, hidden), '--', *argv]


class Lab:
    def __init__(self, parent, kind, code, endpoint, *, hide=()):
        if kind not in PORTS:
            raise Refused('invalid disposable lab stage')
        self.nonce = secrets.token_hex(8)
        self.kind, self.code, self.endpoint, self.hide = kind, code, endpoint, hide
        self.directory = parent / f'{kind}-{self.nonce}'
        self.directory.mkdir(mode=0o700)
        if kind == 'source':
            private_file(self.directory / 'source-boundary', b'CF02 private mount witness')
        self.hidden = tuple(path / 'source-boundary' if path.is_dir() else path for path in hide)
        self.home, self.temp, self.storage, self.socket = (
            self.directory / key for key in ('home', 'temp', 'storage', 'socket'))
        for path in (self.home, self.temp, self.storage, self.socket):
            path.mkdir(mode=0o700)
        self.data = self.directory / 'pg'
        self.runtime = self.directory / 'runtime.env'
        self.app_port, self.pg_port = PORTS[kind]
        self.db = 'cf02_db_' + self.nonce
        self.user = 'cf02_user_' + self.nonce
        self.password = secrets.token_hex(32)
        self.login = ('cf02_' + self.nonce, secrets.token_hex(32))
        self.ident = self.db_oid = self.app_key = self.runtime_hash = self.app_pid = None
        self.units, self.logs, self.upload_roles = set(), {}, set()
        self.launch_outcomes, self.reported_refusals = {}, set()
        node, yarn = (shutil.which(key) for key in ('node', 'yarn'))
        if not node or not yarn or not Path(node).is_absolute() or not Path(yarn).is_absolute():
            raise Refused('missing pinned native fixture executables')
        self.node, self.yarn = node, yarn
        self.child_env = {'PATH': os.pathsep.join((str(PG), str(Path(node).parent),
                                                   str(Path(yarn).parent), '/usr/bin', '/bin')),
                          'LANG': 'C.UTF-8', 'HOME': str(self.home), 'TMPDIR': str(self.temp),
                          'CI': 'true', 'APP_ENV_PATH': str(self.runtime), 'STORAGE_PATH': str(self.storage)}

    def unit(self, phase):
        name = f'otkrytie-cf02-ci-{self.nonce}-{phase}.service'
        if not UNITS.fullmatch(name):
            raise Refused('unexpected fixture service phase')
        return name

    def launch(self, phase, argv, *, active=False, initial=None):
        name = self.unit(phase)
        if name in self.units:
            raise Refused('unexpected already-active disposable unit')
        working = self.directory if phase == 'pg' else self.app
        namespace_required_paths(self.directory, working, self.hide)
        logfile = self.directory / f'{phase}-{secrets.token_hex(6)}.log'
        identity = private_file(logfile, b'')
        self.logs[phase] = logfile, identity
        self.units.add(name)  # Register before asking the manager to start it.
        cmd = ['sudo', '-n', 'systemd-run', '--quiet', '--unit=' + name,
               '--uid=' + str(os.getuid()), '--gid=' + str(os.getgid()), '--service-type=exec',
               '--working-directory=' + str(working),
               '--property=IPAddressDeny=any', '--property=IPAddressAllow=localhost',
               '--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK',
               '--property=NoNewPrivileges=yes', '--property=CapabilityBoundingSet=',
               '--property=ProtectSystem=strict', '--property=PrivateTmp=yes', '--property=UMask=0077',
               '--property=InaccessiblePaths=/run',
               '--property=KillMode=control-group', '--property=RuntimeMaxSec=600',
               '--property=ReadWritePaths=' + str(self.directory),
               '--property=StandardOutput=append:' + str(logfile), '--property=StandardError=inherit',
               *('--property=InaccessiblePaths=' + str(path) for path in self.hide)]
        if not active:
            cmd.append('--wait')
        # Keep failure metadata until it can be read for this exact nonce.
        # The regular verified stop path still handles every launched unit.
        self.launch_outcomes[phase] = launcher_result(
            cmd + fence_environment(argv, self.child_env, self.endpoint, initial, self.hidden, name),
            timeout=25 if active else 150)
        if self.launch_outcomes[phase][0] != 0:
            raise self.refused_launch(phase)
        if not active:
            self.witness(phase)
            self.stop(phase)

    def refused_launch(self, phase):
        name = self.unit(phase)
        refusal = Refused('fixture startup refused: ' + phase)
        if name in self.reported_refusals:
            return refusal
        try:
            trace = self.trace(phase)
        except (OSError, Refused):
            trace = b''
        try:
            options = ','.join(key.decode('ascii') for key in sorted(UNIT_EVIDENCE))
            state = run(['sudo', '-n', 'systemctl', 'show', '--property=' + options, name], timeout=10)
        except Refused:
            state = b''
        props = staging.unit_properties(state, UNIT_EVIDENCE)
        mount = 'not-applicable'
        if (name in self.units and props.get(b'LoadState') == b'loaded'
                and props.get(b'Result') == b'exit-code' and props.get(b'ExecMainCode') == b'1'
                and props.get(b'ExecMainStatus') == NAMESPACE_STATUS
                and not any(line == FENCE or line.startswith(fence.STAGE_PREFIX.encode())
                            for line in trace.splitlines())):
            try:
                # Same nonce-scoped systemctl privilege as launch/teardown.
                # status includes the exact unit's bounded manager journal,
                # even when the wrapper never entered or could log to its FD.
                diagnostic = run(['sudo', '-n', 'systemctl', 'status', '--no-pager', '--full',
                                  '--lines=20', name], expected=(0, 3, 4), timeout=10)
            except Refused:
                diagnostic = b''
            mount = namespace_evidence(diagnostic, self.directory, self.hide)
        evidence = launch_diagnostic(phase, self.launch_outcomes.get(phase, ('unobserved', b'')),
                                     trace, state, mount)
        # A stop failure can replace the exception while unwinding. Keep the
        # sanitized first evidence in CI, then retain normal fail-closed cleanup.
        print('CF-02 online startup evidence: ' + evidence, flush=True)
        self.reported_refusals.add(name)
        return refusal

    def trace(self, phase, offset=0):
        path, identity = self.logs[phase]
        return private_log(path, identity, offset)

    def witness(self, phase):
        try:
            if self.trace(phase).splitlines().count(FENCE) == 1:
                return
        except (OSError, Refused):
            pass
        raise self.refused_launch(phase)

    def pid(self, phase, port):
        lines = listener(port)
        pids = {int(raw) for line in lines for raw in re.findall(rb'pid=([0-9]+),', line)}
        if len(lines) != 1 or f'127.0.0.1:{port}'.encode() not in lines[0].split() or len(pids) != 1:
            raise Refused('unexpected fixture loopback listener')
        pid = pids.pop()
        if (Path(f'/proc/{pid}').stat().st_uid != os.geteuid()
                or not any(row.endswith('/' + self.unit(phase))
                           for row in Path(f'/proc/{pid}/cgroup').read_text('ascii').splitlines())):
            raise Refused('listener not owned by the expected fixture service')
        return pid

    def stop(self, phase):
        name = self.unit(phase)
        if name in self.units:
            stop_unit(name)
            self.units.remove(name)
        port = {'app': self.app_port, 'pg': self.pg_port}.get(phase)
        if port and listener(port):
            raise Refused('fixture port still has a listener after stop')

    def close(self):
        # An unknown/live service prevents cleanup. The hosted fixture has a
        # bounded RuntimeMaxSec; never kill arbitrary port owners or drop DBs.
        for phase in ('app', 'profile', 'install', 'pg'):
            self.stop(phase)

    def pg(self, tool, *args, owner=False, data=None, timeout=60):
        if tool not in ('psql', 'pg_dump', 'pg_restore', 'createdb', 'dropdb'):
            raise Refused('unexpected fixture PostgreSQL operation')
        env = dict(ENV, PGHOST='127.0.0.1' if owner else str(self.socket),
                   PGPORT=str(self.pg_port), PGUSER=self.user if owner else ADMIN)
        if owner:
            env['PGPASSWORD'] = self.password
        return run([str(PG / tool), *args], env=env, data=data, timeout=timeout)

    def sql(self, statement, *, database=None, owner=False):
        return self.pg('psql', '-XqAtw', '-v', 'ON_ERROR_STOP=1',
                       '-d', database or self.db, data=statement.encode('utf-8'), owner=owner).strip()

    def start_pg(self):
        if listener(self.pg_port):
            raise Refused('fixture PostgreSQL port already occupied')
        self.launch('pg', [str(PG / 'postgres'), '-D', str(self.data), '-h', '127.0.0.1',
                           '-p', str(self.pg_port), '-k', str(self.socket),
                           '-c', 'unix_socket_permissions=0700'], active=True)
        until = time.monotonic() + 40
        while time.monotonic() < until:
            try:
                if self.sql('SELECT 1;', database='postgres') == b'1':
                    break
            except Refused:
                pass
            time.sleep(0.25)
        else:
            raise self.refused_launch('pg')
        self.witness('pg')
        self.pid('pg', self.pg_port)

    def init(self):
        if self.data.exists():
            raise Refused('fixture PostgreSQL directory cannot be reused')
        run([str(PG / 'initdb'), '-D', str(self.data), '--encoding=UTF8', '--locale=C.UTF-8',
             '--username=' + ADMIN, '--auth-local=trust', '--auth-host=scram-sha-256',
             '--no-instructions'], timeout=50)
        self.start_pg()
        self.sql(f"CREATE ROLE {self.user} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                 f"NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{self.password}';", database='postgres')
        self.pg('createdb', '-w', '-T', 'template0', '-E', 'UTF8', '-O', self.user, self.db)
        self.ident = self.cluster_identity()
        self.db_oid = self.database_oid()
        self.verify_db()
        bootstrap = staging.load_module('cf02_lab_bootstrap', 'bootstrap-app.py')
        settings = bootstrap.runtime_values(self.db, self.user, self.app_port, self.password, self.login[0])
        settings['DB_PORT'] = str(self.pg_port)
        self.app_key = settings['APP_KEY']
        bootstrap.write_runtime(self.runtime, settings)
        self.runtime_hash = staging.file_digest(self.runtime)
        # Reuse #89's pinned narrow writable package staging. The two first-party
        # CLI/app trees are private; all other dependencies stay kernel read-only.
        self.app = staging.prepare_app(self.directory, self.code)
        staging.assert_private_app(self.app, self.node)
        initial = self.directory / 'initial-password'
        private_file(initial, self.login[1].encode('ascii'))
        self.launch('install', [self.yarn, 'nocobase', 'install', '--lang=ru-RU'], initial=initial)
        initial.unlink()
        self.launch('profile', [sys.executable, str(HERE / 'configure-plugins.py'),
                                '--app', str(self.app), '--fresh-install'])

    def cluster_identity(self):
        data = self.sql("SELECT system_identifier,current_setting('data_directory'),"
                        "current_setting('server_version_num') FROM pg_control_system();", database='postgres')
        fields = data.split(b'|')
        if (len(fields) != 3 or not fields[0].isdigit() or fields[1] != os.fsencode(self.data)
                or re.fullmatch(rb'17[0-9]{4}', fields[2]) is None):
            raise Refused('unexpected isolated PostgreSQL cluster identity')
        return data

    def database_oid(self):
        raw = self.sql('SELECT oid FROM pg_database WHERE datname=current_database();')
        if not raw.isdigit():
            raise Refused('unexpected configured database identity')
        return raw

    def verify_db(self):
        if self.cluster_identity() != self.ident or self.database_oid() != self.db_oid:
            raise Refused('isolated PostgreSQL cluster identity changed')
        expected_databases = sorted(name.encode('ascii') for name in ('postgres', 'template0', 'template1', self.db))
        if self.sql("SELECT datname FROM pg_database ORDER BY datname;", database='postgres').splitlines() != expected_databases:
            raise Refused('fixture PostgreSQL cluster is not exclusive')
        pid = self.pid('pg', self.pg_port)
        with (self.data / 'postmaster.pid').open('rb') as file:
            if file.readline(32).strip() != str(pid).encode():
                raise Refused('fixture PostgreSQL process does not own the cluster')
        role = self.sql(
            "SELECT current_database(),current_user,host(inet_server_addr()),inet_server_port(),"
            "current_setting('server_encoding'),pg_get_userbyid(datdba),"
            "(rolsuper OR rolcreatedb OR rolcreaterole OR rolinherit OR rolreplication OR rolbypassrls)::text "
            "FROM pg_database JOIN pg_roles ON rolname=current_user WHERE datname=current_database();", owner=True)
        if role.decode('ascii').split('|') != [
            self.db, self.user, '127.0.0.1', str(self.pg_port), 'UTF8', self.user, 'false',
        ]:
            raise Refused('fixture PostgreSQL loopback owner admission did not match')

    def start_app(self):
        if listener(self.app_port):
            raise Refused('fixture application port already occupied')
        self.launch('app', [self.yarn, 'start', '--launch-mode', 'node'], active=True)

    def verify_app(self):
        self.witness('app')
        self.verify_db()
        runtime = self.runtime.lstat()
        if (self.runtime.resolve(strict=True) != self.runtime or runtime.st_nlink != 1
                or runtime.st_uid != os.geteuid() or stat.S_IMODE(runtime.st_mode) != 0o600
                or staging.file_digest(self.runtime) != self.runtime_hash):
            raise Refused('fixture application runtime config changed')
        pid = self.pid('app', self.app_port)
        raw = Path(f'/proc/{pid}/environ').read_bytes()
        env = dict(item.split(b'=', 1) for item in raw.split(b'\0') if b'=' in item)
        expected = {key.encode(): os.fsencode(path) for key, path in (
            ('APP_ENV_PATH', self.runtime), ('STORAGE_PATH', self.storage), ('HOME', self.home),
            ('TMPDIR', self.temp), ('LOCAL_STORAGE_DEST', self.storage / 'uploads'),
            ('SOCKET_PATH', self.storage / 'gateway.sock'), ('APP_KEY', self.app_key),
            ('APP_HOST', '127.0.0.1'), ('APP_PORT', str(self.app_port)),
            ('DB_DIALECT', 'postgres'), ('DB_HOST', '127.0.0.1'), ('DB_PORT', str(self.pg_port)),
            ('DB_DATABASE', self.db), ('DB_USER', self.user))}
        if (any(env.get(key) != value for key, value in expected.items())
                or any(re.search(rb'(^|_)(?:PROXY|API_KEY|OTEL|TELEMETRY|MCP|LLM|GIGACHAT|ANTHROPIC|OPENAI)(?:_|$)', key)
                       for key in env)
                or env.get(b'SKIP_SAME_VERSION_UPGRADE') not in (None, b'false')
                or any(key in env for key in (b'INIT_ROOT_PASSWORD', b'LOCAL_STORAGE_ALLOWED_ROOTS'))):
            raise Refused('fixture process did not inherit only the approved paths and no external config')
        sessions = self.sql("SELECT DISTINCT usename,host(client_addr) FROM pg_stat_activity "
                            "WHERE datname=current_database() AND pid<>pg_backend_pid() "
                            "AND backend_type='client backend';")
        if sessions != (self.user + '|127.0.0.1').encode('ascii'):
            raise Refused('native application lacked its exact isolated PostgreSQL login')
        return pid
