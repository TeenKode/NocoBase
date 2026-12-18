"""Exec-side network witness for the disposable stock Backup Manager lab."""
import errno
import ipaddress
import os
from pathlib import Path
import re
import socket
import stat
import sys


UNIT = re.compile(r'otkrytie-cf02-ci-[0-9a-f]{16}-(pg|install|profile|app)\.service')
STAGE_PREFIX = 'CF02 fence stage='
VERDICT_PREFIX = 'CF02 fence refusal='
STAGES = (
    'wrapper', 'uid', 'unified-unit', 'private-environment', 'hidden-mounts',
    'owned-endpoint', 'loopback-attempt', 'loopback-ok', 'udp-attempt',
    'udp-permitted', 'udp-denied-eacces', 'udp-denied-eperm',
    'ipv6-attempt', 'ipv6-permitted', 'ipv6-denied', 'exec',
)
ERRNOS = {
    errno.EACCES: 'eacces', errno.EPERM: 'eperm', errno.EAFNOSUPPORT: 'address-family',
    errno.ENETUNREACH: 'network-unreachable', errno.EHOSTUNREACH: 'host-unreachable',
    errno.ECONNREFUSED: 'connection-refused', errno.ETIMEDOUT: 'timeout',
    errno.ENOBUFS: 'no-buffer', errno.EADDRNOTAVAIL: 'address-not-owned',
    errno.ENOENT: 'missing', errno.EINVAL: 'invalid', errno.EROFS: 'read-only',
}
VERDICTS = frozenset(ERRNOS.values()) | {'other-oserror', 'invalid-evidence', 'timeout'}


def ignore(_stage):
    pass


def verdict(error):
    if isinstance(error, TimeoutError):
        return 'timeout'
    if isinstance(error, OSError):
        return ERRNOS.get(error.errno, 'other-oserror')
    return 'invalid-evidence'


def mark(stage):
    if stage not in STAGES:
        raise ValueError('Bad isolated fence diagnostic stage')
    print(STAGE_PREFIX + stage, flush=True)


def probe(address, port, stage=ignore):
    addr = ipaddress.IPv4Address(address)
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or not 1024 < port < 65536:
        raise ValueError('Expected own non-loopback closed port')
    stage('owned-endpoint')
    stage('loopback-attempt')
    # The same transient service that starts the executable must support real
    # loopback TCP and deny the runner-owned address before sending anything.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(3)
        with socket.create_connection(listener.getsockname(), timeout=3) as client:
            with listener.accept()[0] as accepted:
                accepted.settimeout(3)
                client.sendall(b'x')
                if accepted.recv(1) != b'x':
                    raise ValueError('Loopback witness did not round-trip')
    stage('loopback-ok')
    # IPAddressDeny filters packets, not the TCP connect() syscall. UDP sends
    # synchronously return the kernel verdict instead of timing out after SYNs.
    stage('udp-attempt')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as outside:
        try:
            outside.sendto(b'x', (address, port))
        except OSError as error:
            if error.errno not in (errno.EACCES, errno.EPERM):
                raise
            stage('udp-denied-eacces' if error.errno == errno.EACCES else 'udp-denied-eperm')
        else:
            stage('udp-permitted')
            raise ValueError('No kernel denial of the owned non-loopback endpoint')
    stage('ipv6-attempt')
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM):
            pass
    except OSError as error:
        if error.errno not in (errno.EAFNOSUPPORT, errno.EACCES, errno.EPERM):
            raise
        stage('ipv6-denied')
    else:
        stage('ipv6-permitted')
        raise ValueError('Unexpected IPv6 capability in IPv4-only lab')


def assert_hidden(paths):
    for raw in paths:
        if not re.fullmatch(r'/opt/otkrytie-v2-cf02\.[A-Za-z0-9]{6}/'
                            r'(?:source-[0-9a-f]{16}/source-boundary|verified\.nbdata)', raw):
            raise ValueError('Unexpected synthetic mount witness')
        try:
            descriptor = os.open(raw, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW)
        except OSError as error:
            if error.errno not in (errno.EACCES, errno.EPERM):
                raise
        else:
            os.close(descriptor)
            raise ValueError('Expected source or archive path is still readable in target')


def owner_unit(uid, gid, unit, stage):
    if (not UNIT.fullmatch(unit) or not uid.isascii() or not uid.isdecimal()
            or not gid.isascii() or not gid.isdecimal()
            or int(uid) == 0 or int(gid) == 0
            or {os.getuid(), os.geteuid()} != {int(uid)} or {os.getgid(), os.getegid()} != {int(gid)}):
        raise ValueError('Unexpected disposable systemd process owner')
    stage('uid')
    lines = Path('/proc/self/cgroup').read_text('ascii').splitlines()
    if not any(line.startswith('0::/') and line.endswith('/' + unit) for line in lines):
        raise ValueError('Expected owned unified systemd unit cgroup')
    stage('unified-unit')


def launch(argv, stage=ignore):
    stage('wrapper')
    uid, gid, unit, address, port, initial, *remaining = argv
    owner_unit(uid, gid, unit, stage)
    cut = remaining.index('--')
    hidden, executable, *args = remaining[:cut], *remaining[cut + 1:]
    environment = dict(os.environ)
    allowed = {'PATH', 'LANG', 'LC_CTYPE', 'HOME', 'TMPDIR', 'APP_ENV_PATH', 'STORAGE_PATH', 'CI'}
    if not set(environment) <= allowed or not Path(executable).is_absolute():
        raise ValueError('Unexpected fixture environment')
    stage('private-environment')
    assert_hidden(hidden)
    stage('hidden-mounts')
    probe(address, int(port), stage)
    if initial != '-':
        path = Path(initial)
        if path.parent != Path(environment['HOME']).parent or path.name != 'initial-password':
            raise ValueError('Unexpected first-run secret location')
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        with os.fdopen(os.open(path, flags), 'rb') as stream:
            info = os.fstat(stream.fileno())
            raw = stream.read(96)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or not re.fullmatch(rb'[0-9a-f]{64}', raw)):
            raise ValueError('Unexpected first-run password file')
        environment['INIT_ROOT_PASSWORD'] = raw.decode('ascii')
    stage('exec')
    print('CF02 fixture kernel network fence verified', flush=True)
    os.execve(executable, [executable, *args], environment)


if __name__ == '__main__':
    try:
        launch(sys.argv[1:], mark)
    except (ValueError, KeyError, IndexError, OSError) as error:
        raise SystemExit(VERDICT_PREFIX + verdict(error)) from None
