"""Exec-side network witness for the disposable stock Backup Manager lab."""
import errno
import ipaddress
import os
from pathlib import Path
import re
import socket
import stat
import sys


def probe(address, port):
    addr = ipaddress.IPv4Address(address)
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or not 1024 < port < 65536:
        raise ValueError('Expected own non-loopback closed port')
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
    # IPAddressDeny filters packets, not the TCP connect() syscall. UDP sends
    # synchronously return the kernel verdict instead of timing out after SYNs.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as outside:
        try:
            outside.sendto(b'x', (address, port))
        except OSError as error:
            if error.errno not in (errno.EACCES, errno.EPERM):
                raise
        else:
            raise ValueError('No kernel denial of the owned non-loopback endpoint')
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM):
            pass
    except OSError as error:
        if error.errno not in (errno.EAFNOSUPPORT, errno.EACCES, errno.EPERM):
            raise
    else:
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


def launch(argv):
    address, port, initial, *remaining = argv
    cut = remaining.index('--')
    hidden, executable, *args = remaining[:cut], *remaining[cut + 1:]
    assert_hidden(hidden)
    probe(address, int(port))
    environment = dict(os.environ)
    allowed = {'PATH', 'LANG', 'LC_CTYPE', 'HOME', 'TMPDIR', 'APP_ENV_PATH', 'STORAGE_PATH', 'CI'}
    if not set(environment) <= allowed or not Path(executable).is_absolute():
        raise ValueError('Unexpected fixture environment')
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
    print('CF02 fixture kernel network fence verified', flush=True)
    os.execve(executable, [executable, *args], environment)


if __name__ == '__main__':
    try:
        launch(sys.argv[1:])
    except (ValueError, KeyError, IndexError, OSError):
        raise SystemExit('CF02 fixture network/environment admission refused') from None
