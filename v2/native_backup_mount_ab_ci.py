"""Inert, diagnostic-only /run A/B on a disposable hosted runner. Never a restore entry point."""
import errno
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys

# The same audited socket probe is used, not a simulated or more lenient test.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_backup_fence_ci as fence
import native_backup_lab_ci as harness

HERE = Path(__file__).resolve()
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
ROOT = re.compile(r'/opt/otkrytie-v2-cf02\.[A-Za-z0-9]{6}')
NONCE = re.compile(r'[0-9a-f]{16}')
UNIT = re.compile(r'otkrytie-cf02-ab-[0-9a-f]{16}-[ab]\.service')
PROOF = 'CF02 inert proof='
PASSED = b'CF02 inert comparison worker proved all boundaries'
WORKER_ORDER = ('uid', 'cgroup', 'no-new-privileges', 'empty-environment', 'read-only-root', 'fixture-write',
                'private-tmp', 'source-and-archive-hidden', 'run-mask', 'owned-ipv4')
PROOFS = frozenset(WORKER_ORDER) | set(fence.STAGES)
MOUNT_OPTIONS = (
    'InaccessiblePaths=/run',
    'TemporaryFileSystem=/run:ro,nosuid,nodev,noexec,mode=000,size=64k,nr_inodes=16',
)
POLICY = (
    'IPAddressDeny=any', 'IPAddressAllow=localhost',
    'RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK', 'NoNewPrivileges=yes',
    'CapabilityBoundingSet=', 'ProtectSystem=strict', 'PrivateTmp=yes', 'UMask=0077',
    'KillMode=control-group', 'RuntimeMaxSec=25',
)
FIELDS = {b'LoadState', b'ActiveState', b'ExecMainCode', b'ExecMainStatus', b'Result',
          b'MainPID', b'ControlPID'}


class Refused(ValueError):
    pass


def phase(mode, nonce):
    if mode not in ('a', 'b') or not NONCE.fullmatch(nonce):
        raise Refused('invalid inert comparison identity')
    return f'otkrytie-cf02-ab-{nonce}-{mode}.service'


def paths(parent, nonce):
    if not ROOT.fullmatch(str(parent)) or not NONCE.fullmatch(nonce):
        raise Refused('invalid inert comparison topology')
    return (parent / ('control-' + nonce),
            parent / ('source-' + nonce), parent / 'verified.nbdata')


def tmp_markers(nonce):
    if not NONCE.fullmatch(nonce):
        raise Refused('invalid inert temporary witness identity')
    return tuple(Path(directory) / f'cf02-inert-{nonce}.canary' for directory in ('/tmp', '/var/tmp'))


def note(value):
    if value not in PROOFS:
        raise Refused('unexpected inert proof stage')
    print(PROOF + value, flush=True)


def denied(path, opener=os.open):
    try:
        descriptor = opener(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as error:
        if error.errno not in (errno.EPERM, errno.EACCES):
            raise
        return
    os.close(descriptor)
    raise Refused('ambient runtime directory was accessible')


def run_mount(mountinfo, mode, info, fs, alias):
    if (not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0
            or (info.st_dev, info.st_ino) != (alias.st_dev, alias.st_ino)
            or fs.f_flag & os.ST_RDONLY != os.ST_RDONLY):
        raise Refused('runtime alias, permissions, or read-only mount not proved')
    mounts, children = [], False
    for line in mountinfo.splitlines():
        before, sep, after = line.partition(' - ')
        left, right = before.split(), after.split()
        if not sep or len(left) < 6 or len(right) < 3:
            raise Refused('uninterpretable inert mount table')
        if left[4] == '/run':
            mounts.append((left[3], set(left[5].split(',')), right[0]))
        if left[4].startswith('/run/'):
            children = True
    if len(mounts) != 1 or 'ro' not in mounts[0][1]:
        raise Refused('distinct read-only runtime mask not proved')
    if mode == 'b':
        root, flags, kind = mounts[0]
        safe = os.ST_RDONLY | os.ST_NOSUID | os.ST_NODEV | os.ST_NOEXEC
        # Linux shmem_statfs reports max_inodes and free inode space when the
        # limit is explicit. Exactly one allocated inode is the tmpfs root.
        if (root != '/' or kind != 'tmpfs' or children or fs.f_flag & safe != safe
                or not {'ro', 'nosuid', 'nodev', 'noexec'} <= flags
                or fs.f_files != 16 or fs.f_ffree != 15):
            raise Refused('equally inaccessible empty runtime tmpfs not proved')


def own_address(address):
    result = harness.run(['ip', '-j', '-4', 'address', 'show', 'scope', 'global'], env=ENV, timeout=10)
    owns = {entry['local'] for link in json.loads(result) for entry in link.get('addr_info', [])
            if entry.get('scope') == 'global'}
    addr = ipaddress.IPv4Address(address)
    if addr.is_loopback or addr.is_multicast or addr.is_unspecified or str(addr) not in owns:
        raise Refused('non-loopback socket witness is not local to this runner')


def worker(mode, nonce, uid, gid, root, address, port):
    name = phase(mode, nonce)
    if (int(uid) <= 0 or int(gid) <= 0 or {os.getuid(), os.geteuid()} != {int(uid)}
            or {os.getgid(), os.getegid()} != {int(gid)}):
        raise Refused('wrong inert worker owner')
    note('uid')
    lines = Path('/proc/self/cgroup').read_text('ascii').splitlines()
    if not any(line.startswith('0::/') and line.endswith('/' + name) for line in lines):
        raise Refused('wrong inert worker cgroup')
    note('cgroup')
    proc = dict(line.partition(':')[::2] for line in Path('/proc/self/status').read_text('ascii').splitlines()
                if line.split(':', 1)[0] in ('NoNewPrivs', 'CapEff'))
    if proc.get('NoNewPrivs', '').strip() != '1' or proc.get('CapEff', '').strip() != '0000000000000000':
        raise Refused('inert worker privilege limits were not active')
    note('no-new-privileges')
    if not set(os.environ) <= {'PATH', 'LANG', 'LC_CTYPE'}:
        raise Refused('inherited non-diagnostic environment')
    note('empty-environment')
    fixture, source, sealed = paths(Path(root), nonce)
    if Path.cwd() != fixture or os.statvfs('/').f_flag & os.ST_RDONLY != os.ST_RDONLY:
        raise Refused('strict read-only root not proved')
    note('read-only-root')
    harness.private_file(fixture / ('own-write-' + mode), b'inert boundary write')
    note('fixture-write')
    for marker in tmp_markers(nonce):
        try:
            marker.lstat()
        except FileNotFoundError:
            continue
        raise Refused('outside temporary path remained visible')
    note('private-tmp')
    fence.assert_hidden((str(source / 'source-boundary'), str(sealed)))
    note('source-and-archive-hidden')
    run_mount(Path('/proc/self/mountinfo').read_text('ascii'), mode, os.stat('/run'),
              os.statvfs('/run'), os.stat('/var/run'))
    for alias in ('/run', '/var/run'):
        denied(alias)
    note('run-mask')
    own_address(address)
    note('owned-ipv4')
    fence.probe(address, int(port), note)
    print(PASSED.decode('ascii'), flush=True)


def unit_status(name):
    if not UNIT.fullmatch(name):
        raise Refused('unexpected inert service name')
    keys = ','.join(field.decode('ascii') for field in sorted(FIELDS))
    fields = harness.run(['sudo', '-n', 'systemctl', 'show', '--property=' + keys, name], env=ENV, timeout=10)
    return harness.staging.unit_properties(fields, FIELDS)


def no_job(name):
    jobs = harness.run(['sudo', '-n', 'systemctl', 'list-jobs', '--no-legend', '--no-pager', '--full', name],
                       env=ENV, timeout=10)
    return not jobs.strip()


def stopped(name, *, must_not_exist=False):
    status = unit_status(name)
    load, active = status.get(b'LoadState'), status.get(b'ActiveState')
    if must_not_exist and load != b'not-found':
        raise Refused('inert unit nonce is not fresh')
    if ((load == b'not-found' and active != b'inactive')
            or load not in (b'loaded', b'not-found') or active not in (b'inactive', b'failed') or not no_job(name)):
        raise Refused('inert unit cleanup or absence not proved')
    for key in (b'MainPID', b'ControlPID'):
        if status.get(key, b'0' if load == b'not-found' else b'') != b'0':
            raise Refused('inert unit may still have a process')


def argv_for(mode, nonce, parent, endpoint, logfile):
    name = phase(mode, nonce)
    fixture, source, sealed = paths(parent, nonce)
    policy = (*POLICY, MOUNT_OPTIONS[0 if mode == 'a' else 1],
              'ReadWritePaths=' + str(fixture), 'InaccessiblePaths=' + str(source),
              'InaccessiblePaths=' + str(sealed), 'StandardOutput=append:' + str(logfile),
              'StandardError=inherit')
    return ['sudo', '-n', 'systemd-run', '--quiet', '--wait', '--service-type=exec',
            '--unit=' + name, '--uid=' + str(os.getuid()), '--gid=' + str(os.getgid()),
            '--working-directory=' + str(fixture), *('--property=' + item for item in policy),
            '/usr/bin/env', '-i', *(f'{key}={value}' for key, value in ENV.items()),
            '/usr/bin/python3', '-I', '-B', str(HERE), '--inert-worker', mode, nonce,
            str(os.getuid()), str(os.getgid()), str(parent), endpoint[0], str(endpoint[1])]


def run_inert(argv):
    try:
        return subprocess.run(argv, env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=35, check=False).returncode
    except (OSError, subprocess.SubprocessError):
        return 'unobserved'


def disposition(result, status, raw):
    lines = raw.splitlines()
    events = [line.removeprefix(PROOF.encode()) for line in lines if line.startswith(PROOF.encode())]
    allowed = {value.encode() for value in PROOFS}
    last = (events[-1].decode('ascii') if events and len(set(events)) == len(events)
            and all(event in allowed for event in events) else 'unobserved')
    prefix = WORKER_ORDER + ('owned-endpoint', 'loopback-attempt', 'loopback-ok', 'udp-attempt')
    valid = [list(map(str.encode, (*prefix, verdict, 'ipv6-attempt', 'ipv6-denied')))
             for verdict in ('udp-denied-eacces', 'udp-denied-eperm')]
    normal_unit = (status.get(b'LoadState') == b'not-found' and status.get(b'ActiveState') == b'inactive'
                   or status.get(b'LoadState') == b'loaded' and status.get(b'Result') == b'success')
    if result == 0 and normal_unit and lines.count(PASSED) == 1 and lines[-1] == PASSED and events in valid:
        return 'proved-inert', last
    if (result != 0 and not events and status.get(b'LoadState') == b'loaded'
            and status.get(b'Result') == b'exit-code' and status.get(b'ExecMainCode') == b'1'
            and status.get(b'ExecMainStatus') == b'226'):
        return 'preexec-namespace-refused', last
    return 'blocked', last


def compare(mode, nonce, parent, endpoint):
    name = phase(mode, nonce)
    stopped(name, must_not_exist=True)
    fixture, _, _ = paths(parent, nonce)
    logfile = fixture / ('inert-' + mode + '.log')
    identity = harness.private_file(logfile, b'')
    try:
        launched = run_inert(argv_for(mode, nonce, parent, endpoint, logfile))
        raw = harness.private_log(logfile, identity)
        verdict, last = disposition(launched, unit_status(name), raw)
        code = launched if type(launched) is int and -255 <= launched <= 255 else 'unobserved'
        print(f'CF-02 inert mode={mode} outcome={verdict} last={last} launcher={code}', flush=True)
        return verdict
    finally:
        harness.run(['sudo', '-n', 'systemctl', 'stop', name], env=ENV, expected=(0, 1, 5), timeout=20)
        stopped(name)


def clean_tmp(markers):
    for path, identity in markers:
        info = path.lstat()
        if ((info.st_dev, info.st_ino) != identity or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
            raise Refused('unexpected temporary canary; cleanup refused')
        path.unlink()


def main():
    if (os.geteuid() == 0 or os.getegid() == 0 or (os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT'))
            != ('true', 'github-hosted')):
        raise Refused('inert diagnostic requires disposable hosted runner')
    os.umask(0o077)
    name = harness.run(['sudo', '-n', 'mktemp', '-d', '/opt/otkrytie-v2-cf02.XXXXXX'], env=ENV).strip().decode('ascii')
    parent = Path(name)
    nonce = secrets.token_hex(8)
    fixture, source, sealed = paths(parent, nonce)
    harness.run(['sudo', '-n', 'chown', f'{os.getuid()}:{os.getgid()}', name], env=ENV)
    initial = parent.lstat()
    if (parent.resolve(strict=True) != parent or initial.st_uid != os.geteuid()
            or not stat.S_ISDIR(initial.st_mode) or stat.S_IMODE(initial.st_mode) != 0o700):
        raise Refused('inert diagnostic root is not private')
    fixture.mkdir(mode=0o700)
    source.mkdir(mode=0o700)
    harness.private_file(source / 'source-boundary', b'inert mount canary; not a stock source')
    harness.private_file(sealed, b'inert mount canary; not an archive')
    markers = [(path, harness.private_file(path, b'inert PrivateTmp canary')) for path in tmp_markers(nonce)]
    # If either stop cannot be proved, preserve the private lab and do not start
    # another unit. The hosted runner itself is disposable.
    with harness.closed_local_endpoint() as endpoint:
        a = compare('a', nonce, parent, endpoint)
        b = compare('b', nonce, parent, endpoint)
    clean_tmp(markers)
    final = parent.lstat()
    if (parent.resolve(strict=True) != parent or (initial.st_dev, initial.st_ino, initial.st_uid, initial.st_mode)
            != (final.st_dev, final.st_ino, final.st_uid, final.st_mode)):
        raise Refused('inert diagnostic root changed; cleanup refused')
    shutil.rmtree(parent)
    if a == 'preexec-namespace-refused' and b == 'proved-inert':
        conclusion = 'isolated-to-runtime-mask-in-inert-test'
    elif a == 'proved-inert' and b == 'proved-inert':
        conclusion = 'failure-not-reproduced'
    else:
        conclusion = 'unresolved'
    print('CF-02 inert comparison=' + conclusion + '; no PostgreSQL, app or upload', flush=True)
    # Intentionally not a native acceptance path; the workflow never continues
    # to PostgreSQL/app stages on this diagnostic revision, even on a useful A/B.
    raise SystemExit('CF-02 comparison is diagnostic only; native acceptance remains blocked')


if __name__ == '__main__':
    try:
        if len(sys.argv) == 9 and sys.argv[1] == '--inert-worker':
            worker(*sys.argv[2:])
        elif len(sys.argv) == 1:
            main()
        else:
            raise Refused('invalid diagnostic arguments')
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, subprocess.SubprocessError):
        raise SystemExit('CF-02 inert diagnostic refused; no native acceptance or app activation') from None
