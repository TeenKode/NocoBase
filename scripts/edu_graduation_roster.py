"""Compare one reviewed synthetic roster with an exact recorded graduation slice."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

if __name__ == '__main__':
    sys.dont_write_bytecode = True

import pre_enrollment_as_of as snapshot


FORMAT = 'synthetic-edu-graduation-roster-v1'
BASIS = 'internal-edu-recorded-graduation-roster-v1'
FIELDS = {'format', 'programId', 'graduatedOn', 'complete', 'personCount', 'personIds'}
MAX_ROSTER = 1000
MAX_BYTES = 32_768
MAX_CANDIDATES = 10_000
MAX_RESULT = 1024
QUERY = Path(__file__).with_suffix('.sql')
QUERY_SHA256 = '0589c961567e28cd0e812d25211d0f08205709d5734203683f15e21c7f2c6116'
BLOCKERS = {
    'snapshot_not_admitted', 'unknown_program', 'graduation_candidate_limit',
    'unresolved_graduation_program', 'unverified_graduation_date', 'unresolved_graduation_person',
    'duplicate_graduation_person', 'unknown_roster_person',
}
REFUSAL = 'EDU graduation comparison unavailable: '


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.print_usage(sys.stderr)
        self.exit(2, REFUSAL + 'invalid_arguments\n')


def version(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read_private_file(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        with os.fdopen(os.open(path, flags), 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_uid != os.geteuid() or info.st_nlink != 1):
                raise snapshot.Refused('roster_not_private_regular_file')
            if not 0 < info.st_size <= MAX_BYTES:
                raise snapshot.Refused('roster_size_limit')
            raw = stream.read(MAX_BYTES + 1)
            if len(raw) != info.st_size or version(os.fstat(stream.fileno())) != version(info):
                raise snapshot.Refused('roster_changed_during_read')
            return raw
    except OSError:
        raise snapshot.Refused('roster_read_failed') from None


def roster_ids(raw, program, day):
    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError
            result[key] = value
        return result

    def invalid_number(_literal):
        raise ValueError

    try:
        manifest = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_keys, parse_constant=invalid_number)
    except (UnicodeError, ValueError, RecursionError):
        raise snapshot.Refused('invalid_roster') from None
    if (not isinstance(manifest, dict) or manifest.keys() != FIELDS
            or manifest['format'] != FORMAT or manifest['complete'] is not True):
        raise snapshot.Refused('invalid_roster')
    if (manifest['programId'], manifest['graduatedOn']) != (program, day):
        raise snapshot.Refused('roster_scope_mismatch')
    ids, count = manifest['personIds'], manifest['personCount']
    if (not isinstance(ids, list) or type(count) is not int or not 1 <= count <= MAX_ROSTER or len(ids) != count):
        raise snapshot.Refused('invalid_roster')
    try:
        exact = tuple(snapshot.exact_id(value) for value in ids if type(value) is str)
    except argparse.ArgumentTypeError:
        raise snapshot.Refused('invalid_roster') from None
    if len(exact) != count or len(set(exact)) != count:
        raise snapshot.Refused('invalid_roster')
    return exact


def statement(ids):
    try:
        with QUERY.open('rb') as file:
            sql = file.read(MAX_BYTES + 1)
    except OSError:
        raise snapshot.Refused('query_version_mismatch') from None
    if len(sql) > MAX_BYTES or hashlib.sha256(sql).hexdigest() != QUERY_SHA256:
        raise snapshot.Refused('query_version_mismatch')
    # Only canonical ASCII digits from the validated roster can reach this
    # fixed psql array literal. Keep it on stdin, not argv, env or a temp file.
    entry = ','.join(ids).encode('ascii')
    return b"\\set roster_ids '{" + entry + b"}'\n" + sql


def result_of(raw, expected_count):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_RESULT:
        raise snapshot.Refused('unexpected_snapshot_response')
    metrics = snapshot.snapshot_metrics(raw, BLOCKERS)
    if (isinstance(metrics, dict) and metrics.keys() == {'matched', 'missing', 'unexpected', 'observedCount'}
            and all(type(value) is int and 0 <= value <= MAX_CANDIDATES for value in metrics.values())):
        matched, missing, unexpected, observed = (metrics[k] for k in ('matched', 'missing', 'unexpected', 'observedCount'))
        if matched + missing == expected_count and matched + unexpected == observed:
            return {'matched': matched, 'missing': missing, 'unexpected': unexpected}
    raise snapshot.Refused('unexpected_snapshot_response')


def compare(args):
    ids = roster_ids(read_private_file(args.roster), args.program_id, args.graduated_on)
    sql = statement(ids)
    psql = shutil.which('psql', path=snapshot.ENV['PATH'])
    if psql is None:
        raise snapshot.Refused('snapshot_query_failed')
    command = [psql, '-XqAtw', '--host', args.local_endpoint, '--port', args.port, '--dbname', args.snapshot_db,
               '-v', 'ON_ERROR_STOP=1']
    for name, value in (('snapshot', args.snapshot_db), ('program_id', args.program_id),
                        ('graduated_on', args.graduated_on), ('max_candidates', str(MAX_CANDIDATES))):
        command.extend(['-v', f'{name}={value}'])
    # libpq must not access .pgpass or warn about /dev/null itself.
    env = dict(snapshot.ENV, PGPASSFILE='/dev/null/no-passfile')
    try:
        proc = subprocess.run(command, input=sql, env=env, capture_output=True, timeout=35)
    except (OSError, subprocess.SubprocessError):
        raise snapshot.Refused('snapshot_query_failed') from None
    if proc.returncode or proc.stderr:
        raise snapshot.Refused('snapshot_query_failed')
    return result_of(proc.stdout, len(ids))


def main(argv=None):
    parser = Parser(prog='edu_graduation_roster.py', description=__doc__, allow_abbrev=False)
    snapshot.add_local_snapshot_arguments(parser)
    parser.add_argument('--verified-synthetic-restore', action='store_true', required=True)
    parser.add_argument('--reviewed-complete-roster', action='store_true', required=True)
    parser.add_argument('--program-id', required=True, type=snapshot.exact_id)
    parser.add_argument('--graduated-on', required=True, type=snapshot.calendar_date)
    parser.add_argument('--roster', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        buckets = compare(args)
    except snapshot.Refused as exc:
        print(REFUSAL + str(exc), file=sys.stderr)
        return 1
    mismatch = bool(buckets['missing'] or buckets['unexpected'])
    print(json.dumps({'basis': BASIS, 'status': 'mismatch' if mismatch else 'match', **buckets}, sort_keys=True))
    return 3 if mismatch else 0


if __name__ == '__main__':
    sys.exit(main())
