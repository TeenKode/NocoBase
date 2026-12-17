"""Count recorded preschool enrollments on a verified local restore snapshot."""
import argparse
from datetime import date
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys


SNAPSHOT = re.compile(r'otkrytie_rehearsal_[0-9a-f]{16}')
ID = re.compile(r'[1-9][0-9]{0,18}')
MAX_ID = '9223372036854775807'
BASIS = 'internal-pre-department-as-of-v1'
# Do not inherit libpq service, host/address, password, SQL options or home.
ENV = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'PGCONNECT_TIMEOUT': '5',
       'PGPASSFILE': '/dev/null', 'PGSSLMODE': 'disable', 'PGGSSENCMODE': 'disable'}
SQL = Path(__file__).with_suffix('.sql')
BLOCKERS = {
    'snapshot_not_admitted', 'unknown_scope', 'unverified_academic_year', 'site_perimeter_not_supported',
    'incomplete_department_perimeter', 'overlapping_department_links', 'no_active_departments', 'no_known_scoped_groups',
    'unresolved_enrollment_group', 'incomplete_enrollment_period', 'unresolved_enrollment_person', 'ambiguous_enrollment',
    'unresolved_group_attribution', 'missing_scoped_department_groups', 'missing_scoped_group_history',
}
METRICS = {'activeEnrollmentPeriods', 'distinctEnrolledPeople', 'groupsWithActiveEnrollments',
           'activeDepartments', 'scopedGroups', 'scopedGroupsWithDatedHistory'}


class Refused(ValueError):
    pass


def snapshot_name(value):
    if not SNAPSHOT.fullmatch(value):
        raise argparse.ArgumentTypeError('expected a dedicated otkrytie_rehearsal_<16 lowercase hex> restore')
    return value


def exact_id(value):
    if not ID.fullmatch(value) or (len(value) == len(MAX_ID) and value > MAX_ID):
        raise argparse.ArgumentTypeError('expected a canonical positive PostgreSQL bigint ID')
    return value


def calendar_date(value):
    try:
        if date.fromisoformat(value).isoformat() == value:
            return value
    except ValueError:
        pass
    raise argparse.ArgumentTypeError('expected a calendar date in YYYY-MM-DD form')


def local_endpoint(value):
    if value not in ('127.0.0.1', '::1') and not re.fullmatch(r'/[A-Za-z0-9_./-]+', value):
        raise argparse.ArgumentTypeError('expected a local Unix socket directory or explicit loopback address')
    if value.startswith('/') and not Path(value).is_dir():
        raise argparse.ArgumentTypeError('expected an existing Unix socket directory')
    return value


def pg_port(value):
    if not re.fullmatch(r'[1-9][0-9]{0,4}', value) or int(value) > 65535:
        raise argparse.ArgumentTypeError('expected a local PostgreSQL port from 1 through 65535')
    return value


def snapshot_metrics(raw, blocker_codes):
    def unique_keys(pairs):
        result = {}
        for name, value in pairs:
            if name in result:
                raise ValueError('duplicate result key')
            result[name] = value
        return result

    if not isinstance(raw, bytes):
        raise Refused('unexpected_snapshot_response')
    try:
        doc = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_keys)
    except (UnicodeError, ValueError, RecursionError):
        raise Refused('unexpected_snapshot_response') from None
    if not isinstance(doc, dict):
        raise Refused('unexpected_snapshot_response')
    if doc.keys() == {'blockers'}:
        issues = doc['blockers']
        if (isinstance(issues, list) and issues and all(isinstance(code, str) and code in blocker_codes for code in issues)
                and sorted(set(issues)) == issues):
            raise Refused(', '.join(issues))
    if doc.keys() == {'metrics'}:
        return doc['metrics']
    raise Refused('unexpected_snapshot_response')


def result_of(raw):
    return validated_metrics(snapshot_metrics(raw, BLOCKERS))


def validated_metrics(metrics):
    if (isinstance(metrics, dict) and metrics.keys() == METRICS
            and all(type(value) is int and 0 <= value <= int(MAX_ID) for value in metrics.values())):
        periods, people = metrics['activeEnrollmentPeriods'], metrics['distinctEnrolledPeople']
        groups, scoped = metrics['groupsWithActiveEnrollments'], metrics['scopedGroups']
        if (0 < metrics['activeDepartments'] <= scoped == metrics['scopedGroupsWithDatedHistory']
                and groups <= scoped and people == periods
                and (0 < groups <= periods or groups == periods == 0)):
            return metrics
    raise Refused('unexpected_snapshot_response')


def run_fixed_query(args, statement_path, parameters, *, expected_query_sha256=None):
    """Run the caller's repository-fixed SQL, never an operator-supplied query."""
    psql = shutil.which('psql', path=ENV['PATH'])
    if psql is None:
        raise Refused('snapshot_query_failed')
    command = [psql, '-XqAtw', '--host', args.local_endpoint, '--port', args.port,
               '--dbname', args.snapshot_db, '-v', 'ON_ERROR_STOP=1']
    for key, value in [('snapshot', args.snapshot_db), *parameters]:
        command.extend(['-v', f'{key}={value}'])
    try:
        statement = statement_path.read_bytes()
        public_query_sha256 = hashlib.sha256(statement).hexdigest()
        if expected_query_sha256 is not None and expected_query_sha256 != public_query_sha256:
            raise Refused('query_version_mismatch')
        proc = subprocess.run(command, input=statement, env=ENV, capture_output=True, timeout=35)
    except (OSError, subprocess.SubprocessError):
        raise Refused('snapshot_query_failed') from None
    if proc.returncode:
        # SQL/connection errors can include identifying data. Never echo them.
        raise Refused('snapshot_query_failed')
    return proc.stdout, public_query_sha256


def evaluate(args, *, expected_query_sha256=None):
    """Run PRE SQL; fingerprint only the same public statement bytes."""
    parameters = [('scope_id', args.scope_id), ('year_id', args.year_id), ('observed_on', args.observed_on)]
    result, digest = run_fixed_query(args, SQL, parameters, expected_query_sha256=expected_query_sha256)
    return result_of(result), digest


def count(args):
    return evaluate(args)[0]


def add_local_snapshot_arguments(parser):
    parser.add_argument('--snapshot-db', required=True, type=snapshot_name)
    parser.add_argument('--local-endpoint', default='/var/run/postgresql', type=local_endpoint)
    parser.add_argument('--port', default='5432', type=pg_port)


def add_snapshot_arguments(parser):
    add_local_snapshot_arguments(parser)
    parser.add_argument('--scope-id', required=True, type=exact_id)
    parser.add_argument('--year-id', required=True, type=exact_id)
    parser.add_argument('--observed-on', required=True, type=calendar_date)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    add_snapshot_arguments(parser)
    args = parser.parse_args(argv)
    try:
        metrics = count(args)
    except Refused as exc:
        print(f'PRE snapshot unavailable: {exc}', file=sys.stderr)
        return 1
    print(json.dumps({'basis': BASIS, 'scopeId': args.scope_id, 'academicYearId': args.year_id,
                      'observedOn': args.observed_on, **metrics}, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
