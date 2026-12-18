"""Check recorded workload rates for one department/date on a verified local restore."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

if __name__ == '__main__':
    sys.dont_write_bytecode = True

import hr_assignment_as_of as hr
import pre_enrollment_as_of as snapshot


SQL = Path(__file__).with_suffix('.sql')
HR_SHA = '3689fb9a77b6029efaf2345cca4e9b4a67889cace1eda0924e7041780f54a85b'
EXTENSION_SHA = '45f6874b35c3f1e30225b73b5a684ecbc62c0a5ab7d13f40e44215d4d39a0abd'
FRAME = b'   AS admitted\n\\gset\n\n\\if :admitted\n'
PROJECT = b'    SELECT d.id AS department_id, person.id AS person_id, post.id AS position_id,\n'
OUTPUT = b')\nSELECT CASE WHEN EXISTS (SELECT FROM blockers) THEN\n'
FALLBACK = b"\\else\nSELECT jsonb_build_object('blockers', jsonb_build_array('snapshot_not_admitted'));\n"
TAIL = b'-- fixed-hr-workload-tail\n'
BASIS = 'internal-hr-department-recorded-workload-as-of-v1'
REFUSAL = 'HR workload unavailable: '
MAX_ASSIGNMENTS = 10_000
MAX_FACTS = 50_000
MAX_RATE_UNITS = 9_999_999_999  # numeric(10,4) maximum in 1/10000 units
RATE = re.compile(r'(0|[1-9][0-9]{0,9})\.([0-9]{4})')
METRICS = hr.METRICS | {'recordedRateSum'}
BLOCKERS = hr.BLOCKERS | {
    'no_active_assignments', 'workload_assignment_limit', 'workload_fact_limit',
    'unresolved_workload_assignment', 'invalid_workload_period', 'incomplete_workload_period',
    'missing_active_workload', 'overlapping_active_workloads', 'missing_workload_rate', 'invalid_workload_rate',
}


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.print_usage(sys.stderr)
        self.exit(2, REFUSAL + 'invalid_arguments\n')


def pinned_read(path, sha):
    try:
        with path.open('rb') as stream:
            data = stream.read(32_769)
    except OSError:
        raise snapshot.Refused('query_version_mismatch') from None
    if len(data) > 32_768 or hashlib.sha256(data).hexdigest() != sha:
        raise snapshot.Refused('query_version_mismatch')
    return data


def pinned_statement():
    body = pinned_read(hr.SQL, HR_SHA)
    extension = pinned_read(SQL, EXTENSION_SHA)
    if any(body.count(anchor) != 1 for anchor in (FRAME, PROJECT, OUTPUT, FALLBACK)) or extension.count(TAIL) != 1:
        raise snapshot.Refused('query_version_mismatch')
    prefix, _, admitted = body.partition(FRAME)
    qualification, _, old_output = admitted.partition(OUTPUT)
    _, _, closing = old_output.partition(FALLBACK)
    if PROJECT not in qualification or not closing:
        raise snapshot.Refused('query_version_mismatch')
    shaped, _, workload = extension.partition(TAIL)
    # Retain the original temporal rules and blockers unchanged. The extra
    # private projection supplies the exact assignment key to the workload join.
    qualification = qualification.replace(PROJECT, PROJECT.replace(b'SELECT ', b'SELECT a.id AS assignment_id, ', 1), 1)
    return prefix + FRAME + shaped + qualification + workload + FALLBACK + closing


def result_of(raw):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= 2048:
        raise snapshot.Refused('unexpected_snapshot_response')
    metrics = snapshot.snapshot_metrics(raw, BLOCKERS)
    if isinstance(metrics, dict) and metrics.keys() == METRICS:
        records, people, total = (metrics[k] for k in ('activeAssignmentRecords', 'distinctAssignedPeople', 'recordedRateSum'))
        if type(records) is int and type(people) is int and 0 < people <= records <= MAX_ASSIGNMENTS and isinstance(total, str):
            value = RATE.fullmatch(total)
            if value and int(value[1] + value[2]) <= MAX_RATE_UNITS * records:
                return metrics
    raise snapshot.Refused('unexpected_snapshot_response')


def count(args):
    statement = pinned_statement()
    psql = shutil.which('psql', path=snapshot.ENV['PATH'])
    if psql is None:
        raise snapshot.Refused('snapshot_query_failed')
    command = [psql, '-XqAtw', '--host', args.local_endpoint, '--port', args.port,
               '--dbname', args.snapshot_db, '-v', 'ON_ERROR_STOP=1']
    for key, value in (('snapshot', args.snapshot_db), ('department_id', args.department_id),
                       ('observed_on', args.observed_on), ('assignment_cap', str(MAX_ASSIGNMENTS)),
                       ('fact_cap', str(MAX_FACTS))):
        command.extend(['-v', f'{key}={value}'])
    # libpq would warn about /dev/null itself. This cannot read a password
    # file (nor fall back to the operator's home) and does not emit that warning.
    env = dict(snapshot.ENV, PGPASSFILE='/dev/null/no-passfile')
    try:
        done = subprocess.run(command, input=statement, env=env, capture_output=True, timeout=35)
    except (OSError, subprocess.SubprocessError):
        raise snapshot.Refused('snapshot_query_failed') from None
    if done.returncode or done.stderr:
        raise snapshot.Refused('snapshot_query_failed')
    return result_of(done.stdout)


def main(argv=None):
    parser = Parser(prog='hr_workload_as_of.py', description=__doc__, allow_abbrev=False)
    snapshot.add_local_snapshot_arguments(parser)
    parser.add_argument('--verified-synthetic-restore', action='store_true', required=True)
    parser.add_argument('--department-id', required=True, type=snapshot.exact_id)
    parser.add_argument('--observed-on', required=True, type=snapshot.calendar_date)
    args = parser.parse_args(argv)
    try:
        metrics = count(args)
    except snapshot.Refused as exc:
        print(REFUSAL + str(exc), file=sys.stderr)
        return 1
    print(json.dumps({'basis': BASIS, **metrics}, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
